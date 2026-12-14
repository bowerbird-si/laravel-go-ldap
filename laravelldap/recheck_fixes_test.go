package laravelldap_test

import (
	"slices"
	"sync"
	"testing"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/laravelldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

func TestLDAPSOnlyHostPreservesExplicitPortWithStartTLSDisabled(t *testing.T) {
	ctx := appContext(t, map[string]string{
		"LDAP_HOST":     "ldaps://ldap.example.com",
		"LDAP_STARTTLS": "false",
		"LDAP_PORT":     "1636",
		"LDAP_BASE_DN":  baseDN,
	}, laravelldap.New())
	cfg := laravelldap.ConfigFrom(ctx)
	core, err := cfg.ToConnectionConfig()
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := core.ResolvedEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 1 || endpoints[0].URL != "ldaps://ldap.example.com:1636" || endpoints[0].UseStartTLS {
		t.Fatalf("unexpected endpoints: %+v", endpoints)
	}
}

func TestAuthenticatorGroupSyncHoldsServiceIdentityUnderContention(t *testing.T) {
	const otherDN = "uid=other," + baseDN
	const otherPass = "synthetic-other-password"

	userEntry := ldap.NewEntry(userDN).
		WithAttr("uid", "jane").
		WithAttr("cn", displayName).
		WithAttr("memberOf", groupDN)
	groupEntry := ldap.NewEntry(groupDN).
		WithAttr("memberOf", parentDN)
	parentEntry := ldap.NewEntry(parentDN)

	fake := ldaptest.NewMockTransport().
		WithCredential(serviceDN, servicePass).
		WithCredential(userDN, userPass).
		WithCredential(otherDN, otherPass).
		WithSearchResult(userFilter, userEntry).
		WithEntry(groupEntry).
		WithEntry(parentEntry)

	cfg := ldap.NewConfig("ldap.example.com")
	cfg.BaseDN = baseDN
	cfg.BindDN = serviceDN
	cfg.BindPassword = ldap.NewSecret(servicePass)
	primary, err := ldap.NewWithTransport(cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	competitor, err := ldap.NewWithTransport(cfg, fake)
	if err != nil {
		t.Fatal(err)
	}

	mapping := laravelldap.DefaultUserMapping()
	mapping.SyncGroups = true
	auth := laravelldap.NewAuthenticator(primary, mapping)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for range 10 {
			res, err := auth.Attempt(t.Context(), "jane", userPass)
			if err != nil || res == nil || !slices.Equal(res.Groups, []string{"Team One", "Team Two"}) {
				t.Errorf("Attempt with SyncGroups: res=%v err=%v", res, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 10 {
			res, err := auth.FindUser(t.Context(), "jane")
			if err != nil || res == nil || !slices.Equal(res.Groups, []string{"Team One", "Team Two"}) {
				t.Errorf("FindUser with SyncGroups: res=%v err=%v", res, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 10 {
			_ = competitor.BindUser(t.Context(), otherDN, otherPass)
		}
	}()
	wg.Wait()

	for _, search := range fake.RecordedSearches() {
		if search.BoundAs != serviceDN {
			t.Fatalf("search %q (base %q) ran bound as %q instead of service account %q",
				search.Filter, search.BaseDN, search.BoundAs, serviceDN)
		}
	}
}

func TestAuthenticatorPropagatesSizeLimitedRecursiveGroupTruncation(t *testing.T) {
	userEntry := ldap.NewEntry(userDN).
		WithAttr("uid", "jane").
		WithAttr("cn", displayName).
		WithAttr("memberOf", groupDN, parentDN)

	server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
		TLSMode: ldap.TLSModePlain,
		Credentials: map[string]ldap.Secret{
			serviceDN: ldap.NewSecret(servicePass),
			userDN:    ldap.NewSecret(userPass),
		},
		Search: func(req ldap.SearchRequest, _ string) ldaptest.SearchReply {
			switch {
			case req.Filter == userFilter:
				return ldaptest.SearchReply{Entries: []*ldap.Entry{userEntry}}
			case req.BaseDN == groupDN:
				return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(groupDN)}}
			case req.BaseDN == parentDN:
				return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(parentDN)}, Code: 4}
			default:
				return ldaptest.SearchReply{}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()

	cfg := ldap.NewConfig(server.Addr())
	cfg.TLSMode = ldap.TLSModePlain
	cfg.BaseDN = baseDN
	cfg.BindDN = serviceDN
	cfg.BindPassword = ldap.NewSecret(servicePass)
	client, err := ldap.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Unbind(t.Context()) }()

	mapping := laravelldap.DefaultUserMapping()
	mapping.SyncGroups = true
	auth := laravelldap.NewAuthenticator(client, mapping)

	res, err := auth.Attempt(t.Context(), "jane", userPass)
	if err != nil || res == nil {
		t.Fatalf("Attempt: res=%v err=%v", res, err)
	}
	if !res.GroupsTruncated || !slices.Equal(res.Groups, []string{"Team One"}) {
		t.Fatalf("expected truncated groups [Team One], got truncated=%v groups=%v", res.GroupsTruncated, res.Groups)
	}
}
