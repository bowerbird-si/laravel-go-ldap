package laravelldap_test

import (
	"bytes"
	"io"
	"log/slog"
	"slices"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/laravelldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

func TestCookbookRecipe1ActiveDirectoryStartTLSAndGUID(t *testing.T) {
	ctx := t.Context()
	guidBytes := []byte{
		0x27, 0x01, 0x2b, 0x2f, 0x56, 0xb4, 0xc8, 0x45,
		0xb8, 0xe3, 0x25, 0xc8, 0x9e, 0x4a, 0x1f, 0x90,
	}
	thumb := []byte{0xff, 0xd8, 0xff, 0xe0}
	userDN := "cn=Alice Doe,ou=Users,dc=example,dc=com"
	userEntry := ldap.NewEntry(userDN).
		WithAttr("sAMAccountName", "alice").
		WithAttr("givenName", "Alice").
		WithAttr("sn", "Doe").
		WithBinaryAttr("objectGUID", guidBytes).
		WithBinaryAttr("thumbnailPhoto", thumb)

	server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
		TLSMode: ldap.TLSModeStartTLS,
		Credentials: map[string]ldap.Secret{
			"cn=svc,dc=example,dc=com": ldap.NewSecret("svc-password"),
			userDN:                     ldap.NewSecret("user-password"),
		},
		Search: func(req ldap.SearchRequest, _ string) ldaptest.SearchReply {
			if req.Filter == "(&(sAMAccountName=alice))" {
				return ldaptest.SearchReply{Entries: []*ldap.Entry{userEntry}}
			}
			return ldaptest.SearchReply{}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()

	cfg := ldap.NewConfig(server.Addr())
	cfg.BaseDN = "dc=example,dc=com"
	cfg.BindDN = "cn=svc,dc=example,dc=com"
	cfg.BindPassword = ldap.NewSecret("svc-password")
	cfg.TLSCACertPEM = server.CAPEM()

	client, err := ldap.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Unbind(ctx) }()

	mapping := laravelldap.UserMapping{
		UserFilter:           "(&(sAMAccountName={user}))",
		IDAttribute:          "BIN;objectGUID",
		EmailAttribute:       "mail",
		DisplayNameAttribute: "givenName|sn",
		ThumbnailAttribute:   "thumbnailPhoto",
	}
	auth := laravelldap.NewAuthenticator(client, mapping)
	result, err := auth.Attempt(ctx, "alice", "user-password")
	if err != nil || result == nil {
		t.Fatalf("Attempt: result=%v err=%v", result, err)
	}
	if result.UID != "27012b2f56b4c845b8e325c89e4a1f90" {
		t.Fatalf("UID = %q", result.UID)
	}
	if result.DisplayName != "Alice Doe" {
		t.Fatalf("DisplayName = %q", result.DisplayName)
	}
	if !bytes.Equal(result.Thumbnail, thumb) {
		t.Fatalf("Thumbnail = %x", result.Thumbnail)
	}
	guid, err := result.Entry.ObjectGUID()
	if err != nil || guid.String() != "2f2b0127-b456-45c8-b8e3-25c89e4a1f90" {
		t.Fatalf("ObjectGUID = %v %v", guid, err)
	}
	if guid.EncodedHex() != `\27\01\2b\2f\56\b4\c8\45\b8\e3\25\c8\9e\4a\1f\90` {
		t.Fatalf("EncodedHex = %q", guid.EncodedHex())
	}
}

func TestCookbookRecipe2MultiConnection(t *testing.T) {
	aliceDN := "uid=alice,dc=example,dc=com"
	primaryServer, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
		TLSMode: ldap.TLSModeStartTLS,
		Credentials: map[string]ldap.Secret{
			"cn=svc,dc=example,dc=com": ldap.NewSecret("svc-password"),
			aliceDN:                    ldap.NewSecret("alice-password"),
		},
		Search: func(req ldap.SearchRequest, boundAs string) ldaptest.SearchReply {
			if req.Filter == "(&(uid=alice))" && boundAs == "cn=svc,dc=example,dc=com" {
				return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(aliceDN)}}
			}
			return ldaptest.SearchReply{}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = primaryServer.Close() }()

	auditServer, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{TLSMode: ldap.TLSModeLDAPS})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditServer.Close() }()

	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.com",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
			"LDAP_HOST":        primaryServer.Addr(),
			"LDAP_BASE_DN":     "dc=example,dc=com",
			"LDAP_USERNAME":    "cn=svc,dc=example,dc=com",
			"LDAP_PASSWORD":    "svc-password",
		}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{
			laravelldap.New(func(cfg *laravelldap.Config) {
				cfg.TLSCACert = primaryServer.CAPEM()

				audit := ldap.NewConfig(auditServer.Addr())
				audit.TLSMode = ldap.TLSModeLDAPS
				audit.BaseDN = "dc=audit,dc=example,dc=com"
				audit.TLSCACertPEM = auditServer.CAPEM()
				cfg.Connections = map[string]ldap.Config{
					"audit": audit,
				}
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	appCtx := app.Context(t.Context())
	auditClient, err := laravelldap.ConnectionFrom(appCtx, "audit")
	if err != nil || auditClient == nil {
		t.Fatalf("ConnectionFrom(audit): %v %v", auditClient, err)
	}
	result, err := laravelldap.Attempt(appCtx, "alice", "alice-password")
	if err != nil || result == nil || result.DN != aliceDN {
		t.Fatalf("Attempt: %v, %v", result, err)
	}
}

func TestCookbookRecipe3Groups(t *testing.T) {
	ctx := t.Context()
	childGroup := `cn=Engineering\, Core,ou=Groups,dc=example,dc=com`
	parentGroup := "cn=All Staff,ou=Groups,dc=example,dc=com"
	user := ldap.NewEntry("uid=alice,ou=Users,dc=example,dc=com").
		WithAttr("uid", "alice").
		WithAttr("memberOf", childGroup)

	fake := ldaptest.NewMockTransport().
		WithEntry(ldap.NewEntry(childGroup).WithAttr("memberOf", parentGroup)).
		WithEntry(ldap.NewEntry(parentGroup).WithAttr("memberOf", childGroup)).
		WithSearchResult(
			"(&(member=uid=alice,ou=Users,dc=example,dc=com)(objectClass=groupOfNames))",
			ldap.NewEntry(parentGroup).WithAttr("cn", "All Staff"),
		)

	client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
	if err != nil {
		t.Fatal(err)
	}

	memberGroups, err := client.UserGroups(ctx, user, ldap.MemberOfGroupOptions("memberOf", true))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(memberGroups.Names, []string{"Engineering, Core", "All Staff"}) {
		t.Fatalf("memberGroups.Names = %v", memberGroups.Names)
	}

	reverseOpts := ldap.ReverseSearchGroupOptions("member", "groupOfNames")
	reverseOpts.BaseDN = "ou=Groups,dc=example,dc=com"
	reverseGroups, err := client.UserGroups(ctx, user, reverseOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reverseGroups.Names, []string{"All Staff"}) {
		t.Fatalf("reverseGroups.Names = %v", reverseGroups.Names)
	}
}

func TestCookbookRecipe4QueriesAndDN(t *testing.T) {
	q := ldap.NewQuery().
		BaseDN("ou=Users,dc=example,dc=com").
		WhereEquals("objectClass", "person").
		OrGroup(func(g *ldap.QueryBuilder) *ldap.QueryBuilder {
			return g.WhereEquals("uid", "alice)(|(uid=*").
				WhereEndsWith("sn", "Doe")
		}).
		Select("cn", "sn").
		Limit(25)

	filter, err := q.TryCompile()
	if err != nil {
		t.Fatal(err)
	}
	const want = `(&(objectClass=person)(|(uid=alice\29\28|\28uid=\2a)(sn=*Doe)))`
	if filter != want {
		t.Fatalf("filter = %q, want %q", filter, want)
	}

	userDN, err := ldap.ParseDistinguishedName(`cn=Doe\, Alice,ou=Users,dc=example,dc=com`)
	if err != nil {
		t.Fatal(err)
	}
	usersOU, err := ldap.ParseDistinguishedName("ou=Users,dc=example,dc=com")
	if err != nil {
		t.Fatal(err)
	}
	if !userDN.IsDescendantOf(usersOU) {
		t.Fatal("expected a structural DN match")
	}
}

func TestCookbookRecipe5OfflineTesting(t *testing.T) {
	fake := ldaptest.NewMockTransport().
		WithCredential("cn=svc,dc=example,dc=com", "svc-password").
		WithCredential("uid=alice,dc=example,dc=com", "alice-password").
		WithSearchResult("(&(uid=alice))", ldap.NewEntry("uid=alice,dc=example,dc=com").
			WithAttr("uid", "alice").
			WithAttr("cn", "Alice Doe"))

	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV":          "testing",
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.com",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
			"LDAP_HOST":        "ldap.example.com",
			"LDAP_BASE_DN":     "dc=example,dc=com",
			"LDAP_USERNAME":    "cn=svc,dc=example,dc=com",
			"LDAP_PASSWORD":    "svc-password",
		}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{
			laravelldap.New(func(cfg *laravelldap.Config) {
				cfg.Transport = fake
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()

	result, err := laravelldap.Attempt(app.Context(t.Context()), "alice", "alice-password")
	if err != nil || result == nil {
		t.Fatalf("Attempt: result=%v err=%v", result, err)
	}
	if result.DisplayName != "Alice Doe" {
		t.Fatalf("DisplayName = %q", result.DisplayName)
	}
	if len(fake.RecordedBinds()) == 0 {
		t.Fatal("expected recorded binds")
	}
}
