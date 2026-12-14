package ldap_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

func mockServer(t *testing.T, config ldaptest.MockServerConfig) *ldaptest.MockServer {
	t.Helper()
	s, err := ldaptest.NewMockServer(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func wireConfig(server *ldaptest.MockServer, mode ldap.TLSMode) ldap.Config {
	c := testConfig()
	c.Hosts, c.TLSMode, c.TLSCACertPEM = []string{server.Addr()}, mode, server.CAPEM()
	return c
}

func dialer(t *testing.T, c ldap.Config) *ldap.WireTransport {
	t.Helper()
	transport, err := ldap.NewWireTransport(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Unbind(context.Background()) })
	return transport
}

func TestWireTLSModesAndAuthentication(t *testing.T) {
	for name, mode := range map[string]ldap.TLSMode{"plain": ldap.TLSModePlain, "starttls": ldap.TLSModeStartTLS, "ldaps": ldap.TLSModeLDAPS} {
		t.Run(name, func(t *testing.T) {
			server := mockServer(t, ldaptest.MockServerConfig{
				TLSMode:     mode,
				Credentials: map[string]ldap.Secret{serviceDN: ldap.NewSecret(servicePassword), userDN: ldap.NewSecret(userPassword)},
				Search: func(r ldap.SearchRequest, bound string) ldaptest.SearchReply {
					if bound != serviceDN || r.Filter != userFilter {
						t.Errorf("wrong search identity or filter: %q, %q", bound, r.Filter)
					}
					e := ldap.NewEntry(userDN).WithAttr("Cn", "Alice Doe").WithBinaryAttr("objectGUID", []byte{0xff, 0x00, 0x01})
					return ldaptest.SearchReply{Entries: []*ldap.Entry{e}, Referrals: []string{"ldap://referral.example.com"}}
				},
			})
			cfg := wireConfig(server, mode)
			cfg.FollowReferrals = true
			transport := dialer(t, cfg)
			client, err := ldap.NewWithTransport(cfg, transport)
			if err != nil {
				t.Fatal(err)
			}
			e, err := client.AuthenticateUser(t.Context(), "(uid={user})", "alice", userPassword, "cn", "BIN;objectGUID")
			if err != nil || e == nil {
				t.Fatalf("auth: %v %v", e, err)
			}
			if e.DN() != userDN || !reflect.DeepEqual(e.GetBinaryFirst("objectguid"), []byte{0xff, 0, 1}) {
				t.Fatal(e)
			}
			if name, ok := e.GetFirst("CN"); !ok || name != "Alice Doe" {
				t.Fatal(e)
			}
			if _, err := client.Search(t.Context(), ldap.NewQuery().Where("uid", "alice")); err != nil {
				t.Fatal(err)
			}
			if server.ConnectionCount() != 1 || server.BindCount() != 3 || server.SearchCount() != 2 {
				t.Fatal("wire operations did not reuse the authenticated service connection")
			}
		})
	}
}

func TestWireTLSFailsClosedAndFailover(t *testing.T) {
	for _, test := range []struct {
		name   string
		mode   ldap.TLSMode
		refuse bool
	}{
		{"untrusted_starttls", ldap.TLSModeStartTLS, false},
		{"untrusted_ldaps", ldap.TLSModeLDAPS, false},
		{"refused_starttls", ldap.TLSModeStartTLS, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := mockServer(t, ldaptest.MockServerConfig{TLSMode: test.mode, RefuseStartTLS: test.refuse})
			cfg := wireConfig(server, test.mode)
			if !test.refuse {
				cfg.TLSCACertPEM = ""
			}
			transport := dialer(t, cfg)
			if err := transport.Bind(t.Context(), serviceDN, servicePassword); !errors.Is(err, ldap.ErrTLS) {
				t.Fatalf("expected TLS failure, got %v", err)
			}
			if server.ConnectionCount() != 1 || server.BindCount() != 0 {
				t.Fatal("TLS failure reached bind")
			}
		})
	}
	refuse := mockServer(t, ldaptest.MockServerConfig{RefuseStartTLS: true})
	good := mockServer(t, ldaptest.MockServerConfig{})
	c := wireConfig(good, ldap.TLSModeLDAPS)
	c.Hosts = []string{"ldap://" + refuse.Addr(), "ldap://" + good.Addr()}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte(c.TLSCACertPEM), 0600); err != nil {
		t.Fatal(err)
	}
	c.TLSCACertPEM, c.TLSCACertPath = "", path
	transport := dialer(t, c)
	if err := transport.BindAnonymous(t.Context()); err != nil {
		t.Fatal(err)
	}
	if refuse.ConnectionCount() != 1 || refuse.BindCount() != 0 || good.BindCount() != 1 {
		t.Fatal("ordered StartTLS failover failed")
	}
	for _, bad := range []ldap.Config{
		{Hosts: []string{"example.com"}, TLSCACertPEM: "malformed"},
		{Hosts: []string{"example.com"}, TLSCACertPEM: good.CAPEM() + "not a certificate"},
		{Hosts: []string{"example.com"}, TLSCACertPath: path + ".missing"},
	} {
		if _, err := ldap.NewWireTransport(bad); !errors.Is(err, ldap.ErrTLS) {
			t.Fatal(err)
		}
	}
}

func TestWireFailoverAfterStalledStartTLS(t *testing.T) {
	stalled := mockServer(t, ldaptest.MockServerConfig{StartTLSDelay: 10 * time.Second})
	good := mockServer(t, ldaptest.MockServerConfig{})
	cfg := wireConfig(good, ldap.TLSModeStartTLS)
	cfg.Hosts = []string{stalled.Addr(), good.Addr()}
	cfg.Timeout = time.Second
	if err := dialer(t, cfg).BindAnonymous(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stalled.ConnectionCount() != 1 || stalled.BindCount() != 0 || good.BindCount() != 1 {
		t.Fatal("stalled upgrade did not fail over")
	}
}

func TestConfigEndpointResolution(t *testing.T) {
	c := ldap.NewConfig("example.com")
	if c.TLSMode != ldap.TLSModeStartTLS || c.FollowReferrals ||
		c.EffectiveDefaultSizeLimit() != 1000 || c.Timeout != 5*time.Second {
		t.Fatal(c)
	}
	for _, tc := range []struct {
		host, want string
		mode       ldap.TLSMode
		upgrade    bool
	}{
		{"example.com", "ldap://example.com:389", ldap.TLSModeStartTLS, true},
		{"example.com", "ldaps://example.com:636", ldap.TLSModeLDAPS, false},
		{"ldap://example.com", "ldap://example.com:389", ldap.TLSModeLDAPS, true},
		{"ldap://example.com:1389", "ldap://example.com:1389", ldap.TLSModePlain, false},
		{"ldaps://example.com", "ldaps://example.com:636", ldap.TLSModePlain, false},
		{"::1", "ldap://[::1]:389", ldap.TLSModeStartTLS, true},
		{"[::1]:1389", "ldap://[::1]:1389", ldap.TLSModeStartTLS, true},
	} {
		c.TLSMode = tc.mode
		got, upgrade, err := c.ResolveEndpoint(tc.host)
		if got != tc.want || upgrade != tc.upgrade || err != nil {
			t.Fatalf("endpoint %s: %s %t %v", tc.host, got, upgrade, err)
		}
	}
	for _, bad := range []string{"ldap://service:synthetic-token@example.com", "ldap://example.com/", "example.com?", "example.com#fragment", "https://example.com", "example.com\x00", "example.com:0", "example.com:service", "example.com:"} {
		if _, _, err := c.ResolveEndpoint(bad); !errors.Is(err, ldap.ErrConfiguration) || strings.Contains(err.Error(), bad) {
			t.Fatalf("unsafe host handling for %q", bad)
		}
		if got := ldap.RedactHost(bad); got != "[REDACTED]" {
			t.Fatal(got)
		}
	}
}

func TestWireSearchLimitsAndProtocol(t *testing.T) {
	for _, test := range []struct {
		name               string
		first              ldaptest.SearchReply
		want               error
		count              int
		partial, reconnect bool
	}{
		{"server_cap", ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(userDN)}, Code: 4}, nil, 1, true, false},
		{"oversized", ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(userDN), ldap.NewEntry("uid=bob,dc=example")}}, nil, 1, true, true},
		{"malformed_header", ldaptest.SearchReply{Malformed: []byte{0x31, 0x01, 0x00}}, ldap.ErrProtocol, 0, false, true},
		{"malformed_entry", ldaptest.SearchReply{Malformed: []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x64, 0x00}}, ldap.ErrProtocol, 0, false, true},
		{"truncated_frame", ldaptest.SearchReply{Malformed: []byte{0x30, 0x10, 0x02, 0x01, 0x01}}, ldap.ErrProtocol, 0, false, true},
		{"search_diagnostic", ldaptest.SearchReply{Code: 51, Diagnostic: "synthetic-server-token"}, ldap.ErrSearchFailed, 0, false, false},
		{"final_referral", ldaptest.SearchReply{Code: 10}, ldap.ErrSearchFailed, 0, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := mockServer(t, ldaptest.MockServerConfig{TLSMode: ldap.TLSModePlain, Search: func(ldap.SearchRequest, string) ldaptest.SearchReply {
				if calls.Add(1) == 1 {
					return test.first
				}
				return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(userDN)}}
			}})
			transport := dialer(t, wireConfig(server, ldap.TLSModePlain))
			req := ldap.SearchRequest{Filter: userFilter, SizeLimit: 1}
			got, err := transport.Search(t.Context(), req)
			if !errors.Is(err, test.want) || len(got.Entries) != test.count || got.SizeLimitExceeded != test.partial {
				t.Fatalf("search: %+v %v", got, err)
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-server-token") {
				t.Fatal("server diagnostic leaked")
			}
			if got, err := transport.Search(t.Context(), req); err != nil || len(got.Entries) != 1 {
				t.Fatalf("follow-up: %v %v", got, err)
			}
			if (server.ConnectionCount() == 2) != test.reconnect {
				t.Fatalf("wrong reconnect behavior: %d connections", server.ConnectionCount())
			}
		})
	}
}

func TestWireIncompleteLookup(t *testing.T) {
	server := mockServer(t, ldaptest.MockServerConfig{TLSMode: ldap.TLSModePlain, Search: func(req ldap.SearchRequest, _ string) ldaptest.SearchReply {
		if req.SizeLimit != 2 {
			t.Errorf("unique lookup requested %d entries", req.SizeLimit)
		}
		return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(userDN)}, Code: 4}
	}})
	cfg := wireConfig(server, ldap.TLSModePlain)
	cfg.BindDN, cfg.BindPassword = "", ldap.Secret{}
	client, err := ldap.NewWithTransport(cfg, dialer(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.AuthenticateQuery(t.Context(), ldap.NewQuery().Where("uid", "alice").Limit(1), userPassword)
	checkLookupError(t, err, ldap.ErrSearchFailed)
	if server.BindCount() != 1 {
		t.Fatal("incomplete search reached user bind")
	}
}

func TestWireFailedServiceRebindAndDiagnosticRedaction(t *testing.T) {
	server := mockServer(t, ldaptest.MockServerConfig{
		TLSMode:     ldap.TLSModePlain,
		Credentials: map[string]ldap.Secret{serviceDN: ldap.NewSecret(servicePassword), userDN: ldap.NewSecret(userPassword)},
		Bind: func(dn string, attempt int, r ldaptest.BindReply) ldaptest.BindReply {
			if dn == serviceDN && attempt == 2 {
				return ldaptest.BindReply{Code: 49, Diagnostic: "synthetic-bind-diagnostic"}
			}
			return r
		},
		Search: func(_ ldap.SearchRequest, bound string) ldaptest.SearchReply {
			if bound == userDN {
				t.Error("post-authentication search inherited user identity")
			}
			return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(userDN)}}
		},
	})
	cfg := wireConfig(server, ldap.TLSModePlain)
	client, err := ldap.NewWithTransport(cfg, dialer(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := client.AuthenticateQuery(t.Context(), ldap.NewQuery().Where("uid", "alice"), userPassword)
	var result *ldap.Error
	if entry != nil || !errors.Is(err, ldap.ErrBindFailed) || !errors.As(err, &result) || !result.HasCode || result.Code != 49 {
		t.Fatalf("rebind: %v %v", entry, err)
	}
	text := fmt.Sprintf("%v / %#v", err, err)
	if strings.Contains(text, "synthetic-bind-diagnostic") || !strings.Contains(text, "invalidCredentials") {
		t.Fatal("unexpected bind error text")
	}
	if _, err := client.Search(t.Context(), ldap.NewQuery()); err != nil || server.ConnectionCount() != 2 {
		t.Fatalf("connection retained after rebind error: %v", err)
	}
}

func TestWireCancellationAndOverallDeadline(t *testing.T) {
	t.Run("StartTLS", func(t *testing.T) {
		server := mockServer(t, ldaptest.MockServerConfig{StartTLSDelay: 10 * time.Second})
		wire := dialer(t, wireConfig(server, ldap.TLSModeStartTLS))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- wire.BindAnonymous(ctx) }()
		waitForEvent(t, func() bool { return server.ConnectionCount() == 1 })
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if server.BindCount() != 0 {
			t.Fatal("cancelled StartTLS reached bind")
		}
	})
	t.Run("bind", func(t *testing.T) {
		server := mockServer(t, ldaptest.MockServerConfig{TLSMode: ldap.TLSModePlain, Bind: func(_ string, attempt int, r ldaptest.BindReply) ldaptest.BindReply {
			if attempt == 1 {
				r.Delay = 10 * time.Second
			}
			return r
		}})
		wire := dialer(t, wireConfig(server, ldap.TLSModePlain))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- wire.BindAnonymous(ctx) }()
		waitForEvent(t, func() bool { return server.BindCount() == 1 })
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if err := wire.BindAnonymous(t.Context()); err != nil || server.ConnectionCount() != 2 {
			t.Fatalf("bind did not reconnect: %v", err)
		}
	})
	t.Run("stream", func(t *testing.T) {
		items := []*ldap.Entry{
			ldap.NewEntry("uid=a,dc=example"), ldap.NewEntry("uid=b,dc=example"), ldap.NewEntry("uid=c,dc=example"),
		}
		var calls atomic.Int32
		server := mockServer(t, ldaptest.MockServerConfig{TLSMode: ldap.TLSModePlain, Search: func(ldap.SearchRequest, string) ldaptest.SearchReply {
			if calls.Add(1) == 1 {
				return ldaptest.SearchReply{Entries: items, EntryDelay: 100 * time.Millisecond}
			}
			return ldaptest.SearchReply{}
		}})
		cfg := wireConfig(server, ldap.TLSModePlain)
		cfg.Timeout = 240 * time.Millisecond
		transport := dialer(t, cfg)
		if _, err := transport.Search(t.Context(), ldap.SearchRequest{Filter: userFilter}); !errors.Is(err, ldap.ErrTimeout) {
			t.Fatalf("stream deadline: %v", err)
		}
		if _, err := transport.Search(t.Context(), ldap.SearchRequest{Filter: userFilter}); err != nil || server.ConnectionCount() != 2 {
			t.Fatalf("search did not reconnect: %v", err)
		}
	})
}

func TestWireGroupSkipsDanglingDNs(t *testing.T) {
	const (
		live     = "cn=Live,dc=example"
		deleted  = "cn=Deleted,dc=example"
		referred = "cn=Referred,dc=example"
	)
	server := mockServer(t, ldaptest.MockServerConfig{TLSMode: ldap.TLSModePlain, Search: func(req ldap.SearchRequest, _ string) ldaptest.SearchReply {
		switch req.BaseDN {
		case deleted:
			return ldaptest.SearchReply{Code: 32}
		case referred:
			return ldaptest.SearchReply{Code: 10}
		case live:
			return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(live).WithAttr("memberOf", live, deleted)}}
		default:
			t.Errorf("unexpected group search: %q", req.BaseDN)
			return ldaptest.SearchReply{}
		}
	}})
	cfg := wireConfig(server, ldap.TLSModePlain)
	client, err := ldap.NewWithTransport(cfg, dialer(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	user := ldap.NewEntry(userDN).WithAttr("memberOf", live, deleted, referred, "invalid")
	out, err := client.UserGroups(t.Context(), user, ldap.MemberOfGroupOptions("memberOf", true))
	if err != nil || !reflect.DeepEqual(out.DNs, []string{live}) || server.SearchCount() != 3 {
		t.Fatalf("group lookup: %+v %v", out, err)
	}
}
