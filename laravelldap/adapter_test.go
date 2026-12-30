package laravelldap_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/laravelldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

const (
	baseDN      = "dc=example,dc=com"
	serviceDN   = "cn=service," + baseDN
	userDN      = "uid=jane," + baseDN
	groupDN     = "cn=Team One," + baseDN
	parentDN    = "cn=Team Two," + baseDN
	servicePass = "synthetic-service-password"
	userPass    = "synthetic-user-password"
	displayName = "Jane Van Placeholder"
	emailValue  = "email-placeholder"
	userFilter  = "(&(uid=jane))"
)

func boot(t *testing.T, vars map[string]string, pkg laravel.Package) (*laravel.App, error) {
	t.Helper()
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://example.com",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		}).With(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	})
	if app != nil {
		t.Cleanup(func() {
			if err := app.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	return app, err
}

func appContext(t *testing.T, vars map[string]string, pkg laravel.Package) context.Context {
	t.Helper()
	app, err := boot(t, vars, pkg)
	if err != nil {
		t.Fatal(err)
	}
	return app.Context(t.Context())
}

func TestLdapRecordEnvironment(t *testing.T) {
	ctx := appContext(t, map[string]string{
		"APP_ENV":                 "testing",
		"LDAP_CONNECTION":         "directory",
		"LDAP_HOSTS":              "ldap.example.com, backup.example.com\tthird.example.com",
		"LDAP_HOST":               "ignored.example.com",
		"LDAP_SERVER":             "also-ignored.example.com",
		"LDAP_PORT":               "389",
		"LDAP_BASE_DN":            baseDN,
		"LDAP_USERNAME":           serviceDN,
		"LDAP_DN":                 "cn=ignored," + baseDN,
		"LDAP_PASSWORD":           servicePass,
		"LDAP_PASS":               "ignored-password",
		"LDAP_TIMEOUT":            "8",
		"LDAP_SSL":                "yes",
		"LDAP_STARTTLS":           "false",
		"LDAP_START_TLS":          "invalid-but-shadowed",
		"LDAP_TLS_CA_CERT":        "-----BEGIN synthetic CA material",
		"LDAP_FOLLOW_REFERRALS":   "1",
		"LDAP_VERSION":            "3",
		"LDAP_DEFAULT_SIZE_LIMIT": "120",
		"LDAP_USER_FILTER":        "(uid=${user})",
		"LDAP_EMAIL_ATTRIBUTE":    "alternateMail",
		"LDAP_GROUP_ATTRIBUTE":    "isMemberOf",
	}, laravelldap.New(func(c *laravelldap.Config) {
		c.Transport = ldaptest.NewMockTransport()
	}))
	cfg := laravelldap.ConfigFrom(ctx)
	wantHosts := []string{"ldap.example.com", "backup.example.com", "third.example.com"}
	if !cfg.IsConfigured() || cfg.DefaultConnection != "directory" || !slices.Equal(cfg.Hosts, wantHosts) ||
		cfg.Port != 389 || cfg.TLSMode != ldap.TLSModeLDAPS || cfg.Timeout != 8*time.Second ||
		cfg.UserFilter != "(uid=${user})" || cfg.EmailAttribute != "alternateMail" {
		t.Fatalf("unexpected environment config: %v", cfg)
	}
	core, err := cfg.ToConnectionConfig()
	if err != nil {
		t.Fatal(err)
	}
	if core.Port != 389 || core.TLSMode != ldap.TLSModeLDAPS || core.BaseDN != baseDN || core.BindDN != serviceDN ||
		core.BindPassword.Value() != servicePass || !core.FollowReferrals || core.Version != 3 ||
		core.DefaultSizeLimit != 120 || core.TLSCACertPEM != cfg.TLSCACert || core.TLSCACertPath != "" {
		t.Fatalf("unexpected core config: %v", core)
	}
	if cfg.UserMapping().GroupOptions.Attribute != "isMemberOf" {
		t.Fatal("group attribute did not reach the lookup options")
	}

	cfg.Hosts = append(cfg.Hosts, "ldap://placeholder:host-secret@ldap.example.com")
	assertRedacted(t, cfg, servicePass, "host-secret", "synthetic CA material")
	cfg.TLSCACert = "placeholder-ca.pem"
	core, err = laravelldap.ConfigFrom(ctx).ToConnectionConfig()
	if err != nil || len(core.Hosts) != 3 {
		t.Fatalf("config copy mutated application state: %v, %v", core, err)
	}
	cfg.Hosts = cfg.Hosts[:3]
	core, err = cfg.ToConnectionConfig()
	if err != nil || core.TLSCACertPath != "placeholder-ca.pem" || core.TLSCACertPEM != "" {
		t.Fatalf("CA path not mapped: %v, %v", core, err)
	}
	assertRedacted(t, cfg, "placeholder-ca.pem")
}

func TestBookStackEnvironment(t *testing.T) {
	ctx := appContext(t, map[string]string{
		"LDAP_SERVER":                 "ldaps://ldap.example.com",
		"LDAP_DN":                     serviceDN,
		"LDAP_PASS":                   servicePass,
		"LDAP_START_TLS":              "off",
		"LDAP_TLS":                    "on",
		"LDAP_TIMEOUT":                "750ms",
		"LDAP_ID_ATTRIBUTE":           "BIN;objectGUID",
		"LDAP_DISPLAY_NAME_ATTRIBUTE": "givenName|sn",
		"LDAP_THUMBNAIL_ATTRIBUTE":    "BIN;thumbnailPhoto",
		"LDAP_USER_TO_GROUPS":         "true",
	}, laravelldap.New())
	cfg := laravelldap.ConfigFrom(ctx)
	core, err := cfg.ToConnectionConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(core.Hosts, []string{"ldaps://ldap.example.com"}) || core.BindDN != serviceDN ||
		core.BindPassword.Value() != servicePass || core.Port != 636 || core.TLSMode != ldap.TLSModeLDAPS ||
		cfg.TLSMode != ldap.TLSModePlain || core.Timeout != 750*time.Millisecond {
		t.Fatalf("BookStack aliases failed: cfg=%v core=%v", cfg, core)
	}
	m := cfg.UserMapping()
	if m.IDAttribute != "BIN;objectGUID" || m.DisplayNameAttribute != "givenName|sn" ||
		m.ThumbnailAttribute != "BIN;thumbnailPhoto" || !m.SyncGroups || !m.GroupOptions.Recursive {
		t.Fatalf("unexpected mapping: %+v", m)
	}
}

func TestPasswordWithoutUsername(t *testing.T) {
	for _, host := range []string{"", "ldap.example.com"} {
		t.Run(fmt.Sprintf("host_present_%t", host != ""), func(t *testing.T) {
			cfg := laravelldap.DefaultConfig()
			if host != "" {
				cfg.Hosts = []string{host}
			}
			cfg.Password = ldap.NewSecret(servicePass)
			cfg.Username = " "
			for _, check := range []func() error{
				cfg.Validate,
				func() error { _, err := cfg.ToConnectionConfig(); return err },
				func() error {
					_, err := boot(t, map[string]string{"LDAP_HOST": host, "LDAP_PASS": servicePass}, laravelldap.New())
					return err
				},
			} {
				err := check()
				if !errors.Is(err, ldap.ErrConfiguration) || !strings.Contains(err.Error(), "LDAP_USERNAME") ||
					strings.Contains(err.Error(), servicePass) {
					t.Fatalf("password-only configuration: %v", err)
				}
			}
		})
	}
}

func TestInvalidEnvironmentStopsBoot(t *testing.T) {
	pkg := laravelldap.New(func(c *laravelldap.Config) {
		c.Hosts = []string{"override.example.com"}
		c.UserFilter = "(uid={user})"
	})
	for _, tt := range []struct{ name, value string }{
		{"LDAP_SSL", "maybe"},
		{"LDAP_STARTTLS", "maybe"},
		{"LDAP_START_TLS", "maybe"},
		{"LDAP_TLS", "maybe"},
		{"LDAP_FOLLOW_REFERRALS", "maybe"},
		{"LDAP_USER_TO_GROUPS", "maybe"},
		{"LDAP_PORT", "65536"},
		{"LDAP_PORT", "0"},
		{"LDAP_TIMEOUT", "later"},
		{"LDAP_TIMEOUT", "0"},
		{"LDAP_TIMEOUT", "9223372036854775807"},
		{"LDAP_VERSION", "2"},
		{"LDAP_DEFAULT_SIZE_LIMIT", "-2"},
		{"LDAP_USER_FILTER", "(uid={user}"},
		{"LDAP_USER_FILTER", "(uid=constant)"},
		{"LDAP_USER_FILTER", "({user}=constant)"},
		{"LDAP_HOSTS", ", ,"},
		{"LDAP_HOST", "ldap://placeholder:host-secret@ldap.example.com"},
	} {
		t.Run(tt.name+"/"+tt.value, func(t *testing.T) {
			app, err := boot(t, map[string]string{tt.name: tt.value}, pkg)
			if app != nil || !errors.Is(err, ldap.ErrConfiguration) || strings.Contains(err.Error(), "host-secret") {
				t.Fatalf("boot with invalid %s: %v", tt.name, err)
			}
		})
	}
}

func TestInvalidOverridesStopBoot(t *testing.T) {
	for name, configure := range map[string]func(*laravelldap.Config){
		"invalid_host":   func(c *laravelldap.Config) { c.Hosts = []string{" "} },
		"invalid_filter": func(c *laravelldap.Config) { c.UserFilter = "(uid=constant)" },
		"invalid_named":  func(c *laravelldap.Config) { c.Connections = map[string]ldap.Config{"secondary": {}} },
		"duplicate_default": func(c *laravelldap.Config) {
			c.Hosts = []string{"primary.example.com"}
			c.Connections = map[string]ldap.Config{c.DefaultConnection: ldap.NewConfig("secondary.example.com")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			app, err := boot(t, nil, laravelldap.New(configure))
			if app != nil || !errors.Is(err, ldap.ErrConfiguration) {
				t.Fatalf("boot with invalid connection settings: %v", err)
			}
		})
	}
}

func TestTestFakeGuard(t *testing.T) {
	for _, name := range []string{"", "local", "production", "testing"} {
		t.Run("environment_"+name, func(t *testing.T) {
			app, err := boot(t, map[string]string{"APP_ENV": name}, laravelldap.New(func(c *laravelldap.Config) {
				c.Transport = ldaptest.NewMockTransport()
			}))
			if name == "testing" {
				if err != nil || app == nil {
					t.Fatalf("testing app: %v", err)
				}
			} else if app != nil || !errors.Is(err, ldap.ErrConfiguration) || !strings.Contains(err.Error(), "APP_ENV=testing") {
				t.Fatalf("test fake boot outside testing: %v", err)
			}
		})
	}
}

func TestUnconfiguredPackage(t *testing.T) {
	ctx := appContext(t, nil, laravelldap.New())
	manager := laravelldap.ManagerFrom(ctx)
	if manager.DefaultName() != "default" || len(manager.ConnectionNames()) != 0 {
		t.Fatalf("unexpected registry: %v", manager.ConnectionNames())
	}
	if _, err := laravelldap.ClientFrom(ctx); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatalf("default client: %v", err)
	}
	if _, err := laravelldap.AuthenticatorFrom(ctx); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatalf("default authenticator: %v", err)
	}
	if _, err := laravelldap.Attempt(ctx, "jane", userPass); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatalf("attempt without a default connection: %v", err)
	}
}

func TestPackageWithNamedConnectionsAndMock(t *testing.T) {
	fake := mockTransport()
	namedConfig := ldap.NewConfig("secondary.example.com")
	namedConfig.BindDN, namedConfig.BindPassword = serviceDN, ldap.NewSecret(servicePass)
	ctx := appContext(t, map[string]string{
		"APP_ENV":         "testing",
		"LDAP_CONNECTION": "primary",
		"LDAP_HOST":       "primary.example.com",
		"LDAP_USERNAME":   serviceDN,
		"LDAP_PASSWORD":   servicePass,
	}, laravelldap.New(func(c *laravelldap.Config) {
		c.Transport = fake
		c.Connections = map[string]ldap.Config{"secondary": namedConfig}
	}))
	manager := laravelldap.ManagerFrom(ctx)
	if manager.DefaultName() != "primary" || !slices.Equal(manager.ConnectionNames(), []string{"primary", "secondary"}) {
		t.Fatalf("unexpected registry: %v", manager.ConnectionNames())
	}
	client, err := laravelldap.ClientFrom(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := laravelldap.AuthenticatorFrom(ctx)
	if err != nil || auth.Client() != client || auth.Mapping() != laravelldap.ConfigFrom(ctx).UserMapping() {
		t.Fatalf("authenticator services: %v", err)
	}
	named, err := laravelldap.ConnectionFrom(ctx, "secondary")
	if err != nil || named == client || named.Config().Hosts[0] != "secondary.example.com" {
		t.Fatalf("named connection: %v, %v", named, err)
	}

	snapshot := laravelldap.ConfigFrom(ctx)
	snapshot.Hosts[0] = "changed.example.com"
	snapshot.Password.Clear()
	snapshot.Connections["secondary"].BindPassword.Clear()
	snapshot.Connections["secondary"].Hosts[0] = "changed.example.com"
	delete(snapshot.Connections, "secondary")
	again := laravelldap.ConfigFrom(ctx)
	if again.Hosts[0] != "primary.example.com" || again.Password.IsEmpty() || again.Connections["secondary"].BindPassword.IsEmpty() ||
		again.Connections["secondary"].Hosts[0] != "secondary.example.com" {
		t.Fatal("configuration snapshot changed package state")
	}

	result, err := laravelldap.Attempt(ctx, "jane", userPass)
	if err != nil || result == nil || result.UID != "jane" || result.DisplayName != displayName {
		t.Fatalf("Laravel authentication: %v, %v", result, err)
	}
}

func TestPackageWithDefaultFromNamedConnections(t *testing.T) {
	ctx := appContext(t, nil, laravelldap.New(func(c *laravelldap.Config) {
		c.DefaultConnection = "directory"
		c.Connections = map[string]ldap.Config{
			"directory": ldap.NewConfig("ldap.example.com"),
		}
	}))
	client, err := laravelldap.ClientFrom(ctx)
	if err != nil {
		t.Fatal(err)
	}
	named, err := laravelldap.ConnectionFrom(ctx, "directory")
	if err != nil || client != named {
		t.Fatalf("default resolution from named connections: %v", err)
	}
}

func TestPackageWithWireTLS(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode ldap.TLSMode
		ssl  string
	}{
		{"StartTLS", ldap.TLSModeStartTLS, "false"},
		{"LDAPS", ldap.TLSModeLDAPS, "true"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
				TLSMode: tt.mode,
				Credentials: map[string]ldap.Secret{
					serviceDN: ldap.NewSecret(servicePass),
					userDN:    ldap.NewSecret(userPass),
				},
				DenyAnonymous: true,
				Search: func(request ldap.SearchRequest, boundAs string) ldaptest.SearchReply {
					if boundAs != serviceDN || request.Filter != userFilter || request.BaseDN != baseDN ||
						!slices.Contains(request.Attributes, "objectGUID") || !slices.Contains(request.Attributes, "thumbnailPhoto") {
						t.Error("unexpected directory search")
					}
					return ldaptest.SearchReply{Entries: []*ldap.Entry{profile()}}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Close() })
			ca := server.CAPEM()
			if tt.mode == ldap.TLSModeLDAPS {
				ca = filepath.Join(t.TempDir(), "test-ca.pem")
				if err := os.WriteFile(ca, []byte(server.CAPEM()), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := appContext(t, map[string]string{
				"LDAP_HOST":                server.Addr(),
				"LDAP_BASE_DN":             baseDN,
				"LDAP_USERNAME":            serviceDN,
				"LDAP_PASSWORD":            servicePass,
				"LDAP_SSL":                 tt.ssl,
				"LDAP_TLS_CA_CERT":         ca,
				"LDAP_ID_ATTRIBUTE":        "BIN;objectGUID",
				"LDAP_THUMBNAIL_ATTRIBUTE": "BIN;thumbnailPhoto",
			}, laravelldap.New())
			if server.ConnectionCount() != 0 {
				t.Fatal("LDAP connection opened at boot")
			}
			client, err := laravelldap.ClientFrom(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Unbind(context.Background()) })
			result, err := laravelldap.Attempt(ctx, "jane", userPass)
			if err != nil || result == nil || result.UID != "ff0001" || result.DisplayName != displayName ||
				!bytes.Equal(result.Thumbnail, []byte{201, 202, 203}) {
				t.Fatalf("wire authentication: %v, %v", result, err)
			}
			if server.ConnectionCount() != 1 || server.BindCount() != 3 || server.SearchCount() != 1 {
				t.Fatal("expected one verified connection and service/user/service bind sequence")
			}
		})
	}
}

func TestManagerRegistry(t *testing.T) {
	first, err := ldap.New(ldap.NewConfig("ldap.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	manager := laravelldap.NewManagerWithDefault("primary", first)
	if client, err := manager.DefaultConnection(); err != nil || client != first {
		t.Fatal("default client not registered")
	}
	if !manager.HasConnection("primary") || manager.HasConnection("invalid") {
		t.Fatal("unexpected membership")
	}
	if _, err := manager.Connection("invalid"); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatalf("missing connection: %v", err)
	}
	if err := manager.AddConnection(" ", first); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatalf("blank name: %v", err)
	}
	if err := manager.AddConnection("invalid", nil); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatalf("nil client: %v", err)
	}
	for _, name := range []string{"zeta", "alpha"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := manager.AddConnection(name, first); err != nil {
				t.Error(err)
			}
			if client, err := manager.Connection(name); err != nil || client != first {
				t.Errorf("connection lookup: %v", err)
			}
		})
	}
	// The parallel subtests finish before the parent's cleanup runs.
	t.Cleanup(func() {
		if got := manager.ConnectionNames(); !slices.Equal(got, []string{"alpha", "primary", "zeta"}) {
			t.Errorf("sorted connections: %v", got)
		}
	})
}

func TestAuthenticatorBookStackMapping(t *testing.T) {
	fake := mockTransport()
	cfg := ldap.NewConfig("ldap.example.com")
	cfg.BindDN, cfg.BindPassword = serviceDN, ldap.NewSecret(servicePass)
	client, err := ldap.NewWithTransport(cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	mapping := laravelldap.DefaultUserMapping()
	mapping.IDAttribute = "BIN;objectGUID"
	mapping.DisplayNameAttribute = "givenName | sn"
	mapping.ThumbnailAttribute = "BIN;thumbnailPhoto"
	mapping.SyncGroups = true
	auth := laravelldap.NewAuthenticator(client, mapping)

	result, err := auth.Attempt(t.Context(), "jane", userPass)
	if err != nil || result == nil || result.DN != userDN || result.Entry.DN() != userDN || result.UID != "ff0001" ||
		result.DisplayName != displayName || result.Email != emailValue || !slices.Equal(result.Groups, []string{"Team One", "Team Two"}) ||
		!slices.Equal(result.GroupDNs, []string{groupDN, parentDN}) || !bytes.Equal(result.Thumbnail, []byte{201, 202, 203}) {
		t.Fatalf("mapped result: %v, %v", result, err)
	}
	assertRedacted(t, result, userDN, "ff0001", displayName, emailValue, "Team One", "Team Two", "201", "202", "203")
	if !strings.Contains(result.String(), "Groups:2") || !strings.Contains(result.String(), "GroupDNs:2") ||
		!strings.Contains(result.String(), "ThumbnailBytes:3") {
		t.Fatalf("missing profile metadata: %s", result)
	}
	result.Thumbnail[0] = 0
	if photo := result.Entry.GetBinaryFirst("thumbnailPhoto"); photo[0] != 201 {
		t.Fatal("thumbnail mutation changed the directory entry")
	}

	before := len(fake.RecordedBinds())
	found, err := auth.FindUser(t.Context(), "jane")
	binds := fake.RecordedBinds()[before:]
	if err != nil || found == nil || found.UID != result.UID || len(binds) != 1 || binds[0].DN != serviceDN {
		t.Fatalf("profile lookup did not use only the service bind: %v, %v", found, err)
	}
	for _, search := range fake.RecordedSearches() {
		if search.BoundAs != serviceDN {
			t.Fatal("profile or group lookup used the wrong bind identity")
		}
	}
}

func TestAuthenticatorRejectsInvalidCredentials(t *testing.T) {
	fake := mockTransport()
	other := ldap.NewEntry("uid=other," + baseDN)
	fake.WithSearchResult("(&(uid=ambiguous))", profile(), other)
	cfg := ldap.NewConfig("ldap.example.com")
	cfg.BindDN, cfg.BindPassword = serviceDN, ldap.NewSecret(servicePass)
	client, err := ldap.NewWithTransport(cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	auth := laravelldap.NewAuthenticator(client, laravelldap.DefaultUserMapping())
	for _, tt := range []struct {
		name, username, password string
		want                     error
	}{
		{"wrong_password", "jane", "wrong-placeholder", nil},
		{"missing_user", "missing", userPass, nil},
		{"ambiguous_user", "ambiguous", userPass, ldap.ErrAmbiguousUser},
		{"blank_username", " ", userPass, ldap.ErrUsernameRequired},
		{"nul_username", "jane\x00", userPass, ldap.ErrUsernameRequired},
		{"empty_password", "jane", "", ldap.ErrPasswordRequired},
		{"nul_password", "jane", "wrong\x00", ldap.ErrPasswordRequired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := len(fake.RecordedBinds())
			result, err := auth.Attempt(t.Context(), tt.username, tt.password)
			if result != nil || !errors.Is(err, tt.want) {
				t.Fatalf("attempt: %v, %v", result, err)
			}
			if tt.want == ldap.ErrUsernameRequired || tt.want == ldap.ErrPasswordRequired {
				if len(fake.RecordedBinds()) != before {
					t.Fatal("invalid credentials reached the transport")
				}
			}
			if tt.want == ldap.ErrAmbiguousUser {
				binds := fake.RecordedBinds()[before:]
				if len(binds) != 1 || binds[0].DN != serviceDN {
					t.Fatal("ambiguous lookup attempted a user bind")
				}
			}
		})
	}
}

func TestAuthenticatorProfileFallbacks(t *testing.T) {
	for _, tt := range []struct {
		name, dn, cn, wantName string
	}{
		{"cn", userDN, "Alice Doe", "Alice Doe"},
		{"first_rdn", userDN, "", "jane"},
		{"raw_dn", "placeholder", "", "placeholder"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := ldaptest.NewMockTransport().WithDefaultSearchResults(ldap.NewEntry(tt.dn).WithAttr("cn", tt.cn))
			client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
			if err != nil {
				t.Fatal(err)
			}
			mapping := laravelldap.DefaultUserMapping()
			mapping.DisplayNameAttribute = "givenName|sn"
			got, err := laravelldap.NewAuthenticator(client, mapping).FindUser(t.Context(), "jane")
			if err != nil || got == nil || got.UID != tt.dn || got.DisplayName != tt.wantName {
				t.Fatalf("profile fallbacks: %v, %v", got, err)
			}
		})
	}
}

func profile() *ldap.Entry {
	return ldap.NewEntry(userDN).
		WithAttr("uid", "jane").
		WithAttr("cn", displayName).
		WithAttr("givenName", "Jane").
		WithAttr("sn", "Van Placeholder").
		WithAttr("mail", emailValue).
		WithAttr("memberOf", groupDN).
		WithBinaryAttr("objectGUID", []byte{0xff, 0, 1}).
		WithBinaryAttr("thumbnailPhoto", []byte{201, 202, 203})
}

func mockTransport() *ldaptest.MockTransport {
	return ldaptest.NewMockTransport().
		WithCredential(serviceDN, servicePass).
		WithCredential(userDN, userPass).
		WithSearchResult(userFilter, profile()).
		WithEntry(ldap.NewEntry(groupDN).WithAttr("memberOf", parentDN)).
		WithEntry(ldap.NewEntry(parentDN))
}

func assertRedacted(t *testing.T, value slog.LogValuer, sensitive ...string) {
	t.Helper()
	for _, formatted := range []string{fmt.Sprint(value), fmt.Sprintf("%+v", value), fmt.Sprintf("%#v", value), value.LogValue().String()} {
		if !strings.Contains(formatted, "[REDACTED]") {
			t.Fatal("missing redaction marker")
		}
		for _, raw := range sensitive {
			if strings.Contains(formatted, raw) {
				t.Fatal("sensitive content in formatted value")
			}
		}
	}
}

func TestAdapterTLSMode(t *testing.T) {
	core, err := (laravelldap.Config{Hosts: []string{"ldap.example.com"}}).ToConnectionConfig()
	if err != nil || core.TLSMode != ldap.TLSModeStartTLS {
		t.Fatalf("zero settings: %v, %v", core, err)
	}
	for _, test := range []struct {
		name      string
		vars      map[string]string
		configure func(*laravelldap.Config)
		mode      ldap.TLSMode
		port      uint16
	}{
		{"default", nil, nil, ldap.TLSModeStartTLS, 389},
		{"SSL", map[string]string{"LDAP_SSL": "true"}, nil, ldap.TLSModeLDAPS, 636},
		{"SSL takes precedence", map[string]string{"LDAP_SSL": "true", "LDAP_STARTTLS": "false"}, nil, ldap.TLSModeLDAPS, 636},
		{"implicit scheme", map[string]string{"LDAP_HOST": "ldaps://ldap.example.com"}, nil, ldap.TLSModeLDAPS, 636},
		{"explicit port", map[string]string{"LDAP_SSL": "true", "LDAP_PORT": "389"}, nil, ldap.TLSModeLDAPS, 389},
		{"plaintext env", map[string]string{"LDAP_STARTTLS": "false"}, nil, ldap.TLSModePlain, 389},
		{"legacy TLS alias", map[string]string{"LDAP_TLS": "(false)"}, nil, ldap.TLSModePlain, 389},
		{"plaintext callback", nil, func(c *laravelldap.Config) { c.TLSMode = ldap.TLSModePlain }, ldap.TLSModePlain, 389},
		{"LDAPS callback", nil, func(c *laravelldap.Config) { c.TLSMode = ldap.TLSModeLDAPS }, ldap.TLSModeLDAPS, 636},
	} {
		t.Run(test.name, func(t *testing.T) {
			vars := map[string]string{"LDAP_HOST": "ldap.example.com"}
			maps.Copy(vars, test.vars)
			ctx := appContext(t, vars, laravelldap.New(test.configure))
			c, err := laravelldap.ConfigFrom(ctx).ToConnectionConfig()
			if err != nil || c.TLSMode != test.mode || c.Port != test.port {
				t.Fatalf("connection config: %v, %v", c, err)
			}
			endpoints, err := c.ResolvedEndpoints()
			want := "ldap://ldap.example.com"
			if test.mode == ldap.TLSModeLDAPS {
				want = "ldaps://ldap.example.com"
			}
			want += fmt.Sprintf(":%d", test.port)
			if err != nil || endpoints[0].URL != want || endpoints[0].UseStartTLS != (test.mode == ldap.TLSModeStartTLS) {
				t.Fatalf("endpoint: %v, %v", endpoints, err)
			}
		})
	}
}

func TestInvalidEnvironmentValuesAreRedacted(t *testing.T) {
	const canary = "canary-secret-value-999"
	for _, key := range []string{
		"LDAP_PORT", "LDAP_TIMEOUT", "LDAP_SSL", "LDAP_STARTTLS", "LDAP_START_TLS", "LDAP_TLS",
		"LDAP_VERSION", "LDAP_DEFAULT_SIZE_LIMIT", "LDAP_FOLLOW_REFERRALS", "LDAP_USER_TO_GROUPS",
	} {
		t.Run(key, func(t *testing.T) {
			_, err := boot(t, map[string]string{key: canary}, laravelldap.New())
			if !errors.Is(err, ldap.ErrConfiguration) || !strings.Contains(err.Error(), key) || strings.Contains(fmt.Sprintf("%+v", err), canary) {
				t.Fatalf("expected redacted startup error for %s", key)
			}
		})
	}
}

func TestAuthResultTruncatedGroupsAndBlankUID(t *testing.T) {
	fake := ldaptest.NewMockTransport().WithCredential(userDN, userPass).
		WithSearchResult(userFilter, ldap.NewEntry(userDN).WithAttr("uid", " \t").WithAttr("memberOf", groupDN))
	client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
	if err != nil {
		t.Fatal(err)
	}
	mapping := laravelldap.DefaultUserMapping()
	mapping.SyncGroups = true
	result, err := laravelldap.NewAuthenticator(client, mapping).Attempt(t.Context(), "jane", userPass)
	if err != nil || result == nil || result.UID != userDN || !result.GroupsTruncated || len(result.GroupDNs) != 0 {
		t.Fatalf("unexpected result: %v, %v", result, err)
	}
}

func TestAdapterJSONAndFormatterRedaction(t *testing.T) {
	const canary = "canary-adapter-839"
	cfg := laravelldap.Config{
		Hosts: []string{"ldap.example.com", "[" + canary + "]:389"}, BaseDN: "dc=" + canary,
		Username: "uid=" + canary, Password: ldap.NewSecret(canary), TLSCACert: canary,
		UserFilter: "(&(uid={user})(ou=" + canary + "))", Connections: map[string]ldap.Config{canary: {BindDN: canary}},
	}
	result := laravelldap.AuthResult{
		Entry: ldap.NewEntry(canary).WithAttr("cn", canary), DN: canary, UID: canary,
		DisplayName: canary, Email: canary, Groups: []string{canary}, GroupDNs: []string{canary},
		Thumbnail: []byte(canary), GroupsTruncated: true,
	}
	nested := struct {
		Config laravelldap.Config
		Result *laravelldap.AuthResult
	}{cfg, &result}
	for _, value := range []any{cfg, &cfg, result, &result, nested} {
		data, err := json.Marshal(value)
		if err != nil || strings.Contains(string(data), canary) || strings.Contains(string(data), "Y2FuYXJ5LWFkYXB0ZXItODM5") || !strings.Contains(string(data), "[REDACTED]") {
			t.Fatalf("unsafe JSON for %T", value)
		}
		for _, verb := range []string{"%+v", "%#v", "%v", "%s", "%q", "%x"} {
			if strings.Contains(fmt.Sprintf(verb, value), canary) {
				t.Fatalf("unsafe %s for %T", verb, value)
			}
		}
	}
}

type blockingServiceTransport struct {
	*ldaptest.MockTransport
	binding chan struct{}
	release chan struct{}
}

func (b blockingServiceTransport) Bind(ctx context.Context, dn, password string) error {
	if dn == serviceDN {
		close(b.binding)
		select {
		case <-b.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.MockTransport.Bind(ctx, dn, password)
}

// waitingContext signals when the competing caller enters the cancellable lock.
type waitingContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *waitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestAuthenticatorFindUserKeepsServiceIdentity(t *testing.T) {
	fake := ldaptest.NewMockTransport().WithCredential(serviceDN, servicePass).WithCredential(userDN, userPass).
		WithSearchResult(userFilter, ldap.NewEntry(userDN))
	transport := blockingServiceTransport{fake, make(chan struct{}), make(chan struct{})}
	cfg := ldap.NewConfig("ldap.example.com")
	cfg.BindDN, cfg.BindPassword = serviceDN, ldap.NewSecret(servicePass)
	client, err := ldap.NewWithTransport(cfg, transport)
	if err != nil {
		t.Fatal(err)
	}
	competitor, err := ldap.NewWithTransport(cfg, transport)
	if err != nil {
		t.Fatal(err)
	}
	auth := laravelldap.NewAuthenticator(client, laravelldap.DefaultUserMapping())
	found := make(chan error, 1)
	go func() {
		result, err := auth.FindUser(t.Context(), "jane")
		if err == nil && (result == nil || result.DN != userDN) {
			err = errors.New("unexpected lookup result")
		}
		found <- err
	}()
	select {
	case <-transport.binding:
	case err := <-found:
		t.Fatalf("lookup did not bind: %v", err)
	}
	done := make(chan error, 1)
	competingCtx := &waitingContext{Context: t.Context(), waiting: make(chan struct{})}
	go func() { done <- competitor.BindUser(competingCtx, userDN, userPass) }()
	<-competingCtx.waiting
	close(transport.release)
	if err := <-found; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if searches := fake.RecordedSearches(); len(searches) != 1 || searches[0].BoundAs != serviceDN {
		t.Fatalf("search ran under the wrong identity: %v", searches)
	}
}

func TestStructuredStartupErrorsRedactValues(t *testing.T) {
	const canary = "synthetic-canary-999"
	for key, value := range map[string]string{
		"LDAP_HOSTS":       "ldap://" + canary + "@ldap.example.com",
		"LDAP_USER_FILTER": "(uid=" + canary,
		"LDAP_TLS_CA_CERT": "-----BEGIN CERTIFICATE-----\n" + canary + "\n-----END CERTIFICATE-----",
	} {
		t.Run(key, func(t *testing.T) {
			_, err := boot(t, map[string]string{"LDAP_HOST": "ldap.example.com", key: value}, laravelldap.New())
			if err == nil || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), canary) {
				t.Fatal("expected redacted startup error")
			}
		})
	}
}
