package laravelldap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-ldap"
)

// Package installs the LDAP registry and user mapping in a Laravel for Go
// application, as in LdapServiceProvider and LdapAuthServiceProvider.
type Package struct {
	configure []func(cfg *Config)
}

var _ laravel.Package = (*Package)(nil)

type testFake interface {
	IsLDAPTestFake() bool
}

// New returns a Laravel package that reads LDAP_* settings and then applies
// configure callbacks in order. Include it in laravel.Options.Packages.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates LDAP settings and installs per-application services.
// A marked test transport is allowed only when APP_ENV=testing.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return invalidConfig("LDAP package is nil")
	}

	cfg := DefaultConfig()
	if err := cfg.readFrom(app.Env()); err != nil {
		return err
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}
	cfg = cfg.copy()

	if err := cfg.Validate(); err != nil {
		return err
	}
	if fake, ok := cfg.Transport.(testFake); ok && fake.IsLDAPTestFake() && app.Config().App.Env != config.Testing {
		return invalidConfig("an LDAP test transport requires APP_ENV=testing")
	}

	manager := NewManager(cfg.DefaultConnection)
	if cfg.IsConfigured() {
		core, err := cfg.ToConnectionConfig()
		if err != nil {
			return err
		}
		client, err := newClient(core, cfg.Transport)
		if err != nil {
			return err
		}
		if err := manager.AddConnection(cfg.DefaultConnection, client); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Connections)) {
		client, err := ldap.New(cfg.Connections[name])
		if err != nil {
			return err
		}
		if err := manager.AddConnection(name, client); err != nil {
			return err
		}
	}

	app.Services(&service{manager: manager, config: cfg})
	return nil
}

func newClient(cfg ldap.Config, transport ldap.Transport) (*ldap.Client, error) {
	if transport != nil {
		return ldap.NewWithTransport(cfg, transport)
	}
	return ldap.New(cfg)
}

type service struct {
	manager *Manager
	config  Config
}

func (s service) String() string {
	return fmt.Sprintf("laravelldap.service{Config:%s}", s.config.String())
}

func (s service) GoString() string { return s.String() }

func (s service) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, s.String()) }

func (s service) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (s service) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Config Config `json:"config"`
	}{Config: s.config})
}

// ManagerFrom returns the application's LDAP registry. The context must
// belong to a Laravel application that registered Package.
func ManagerFrom(ctx context.Context) *Manager {
	return laravel.ServicesOf[*service](ctx).manager
}

// ClientFrom resolves the application's current default LDAP client.
// An empty registry returns ldap.ErrConfiguration.
func ClientFrom(ctx context.Context) (*ldap.Client, error) {
	return ManagerFrom(ctx).DefaultConnection()
}

// ConnectionFrom resolves a named LDAP client from the application.
func ConnectionFrom(ctx context.Context, name string) (*ldap.Client, error) {
	return ManagerFrom(ctx).Connection(name)
}

// AuthenticatorFrom creates an authenticator for the current default LDAP
// client and the application's configured user mapping.
func AuthenticatorFrom(ctx context.Context) (*Authenticator, error) {
	svc := laravel.ServicesOf[*service](ctx)
	client, err := svc.manager.DefaultConnection()
	if err != nil {
		return nil, err
	}
	return NewAuthenticator(client, svc.config.UserMapping()), nil
}

// ConfigFrom returns a copy of the application's LDAP settings. The
// configured transport, if present, is shared with the application.
func ConfigFrom(ctx context.Context) Config {
	return laravel.ServicesOf[*service](ctx).config.copy()
}

// Attempt authenticates a user against the application's default connection.
func Attempt(ctx context.Context, username, password string) (*AuthResult, error) {
	auth, err := AuthenticatorFrom(ctx)
	if err != nil {
		return nil, err
	}
	return auth.Attempt(ctx, username, password)
}
