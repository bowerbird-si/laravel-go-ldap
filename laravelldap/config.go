package laravelldap

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-ldap"
)

const (
	defaultConnection = "default"
	redacted          = "[REDACTED]"
)

// Config mirrors LdapRecord's config/ldap.php and BookStack's services.ldap.
// Start with DefaultConfig or configure it through New.
type Config struct {
	// DefaultConnection selects the default connection name (LDAP_CONNECTION).
	DefaultConnection string
	// Hosts lists ordered endpoints (LDAP_HOSTS, LDAP_HOST, or LDAP_SERVER).
	Hosts []string
	// Port is the default TCP port (LDAP_PORT).
	Port uint16
	// BaseDN is the search base (LDAP_BASE_DN).
	BaseDN string
	// Username is the service bind DN (LDAP_USERNAME or LDAP_DN).
	Username string
	// Password is the redacted service bind password (LDAP_PASSWORD or LDAP_PASS).
	Password ldap.Secret
	// Timeout bounds connection establishment and operations (LDAP_TIMEOUT).
	Timeout time.Duration
	// TLSMode defaults to StartTLS. Set ldap.TLSModePlain to permit plaintext.
	TLSMode      ldap.TLSMode
	portExplicit bool
	// TLSCACert adds a PEM CA bundle or path (LDAP_TLS_CA_CERT).
	TLSCACert string
	// FollowReferrals accepts LDAP_FOLLOW_REFERRALS for compatibility. The client always discards referrals.
	FollowReferrals bool
	// Version is the LDAP protocol version (LDAP_VERSION).
	Version uint8
	// DefaultSizeLimit bounds searches without an explicit limit (LDAP_DEFAULT_SIZE_LIMIT).
	DefaultSizeLimit int
	// UserFilter selects users by a login attribute (LDAP_USER_FILTER).
	UserFilter string
	// IDAttribute selects the user identifier (LDAP_ID_ATTRIBUTE).
	IDAttribute string
	// EmailAttribute selects the user's email (LDAP_EMAIL_ATTRIBUTE).
	EmailAttribute string
	// DisplayNameAttribute selects the display name attributes (LDAP_DISPLAY_NAME_ATTRIBUTE).
	DisplayNameAttribute string
	// GroupAttribute selects the membership attribute (LDAP_GROUP_ATTRIBUTE).
	GroupAttribute string
	// ThumbnailAttribute selects an optional binary thumbnail (LDAP_THUMBNAIL_ATTRIBUTE).
	ThumbnailAttribute string
	// SyncGroups resolves group membership (LDAP_USER_TO_GROUPS).
	SyncGroups bool
	// Transport overrides the primary connection's transport. Marked test fakes require APP_ENV=testing.
	Transport ldap.Transport
	// Connections adds named LDAP connections using the wire transport.
	Connections map[string]ldap.Config
}

// DefaultConfig returns the package defaults, including mandatory StartTLS
// and BookStack-style lookup on uid.
func DefaultConfig() Config {
	core, mapping := ldap.DefaultConfig(), DefaultUserMapping()
	return Config{
		DefaultConnection:    defaultConnection,
		Port:                 core.Port,
		Timeout:              core.Timeout,
		Version:              core.Version,
		DefaultSizeLimit:     core.DefaultSizeLimit,
		UserFilter:           mapping.UserFilter,
		IDAttribute:          mapping.IDAttribute,
		EmailAttribute:       mapping.EmailAttribute,
		DisplayNameAttribute: mapping.DisplayNameAttribute,
		GroupAttribute:       mapping.GroupAttribute,
	}
}

// IsConfigured reports whether hosts were supplied for the primary connection.
func (c Config) IsConfigured() bool { return len(c.Hosts) != 0 }

// ToConnectionConfig translates the primary settings into a validated LDAP
// connection configuration, including LdapRecord's bind and TLS options.
func (c Config) ToConnectionConfig() (ldap.Config, error) {
	core := c.connectionConfig()
	if strings.TrimSpace(core.BindDN) == "" && !core.BindPassword.IsEmpty() {
		return ldap.Config{}, invalidConfig("LDAP_PASSWORD requires LDAP_USERNAME or LDAP_DN")
	}
	if err := core.Validate(); err != nil {
		return ldap.Config{}, err
	}
	return core, nil
}

func (c Config) connectionConfig() ldap.Config {
	hosts := make([]string, len(c.Hosts))
	allLDAPS := len(hosts) > 0
	for i, host := range c.Hosts {
		hosts[i] = strings.TrimSpace(host)
		allLDAPS = allLDAPS && strings.HasPrefix(hosts[i], "ldaps://")
	}
	core := ldap.Config{
		Hosts:            hosts,
		Port:             c.Port,
		BaseDN:           strings.TrimSpace(c.BaseDN),
		BindDN:           strings.TrimSpace(c.Username),
		BindPassword:     ldap.NewSecret(c.Password.Value()),
		Timeout:          c.Timeout,
		FollowReferrals:  c.FollowReferrals,
		Version:          c.Version,
		DefaultSizeLimit: c.DefaultSizeLimit,
	}
	core.TLSMode = c.TLSMode
	if core.TLSMode == ldap.TLSModeStartTLS && allLDAPS {
		core.TLSMode = ldap.TLSModeLDAPS
	}
	if core.TLSMode == ldap.TLSModeLDAPS && (core.Port == 0 || core.Port == ldap.DefaultLDAPPort && !c.portExplicit) {
		core.Port = ldap.DefaultLDAPSPort
	}
	if c.portExplicit {
		core = core.WithPort(core.Port)
	}
	ca := strings.TrimSpace(c.TLSCACert)
	if strings.Contains(ca, "-----BEGIN") {
		core.TLSCACertPEM = ca
	} else {
		core.TLSCACertPath = ca
	}
	return core
}

// UserMapping returns the BookStack-style mapping corresponding to c.
func (c Config) UserMapping() UserMapping {
	return UserMapping{
		UserFilter:           c.UserFilter,
		IDAttribute:          c.IDAttribute,
		EmailAttribute:       c.EmailAttribute,
		DisplayNameAttribute: c.DisplayNameAttribute,
		ThumbnailAttribute:   strings.TrimSpace(c.ThumbnailAttribute),
		GroupAttribute:       c.GroupAttribute,
		SyncGroups:           c.SyncGroups,
		GroupOptions:         ldap.MemberOfGroupOptions(c.GroupAttribute, true),
	}
}

// Validate checks the primary and named connection settings and user filter.
// An empty host list permits use of named connections or an empty registry.
func (c Config) Validate() error {
	if strings.TrimSpace(c.DefaultConnection) == "" {
		return invalidConfig("default connection name is required")
	}
	if err := validateUserFilter(c.UserFilter); err != nil {
		return err
	}

	primary := c
	if !c.IsConfigured() {
		// Supply a placeholder for core validation of the remaining settings.
		primary.Hosts = []string{"ldap.example.com"}
	}
	if _, err := primary.ToConnectionConfig(); err != nil {
		return err
	}
	for name, core := range c.Connections {
		if strings.TrimSpace(name) == "" {
			return invalidConfig("named connections require a name")
		}
		if c.IsConfigured() && name == c.DefaultConnection {
			return invalidConfig("named connection duplicates the primary connection")
		}
		if err := core.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// String shows connection metadata with passwords, CA settings, and malformed hosts redacted.
func (c Config) String() string {
	hosts := make([]string, len(c.Hosts))
	for i, host := range c.Hosts {
		hosts[i] = ldap.RedactHost(host)
	}
	return fmt.Sprintf("laravelldap.Config{Hosts:%q, Port:%d, Timeout:%s, TLSMode:%d, Password:%s, TLSCACert:%s, Connections:%d}",
		hosts, c.Port, c.Timeout, c.TLSMode, redacted, redacted, len(c.Connections))
}

// GoString shows redacted configuration metadata.
func (c Config) GoString() string { return c.String() }

// Format writes redacted metadata for all fmt verbs.
func (c Config) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// MarshalJSON emits redacted metadata.
func (c Config) MarshalJSON() ([]byte, error) {
	hosts := make([]string, len(c.Hosts))
	for i, host := range c.Hosts {
		hosts[i] = ldap.RedactHost(host)
	}
	return json.Marshal(struct {
		Hosts                                             []string
		Port                                              uint16
		TLSMode                                           ldap.TLSMode
		Timeout                                           time.Duration
		BaseDN, Username, Password, TLSCACert, UserFilter string
		Connections                                       int
	}{hosts, c.Port, c.TLSMode, c.Timeout, redacted, redacted, redacted, redacted, ldap.RedactFilter(c.UserFilter), len(c.Connections)})
}

// LogValue shows redacted configuration metadata to slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c Config) copy() Config {
	c.Hosts = slices.Clone(c.Hosts)
	c.Password = ldap.NewSecret(c.Password.Value())
	c.Connections = maps.Clone(c.Connections)
	for name, core := range c.Connections {
		core.Hosts = slices.Clone(core.Hosts)
		core.BindPassword = ldap.NewSecret(core.BindPassword.Value())
		c.Connections[name] = core
	}
	return c
}

func (c *Config) readFrom(env *config.Env) error {
	for _, setting := range []struct {
		key    string
		target *string
	}{
		{"LDAP_CONNECTION", &c.DefaultConnection},
		{"LDAP_BASE_DN", &c.BaseDN},
		{firstEnv(env, "LDAP_USERNAME", "LDAP_DN"), &c.Username},
		{"LDAP_TLS_CA_CERT", &c.TLSCACert},
		{"LDAP_USER_FILTER", &c.UserFilter},
		{"LDAP_ID_ATTRIBUTE", &c.IDAttribute},
		{"LDAP_EMAIL_ATTRIBUTE", &c.EmailAttribute},
		{"LDAP_DISPLAY_NAME_ATTRIBUTE", &c.DisplayNameAttribute},
		{"LDAP_GROUP_ATTRIBUTE", &c.GroupAttribute},
		{"LDAP_THUMBNAIL_ATTRIBUTE", &c.ThumbnailAttribute},
	} {
		if raw, ok := env.Lookup(setting.key); ok {
			*setting.target = raw
		}
	}
	if raw, ok := env.Lookup(firstEnv(env, "LDAP_HOSTS", "LDAP_HOST", "LDAP_SERVER")); ok {
		c.Hosts = strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if len(c.Hosts) == 0 {
			c.Hosts = []string{raw}
		}
	}
	if raw, ok := env.Lookup(firstEnv(env, "LDAP_PASSWORD", "LDAP_PASS")); ok {
		c.Password = ldap.NewSecret(raw)
	}
	_, c.portExplicit = env.Lookup("LDAP_PORT")
	var ssl bool
	startTLS := true
	for _, read := range []func() error{
		func() error { return readEnv(env, "LDAP_PORT", &c.Port, parseEnvPort) },
		func() error { return readEnv(env, "LDAP_TIMEOUT", &c.Timeout, parseEnvTimeout) },
		func() error { return readEnv(env, "LDAP_SSL", &ssl, parseEnvBool) },
		func() error {
			return readEnv(env, firstEnv(env, "LDAP_STARTTLS", "LDAP_START_TLS", "LDAP_TLS"), &startTLS, parseEnvBool)
		},
		func() error { return readEnv(env, "LDAP_FOLLOW_REFERRALS", &c.FollowReferrals, parseEnvBool) },
		func() error { return readEnv(env, "LDAP_VERSION", &c.Version, parseEnvVersion) },
		func() error { return readEnv(env, "LDAP_DEFAULT_SIZE_LIMIT", &c.DefaultSizeLimit, parseEnvSizeLimit) },
		func() error { return readEnv(env, "LDAP_USER_TO_GROUPS", &c.SyncGroups, parseEnvBool) },
	} {
		if err := read(); err != nil {
			return err
		}
	}
	switch {
	case ssl:
		c.TLSMode = ldap.TLSModeLDAPS
	case !startTLS:
		c.TLSMode = ldap.TLSModePlain
	default:
		c.TLSMode = ldap.TLSModeStartTLS
	}
	// Check environment inputs before configure callbacks can replace them.
	core := ldap.Config{Hosts: c.Hosts}
	if _, err := core.ResolvedEndpoints(); err != nil {
		return err
	}
	return validateUserFilter(c.UserFilter)
}

func validateUserFilter(template string) error {
	if _, err := ldap.RenderUserFilter(template, "probe"); err != nil {
		return fmt.Errorf("%w: LDAP_USER_FILTER: %w", ldap.ErrConfiguration, err)
	}
	return nil
}

func firstEnv(env *config.Env, first string, aliases ...string) string {
	if _, ok := env.Lookup(first); ok {
		return first
	}
	for _, alias := range aliases {
		if _, ok := env.Lookup(alias); ok {
			return alias
		}
	}
	return first
}

func readEnv[T any](env *config.Env, key string, target *T, parse func(string) (T, error)) error {
	raw, ok := env.Lookup(key)
	if !ok {
		return nil
	}
	value, err := parse(raw)
	if err != nil {
		return invalidConfig(fmt.Sprintf("%s: %s", key, err))
	}
	*target = value
	return nil
}

func parseEnvBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on", "(true)":
		return true, nil
	case "0", "false", "no", "off", "(false)":
		return false, nil
	default:
		return false, errors.New("expected a boolean")
	}
}

func parseEnvPort(raw string) (uint16, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	if err != nil || port == 0 {
		return 0, errors.New("isn't a port from 1 to 65535")
	}
	return uint16(port), nil
}

func parseEnvTimeout(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	duration, err := time.ParseDuration(raw)
	if seconds, secErr := strconv.ParseInt(raw, 10, 64); secErr == nil {
		// Check the multiplication by letting time.ParseDuration enforce its range.
		duration, err = time.ParseDuration(strconv.FormatInt(seconds, 10) + "s")
	}
	if err != nil || duration <= 0 {
		return 0, errors.New("isn't a positive number of seconds or Go duration")
	}
	return duration, nil
}

func parseEnvVersion(raw string) (uint8, error) {
	version, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 8)
	if err != nil || version != 3 {
		return 0, errors.New("isn't LDAP version 3")
	}
	return uint8(version), nil
}

func parseEnvSizeLimit(raw string) (int, error) {
	limit, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32)
	if err != nil || limit < ldap.UnlimitedSizeLimit {
		return 0, errors.New("isn't a valid LDAP search size limit")
	}
	return int(limit), nil
}

func invalidConfig(message string) error {
	return &ldap.Error{Kind: ldap.ErrConfiguration, Message: message}
}
