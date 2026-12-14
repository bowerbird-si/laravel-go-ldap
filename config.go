package ldap

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultLDAPPort is the standard LDAP TCP port.
	DefaultLDAPPort = 389
	// DefaultLDAPSPort is the standard implicit TLS port.
	DefaultLDAPSPort = 636
	// DefaultTimeout bounds each connection or operation.
	DefaultTimeout = 5 * time.Second
	// DefaultSizeLimit bounds searches without an explicit limit.
	DefaultSizeLimit = 1000
	// UnlimitedSizeLimit requests an LDAP search without an entry limit.
	UnlimitedSizeLimit = -1
)

// TLSMode controls the transport security for bare hostnames and ldap URLs.
type TLSMode uint8

const (
	// TLSModeStartTLS requires a StartTLS upgrade before LDAP operations.
	TLSModeStartTLS TLSMode = iota
	// TLSModeLDAPS uses implicit TLS for bare hostnames.
	TLSModeLDAPS
	// TLSModePlain permits plaintext LDAP.
	TLSModePlain
)

// Config mirrors LdapRecord DomainConfiguration and config/ldap.php.
type Config struct {
	// Hosts lists failover endpoints in order.
	Hosts []string
	// Port overrides the default port for bare hostnames.
	Port         uint16
	explicitPort bool
	// BaseDN is the default search base.
	BaseDN string
	// BindDN is the service account DN.
	BindDN string
	// BindPassword holds the service credentials.
	BindPassword Secret
	// Timeout bounds connection establishment and each operation. Zero selects DefaultTimeout.
	Timeout time.Duration
	// TLSMode controls connection security.
	TLSMode TLSMode
	// TLSCACertPEM adds a PEM CA bundle to the OS roots.
	TLSCACertPEM string
	// TLSCACertPath adds a PEM CA file to the OS roots.
	TLSCACertPath string
	// FollowReferrals accepts LDAP_FOLLOW_REFERRALS for configuration compatibility.
	// The client always discards referrals.
	FollowReferrals bool
	// Version is the LDAP protocol version. Zero selects LDAPv3.
	Version uint8
	// DefaultSizeLimit overrides the entry cap. Zero selects DefaultSizeLimit.
	DefaultSizeLimit int
}

// DefaultConfig returns the defaults for LDAPv3 with mandatory StartTLS.
func DefaultConfig() Config {
	return Config{Port: DefaultLDAPPort, Timeout: DefaultTimeout, Version: 3, DefaultSizeLimit: DefaultSizeLimit}
}

// WithPort returns a copy with an explicitly chosen endpoint port, including port 389 for LDAPS.
func (c Config) WithPort(port uint16) Config {
	c.Port, c.explicitPort = port, true
	return c
}

// NewConfig returns a default configuration for a host such as ldap.example.com.
func NewConfig(host string) Config { return NewConfigWithHosts(host) }

// NewConfigWithHosts returns a default configuration for ordered failover.
func NewConfigWithHosts(hosts ...string) Config {
	c := DefaultConfig()
	c.Hosts = slices.Clone(hosts)
	return c
}

func (c Config) copy() Config {
	c.Hosts = slices.Clone(c.Hosts)
	c.BindPassword = NewSecret(c.BindPassword.Value())
	return c
}

func (c Config) timeout() time.Duration {
	if c.Timeout == 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

// EffectiveDefaultSizeLimit returns the configured client entry cap.
func (c Config) EffectiveDefaultSizeLimit() int {
	if c.DefaultSizeLimit == 0 {
		return DefaultSizeLimit
	}
	return c.DefaultSizeLimit
}

// Validate checks settings and host entries without contacting a server.
func (c Config) Validate() error {
	switch {
	case len(c.Hosts) == 0:
		return failure(ErrConfiguration, "at least one LDAP host is required")
	case c.Version != 0 && c.Version != 3:
		return failure(ErrConfiguration, "only LDAPv3 is supported")
	case c.TLSMode > TLSModePlain || c.Timeout < 0 || !validSizeLimit(c.DefaultSizeLimit):
		return failure(ErrConfiguration, "invalid LDAP mode, timeout or size limit")
	case strings.ContainsRune(c.BaseDN, 0) || strings.ContainsRune(c.BindDN, 0) ||
		strings.ContainsRune(c.BindPassword.Value(), 0):
		return failure(ErrConfiguration, "DN and password settings must contain no NUL bytes")
	case strings.TrimSpace(c.BindDN) == "" && !c.BindPassword.IsEmpty():
		return failure(ErrConfiguration, "a bind password requires a bind DN")
	}
	_, err := c.ResolvedEndpoints()
	return err
}

func validSizeLimit(n int) bool { return n >= UnlimitedSizeLimit && n <= 1<<31-1 }

// Endpoint is one resolved LDAP URL and its StartTLS requirement.
type Endpoint struct {
	// URL is the resolved ldap or ldaps URL with a numeric port.
	URL string
	// UseStartTLS reports whether a StartTLS upgrade is required.
	UseStartTLS bool
}

// ResolveEndpoint returns the URL and upgrade requirement for a configured host.
func (c Config) ResolveEndpoint(rawHost string) (string, bool, error) {
	if strings.ContainsRune(rawHost, 0) {
		return "", false, invalidHost()
	}
	scheme, host, port, ok := splitHost(strings.TrimSpace(rawHost))
	if !ok {
		return "", false, invalidHost()
	}
	defaultScheme := "ldap"
	if c.TLSMode == TLSModeLDAPS {
		defaultScheme = "ldaps"
	}
	if scheme == "" {
		scheme = defaultScheme
	}
	if port == 0 {
		port = DefaultLDAPPort
		if scheme == "ldaps" {
			port = DefaultLDAPSPort
		}
		if scheme == defaultScheme && c.Port != 0 && (c.Port != DefaultLDAPPort || c.explicitPort) {
			port = c.Port
		}
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(int(port))), scheme == "ldap" && c.TLSMode != TLSModePlain, nil
}

func invalidHost() error {
	return failure(ErrConfiguration, "expected an LDAP hostname or authority-only LDAP URL")
}

// ResolvedEndpoints resolves every configured host in failover order.
func (c Config) ResolvedEndpoints() ([]Endpoint, error) {
	out := make([]Endpoint, 0, len(c.Hosts))
	for _, host := range c.Hosts {
		address, upgrade, err := c.ResolveEndpoint(host)
		if err != nil {
			return nil, err
		}
		out = append(out, Endpoint{URL: address, UseStartTLS: upgrade})
	}
	return out, nil
}

// ParseServerURL adds an LDAP scheme as in BookStack LdapService::parseServerString.
func ParseServerURL(server string) string {
	server = strings.TrimSpace(server)
	if strings.HasPrefix(server, "ldap://") || strings.HasPrefix(server, "ldaps://") {
		return server
	}
	return "ldap://" + server
}

// RedactHost masks malformed host entries, including URLs carrying user information.
func RedactHost(host string) string {
	if _, _, _, ok := splitHost(host); !ok {
		return redacted
	}
	return host
}

func splitHost(input string) (scheme, host string, port uint16, ok bool) {
	authority := input
	if prefix, rest, hasScheme := strings.Cut(input, "://"); hasScheme {
		if prefix != "ldap" && prefix != "ldaps" {
			return "", "", 0, false
		}
		scheme, authority = prefix, rest
	}
	if authority == "" || strings.ContainsAny(authority, "@/?#%\\") {
		return "", "", 0, false
	}
	host = authority
	if addr, err := netip.ParseAddr(authority); err == nil && addr.Is6() {
		return scheme, addr.String(), 0, true
	}
	var portString string
	if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		host = authority[1 : len(authority)-1]
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", "", 0, false
		}
	} else if strings.Contains(authority, ":") {
		var err error
		host, portString, err = net.SplitHostPort(authority)
		if err != nil || portString == "" {
			return "", "", 0, false
		}
		for i := range len(portString) {
			if !asciiDigit(portString[i]) {
				return "", "", 0, false
			}
		}
		n, err := strconv.ParseUint(portString, 10, 16)
		if err != nil || n == 0 {
			return "", "", 0, false
		}
		port = uint16(n)
	}
	if ip, err := netip.ParseAddr(host); err == nil && strings.IndexByte(host, '%') < 0 {
		return scheme, ip.String(), port, true
	}
	if strings.HasPrefix(authority, "[") {
		return "", "", 0, false
	}
	// Accept one optional trailing root dot on an absolute DNS name (RFC 1034 §3.1).
	labelHost := strings.TrimSuffix(host, ".")
	if labelHost == "" {
		return "", "", 0, false
	}
	for label := range strings.SplitSeq(labelHost, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", "", 0, false
		}
	}
	for i := range len(host) {
		b := host[i]
		if !asciiLetter(b) && !asciiDigit(b) && b != '.' && b != '-' {
			return "", "", 0, false
		}
	}
	return scheme, host, port, true
}

// String shows connection metadata and masks passwords, CA contents, and malformed hosts.
func (c Config) String() string {
	hosts := make([]string, len(c.Hosts))
	for i, host := range c.Hosts {
		hosts[i] = RedactHost(host)
	}
	return fmt.Sprintf("Config{Hosts:%q, Port:%d, TLSMode:%d, Timeout:%s, BindPassword:%s, TLSCACertPEM:%s, DefaultSizeLimit:%d}",
		hosts, c.Port, c.TLSMode, c.timeout(), redacted, redacted, c.EffectiveDefaultSizeLimit())
}

// GoString shows redacted configuration metadata.
func (c Config) GoString() string { return c.String() }

// Format writes redacted metadata for all fmt verbs.
func (c Config) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// MarshalJSON emits redacted metadata.
func (c Config) MarshalJSON() ([]byte, error) {
	hosts := make([]string, len(c.Hosts))
	for i, host := range c.Hosts {
		hosts[i] = RedactHost(host)
	}
	return json.Marshal(struct {
		Hosts                                                     []string
		Port                                                      uint16
		TLSMode                                                   TLSMode
		Timeout                                                   time.Duration
		BaseDN, BindDN, BindPassword, TLSCACertPEM, TLSCACertPath string
		DefaultSizeLimit                                          int
	}{hosts, c.Port, c.TLSMode, c.timeout(), redacted, redacted, redacted, redacted, redacted, c.EffectiveDefaultSizeLimit()})
}

// LogValue shows redacted configuration metadata to slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }
