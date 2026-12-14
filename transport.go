package ldap

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	wire "github.com/go-ldap/ldap/v3"
)

// SearchRequest carries a directory query, like the arguments to PHP ldap_search.
type SearchRequest struct {
	// BaseDN is the search root.
	BaseDN string
	// Scope defines which entries relative to BaseDN are considered.
	Scope SearchScope
	// Filter is an RFC 4515 filter.
	Filter string
	// Attributes lists requested attribute descriptions.
	Attributes []string
	// SizeLimit uses zero for the configured cap and UnlimitedSizeLimit for no cap.
	SizeLimit int
}

// String returns search metadata with assertion values masked.
func (r SearchRequest) String() string {
	return fmt.Sprintf("SearchRequest{BaseDN:%s, Scope:%d, Filter:%q, Attributes:%q, SizeLimit:%d}",
		redacted, r.Scope, RedactFilter(r.Filter), r.Attributes, r.SizeLimit)
}

// GoString returns redacted search metadata.
func (r SearchRequest) GoString() string { return r.String() }

// LogValue returns redacted search metadata.
func (r SearchRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// SearchResponse carries search entries and indicates whether the entry cap truncated the result.
type SearchResponse struct {
	// Entries contains results in wire order.
	Entries []*Entry
	// SizeLimitExceeded reports an incomplete result due to the client or server cap.
	SizeLimitExceeded bool
}

type contextMutex struct {
	once  sync.Once
	token chan struct{}
}

func (m *contextMutex) lock(ctx context.Context) error {
	m.once.Do(func() { m.token = make(chan struct{}, 1) })
	select {
	case m.token <- struct{}{}:
		if err := contextFailure(ctx); err != nil {
			m.unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return contextFailure(ctx)
	}
}

func (m *contextMutex) unlock() { <-m.token }

// TransportSession serializes client operations and tracks identity recovery.
// Each transport owns one stable session. Its zero value is ready for use.
type TransportSession struct {
	lock      contextMutex
	userBound bool
}

// Transport is the framework-free analogue of LdapRecord LdapInterface.
type Transport interface {
	// Session returns the same session for all clients sharing the transport.
	Session() *TransportSession
	// Bind authenticates with a non-empty DN and password.
	Bind(ctx context.Context, dn, password string) error
	// BindAnonymous explicitly requests an anonymous session.
	BindAnonymous(ctx context.Context) error
	// Search returns entries and whether the search exceeded a size limit.
	Search(ctx context.Context, request SearchRequest) (SearchResponse, error)
	// Unbind closes the session connection. Implementations should release it on cleanup.
	Unbind(ctx context.Context) error
}

// ValidateBindInputs guards PHP Guard::attempt semantics before sending a simple bind.
func ValidateBindInputs(dn, password string) error {
	if strings.TrimSpace(dn) == "" || strings.ContainsRune(dn, 0) {
		return failure(ErrUsernameRequired, "")
	}
	if password == "" || strings.ContainsRune(password, 0) {
		return failure(ErrPasswordRequired, "")
	}
	return nil
}

func contextFailure(ctx context.Context) error {
	switch ctx.Err() {
	case context.Canceled:
		return context.Canceled
	case context.DeadlineExceeded:
		return failure(ErrTimeout, "")
	default:
		return nil
	}
}

// WireTransport provides LDAPv3 over TCP and TLS using the Go LDAP wire client.
type WireTransport struct {
	session      TransportSession
	ioLock       contextMutex
	endpoints    []Endpoint
	timeout      time.Duration
	defaultLimit int
	tlsConfig    *tls.Config
	connection   *wire.Conn
	socket       *ldapFrameConn
}

var _ Transport = (*WireTransport)(nil)

// NewWireTransport validates endpoints and CA configuration before any network operation.
func NewWireTransport(config Config) (*WireTransport, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	endpoints, err := config.ResolvedEndpoints()
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if config.TLSCACertPEM != "" || config.TLSCACertPath != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, failure(ErrTLS, "could not load system CA roots")
		}
		tlsConfig.RootCAs = roots
		if config.TLSCACertPEM != "" && !appendCAs(roots, []byte(config.TLSCACertPEM)) {
			return nil, failure(ErrTLS, "invalid PEM CA bundle")
		}
		if config.TLSCACertPath != "" {
			data, err := os.ReadFile(config.TLSCACertPath)
			if err != nil || !appendCAs(roots, data) {
				return nil, failure(ErrTLS, "could not load PEM CA file")
			}
		}
	}
	return &WireTransport{endpoints: endpoints, timeout: config.timeout(), defaultLimit: config.EffectiveDefaultSizeLimit(), tlsConfig: tlsConfig}, nil
}

func appendCAs(roots *x509.CertPool, data []byte) bool {
	seen := false
	for data = bytes.TrimSpace(data); len(data) != 0; data = bytes.TrimSpace(data) {
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "-----END CERTIFICATE-----"
		if !bytes.HasPrefix(data, []byte(begin)) {
			return false
		}
		endIndex := bytes.Index(data[len(begin):], []byte(end))
		if endIndex < 0 {
			return false
		}
		endIndex += len(begin)
		limit := endIndex + len(end)
		if bytes.Contains(data[len(begin):endIndex], []byte("-----BEGIN")) {
			return false
		}
		if len(data) > limit && data[limit] != '\r' && data[limit] != '\n' {
			return false
		}
		block, rest := pem.Decode(data[:limit])
		if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return false
		}
		roots.AddCert(cert)
		seen = true
		data = data[limit:]
	}
	return seen
}

// Session returns the session shared by clients using this transport.
func (t *WireTransport) Session() *TransportSession { return &t.session }

func (t *WireTransport) connect(ctx context.Context) error {
	if t.connection != nil && !t.connection.IsClosing() {
		return nil
	}
	t.disconnect()
	var last error
	for i, endpoint := range t.endpoints {
		if err := contextFailure(ctx); err != nil {
			return err
		}
		attempt := ctx
		cancel := func() {}
		if remaining := len(t.endpoints) - i; remaining > 1 {
			deadline, _ := ctx.Deadline()
			// Leave time for later endpoints when a host silently drops traffic.
			attempt, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
		}
		socket, encrypted, err := t.openEndpoint(attempt, endpoint)
		cancel()
		if err != nil {
			last = err
			continue
		}
		if err := contextFailure(ctx); err != nil {
			_ = socket.raw.Close()
			return err
		}
		t.socket = socket
		t.connection = wire.NewConn(socket, encrypted)
		t.connection.Start()
		return nil
	}
	if err := contextFailure(ctx); err != nil {
		return err
	}
	return last
}

func (t *WireTransport) openEndpoint(ctx context.Context, endpoint Endpoint) (*ldapFrameConn, bool, error) {
	scheme, address, _ := strings.Cut(endpoint.URL, "://")
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, false, failure(ErrConnection, "could not connect to LDAP endpoint")
	}
	if scheme != "ldaps" && !endpoint.UseStartTLS {
		return &ldapFrameConn{Conn: raw, raw: raw}, false, nil
	}
	tlsConfig := t.tlsConfig.Clone()
	tlsConfig.ServerName, _, _ = net.SplitHostPort(address)
	if endpoint.UseStartTLS {
		stop := closeOnCancel(ctx, raw)
		err = requestStartTLS(raw)
		stop()
	}
	secure := tls.Client(raw, tlsConfig)
	if err == nil {
		err = secure.HandshakeContext(ctx)
	}
	if err != nil {
		_ = raw.Close()
		return nil, false, failure(ErrTLS, "could not establish LDAP TLS")
	}
	return &ldapFrameConn{Conn: secure, raw: raw}, true, nil
}

func closeOnCancel(ctx context.Context, conn net.Conn) func() {
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		close(finished)
	})
	return func() {
		if !stop() {
			<-finished
		}
	}
}

func (t *WireTransport) disconnect() {
	if t.connection != nil {
		_ = t.socket.raw.Close()
		_ = t.connection.Close()
		t.connection, t.socket = nil, nil
	}
}

// Unbind closes the connection and releases the current bind identity.
func (t *WireTransport) Unbind(ctx context.Context) error {
	if err := t.ioLock.lock(ctx); err != nil {
		return err
	}
	defer t.ioLock.unlock()
	t.disconnect()
	return nil
}

// Bind authenticates using a non-empty DN and password as in PHP ldap_bind.
func (t *WireTransport) Bind(ctx context.Context, dn, password string) error {
	if err := ValidateBindInputs(dn, password); err != nil {
		return err
	}
	return t.bind(ctx, dn, password, false)
}

// BindAnonymous explicitly requests an anonymous bind.
func (t *WireTransport) BindAnonymous(ctx context.Context) error { return t.bind(ctx, "", "", true) }

func (t *WireTransport) bind(ctx context.Context, dn, password string, anonymous bool) error {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.ioLock.lock(ctx); err != nil {
		return err
	}
	defer t.ioLock.unlock()
	if err := t.connect(ctx); err != nil {
		return err
	}
	stop := closeOnCancel(ctx, t.socket.raw)
	t.socket.expected.Store(wire.ApplicationBindResponse)
	_, err := t.connection.SimpleBind(&wire.SimpleBindRequest{Username: dn, Password: password, AllowEmptyPassword: anonymous})
	stop()
	return t.finish(ctx, err, ErrBindFailed)
}

func (t *WireTransport) finish(ctx context.Context, err, operation error) error {
	if canceled := contextFailure(ctx); canceled != nil {
		t.disconnect()
		return canceled
	}
	if t.socket.malformed.Load() || t.connection.GetLastError() != nil {
		t.disconnect()
		return failure(ErrProtocol, "")
	}
	if err == nil {
		if t.connection.IsClosing() {
			t.disconnect()
			return failure(ErrTransport, "connection closed during operation")
		}
		return nil
	}
	var ldapErr *wire.Error
	if errors.As(err, &ldapErr) && ldapErr.Packet != nil {
		// The frame reader validated the result code and operation tag.
		if ldapErr.ResultCode == wire.LDAPResultProtocolError {
			t.disconnect()
		}
		return resultError(operation, uint32(ldapErr.ResultCode))
	}
	if errors.As(err, &ldapErr) && ldapErr.ResultCode == wire.ErrorFilterCompile {
		return failure(ErrInvalidFilter, "")
	}
	t.disconnect()
	if ldapErr != nil && ldapErr.ResultCode == wire.ErrorNetwork && ldapErr.Packet == nil {
		return failure(ErrTransport, "LDAP connection I/O failed")
	}
	return failure(ErrProtocol, "")
}

func validateRequest(r SearchRequest) error {
	if strings.ContainsRune(r.BaseDN, 0) {
		return failure(ErrInvalidDN, "search base contains NUL")
	}
	if r.Scope > ScopeOneLevel || !validSizeLimit(r.SizeLimit) {
		return failure(ErrConfiguration, "invalid search scope or size limit")
	}
	return ValidateFilterSyntax(r.Filter)
}

// Search streams an LDAP search, ignoring referral references and applying the configured deadline and entry cap.
func (t *WireTransport) Search(ctx context.Context, request SearchRequest) (SearchResponse, error) {
	if err := validateRequest(request); err != nil {
		return SearchResponse{}, err
	}
	filter := strings.TrimSpace(request.Filter)
	// Spell U+FFFD as octets for the wire encoder, which reserves RuneError.
	filter = strings.ReplaceAll(filter, "\ufffd", `\ef\bf\bd`)
	packet, err := wire.CompileFilter(filter)
	if err != nil || packet == nil {
		return SearchResponse{}, failure(ErrInvalidFilter, "")
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.ioLock.lock(ctx); err != nil {
		return SearchResponse{}, err
	}
	defer t.ioLock.unlock()
	if err := t.connect(ctx); err != nil {
		return SearchResponse{}, err
	}
	size := request.SizeLimit
	if size == 0 {
		size = t.defaultLimit
	}
	size = max(0, size)
	scope := [...]int{wire.ScopeWholeSubtree, wire.ScopeBaseObject, wire.ScopeSingleLevel}[request.Scope]
	seconds := int(min(int64(math.MaxInt32), int64((t.timeout-1)/time.Second)+1))
	r := wire.NewSearchRequest(request.BaseDN, scope, wire.NeverDerefAliases, size, seconds, false,
		filter, request.Attributes, nil)
	stop := closeOnCancel(ctx, t.socket.raw)
	t.socket.expected.Store(wire.ApplicationSearchResultDone)
	response := t.connection.SearchAsync(ctx, r, 0)
	var out SearchResponse
	for response.Next() {
		if ref := response.Referral(); ref != "" {
			continue
		}
		if entry := response.Entry(); entry != nil {
			if size > 0 && len(out.Entries) == size {
				stop()
				cancel()
				t.disconnect()
				out.SizeLimitExceeded = true
				return out, nil
			}
			out.Entries = append(out.Entries, decodeEntry(entry))
		}
	}
	stop()
	if err := t.finish(ctx, response.Err(), ErrSearchFailed); err != nil {
		var result *Error
		if errors.As(err, &result) && result.HasCode && result.Code == wire.LDAPResultSizeLimitExceeded {
			out.SizeLimitExceeded = true
			return out, nil
		}
		return SearchResponse{}, err
	}
	return out, nil
}

func decodeEntry(entry *wire.Entry) *Entry {
	out := NewEntry(entry.DN)
	for _, attribute := range entry.Attributes {
		for _, raw := range attribute.ByteValues {
			if utf8.Valid(raw) && !strings.HasSuffix(asciiLower(attribute.Name), ";binary") {
				out.InsertValues(attribute.Name, TextValue(string(raw)))
			} else {
				out.InsertValues(attribute.Name, BinaryValue(raw))
			}
		}
	}
	return out
}
