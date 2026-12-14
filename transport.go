package ldap

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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
	return fmt.Sprintf("SearchRequest{BaseDN:%s, Scope:%d, Filter:%q, Attributes:%d, SizeLimit:%d}",
		redacted, r.Scope, RedactFilter(r.Filter), len(r.Attributes), r.SizeLimit)
}

// GoString returns redacted search metadata.
func (r SearchRequest) GoString() string { return r.String() }

// Format writes redacted metadata for all fmt verbs.
func (r SearchRequest) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// MarshalJSON emits redacted metadata.
func (r SearchRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		BaseDN                    string
		Scope                     SearchScope
		Filter                    string
		AttributeCount, SizeLimit int
	}{redacted, r.Scope, RedactFilter(r.Filter), len(r.Attributes), r.SizeLimit})
}

// LogValue returns redacted search metadata.
func (r SearchRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// SearchResponse carries local entries and signals search limits and discarded references.
type SearchResponse struct {
	// Entries contains results in wire order.
	Entries []*Entry
	// SizeLimitExceeded reports an incomplete result due to the client or server cap.
	SizeLimitExceeded bool
	// ReferralsReceived reports that LDAP search references were discarded.
	ReferralsReceived bool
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
	lock           contextMutex
	needsCleanup   bool
	bindKind       bindKind
	bindGeneration uint64
	serviceClient  *Client
}

type bindKind uint8

const (
	bindNone bindKind = iota
	bindService
	bindAnonymous
	bindUser
)

func (s *TransportSession) setBinding(kind bindKind, generation uint64, client *Client) {
	s.bindKind, s.bindGeneration, s.needsCleanup = kind, generation, false
	s.serviceClient = nil
	if kind == bindService {
		s.serviceClient = client
	}
}

type generationTransport interface {
	connectionGeneration() uint64
	bindWithGeneration(context.Context, string, string, bool, bool) (uint64, error)
	searchWithGeneration(context.Context, SearchRequest, uint64) (SearchResponse, error)
}

var errConnectionReplaced = errors.New("LDAP connection no longer has the recorded bind identity")

// Transport is the framework-free analogue of LdapRecord LdapInterface.
type Transport interface {
	// Session returns the same session for all clients sharing the transport.
	Session() *TransportSession
	// Bind authenticates with a non-empty DN and password.
	Bind(ctx context.Context, dn, password string) error
	// BindAnonymous explicitly requests an anonymous session.
	BindAnonymous(ctx context.Context) error
	// Search returns local entries and signals entry limits and discarded references.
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
	generation   atomic.Uint64
	managedBind  uint64 // Protected by ioLock.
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

func (t *WireTransport) connectionGeneration() uint64 { return t.generation.Load() }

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
		t.generation.Add(1)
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
	_, err := t.bindWithGeneration(ctx, dn, password, false, false)
	return err
}

// BindAnonymous explicitly requests an anonymous bind.
func (t *WireTransport) BindAnonymous(ctx context.Context) error {
	_, err := t.bindWithGeneration(ctx, "", "", true, false)
	return err
}

func (t *WireTransport) bindWithGeneration(ctx context.Context, dn, password string, anonymous, managed bool) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	if err := t.ioLock.lock(ctx); err != nil {
		return 0, err
	}
	defer t.ioLock.unlock()
	if err := t.connect(ctx); err != nil {
		return 0, err
	}
	t.managedBind = 0
	stop := closeOnCancel(ctx, t.socket.raw)
	t.socket.expected.Store(wire.ApplicationBindResponse)
	_, err := t.connection.SimpleBind(&wire.SimpleBindRequest{Username: dn, Password: password, AllowEmptyPassword: anonymous})
	stop()
	if err := t.finish(ctx, err, ErrBindFailed); err != nil {
		return 0, err
	}
	generation := t.connectionGeneration()
	if managed {
		t.managedBind = generation
	}
	return generation, nil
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

// Search streams local LDAP entries and signals discarded references without following them.
func (t *WireTransport) Search(ctx context.Context, request SearchRequest) (SearchResponse, error) {
	return t.searchWithGeneration(ctx, request, 0)
}

const maxSearchBytes = 32 << 20

func (t *WireTransport) searchWithGeneration(ctx context.Context, request SearchRequest, generation uint64) (SearchResponse, error) {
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
	if generation != 0 && (t.connection == nil || t.connection.IsClosing() || t.managedBind != generation || t.connectionGeneration() != generation) {
		return SearchResponse{}, errConnectionReplaced
	}
	if generation == 0 {
		if err := t.connect(ctx); err != nil {
			return SearchResponse{}, err
		}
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
	remaining := maxSearchBytes
	for response.Next() {
		if ref := response.Referral(); ref != "" {
			out.ReferralsReceived = true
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
			remaining -= decodedEntryBytes(entry)
			if remaining < 0 {
				stop()
				cancel()
				t.disconnect()
				return SearchResponse{}, failure(ErrProtocol, "search exceeded decoded byte budget")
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

func decodedEntryBytes(entry *wire.Entry) int {
	// Charge structural allocation overhead alongside payload lengths so
	// large numbers of empty attributes or values also count against the budget.
	const (
		entryOverhead = 128
		attrOverhead  = 64
		valueOverhead = 32
	)
	size := entryOverhead + len(entry.DN)
	for _, attribute := range entry.Attributes {
		size += attrOverhead + len(attribute.Name)
		for _, raw := range attribute.ByteValues {
			size += valueOverhead + len(raw)
		}
	}
	return size
}

func decodeEntry(entry *wire.Entry) *Entry {
	out := &Entry{dn: entry.DN, attributes: make(map[string][]AttributeValue, len(entry.Attributes))}
	for _, attribute := range entry.Attributes {
		name := asciiLower(attribute.Name)
		binary := strings.HasSuffix(name, ";binary")
		values := make([]AttributeValue, len(attribute.ByteValues))
		for i, raw := range attribute.ByteValues {
			values[i] = AttributeValue{raw: string(raw), binary: binary || !utf8.Valid(raw)}
		}
		if previous, ok := out.attributes[name]; ok {
			values = append(previous, values...)
		}
		out.attributes[name] = values
	}
	return out
}
