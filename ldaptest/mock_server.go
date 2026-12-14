package ldaptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bowerbird-si/laravel-go-ldap"
	ber "github.com/go-asn1-ber/asn1-ber"
	wire "github.com/go-ldap/ldap/v3"
)

const startTLSOID = "1.3.6.1.4.1.1466.20037"

// BindReply scripts a wire bind reply.
type BindReply struct {
	// Code is the LDAP result code.
	Code uint16
	// Diagnostic is optional synthetic server diagnostic text.
	Diagnostic string
	// Delay delays the reply until the timer fires or the server closes.
	Delay time.Duration
}

// SearchReply scripts a wire search reply.
type SearchReply struct {
	// Entries are streamed in order, even when they exceed the request's size limit.
	Entries []*ldap.Entry
	// Referrals are sent as search result references.
	Referrals []string
	// Code is the final LDAP result code.
	Code uint16
	// Diagnostic is optional synthetic server diagnostic text.
	Diagnostic string
	// Delay is applied before the first response.
	Delay time.Duration
	// EntryDelay is applied before each entry to test an overall search deadline.
	EntryDelay time.Duration
	// Malformed sends these bytes in place of a search response and closes the socket.
	Malformed []byte
}

// MockServerConfig scripts a localhost LDAPv3 test server.
type MockServerConfig struct {
	// TLSMode selects plaintext, StartTLS, or implicit LDAPS.
	TLSMode ldap.TLSMode
	// RefuseStartTLS responds to the upgrade request with LDAP unavailable.
	RefuseStartTLS bool
	// StartTLSDelay delays the upgrade response.
	StartTLSDelay time.Duration
	// Credentials contains synthetic bind passwords keyed by DN.
	Credentials map[string]ldap.Secret
	// DenyAnonymous rejects explicit anonymous binds.
	DenyAnonymous bool
	// Bind optionally changes the default reply using the DN and one-based attempt count for that DN.
	Bind func(dn string, attempt int, reply BindReply) BindReply
	// Search optionally scripts a search using its decoded request and bind identity.
	Search func(request ldap.SearchRequest, boundAs string) SearchReply
}

// MockServer is a loopback LDAPv3 server with an ephemeral TLS certificate.
type MockServer struct {
	ln          net.Listener
	config      MockServerConfig
	tlsConfig   *tls.Config
	caPEM       string
	done        chan struct{}
	once        sync.Once
	wg          sync.WaitGroup
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	attempts    map[string]int
	accepted    atomic.Int64
	binds       atomic.Int64
	searches    atomic.Int64
}

// NewMockServer listens on 127.0.0.1 using an ephemeral port.
// Close stops the listener and waits for all handlers.
func NewMockServer(config MockServerConfig) (*MockServer, error) {
	if config.TLSMode > ldap.TLSModePlain {
		return nil, errors.New("ldaptest: unsupported TLS mode")
	}
	credentials := make(map[string]ldap.Secret, len(config.Credentials))
	for dn, password := range config.Credentials {
		credentials[dnKey(dn)] = ldap.NewSecret(password.Value())
	}
	config.Credentials = credentials
	s := &MockServer{config: config, done: make(chan struct{}), connections: make(map[net.Conn]struct{}), attempts: make(map[string]int)}
	if config.TLSMode != ldap.TLSModePlain {
		cert, ca, err := localhostCertificate()
		if err != nil {
			return nil, err
		}
		s.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		s.caPEM = ca
	}
	var err error
	if config.TLSMode == ldap.TLSModeLDAPS {
		s.ln, err = tls.Listen("tcp", "127.0.0.1:0", s.tlsConfig)
	} else {
		s.ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return nil, err
	}
	s.wg.Go(s.serve)
	return s, nil
}

// Addr returns the loopback host and port.
func (s *MockServer) Addr() string { return s.ln.Addr().String() }

// CAPEM returns the ephemeral public CA certificate for verified TLS tests.
func (s *MockServer) CAPEM() string { return s.caPEM }

// ConnectionCount returns the number of accepted connections.
func (s *MockServer) ConnectionCount() int { return int(s.accepted.Load()) }

// BindCount returns the number of simple bind requests received.
func (s *MockServer) BindCount() int { return int(s.binds.Load()) }

// SearchCount returns the number of search requests received.
func (s *MockServer) SearchCount() int { return int(s.searches.Load()) }

// Close stops the server and closes active connections.
func (s *MockServer) Close() error {
	s.once.Do(func() {
		close(s.done)
		_ = s.ln.Close()
		s.mu.Lock()
		for conn := range s.connections {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		for _, password := range s.config.Credentials {
			password.Clear()
		}
	})
	return nil
}

// String shows the test server address without credential data.
func (s *MockServer) String() string { return "MockServer{" + s.Addr() + "}" }

// GoString shows the test server address without credential data.
func (s *MockServer) GoString() string { return s.String() }

func (s *MockServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		select {
		case <-s.done:
			s.mu.Unlock()
			_ = conn.Close()
			return
		default:
			s.connections[conn] = struct{}{}
		}
		s.mu.Unlock()
		s.accepted.Add(1)
		s.wg.Go(func() {
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.connections, conn)
				s.mu.Unlock()
			}()
			s.handle(conn)
		})
	}
}

func (s *MockServer) handle(conn net.Conn) {
	var boundAs string
	secured := s.config.TLSMode == ldap.TLSModeLDAPS
	for {
		packet, err := ber.ReadPacket(conn)
		if err != nil || len(packet.Children) < 2 {
			return
		}
		id, ok := packet.Children[0].Value.(int64)
		if !ok {
			return
		}
		op := packet.Children[1]
		if op.ClassType != ber.ClassApplication {
			return
		}
		switch op.Tag {
		case wire.ApplicationExtendedRequest:
			if s.config.TLSMode != ldap.TLSModeStartTLS || secured || len(op.Children) != 1 ||
				op.Children[0].Data.String() != startTLSOID {
				return
			}
			code := uint16(0)
			if s.config.RefuseStartTLS {
				code = wire.LDAPResultUnavailable
			}
			if !s.wait(s.config.StartTLSDelay) ||
				writeMessage(conn, id, resultPacket(wire.ApplicationExtendedResponse, code, "")) != nil {
				return
			}
			if code != 0 {
				continue
			}
			upgrade := tls.Server(conn, s.tlsConfig)
			if upgrade.Handshake() != nil {
				return
			}
			conn = upgrade
			secured = true
			boundAs = ""
		case wire.ApplicationBindRequest:
			if s.config.TLSMode == ldap.TLSModeStartTLS && !secured {
				if writeMessage(conn, id, resultPacket(wire.ApplicationBindResponse, wire.LDAPResultConfidentialityRequired, "")) != nil {
					return
				}
				continue
			}
			if len(op.Children) != 3 || op.Children[0].Value != int64(3) ||
				op.Children[2].ClassType != ber.ClassContext || op.Children[2].Tag != 0 {
				return
			}
			s.binds.Add(1)
			dn := op.Children[1].Data.String()
			password := op.Children[2].Data.Bytes()
			reply := s.bind(dn, password)
			boundAs = ""
			if reply.Code == 0 {
				boundAs = dn
			}
			if !s.wait(reply.Delay) ||
				writeMessage(conn, id, resultPacket(wire.ApplicationBindResponse, reply.Code, reply.Diagnostic)) != nil {
				return
			}
		case wire.ApplicationSearchRequest:
			if s.config.TLSMode == ldap.TLSModeStartTLS && !secured {
				if writeMessage(conn, id, resultPacket(wire.ApplicationSearchResultDone, wire.LDAPResultConfidentialityRequired, "")) != nil {
					return
				}
				continue
			}
			r, err := decodeSearch(op)
			if err != nil {
				return
			}
			s.searches.Add(1)
			if err := s.search(conn, id, r, boundAs); err != nil {
				return
			}
		case wire.ApplicationUnbindRequest:
			return
		default:
			return
		}
	}
}

func (s *MockServer) wait(delay time.Duration) bool {
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-s.done:
		return false
	case <-timer.C:
		return true
	}
}

func (s *MockServer) bind(dn string, password []byte) BindReply {
	key := dnKey(dn)
	s.mu.Lock()
	s.attempts[key]++
	attempt := s.attempts[key]
	s.mu.Unlock()
	reply := BindReply{Code: wire.LDAPResultInvalidCredentials}
	if dn == "" && len(password) == 0 {
		reply.Code = wire.LDAPResultInappropriateAuthentication
		if !s.config.DenyAnonymous {
			reply.Code = 0
		}
	} else if expected, ok := s.config.Credentials[key]; ok &&
		subtle.ConstantTimeCompare(password, []byte(expected.Value())) == 1 {
		reply.Code = 0
	}
	if s.config.Bind != nil {
		reply = s.config.Bind(dn, attempt, reply)
	}
	return reply
}

func decodeSearch(op *ber.Packet) (ldap.SearchRequest, error) {
	if len(op.Children) != 8 {
		return ldap.SearchRequest{}, errors.New("ldaptest: unexpected search request")
	}
	scope, okScope := op.Children[1].Value.(int64)
	size, okSize := op.Children[3].Value.(int64)
	if !okScope || !okSize || scope < 0 || scope > 2 || size < 0 || size > 1<<31-1 {
		return ldap.SearchRequest{}, errors.New("ldaptest: invalid search scope or limit")
	}
	filter, err := wire.DecompileFilter(op.Children[6])
	if err != nil {
		return ldap.SearchRequest{}, err
	}
	scopes := [...]ldap.SearchScope{ldap.ScopeBase, ldap.ScopeOneLevel, ldap.ScopeSubtree}
	r := ldap.SearchRequest{BaseDN: op.Children[0].Data.String(), Scope: scopes[scope], Filter: filter, SizeLimit: int(size)}
	for _, attr := range op.Children[7].Children {
		r.Attributes = append(r.Attributes, attr.Data.String())
	}
	return r, nil
}

func (s *MockServer) search(conn net.Conn, id int64, r ldap.SearchRequest, boundAs string) error {
	var reply SearchReply
	if s.config.Search != nil {
		reply = s.config.Search(r, boundAs)
	}
	if !s.wait(reply.Delay) {
		return net.ErrClosed
	}
	if reply.Malformed != nil {
		_, _ = conn.Write(reply.Malformed)
		return errors.New("ldaptest: sent malformed response")
	}
	for _, entry := range reply.Entries {
		if !s.wait(reply.EntryDelay) {
			return net.ErrClosed
		}
		if err := writeMessage(conn, id, entryPacket(entry)); err != nil {
			return err
		}
	}
	for _, referral := range reply.Referrals {
		op := operation(wire.ApplicationSearchResultReference)
		op.AppendChild(octets(referral))
		if err := writeMessage(conn, id, op); err != nil {
			return err
		}
	}
	return writeMessage(conn, id, resultPacket(wire.ApplicationSearchResultDone, reply.Code, reply.Diagnostic))
}

func operation(tag ber.Tag) *ber.Packet {
	return ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
}
func octets(text string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, text, "")
}

func resultPacket(tag ber.Tag, code uint16, diagnostic string) *ber.Packet {
	out := operation(tag)
	out.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(code), ""))
	out.AppendChild(octets(""))
	out.AppendChild(octets(diagnostic))
	return out
}

func writeMessage(conn net.Conn, id int64, op *ber.Packet) error {
	out := ber.NewSequence("")
	out.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	out.AppendChild(op)
	_, err := conn.Write(out.Bytes())
	return err
}

func entryPacket(entry *ldap.Entry) *ber.Packet {
	attrs := ber.NewSequence("")
	values := entry.Attributes()
	keys := make([]string, 0, len(values))
	for name := range values {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	for _, name := range keys {
		attr := ber.NewSequence("")
		attr.AppendChild(octets(name))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, value := range values[name] {
			set.AppendChild(octets(string(value.Bytes())))
		}
		attr.AppendChild(set)
		attrs.AppendChild(attr)
	}
	out := operation(wire.ApplicationSearchResultEntry)
	out.AppendChild(octets(entry.DN()))
	out.AppendChild(attrs)
	return out
}

func localhostCertificate() (tls.Certificate, string, error) {
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LDAP test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert := tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), nil
}
