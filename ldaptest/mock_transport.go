package ldaptest

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/bowerbird-si/laravel-go-ldap"
)

// RecordedBind describes a bind attempt without retaining its password.
type RecordedBind struct {
	// DN is the requested identity for simple binds.
	DN string
	// Anonymous identifies an explicit anonymous bind.
	Anonymous bool
	// Succeeded reports whether the configured credentials matched.
	Succeeded bool
}

// RecordedSearch describes a search and the identity present when it began.
type RecordedSearch struct {
	ldap.SearchRequest
	// BoundAs is the current bind DN, or empty for anonymous.
	BoundAs string
}

type stall struct {
	dn         string
	occurrence int
	applied    bool
}

// MockTransport is an in-memory implementation of ldap.Transport for offline tests.
type MockTransport struct {
	mu             sync.Mutex
	session        ldap.TransportSession
	credentials    map[string]ldap.Secret
	allowAnonymous bool
	responses      map[string]ldap.SearchResponse
	entries        map[string]*ldap.Entry
	defaults       []*ldap.Entry
	stalls         []stall
	attempts       map[string]int
	binds          []RecordedBind
	searches       []RecordedSearch
	boundAs        string
	unbinds        int
}

var _ ldap.Transport = (*MockTransport)(nil)

// NewMockTransport creates an empty fake directory with anonymous binds enabled.
func NewMockTransport() *MockTransport {
	return &MockTransport{
		credentials:    make(map[string]ldap.Secret),
		allowAnonymous: true,
		responses:      make(map[string]ldap.SearchResponse),
		entries:        make(map[string]*ldap.Entry),
		attempts:       make(map[string]int),
	}
}

// WithCredential registers a DN and password for a successful simple bind.
func (m *MockTransport) WithCredential(dn, password string) *MockTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := dnKey(dn)
	m.credentials[key].Clear()
	m.credentials[key] = ldap.NewSecret(password)
	return m
}

// WithAllowAnonymous sets the result of explicit anonymous binds.
func (m *MockTransport) WithAllowAnonymous(allow bool) *MockTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowAnonymous = allow
	return m
}

// WithSearchResult registers a complete result for an exact filter.
func (m *MockTransport) WithSearchResult(filter string, entries ...*ldap.Entry) *MockTransport {
	return m.withResponse(filter, false, false, entries)
}

// WithPartialSearchResult registers a result ending at the server's entry limit.
func (m *MockTransport) WithPartialSearchResult(filter string, entries ...*ldap.Entry) *MockTransport {
	return m.withResponse(filter, true, false, entries)
}

// WithReferralSearchResult registers local entries alongside a discarded reference.
func (m *MockTransport) WithReferralSearchResult(filter string, entries ...*ldap.Entry) *MockTransport {
	return m.withResponse(filter, false, true, entries)
}

func (m *MockTransport) withResponse(filter string, partial, referred bool, entries []*ldap.Entry) *MockTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.responses[filter] = ldap.SearchResponse{Entries: cloneEntries(entries), SizeLimitExceeded: partial, ReferralsReceived: referred}
	return m
}

// WithStalledBind blocks the numbered bind for dn until context cancellation.
// If applied is true, the fake changes identity before blocking.
func (m *MockTransport) WithStalledBind(dn string, occurrence int, applied bool) *MockTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stalls = append(m.stalls, stall{dnKey(dn), occurrence, applied})
	return m
}

// WithEntry registers an entry for a base-scope read of its DN.
func (m *MockTransport) WithEntry(entry *ldap.Entry) *MockTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[dnKey(entry.DN())] = cloneEntry(entry)
	return m
}

// WithDefaultSearchResults registers results for unmatched non-base searches.
func (m *MockTransport) WithDefaultSearchResults(entries ...*ldap.Entry) *MockTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.defaults = cloneEntries(entries)
	return m
}

func dnKey(dn string) string {
	if name, err := ldap.ParseDistinguishedName(dn); err == nil {
		return name.Normalized()
	}
	return strings.ToLower(dn)
}

func cloneEntry(entry *ldap.Entry) *ldap.Entry {
	if entry == nil {
		return nil
	}
	copy := ldap.NewEntry(entry.DN())
	for attr, values := range entry.Attributes() {
		copy.InsertValues(attr, values...)
	}
	return copy
}

func cloneEntries(entries []*ldap.Entry) []*ldap.Entry {
	out := make([]*ldap.Entry, len(entries))
	for i, entry := range entries {
		out[i] = cloneEntry(entry)
	}
	return out
}

// RecordedBinds returns a snapshot of bind attempts without passwords.
func (m *MockTransport) RecordedBinds() []RecordedBind {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.binds)
}

// RecordedSearches returns a snapshot of search requests and their bind identities.
func (m *MockTransport) RecordedSearches() []RecordedSearch {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.searches)
	for i := range out {
		out[i].Attributes = slices.Clone(out[i].Attributes)
	}
	return out
}

// UnbindCount returns the number of unbind calls.
func (m *MockTransport) UnbindCount() int { m.mu.Lock(); defer m.mu.Unlock(); return m.unbinds }

// BoundAs returns the current identity or an empty string.
func (m *MockTransport) BoundAs() string { m.mu.Lock(); defer m.mu.Unlock(); return m.boundAs }

// IsLDAPTestFake identifies this transport as an offline fake.
func (*MockTransport) IsLDAPTestFake() bool { return true }

// Session returns the transport's shared client session.
func (m *MockTransport) Session() *ldap.TransportSession { return &m.session }

// Bind checks credentials and optionally stalls until the context is cancelled.
func (m *MockTransport) Bind(ctx context.Context, dn, password string) error {
	if err := ldap.ValidateBindInputs(dn, password); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ok, stalled := m.recordBind(dn, password, false)
	if stalled {
		<-ctx.Done()
		return ctx.Err()
	}
	if !ok {
		return &ldap.Error{Kind: ldap.ErrBindFailed, HasCode: true, Code: 49}
	}
	return nil
}

// BindAnonymous records an explicit anonymous bind.
func (m *MockTransport) BindAnonymous(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ok, stalled := m.recordBind("", "", true)
	if stalled {
		<-ctx.Done()
		return ctx.Err()
	}
	if !ok {
		return &ldap.Error{Kind: ldap.ErrBindFailed, HasCode: true, Code: 48}
	}
	return nil
}

func (m *MockTransport) recordBind(dn, password string, anonymous bool) (bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := dnKey(dn)
	m.attempts[key]++
	expected, exists := m.credentials[key]
	ok := exists && subtle.ConstantTimeCompare([]byte(expected.Value()), []byte(password)) == 1
	if anonymous {
		ok = m.allowAnonymous
	}
	stalled, applied := false, true
	for _, stall := range m.stalls {
		if stall.dn == key && stall.occurrence == m.attempts[key] {
			stalled, applied = true, stall.applied
			break
		}
	}
	if applied {
		m.boundAs = ""
		if ok {
			m.boundAs = dn
		}
	}
	m.binds = append(m.binds, RecordedBind{DN: dn, Anonymous: anonymous, Succeeded: ok})
	return ok, stalled
}

// Search returns matching fixtures, applying the requested size limit.
func (m *MockTransport) Search(ctx context.Context, request ldap.SearchRequest) (ldap.SearchResponse, error) {
	if err := ctx.Err(); err != nil {
		return ldap.SearchResponse{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	request.Attributes = slices.Clone(request.Attributes)
	m.searches = append(m.searches, RecordedSearch{request, m.boundAs})
	result, exists := m.responses[request.Filter]
	if !exists {
		if request.Scope == ldap.ScopeBase {
			if entry := m.entries[dnKey(request.BaseDN)]; entry != nil {
				result.Entries = []*ldap.Entry{entry}
			}
		} else {
			result.Entries = m.defaults
		}
	}
	if request.SizeLimit > 0 && len(result.Entries) > request.SizeLimit {
		result.Entries = result.Entries[:request.SizeLimit]
		result.SizeLimitExceeded = true
	}
	result.Entries = cloneEntries(result.Entries)
	return result, nil
}

// Unbind clears the fake bind identity.
func (m *MockTransport) Unbind(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unbinds++
	m.boundAs = ""
	return nil
}

// String shows fake metadata with credentials redacted.
func (m *MockTransport) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fmt.Sprintf("MockTransport{credentials:[REDACTED], binds:%d, searches:%d}", len(m.binds), len(m.searches))
}

// GoString shows redacted fake metadata.
func (m *MockTransport) GoString() string { return m.String() }

// LogValue shows redacted fake metadata.
func (m *MockTransport) LogValue() slog.Value { return slog.StringValue(m.String()) }
