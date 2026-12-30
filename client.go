package ldap

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Client implements LdapRecord Connection and Guard operations.
// Clients sharing a transport serialize complete authentication flows.
type Client struct {
	config    Config
	transport Transport
}

// New creates a connection using the Go wire transport.
func New(config Config) (*Client, error) {
	transport, err := NewWireTransport(config)
	if err != nil {
		return nil, err
	}
	return &Client{config.copy(), transport}, nil
}

// NewWithTransport creates a client using an existing session, such as an ldaptest fake.
func NewWithTransport(config Config, transport Transport) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if transport == nil || transport.Session() == nil {
		return nil, failure(ErrConfiguration, "transport must provide a session")
	}
	return &Client{config.copy(), transport}, nil
}

// Config returns a copy of the connection configuration.
func (c *Client) Config() Config { return c.config.copy() }

// String returns redacted connection settings.
func (c *Client) String() string { return "Client{" + c.config.String() + "}" }

// GoString returns redacted connection settings.
func (c *Client) GoString() string { return c.String() }

func (c *Client) acquire(ctx context.Context) (*TransportSession, error) {
	session := c.transport.Session()
	if err := session.lock.lock(ctx); err != nil {
		return nil, err
	}
	if session.needsCleanup {
		if err := c.transport.Unbind(ctx); err != nil {
			session.lock.unlock()
			return nil, err
		}
		session.setBinding(bindNone, 0, nil)
	}
	return session, nil
}

// BindService binds the configured account as in Guard::bindAsConfiguredUser.
// With neither DN nor password configured, it explicitly binds anonymously.
func (c *Client) BindService(ctx context.Context) error {
	session, err := c.acquire(ctx)
	if err != nil {
		return err
	}
	defer session.lock.unlock()
	return c.bindServiceLocked(ctx)
}

func (c *Client) bindServiceLocked(ctx context.Context) error {
	password := c.config.BindPassword.Value()
	if c.config.BindDN == "" && password == "" {
		return c.bindLocked(ctx, bindService, "", "")
	}
	if err := ValidateBindInputs(c.config.BindDN, password); err != nil {
		return err
	}
	return c.bindLocked(ctx, bindService, c.config.BindDN, password)
}

func (c *Client) bindLocked(ctx context.Context, kind bindKind, dn, password string) error {
	session := c.transport.Session()
	session.needsCleanup = true
	var err error
	var generation uint64
	if transport, ok := c.transport.(generationTransport); ok {
		generation, err = transport.bindWithGeneration(ctx, dn, password, dn == "", true)
	} else if dn == "" {
		err = c.transport.BindAnonymous(ctx)
	} else {
		err = c.transport.Bind(ctx, dn, password)
	}
	if err == nil {
		err = contextFailure(ctx)
	}
	if err != nil {
		return err
	}
	session.setBinding(kind, generation, c)
	return nil
}

// BindAnonymous explicitly binds without an identity.
func (c *Client) BindAnonymous(ctx context.Context) error {
	session, err := c.acquire(ctx)
	if err != nil {
		return err
	}
	defer session.lock.unlock()
	return c.bindLocked(ctx, bindAnonymous, "", "")
}

// BindUser checks credentials like Guard::attempt with stayBound enabled.
// Use a dedicated transport when subsequent operations should run with the user's permissions.
func (c *Client) BindUser(ctx context.Context, dn, password string) error {
	if err := ValidateBindInputs(dn, password); err != nil {
		return err
	}
	session, err := c.acquire(ctx)
	if err != nil {
		return err
	}
	defer session.lock.unlock()
	return c.bindLocked(ctx, bindUser, dn, password)
}

func (c *Client) buildRequest(q *QueryBuilder) (SearchRequest, error) {
	if q == nil {
		return SearchRequest{}, failure(ErrInvalidFilter, "query required")
	}
	filter, err := q.TryCompile()
	if err != nil {
		return SearchRequest{}, err
	}
	base := c.config.BaseDN
	if q.base != nil {
		base = *q.base
	}
	return SearchRequest{BaseDN: base, Scope: q.scope, Filter: filter, Attributes: searchAttributes(q.attrs), SizeLimit: q.limit}, nil
}

func searchAttributes(attributes []string) []string {
	if len(attributes) == 0 {
		return []string{"*"}
	}
	return slices.Clone(attributes)
}

// Search returns matching entries as in Builder::get.
func (c *Client) Search(ctx context.Context, q *QueryBuilder) ([]*Entry, error) {
	response, err := c.SearchResponse(ctx, q)
	return response.Entries, err
}

// SearchResponse returns entries with flags for entry limits and discarded referrals.
func (c *Client) SearchResponse(ctx context.Context, q *QueryBuilder) (SearchResponse, error) {
	r, err := c.buildRequest(q)
	if err != nil {
		return SearchResponse{}, err
	}
	return c.search(ctx, r)
}

// SearchRaw executes a prepared LDAP search and returns local entries within its size cap.
func (c *Client) SearchRaw(ctx context.Context, request SearchRequest) ([]*Entry, error) {
	result, err := c.search(ctx, request)
	return result.Entries, err
}

func (c *Client) search(ctx context.Context, request SearchRequest) (SearchResponse, error) {
	session, err := c.acquire(ctx)
	if err != nil {
		return SearchResponse{}, err
	}
	defer session.lock.unlock()
	return c.searchLocked(ctx, request)
}

func (c *Client) searchLocked(ctx context.Context, request SearchRequest) (SearchResponse, error) {
	if err := validateRequest(request); err != nil {
		return SearchResponse{}, err
	}
	request.Filter = strings.TrimSpace(request.Filter)
	if request.SizeLimit == 0 {
		request.SizeLimit = c.config.EffectiveDefaultSizeLimit()
	}
	session := c.transport.Session()
	var response SearchResponse
	var err error
	if transport, ok := c.transport.(generationTransport); ok && (session.bindKind == bindUser || session.bindKind == bindService) {
		response, err = transport.searchWithGeneration(ctx, request, session.bindGeneration)
		if errors.Is(err, errConnectionReplaced) {
			if session.bindKind == bindUser {
				return SearchResponse{}, failure(ErrTransport, "connection was replaced after user bind; re-authenticate before continuing")
			}
			if err := session.serviceClient.bindServiceLocked(ctx); err != nil {
				return SearchResponse{}, err
			}
			response, err = transport.searchWithGeneration(ctx, request, session.bindGeneration)
			if errors.Is(err, errConnectionReplaced) {
				return SearchResponse{}, failure(ErrTransport, "connection closed after restoring service bind")
			}
		}
	} else {
		response, err = c.transport.Search(ctx, request)
	}
	if request.SizeLimit > 0 && len(response.Entries) > request.SizeLimit {
		clipped := make([]*Entry, request.SizeLimit)
		copy(clipped, response.Entries)
		response.Entries = clipped
		response.SizeLimitExceeded = true
		// Generation-aware transports can restore the previous service identity
		// or reject a stale user identity. Other transports must bind again.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.config.timeout())
		defer cancel()
		session.needsCleanup = c.transport.Unbind(cleanup) != nil
		if _, ok := c.transport.(generationTransport); !ok && !session.needsCleanup {
			session.setBinding(bindNone, 0, nil)
		}
	}
	return response, err
}

// Read performs a base-scope read as in Builder::find.
func (c *Client) Read(ctx context.Context, dn string, attributes ...string) (*Entry, error) {
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer session.lock.unlock()
	return c.readLocked(ctx, dn, attributes)
}

func (c *Client) readLocked(ctx context.Context, dn string, attributes []string) (*Entry, error) {
	if strings.TrimSpace(dn) == "" {
		return nil, failure(ErrInvalidDN, "read requires a non-empty DN")
	}
	res, err := c.searchLocked(ctx, SearchRequest{
		BaseDN: dn, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: searchAttributes(attributes), SizeLimit: 1,
	})
	if err != nil {
		return nil, err
	}
	return singleMatch(res)
}

// FindUser returns the sole entry from a completed search, or nil if no entry matches.
func (c *Client) FindUser(ctx context.Context, q *QueryBuilder) (*Entry, error) {
	if q == nil {
		return nil, failure(ErrInvalidFilter, "query required")
	}
	request, err := c.buildRequest(q.Clone().Limit(2))
	if err != nil {
		return nil, err
	}
	return c.find(ctx, request)
}

// FindUserByFilter performs a single-match BookStack-style filter lookup.
func (c *Client) FindUserByFilter(ctx context.Context, template, username string, attributes ...string) (*Entry, error) {
	request, err := c.userFilterRequest(template, username, attributes)
	if err != nil {
		return nil, err
	}
	return c.find(ctx, request)
}

// FindUserAsServiceByFilter binds the service account and finds one user under a single session lock.
func (c *Client) FindUserAsServiceByFilter(ctx context.Context, template, username string, attributes ...string) (*Entry, error) {
	request, err := c.userFilterRequest(template, username, attributes)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.timeout())
	defer cancel()
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer session.lock.unlock()
	return c.findAsServiceLocked(ctx, request)
}

// FindUserAsServiceWithGroups binds the service account, finds one user, and
// resolves that user's groups under a single session lock.
func (c *Client) FindUserAsServiceWithGroups(ctx context.Context, template, username string, groupOptions GroupQueryOptions, attributes ...string) (*Entry, ResolvedGroups, error) {
	request, err := c.userFilterRequest(template, username, attributes)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	opts, err := normalizeGroupOptions(groupOptions)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.timeout())
	defer cancel()
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	defer session.lock.unlock()
	entry, err := c.findAsServiceLocked(ctx, request)
	if err != nil || entry == nil {
		return nil, ResolvedGroups{}, err
	}
	groups, err := c.userGroupsLocked(ctx, entry, opts, true)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	return entry, groups, nil
}

func (c *Client) findAsServiceLocked(ctx context.Context, request SearchRequest) (*Entry, error) {
	if err := c.bindServiceLocked(ctx); err != nil {
		return nil, err
	}
	response, err := c.searchLocked(ctx, request)
	if err != nil {
		return nil, err
	}
	return singleMatch(response)
}

func (c *Client) find(ctx context.Context, request SearchRequest) (*Entry, error) {
	res, err := c.search(ctx, request)
	if err != nil {
		return nil, err
	}
	return singleMatch(res)
}

func (c *Client) userFilterRequest(template, username string, attributes []string) (SearchRequest, error) {
	if err := ValidateBindInputs(username, "placeholder"); err != nil {
		return SearchRequest{}, err
	}
	filter, err := RenderUserFilter(template, username)
	if err != nil {
		return SearchRequest{}, err
	}
	selected := searchAttributes(attributes)
	for i, attr := range selected {
		selected[i] = strings.TrimPrefix(attr, "BIN;")
	}
	return SearchRequest{BaseDN: c.config.BaseDN, Scope: ScopeSubtree, Filter: filter, Attributes: selected, SizeLimit: 2}, nil
}

// AuthenticateUser checks a BookStack-style login and restores the service identity.
// No match or invalid credentials returns nil and nil.
func (c *Client) AuthenticateUser(ctx context.Context, template, username, password string, attributes ...string) (*Entry, error) {
	if err := ValidateBindInputs(username, password); err != nil {
		return nil, err
	}
	request, err := c.userFilterRequest(template, username, attributes)
	if err != nil {
		return nil, err
	}
	return c.authenticate(ctx, request, password)
}

// AuthenticateUserWithGroups checks a login, restores the service identity, and
// resolves the user's groups under the same session lock.
func (c *Client) AuthenticateUserWithGroups(ctx context.Context, template, username, password string, groupOptions GroupQueryOptions, attributes ...string) (*Entry, ResolvedGroups, error) {
	if err := ValidateBindInputs(username, password); err != nil {
		return nil, ResolvedGroups{}, err
	}
	request, err := c.userFilterRequest(template, username, attributes)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	opts, err := normalizeGroupOptions(groupOptions)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	if err := validateRequest(request); err != nil {
		return nil, ResolvedGroups{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.timeout())
	defer cancel()
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	defer session.lock.unlock()
	entry, err := c.findAsServiceLocked(ctx, request)
	if err != nil || entry == nil {
		return nil, ResolvedGroups{}, err
	}
	authed, err := c.authenticateEntryLocked(ctx, session, entry, password)
	if err != nil || authed == nil {
		return nil, ResolvedGroups{}, err
	}
	groups, err := c.userGroupsLocked(ctx, authed, opts, true)
	if err != nil {
		return nil, ResolvedGroups{}, err
	}
	return authed, groups, nil
}

// AuthenticateQuery checks a password against the sole entry from a completed query.
func (c *Client) AuthenticateQuery(ctx context.Context, q *QueryBuilder, password string) (*Entry, error) {
	if password == "" || strings.ContainsRune(password, 0) {
		return nil, failure(ErrPasswordRequired, "")
	}
	if q == nil {
		return nil, failure(ErrInvalidFilter, "query required")
	}
	request, err := c.buildRequest(q.Clone().Limit(2))
	if err != nil {
		return nil, err
	}
	return c.authenticate(ctx, request, password)
}

func (c *Client) authenticate(ctx context.Context, request SearchRequest, password string) (*Entry, error) {
	if err := validateRequest(request); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.timeout())
	defer cancel()
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer session.lock.unlock()
	entry, err := c.findAsServiceLocked(ctx, request)
	if err != nil || entry == nil {
		return nil, err
	}
	return c.authenticateEntryLocked(ctx, session, entry, password)
}

func (c *Client) authenticateEntryLocked(ctx context.Context, session *TransportSession, entry *Entry, password string) (*Entry, error) {
	if err := ValidateBindInputs(entry.DN(), password); err != nil {
		return nil, err
	}
	session.needsCleanup = true
	bindErr := c.transport.Bind(ctx, entry.DN(), password)
	rebindErr := contextFailure(ctx)
	if rebindErr == nil {
		rebindErr = c.bindServiceLocked(ctx)
		if rebindErr == nil {
			rebindErr = contextFailure(ctx)
		}
	}
	if rebindErr != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.config.timeout())
		defer cancel()
		if c.transport.Unbind(cleanup) == nil {
			session.setBinding(bindNone, 0, nil)
		}
		if bindErr != nil && !errors.Is(bindErr, ErrBindFailed) {
			return nil, bindErr
		}
		return nil, rebindErr
	}
	if errors.Is(bindErr, ErrBindFailed) {
		return nil, nil
	}
	if bindErr != nil {
		return nil, bindErr
	}
	return entry, nil
}

func singleMatch(response SearchResponse) (*Entry, error) {
	if response.ReferralsReceived {
		return nil, resultError(ErrSearchFailed, 10)
	}
	if len(response.Entries) >= 2 {
		return nil, &Error{Kind: ErrAmbiguousUser, Count: len(response.Entries)}
	}
	if response.SizeLimitExceeded {
		return nil, resultError(ErrSearchFailed, 4)
	}
	if len(response.Entries) == 0 {
		return nil, nil
	}
	if response.Entries[0] == nil {
		return nil, failure(ErrProtocol, "missing search entry")
	}
	return response.Entries[0], nil
}

// Unbind disconnects the session and clears the bind identity.
func (c *Client) Unbind(ctx context.Context) error {
	session := c.transport.Session()
	if err := session.lock.lock(ctx); err != nil {
		return err
	}
	defer session.lock.unlock()
	if err := c.transport.Unbind(ctx); err != nil {
		return err
	}
	session.setBinding(bindNone, 0, nil)
	return nil
}

// GroupLookupStrategy selects a BookStack-style LDAP group lookup.
type GroupLookupStrategy uint8

const (
	// GroupStrategyMemberOf follows memberOf values upwards.
	GroupStrategyMemberOf GroupLookupStrategy = iota
	// GroupStrategyReverseSearch searches groups by their membership attribute.
	GroupStrategyReverseSearch
)

// GroupQueryOptions configures memberOf traversal or reverse group search.
type GroupQueryOptions struct {
	// Strategy defaults to memberOf.
	Strategy GroupLookupStrategy
	// Attribute is the memberOf attribute for traversal.
	Attribute string
	// Recursive enables nested memberOf traversal.
	Recursive bool
	// MaxDepth limits recursive reads. Zero selects eight levels.
	MaxDepth int
	// MaxGroups limits discovered entries. Zero selects 256.
	MaxGroups int
	// MemberAttribute names the group-side membership attribute for reverse search.
	MemberAttribute string
	// GroupObjectClass optionally filters reverse results by class.
	GroupObjectClass string
	// UserMatchAttribute optionally matches a user attribute instead of its DN.
	UserMatchAttribute string
	// NameAttribute selects the reverse-search group name. The default is cn.
	NameAttribute string
	// BaseDN optionally overrides the reverse-search base.
	BaseDN string
}

// MemberOfGroupOptions builds options for BookStack-style memberOf extraction.
func MemberOfGroupOptions(attribute string, recursive bool) GroupQueryOptions {
	return GroupQueryOptions{Attribute: attribute, Recursive: recursive, MaxDepth: 8, MaxGroups: 256}
}

// ReverseSearchGroupOptions builds options for finding groups by their membership attribute.
func ReverseSearchGroupOptions(attribute, objectClass string) GroupQueryOptions {
	return GroupQueryOptions{Strategy: GroupStrategyReverseSearch, MemberAttribute: attribute, GroupObjectClass: objectClass, NameAttribute: "cn", MaxGroups: 256}
}

// ResolvedGroups contains the group membership DNs and display names.
type ResolvedGroups struct {
	// DNs lists unique DNs in discovery order.
	DNs []string
	// Names lists unique decoded names in discovery order.
	Names []string
	// Truncated indicates that some memberships could not be verified or explored.
	Truncated bool
}

func normalizeGroupOptions(options GroupQueryOptions) (GroupQueryOptions, error) {
	if options.MaxDepth < 0 || !validSizeLimit(options.MaxGroups) || options.MaxGroups < 0 {
		return GroupQueryOptions{}, failure(ErrConfiguration, "invalid group lookup options")
	}
	if options == (GroupQueryOptions{}) {
		options = MemberOfGroupOptions("memberOf", true)
	}
	if options.MaxGroups == 0 {
		options.MaxGroups = 256
	}
	if options.Strategy != GroupStrategyMemberOf && options.Strategy != GroupStrategyReverseSearch {
		return GroupQueryOptions{}, failure(ErrConfiguration, "unknown group lookup strategy")
	}
	return options, nil
}

// UserGroups resolves group membership as in BookStack LdapService::getUserGroups.
func (c *Client) UserGroups(ctx context.Context, user *Entry, options GroupQueryOptions) (ResolvedGroups, error) {
	if user == nil {
		return ResolvedGroups{}, failure(ErrConfiguration, "invalid group lookup options")
	}
	opts, err := normalizeGroupOptions(options)
	if err != nil {
		return ResolvedGroups{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.timeout())
	defer cancel()
	if err := contextFailure(ctx); err != nil {
		return ResolvedGroups{}, err
	}
	return c.userGroupsLocked(ctx, user, opts, false)
}

func (c *Client) userGroupsLocked(ctx context.Context, user *Entry, options GroupQueryOptions, hasLock bool) (ResolvedGroups, error) {
	switch options.Strategy {
	case GroupStrategyReverseSearch:
		return c.reverseGroups(ctx, user, options, hasLock)
	case GroupStrategyMemberOf:
		return c.memberGroups(ctx, user, options, hasLock)
	default:
		return ResolvedGroups{}, failure(ErrConfiguration, "unknown group lookup strategy")
	}
}

func incompleteGroupRead(err error) bool {
	var result *Error
	return errors.As(err, &result) && errors.Is(result, ErrSearchFailed) && result.HasCode && (result.Code == 32 || result.Code == 10 || result.Code == 4)
}

func (c *Client) memberGroups(ctx context.Context, user *Entry, options GroupQueryOptions, hasLock bool) (ResolvedGroups, error) {
	attribute := options.Attribute
	if attribute == "" {
		attribute = "memberOf"
	}
	depthLimit := options.MaxDepth
	if depthLimit == 0 {
		depthLimit = 8
	}
	type group struct {
		dn    string
		name  string
		depth int
	}
	var out ResolvedGroups
	var queue []group
	seenDN := make(map[string]bool)
	seenName := make(map[string]bool)
	remaining := max(int64(options.MaxGroups)*16, 4096)
	attribute = asciiLower(attribute)
	rangePrefix := attribute + ";range="
	// Keep continuation reads under the same bind and deadline as recursion.
	var owned *TransportSession
	defer func() {
		if owned != nil {
			owned.lock.unlock()
		}
	}()
	lock := func() error {
		if hasLock || owned != nil {
			return nil
		}
		var err error
		owned, err = c.acquire(ctx)
		return err
	}
	pagesLeft := options.MaxGroups
	addValues := func(values []AttributeValue, depth int) error {
		for _, value := range values {
			if err := contextFailure(ctx); err != nil {
				return err
			}
			if remaining == 0 {
				out.Truncated = true
				break
			}
			remaining--
			raw, ok := value.Text()
			if !ok {
				out.Truncated = true
				continue
			}
			dn, err := ParseDistinguishedName(raw)
			if err != nil {
				out.Truncated = true
				continue
			}
			key := dn.Normalized()
			if seenDN[key] {
				continue
			}
			if len(queue) >= options.MaxGroups {
				out.Truncated = true
				break
			}
			seenDN[key] = true
			queue = append(queue, group{raw, dn.FirstValue(), depth})
		}
		return nil
	}
	add := func(entry *Entry, depth int) error {
		if err := addValues(entry.attributes[attribute], depth); err != nil {
			return err
		}
		expected := 0
		dn := entry.DN()
		for {
			var key string
			for name := range entry.attributes {
				if strings.HasPrefix(name, rangePrefix) {
					if key != "" {
						out.Truncated = true
						return nil
					}
					key = name
				}
			}
			if key == "" && expected == 0 {
				return nil
			}
			values := entry.attributes[key]
			start, end, ok := strings.Cut(strings.TrimPrefix(key, rangePrefix), "-")
			if !ok || start != strconv.Itoa(expected) || len(values) == 0 {
				out.Truncated = true
				return nil
			}
			if err := addValues(values, depth); err != nil {
				return err
			}
			if end == "*" {
				return nil
			}
			expected += len(values)
			if end != strconv.Itoa(expected-1) || len(queue) >= options.MaxGroups || remaining == 0 || pagesLeft == 0 {
				out.Truncated = true
				return nil
			}
			pagesLeft--
			if err := lock(); err != nil {
				return err
			}
			next, err := c.readLocked(ctx, dn, []string{rangePrefix + strconv.Itoa(expected) + "-*"})
			if err != nil && !incompleteGroupRead(err) {
				return err
			}
			if next == nil {
				out.Truncated = true
				return nil
			}
			entry = next
		}
	}
	if err := add(user, 0); err != nil {
		return ResolvedGroups{}, err
	}
	if options.Recursive && len(queue) > 0 {
		if err := lock(); err != nil {
			return ResolvedGroups{}, err
		}
	}
	for i := 0; i < len(queue); i++ {
		if err := contextFailure(ctx); err != nil {
			return ResolvedGroups{}, err
		}
		group := queue[i]
		if options.Recursive && group.depth >= depthLimit {
			out.Truncated = true
		} else if options.Recursive {
			entry, err := c.readLocked(ctx, group.dn, []string{attribute})
			if err != nil {
				if incompleteGroupRead(err) {
					out.Truncated = true
					continue
				}
				return ResolvedGroups{}, err
			}
			if entry == nil {
				out.Truncated = true
				continue
			}
			if err := add(entry, group.depth+1); err != nil {
				return ResolvedGroups{}, err
			}
		}
		out.DNs = append(out.DNs, group.dn)
		name := group.name
		if !seenName[name] {
			seenName[name] = true
			out.Names = append(out.Names, name)
		}
	}
	if err := contextFailure(ctx); err != nil {
		return ResolvedGroups{}, err
	}
	return out, nil
}

func (c *Client) reverseGroups(ctx context.Context, user *Entry, options GroupQueryOptions, hasLock bool) (ResolvedGroups, error) {
	match := user.DN()
	if options.UserMatchAttribute != "" {
		var ok bool
		if match, ok = user.GetFirst(options.UserMatchAttribute); !ok {
			return ResolvedGroups{}, nil
		}
	}
	name := options.NameAttribute
	if name == "" {
		name = "cn"
	}
	member := options.MemberAttribute
	if member == "" {
		member = "member"
	}
	q := NewQuery().WhereEquals(member, match).Select(name, "cn").Limit(options.MaxGroups)
	if options.GroupObjectClass != "" {
		q.WhereEquals("objectClass", options.GroupObjectClass)
	}
	if options.BaseDN != "" {
		q.BaseDN(options.BaseDN)
	}
	var (
		response SearchResponse
		err      error
	)
	if hasLock {
		var req SearchRequest
		req, err = c.buildRequest(q)
		if err == nil {
			response, err = c.searchLocked(ctx, req)
		}
	} else {
		response, err = c.SearchResponse(ctx, q)
	}
	if err != nil {
		return ResolvedGroups{}, err
	}
	out := ResolvedGroups{Truncated: response.SizeLimitExceeded || response.ReferralsReceived || len(response.Entries) > options.MaxGroups}
	seenDN := make(map[string]bool)
	seenName := make(map[string]bool)
	for _, entry := range response.Entries {
		if err := contextFailure(ctx); err != nil {
			return ResolvedGroups{}, err
		}
		if len(out.DNs) == options.MaxGroups {
			break
		}
		if entry == nil {
			out.Truncated = true
			continue
		}
		dn, err := ParseDistinguishedName(entry.DN())
		if err != nil {
			out.Truncated = true
			continue
		}
		if seenDN[dn.Normalized()] {
			continue
		}
		seenDN[dn.Normalized()] = true
		out.DNs = append(out.DNs, entry.DN())
		value, ok := entry.GetFirst(name)
		if !ok {
			value = dn.FirstValue()
		}
		if value != "" && !seenName[value] {
			seenName[value] = true
			out.Names = append(out.Names, value)
		}
	}
	if err := contextFailure(ctx); err != nil {
		return ResolvedGroups{}, err
	}
	return out, nil
}

// ExtractGroupNames returns unique decoded first RDN values, as in BookStack group extraction.
func ExtractGroupNames(groupDNs []string) []string {
	var names []string
	seen := make(map[string]bool)
	for _, raw := range groupDNs {
		dn, err := ParseDistinguishedName(raw)
		if err != nil {
			continue
		}
		name := dn.FirstValue()
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}
