package ldap

import (
	"context"
	"errors"
	"slices"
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
	if session.userBound {
		if err := c.transport.Unbind(ctx); err != nil {
			session.lock.unlock()
			return nil, err
		}
		session.userBound = false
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
		return c.transport.BindAnonymous(ctx)
	}
	if err := ValidateBindInputs(c.config.BindDN, password); err != nil {
		return err
	}
	return c.transport.Bind(ctx, c.config.BindDN, password)
}

// BindAnonymous explicitly binds without an identity.
func (c *Client) BindAnonymous(ctx context.Context) error {
	session, err := c.acquire(ctx)
	if err != nil {
		return err
	}
	defer session.lock.unlock()
	return c.transport.BindAnonymous(ctx)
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
	session.userBound = true
	err = c.transport.Bind(ctx, dn, password)
	if err == nil {
		err = contextFailure(ctx)
	}
	if err == nil {
		session.userBound = false
	}
	return err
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

// SearchResponse returns entries and whether the search stopped at an entry limit.
func (c *Client) SearchResponse(ctx context.Context, q *QueryBuilder) (SearchResponse, error) {
	r, err := c.buildRequest(q)
	if err != nil {
		return SearchResponse{}, err
	}
	return c.search(ctx, r)
}

// SearchRaw executes a prepared LDAP search and returns any entries within its size cap.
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
	return c.transport.Search(ctx, request)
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
	if err != nil || len(res.Entries) == 0 {
		return nil, err
	}
	return res.Entries[0], nil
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
	if err := c.bindServiceLocked(ctx); err != nil {
		return nil, err
	}
	response, err := c.searchLocked(ctx, request)
	if err != nil {
		return nil, err
	}
	entry, err := singleMatch(response)
	if err != nil || entry == nil {
		return nil, err
	}
	return c.authenticateEntryLocked(ctx, session, entry, password)
}

func (c *Client) authenticateEntryLocked(ctx context.Context, session *TransportSession, entry *Entry, password string) (*Entry, error) {
	if err := ValidateBindInputs(entry.DN(), password); err != nil {
		return nil, err
	}
	session.userBound = true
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
			session.userBound = false
		}
		if bindErr != nil && !errors.Is(bindErr, ErrBindFailed) {
			return nil, bindErr
		}
		return nil, rebindErr
	}
	session.userBound = false
	if errors.Is(bindErr, ErrBindFailed) {
		return nil, nil
	}
	if bindErr != nil {
		return nil, bindErr
	}
	return entry, nil
}

func singleMatch(response SearchResponse) (*Entry, error) {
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
	session.userBound = false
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
}

// UserGroups resolves group membership as in BookStack LdapService::getUserGroups.
func (c *Client) UserGroups(ctx context.Context, user *Entry, options GroupQueryOptions) (ResolvedGroups, error) {
	if user == nil || options.MaxDepth < 0 || !validSizeLimit(options.MaxGroups) || options.MaxGroups < 0 {
		return ResolvedGroups{}, failure(ErrConfiguration, "invalid group lookup options")
	}
	if options == (GroupQueryOptions{}) {
		options = MemberOfGroupOptions("memberOf", true)
	}
	if options.MaxGroups == 0 {
		options.MaxGroups = 256
	}
	switch options.Strategy {
	case GroupStrategyReverseSearch:
		return c.reverseGroups(ctx, user, options)
	case GroupStrategyMemberOf:
		return c.memberGroups(ctx, user, options)
	default:
		return ResolvedGroups{}, failure(ErrConfiguration, "unknown group lookup strategy")
	}
}

func (c *Client) memberGroups(ctx context.Context, user *Entry, options GroupQueryOptions) (ResolvedGroups, error) {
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
		depth int
	}
	var queue []group
	seen := make(map[string]bool)
	add := func(dns []string, depth int) {
		for _, raw := range dns {
			if len(queue) >= options.MaxGroups {
				break
			}
			dn, err := ParseDistinguishedName(raw)
			if err != nil {
				continue
			}
			key := dn.Normalized()
			if !seen[key] {
				seen[key] = true
				queue = append(queue, group{raw, depth})
			}
		}
	}
	add(user.GetAll(attribute), 0)
	var out ResolvedGroups
	if options.Recursive && len(queue) > 0 {
		session, err := c.acquire(ctx)
		if err != nil {
			return out, err
		}
		defer session.lock.unlock()
	}
	for i := 0; i < len(queue); i++ {
		group := queue[i]
		if options.Recursive && group.depth < depthLimit {
			entry, err := c.readLocked(ctx, group.dn, []string{attribute})
			if err != nil {
				var result *Error
				if errors.As(err, &result) && errors.Is(result, ErrSearchFailed) && result.HasCode && (result.Code == 32 || result.Code == 10) {
					continue
				}
				return ResolvedGroups{}, err
			}
			if entry != nil {
				add(entry.GetAll(attribute), group.depth+1)
			}
		}
		out.DNs = append(out.DNs, group.dn)
	}
	out.Names = ExtractGroupNames(out.DNs)
	return out, nil
}

func (c *Client) reverseGroups(ctx context.Context, user *Entry, options GroupQueryOptions) (ResolvedGroups, error) {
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
	entries, err := c.Search(ctx, q)
	if err != nil {
		return ResolvedGroups{}, err
	}
	var out ResolvedGroups
	seenDN := make(map[string]bool)
	seenName := make(map[string]bool)
	for _, entry := range entries {
		if len(out.DNs) == options.MaxGroups {
			break
		}
		if entry == nil {
			continue
		}
		dn, err := ParseDistinguishedName(entry.DN())
		if err != nil || seenDN[dn.Normalized()] {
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
