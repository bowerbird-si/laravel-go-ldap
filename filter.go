package ldap

import (
	"slices"
	"strings"
)

// OIDMatchingRuleInChain is Active Directory's LDAP_MATCHING_RULE_IN_CHAIN.
const OIDMatchingRuleInChain = "1.2.840.113556.1.4.1941"

// SearchScope matches LdapRecord's recursive, read, and list search modes.
type SearchScope uint8

const (
	// ScopeSubtree searches the base and its descendants and is the zero value.
	ScopeSubtree SearchScope = iota
	// ScopeBase searches only the base entry.
	ScopeBase
	// ScopeOneLevel searches immediate children.
	ScopeOneLevel
)

// Operator selects a LdapRecord Query Filter Factory comparison.
type Operator string

const (
	// OpEquals matches equality.
	OpEquals Operator = "="
	// OpNotEquals negates equality.
	OpNotEquals Operator = "!="
	// OpApproximatelyEquals requests approximate matching.
	OpApproximatelyEquals Operator = "~="
	// OpGreaterThanOrEquals matches a lower bound.
	OpGreaterThanOrEquals Operator = ">="
	// OpLessThanOrEquals matches an upper bound.
	OpLessThanOrEquals Operator = "<="
	// OpContains matches a substring.
	OpContains Operator = "contains"
	// OpNotContains negates a substring match.
	OpNotContains Operator = "not_contains"
	// OpStartsWith matches a prefix.
	OpStartsWith Operator = "starts_with"
	// OpNotStartsWith negates a prefix match.
	OpNotStartsWith Operator = "not_starts_with"
	// OpEndsWith matches a suffix.
	OpEndsWith Operator = "ends_with"
	// OpNotEndsWith negates a suffix match.
	OpNotEndsWith Operator = "not_ends_with"
	// OpHas matches attribute presence.
	OpHas Operator = "*"
	// OpNotHas matches attribute absence.
	OpNotHas Operator = "!*"
)

// ParseOperator parses a LdapRecord filter operator, such as ">=".
func ParseOperator(value string) (Operator, error) {
	if value == "!" {
		return OpNotEquals, nil
	}
	switch op := Operator(value); op {
	case OpEquals, OpNotEquals, OpApproximatelyEquals, OpGreaterThanOrEquals, OpLessThanOrEquals,
		OpContains, OpNotContains, OpStartsWith, OpNotStartsWith, OpEndsWith, OpNotEndsWith, OpHas, OpNotHas:
		return op, nil
	default:
		return "", failure(ErrInvalidFilter, "unsupported filter operator")
	}
}

// Filter is a structured LdapRecord query predicate or logical group.
type Filter struct {
	kind                  byte
	nested                bool
	children              []*Filter
	attribute, value, raw string
	operator              Operator
}

func (f *Filter) clone() *Filter {
	if f == nil {
		return nil
	}
	copy := *f
	copy.children = make([]*Filter, len(f.children))
	for i, child := range f.children {
		copy.children[i] = child.clone()
	}
	return &copy
}

// String renders a filter with minimal RFC 4515 escaping.
func (f *Filter) String() string { return f.compile(EscapeFilter) }

// HexString renders a filter with fully hex-escaped values.
func (f *Filter) HexString() string { return f.compile(EscapeAll) }

func (f *Filter) compile(flags EscapeFlags) string {
	if f == nil {
		return "(objectclass=*)"
	}
	var out strings.Builder
	f.render(&out, flags)
	return out.String()
}

func (f *Filter) render(out *strings.Builder, flags EscapeFlags) {
	if f.kind == 'r' {
		out.WriteString(f.raw)
		return
	}
	out.WriteByte('(')
	if f.kind != 0 {
		out.WriteByte(f.kind)
		for _, child := range f.children {
			child.render(out, flags)
		}
	} else {
		out.WriteString(f.attribute)
		switch f.operator {
		case OpApproximatelyEquals, OpGreaterThanOrEquals, OpLessThanOrEquals:
			out.WriteString(string(f.operator))
		default:
			out.WriteByte('=')
		}
		if f.operator == OpContains || f.operator == OpEndsWith || f.operator == OpHas {
			out.WriteByte('*')
		}
		if f.operator != OpHas {
			out.WriteString(EscapeValue(f.value, "", flags))
		}
		if f.operator == OpContains || f.operator == OpStartsWith {
			out.WriteByte('*')
		}
	}
	out.WriteByte(')')
}

// QueryBuilder builds LDAP requests like LdapRecord Query Builder.
// The zero value searches the configured base subtree.
type QueryBuilder struct {
	base  *string
	scope SearchScope
	limit int
	attrs []string
	root  *Filter
	err   error
}

// NewQuery creates a subtree query, for example NewQuery().WhereEquals("uid", "alice").
func NewQuery() *QueryBuilder { return &QueryBuilder{} }

// Clone returns an independent copy of the query.
func (q *QueryBuilder) Clone() *QueryBuilder {
	copy := *q
	copy.attrs = slices.Clone(q.attrs)
	copy.root = q.root.clone()
	return &copy
}

// BaseDN sets the search base as in Builder::setDn.
func (q *QueryBuilder) BaseDN(dn string) *QueryBuilder { q.base = &dn; return q }

// InDN sets the search base as in Builder::in.
func (q *QueryBuilder) InDN(dn string) *QueryBuilder { return q.BaseDN(dn) }

// Scope sets the LDAP search scope.
func (q *QueryBuilder) Scope(scope SearchScope) *QueryBuilder { q.scope = scope; return q }

// Read sets base scope as in Builder::read.
func (q *QueryBuilder) Read() *QueryBuilder { return q.Scope(ScopeBase) }

// List sets one-level scope as in Builder::list.
func (q *QueryBuilder) List() *QueryBuilder { return q.Scope(ScopeOneLevel) }

// Recursive sets subtree scope as in Builder::recursive.
func (q *QueryBuilder) Recursive() *QueryBuilder { return q.Scope(ScopeSubtree) }

// Limit sets the entry cap, like Builder::limit. Use UnlimitedSizeLimit to request an unlimited search.
func (q *QueryBuilder) Limit(limit int) *QueryBuilder { q.limit = limit; return q }

// Select replaces the requested attributes, like Builder::select.
func (q *QueryBuilder) Select(attributes ...string) *QueryBuilder {
	q.attrs = slices.Clone(attributes)
	return q
}

// AddSelect appends requested attributes, like Builder::addSelect.
func (q *QueryBuilder) AddSelect(attributes ...string) *QueryBuilder {
	q.attrs = append(q.attrs, attributes...)
	return q
}

// Where adds an equality assertion as in Builder::where.
func (q *QueryBuilder) Where(attribute, value string) *QueryBuilder {
	return q.WhereEquals(attribute, value)
}

// WhereOp adds an AND comparison as in Builder::where.
func (q *QueryBuilder) WhereOp(attribute string, op Operator, value string) *QueryBuilder {
	return q.condition(attribute, op, value, '&')
}

// OrWhereOp adds an OR comparison as in Builder::orWhere.
func (q *QueryBuilder) OrWhereOp(attribute string, op Operator, value string) *QueryBuilder {
	return q.condition(attribute, op, value, '|')
}

// WhereStrOp parses the operator string used by Builder::where.
func (q *QueryBuilder) WhereStrOp(attribute, operator, value string) (*QueryBuilder, error) {
	op, err := ParseOperator(operator)
	if err != nil {
		return q, err
	}
	return q.WhereOp(attribute, op, value), nil
}

// OrWhereStrOp parses the operator string used by Builder::orWhere.
func (q *QueryBuilder) OrWhereStrOp(attribute, operator, value string) (*QueryBuilder, error) {
	op, err := ParseOperator(operator)
	if err != nil {
		return q, err
	}
	return q.OrWhereOp(attribute, op, value), nil
}

func (q *QueryBuilder) condition(attribute string, op Operator, value string, boolean byte) *QueryBuilder {
	op, err := ParseOperator(string(op))
	if err != nil {
		q.err = err
		return q
	}
	if !validAssertionType(attribute, '=') {
		q.err = failure(ErrInvalidFilter, "invalid assertion type")
		return q
	}
	node := &Filter{attribute: attribute, value: value, operator: op}
	switch op {
	case OpNotEquals:
		node.operator = OpEquals
	case OpNotContains:
		node.operator = OpContains
	case OpNotStartsWith:
		node.operator = OpStartsWith
	case OpNotEndsWith:
		node.operator = OpEndsWith
	case OpNotHas:
		node.operator = OpHas
	}
	if node.operator != op {
		node = &Filter{kind: '!', children: []*Filter{node}}
	}
	return q.add(node, boolean, true)
}

func (q *QueryBuilder) add(node *Filter, boolean byte, flatten bool) *QueryBuilder {
	switch {
	case q.root == nil:
		q.root = node
	case flatten && q.root.kind == boolean && !q.root.nested:
		q.root.children = append(q.root.children, node)
	default:
		q.root = &Filter{kind: boolean, children: []*Filter{q.root, node}}
	}
	return q
}

// WhereEquals adds an AND equality as in Builder::whereEquals.
func (q *QueryBuilder) WhereEquals(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpEquals, value)
}

// OrWhereEquals adds an OR equality as in Builder::orWhereEquals.
func (q *QueryBuilder) OrWhereEquals(attribute, value string) *QueryBuilder {
	return q.OrWhereOp(attribute, OpEquals, value)
}

// OrWhere adds an OR equality as in Builder::orWhere.
func (q *QueryBuilder) OrWhere(attribute, value string) *QueryBuilder {
	return q.OrWhereOp(attribute, OpEquals, value)
}

// WhereNotEquals adds an AND inequality as in Builder::whereNotEquals.
func (q *QueryBuilder) WhereNotEquals(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpNotEquals, value)
}

// OrWhereNotEquals adds an OR inequality as in Builder::orWhereNotEquals.
func (q *QueryBuilder) OrWhereNotEquals(attribute, value string) *QueryBuilder {
	return q.OrWhereOp(attribute, OpNotEquals, value)
}

// WhereApproximatelyEquals adds an approximate comparison as in Builder::whereApproximatelyEquals.
func (q *QueryBuilder) WhereApproximatelyEquals(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpApproximatelyEquals, value)
}

// WhereContains adds a substring match as in Builder::whereContains.
func (q *QueryBuilder) WhereContains(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpContains, value)
}

// WhereNotContains adds a negated substring match as in Builder::whereNotContains.
func (q *QueryBuilder) WhereNotContains(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpNotContains, value)
}

// WhereStartsWith adds a prefix match as in Builder::whereStartsWith.
func (q *QueryBuilder) WhereStartsWith(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpStartsWith, value)
}

// WhereNotStartsWith adds a negated prefix match as in Builder::whereNotStartsWith.
func (q *QueryBuilder) WhereNotStartsWith(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpNotStartsWith, value)
}

// WhereEndsWith adds a suffix match as in Builder::whereEndsWith.
func (q *QueryBuilder) WhereEndsWith(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpEndsWith, value)
}

// WhereNotEndsWith adds a negated suffix match as in Builder::whereNotEndsWith.
func (q *QueryBuilder) WhereNotEndsWith(attribute, value string) *QueryBuilder {
	return q.WhereOp(attribute, OpNotEndsWith, value)
}

// WhereHas adds an AND presence check as in Builder::whereHas.
func (q *QueryBuilder) WhereHas(attribute string) *QueryBuilder {
	return q.WhereOp(attribute, OpHas, "")
}

// OrWhereHas adds an OR presence check as in Builder::orWhereHas.
func (q *QueryBuilder) OrWhereHas(attribute string) *QueryBuilder {
	return q.OrWhereOp(attribute, OpHas, "")
}

// WhereNotHas adds an AND absence check as in Builder::whereNotHas.
func (q *QueryBuilder) WhereNotHas(attribute string) *QueryBuilder {
	return q.WhereOp(attribute, OpNotHas, "")
}

// OrWhereNotHas adds an OR absence check as in Builder::orWhereNotHas.
func (q *QueryBuilder) OrWhereNotHas(attribute string) *QueryBuilder {
	return q.OrWhereOp(attribute, OpNotHas, "")
}

// WhereBetween adds inclusive bounds as in Builder::whereBetween.
func (q *QueryBuilder) WhereBetween(attribute, low, high string) *QueryBuilder {
	return q.WhereOp(attribute, OpGreaterThanOrEquals, low).WhereOp(attribute, OpLessThanOrEquals, high)
}

// WhereIn matches any listed value as in Builder::whereIn.
func (q *QueryBuilder) WhereIn(attribute string, values ...string) *QueryBuilder {
	if len(values) == 0 {
		return q.add(&Filter{kind: '|'}, '&', true)
	}
	group := NewQuery()
	for _, value := range values {
		group.OrWhereEquals(attribute, value)
	}
	if group.err != nil {
		q.err = group.err
		return q
	}
	return q.add(group.root, '&', true)
}

// WhereANR adds an Active Directory ANR check as in Builder::whereAnr.
func (q *QueryBuilder) WhereANR(value string) *QueryBuilder { return q.WhereEquals("anr", value) }

// OrWhereANR adds an OR Active Directory ANR check.
func (q *QueryBuilder) OrWhereANR(value string) *QueryBuilder { return q.OrWhereEquals("anr", value) }

// WhereMemberOf adds a membership predicate as in ActiveDirectoryBuilder::whereMemberOf.
func (q *QueryBuilder) WhereMemberOf(dn string, nested bool) *QueryBuilder {
	attribute := "memberof"
	if nested {
		attribute += ":" + OIDMatchingRuleInChain + ":"
	}
	return q.WhereEquals(attribute, dn)
}

// AndGroup adds an explicitly nested AND as in Builder::andFilter.
func (q *QueryBuilder) AndGroup(build func(*QueryBuilder) *QueryBuilder) *QueryBuilder {
	return q.group('&', build)
}

// OrGroup adds an explicitly nested OR as in Builder::orFilter.
func (q *QueryBuilder) OrGroup(build func(*QueryBuilder) *QueryBuilder) *QueryBuilder {
	return q.group('|', build)
}

// NotGroup adds a negated predicate as in Builder::notFilter.
func (q *QueryBuilder) NotGroup(build func(*QueryBuilder) *QueryBuilder) *QueryBuilder {
	return q.group('!', build)
}

func (q *QueryBuilder) group(kind byte, build func(*QueryBuilder) *QueryBuilder) *QueryBuilder {
	child := build(NewQuery())
	if child == nil {
		return q
	}
	if child.err != nil {
		q.err = child.err
		return q
	}
	if child.root == nil {
		return q
	}
	children := []*Filter{child.root}
	if kind != '!' && !child.root.nested && (child.root.kind == '&' || child.root.kind == '|') {
		children = child.root.children
	}
	return q.add(&Filter{kind: kind, nested: true, children: children}, '&', kind == '!')
}

// RawFilter appends a validated filter as in Builder::rawFilter.
func (q *QueryBuilder) RawFilter(raw string) (*QueryBuilder, error) {
	raw = strings.TrimSpace(raw)
	if err := ValidateFilterSyntax(raw); err != nil {
		return q, err
	}
	return q.RawFilterUnchecked(raw), nil
}

// RawFilterUnchecked appends an already-escaped filter for deferred validation.
func (q *QueryBuilder) RawFilterUnchecked(raw string) *QueryBuilder {
	return q.add(&Filter{kind: 'r', raw: raw}, '&', true)
}

// Filter returns a copy of the underlying filter tree.
func (q *QueryBuilder) Filter() *Filter { return q.root.clone() }

// Compile renders a minimally escaped RFC 4515 filter.
func (q *QueryBuilder) Compile() string {
	if q.err != nil {
		return ""
	}
	return q.root.String()
}

// CompileHex renders the filter like Builder::getQuery.
func (q *QueryBuilder) CompileHex() string {
	if q.err != nil {
		return ""
	}
	return q.root.HexString()
}

// CompileUnescaped renders Builder::getUnescapedQuery for display.
func (q *QueryBuilder) CompileUnescaped() string { return UnescapeHex(q.Compile()) }

// TryCompile compiles and validates a filter for use in a request.
func (q *QueryBuilder) TryCompile() (string, error) {
	if q.err != nil {
		return "", q.err
	}
	filter := strings.TrimSpace(q.Compile())
	if err := ValidateFilterSyntax(filter); err != nil {
		return "", err
	}
	return filter, nil
}
