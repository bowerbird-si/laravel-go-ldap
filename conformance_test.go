package ldap_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/bowerbird-si/laravel-go-ldap"
)

type fixture struct {
	ID  string
	Out map[string]any
}

type fixtureCase struct {
	ID        string
	Fn        string
	Mode      string
	Value     string
	ValueHex  string `json:"value_hex"`
	BinaryHex string `json:"binary_hex"`
	Ignore    string
	DN        string
	A         string
	B         string
	Initial   string
	Template  string
	GroupDNs  []string `json:"group_dns"`
	Ops       []fixtureOp
}

type fixtureOp struct {
	Op, Attr, Value, Operator, Filter string
	ValueHex                          string `json:"value_hex"`
	Values                            []string
	Amount                            int
	Ops                               []fixtureOp
}

func readCases[T any](t *testing.T, folder, file string) []T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "conformance", folder, file+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var set struct{ Cases []T }
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	return set.Cases
}

func fixtureValue(t *testing.T, text, encoded string) string {
	t.Helper()
	if encoded == "" {
		return text
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestConformance(t *testing.T) {
	count := 0
	for _, group := range []string{"escaping", "dn", "query", "guid_and_bookstack"} {
		inputs := readCases[fixtureCase](t, "cases", group)
		fixtures := readCases[fixture](t, "fixtures", group)
		if len(inputs) != len(fixtures) {
			t.Fatalf("%s case count differs", group)
		}
		count += len(inputs)
		for i, input := range inputs {
			t.Run(input.ID, func(t *testing.T) {
				f := fixtures[i]
				if f.ID != input.ID {
					t.Fatalf("fixture id = %q", f.ID)
				}
				applyIntentionalDivergences(input.ID, f.Out)
				got := runFixture(t, input)
				// Round-trip Go slices, maps and structs into JSON's comparison types.
				data, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				var decoded map[string]any
				if err := json.Unmarshal(data, &decoded); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(decoded, f.Out) {
					t.Fatalf("got %s; expected %#v", data, f.Out)
				}
			})
		}
	}
	if count != 100 {
		t.Fatalf("covered %d fixtures; want 100", count)
	}
}

func applyIntentionalDivergences(id string, expected map[string]any) {
	switch id {
	case "escape-dn-nul":
		// RFC 4514 section 2.4 represents a NUL in a DN value with a hex escape.
		expected["escaped"] = `a\00b`
	case "dn-escaped-nul":
		// The name remains decoded. The serialized RDN uses the RFC 4514 escape.
		expected["components"].([]any)[0] = `cn=a\00b`
		expected["relative"] = `cn=a\00b`
	case "dn-relations-partial-rdn-suffix":
		// A containment check compares entire RDNs.
		expected["a_is_descendant_of_b"] = false
	case "bookstack-group-names-extract", "bookstack-group-names-utf8":
		// Go returns decoded display names; the fixture records the PHP display form too.
		delete(expected, "bookstack")
	}
}

func runFixture(t *testing.T, c fixtureCase) map[string]any {
	t.Helper()
	value := fixtureValue(t, c.Value, c.ValueHex)
	switch c.Fn {
	case "escape":
		flags, ok := map[string]ldap.EscapeFlags{
			"filter": ldap.EscapeFilter, "dn": ldap.EscapeDN, "dn_and_filter": ldap.EscapeDNAndFilterFlags, "all": ldap.EscapeAll,
		}[c.Mode]
		if !ok {
			t.Fatalf("unknown escaping mode %q", c.Mode)
		}
		return map[string]any{"escaped": ldap.EscapeValue(value, c.Ignore, flags)}
	case "unescape":
		decoded := ldap.UnescapeHexBytes(value)
		return map[string]any{"unescaped_utf8": ldap.UnescapeHex(value), "unescaped_hex": hex.EncodeToString(decoded)}
	case "dn_assoc":
		return map[string]any{"assoc": ldap.NewDistinguishedName(c.DN).Assoc()}
	case "dn_parse":
		dn := ldap.NewDistinguishedName(c.DN)
		_, err := ldap.ParseDistinguishedName(c.DN)
		var name, head, relative, parent any
		if len(dn.ParsedRDNs()) != 0 {
			name, head, relative = dn.Name(), dn.FirstAttribute(), dn.Relative()
		}
		if dn.Parent() != "" {
			parent = dn.Parent()
		}
		return map[string]any{"raw": dn.String(), "is_empty": dn.IsEmpty(), "is_valid": err == nil,
			"components": dn.Components(), "attributes": dn.Attributes(), "values": dn.Values(),
			"name": name, "head": head, "relative": relative, "parent": parent}
	case "dn_relations":
		a, b := ldap.NewDistinguishedName(c.A), ldap.NewDistinguishedName(c.B)
		return map[string]any{"a_is_child_of_b": a.IsChildOf(b), "a_is_parent_of_b": a.IsParentOf(b),
			"a_is_descendant_of_b": a.IsDescendantOf(b), "a_is_ancestor_of_b": a.IsAncestorOf(b),
			"a_is_sibling_of_b": a.IsSiblingOf(b)}
	case "dn_builder":
		b := ldap.NewDistinguishedNameBuilder(c.Initial)
		for _, op := range c.Ops {
			switch op.Op {
			case "prepend":
				b.Prepend(op.Attr, op.Value)
			case "append":
				b.Append(op.Attr, op.Value)
			case "shift":
				b.Shift(op.Amount)
			case "pop":
				b.Pop(op.Amount)
			case "reverse":
				b.Reverse()
			default:
				t.Fatalf("unknown DN builder op %q", op.Op)
			}
		}
		return map[string]any{"dn": b.Build().String()}
	case "query_compile":
		q := applyQueryOps(t, ldap.NewQuery(), c.Ops)
		return map[string]any{"filter": q.CompileHex(), "unescaped": q.CompileUnescaped()}
	case "guid_from_string", "guid_from_binary":
		var g ldap.GUID
		var err error
		out := make(map[string]any)
		if c.Fn == "guid_from_string" {
			g, err = ldap.ParseGUID(value)
			out["valid"] = ldap.IsValidGUID(value)
			if errors.Is(err, ldap.ErrInvalidGUID) {
				return out
			}
		} else {
			g, err = ldap.GUIDFromBytes([]byte(fixtureValue(t, "", c.BinaryHex)))
		}
		if err != nil {
			t.Fatal(err)
		}
		bytes := g.Bytes()
		out["string"], out["hex"], out["encoded_hex"], out["binary_hex"] = g.String(), g.Hex(), g.EncodedHex(), hex.EncodeToString(bytes[:])
		return out
	case "bookstack_user_filter":
		f, err := ldap.RenderUserFilterHex(c.Template, value)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"filter": f}
	case "bookstack_group_names":
		return map[string]any{"ldaprecord": ldap.ExtractGroupNames(c.GroupDNs)}
	default:
		t.Fatalf("unhandled fixture function %q", c.Fn)
		return nil
	}
}

func applyQueryOps(t *testing.T, q *ldap.QueryBuilder, ops []fixtureOp) *ldap.QueryBuilder {
	t.Helper()
	for _, op := range ops {
		value := fixtureValue(t, op.Value, op.ValueHex)
		build := func(child *ldap.QueryBuilder) *ldap.QueryBuilder { return applyQueryOps(t, child, op.Ops) }
		switch op.Op {
		case "where":
			if _, err := q.WhereStrOp(op.Attr, op.Operator, value); err != nil {
				t.Fatal(err)
			}
		case "where_equals":
			q.WhereEquals(op.Attr, value)
		case "or_where_equals":
			q.OrWhereEquals(op.Attr, value)
		case "where_not_equals":
			q.WhereNotEquals(op.Attr, value)
		case "where_approx":
			q.WhereApproximatelyEquals(op.Attr, value)
		case "where_between":
			q.WhereBetween(op.Attr, op.Values[0], op.Values[1])
		case "where_has":
			q.WhereHas(op.Attr)
		case "where_not_has":
			q.WhereNotHas(op.Attr)
		case "where_contains":
			q.WhereContains(op.Attr, value)
		case "where_not_contains":
			q.WhereNotContains(op.Attr, value)
		case "where_starts_with":
			q.WhereStartsWith(op.Attr, value)
		case "where_not_starts_with":
			q.WhereNotStartsWith(op.Attr, value)
		case "where_ends_with":
			q.WhereEndsWith(op.Attr, value)
		case "where_not_ends_with":
			q.WhereNotEndsWith(op.Attr, value)
		case "where_in":
			q.WhereIn(op.Attr, op.Values...)
		case "where_anr":
			q.WhereANR(value)
		case "and_group":
			q.AndGroup(build)
		case "or_group":
			q.OrGroup(build)
		case "not_group":
			q.NotGroup(build)
		case "raw_filter":
			if _, err := q.RawFilter(op.Filter); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("unknown query operation %q", op.Op)
		}
	}
	return q
}
