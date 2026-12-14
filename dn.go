package ldap

import (
	"slices"
	"strings"
)

const (
	phpTrim = " \t\n\r\x00\x0b"
	dnSpace = " \t\n\r"
)

type avaKey struct {
	attribute, value string
	ber              bool
}

// RDN is a relative distinguished name component such as cn=Alice.
type RDN struct {
	attribute, value string
	assertions       []avaKey
	encoded          string
}

func asciiLower(value string) string {
	for i := 0; i < len(value); i++ {
		if value[i] >= 'A' && value[i] <= 'Z' {
			out := []byte(value)
			for j := i; j < len(out); j++ {
				if out[j] >= 'A' && out[j] <= 'Z' {
					out[j] += 'a' - 'A'
				}
			}
			return string(out)
		}
	}
	return value
}

func newAVA(attribute, value string, ber bool) avaKey {
	return avaKey{asciiLower(attribute), asciiLower(value), ber}
}

func parsedAVA(attribute, raw string) avaKey {
	rawValue := strings.Trim(raw, dnSpace)
	hex, hasHash := strings.CutPrefix(rawValue, "#")
	ber := hasHash && len(hex) > 0 && len(hex)%2 == 0
	if ber {
		for i := 0; i < len(hex); i += 2 {
			if _, ok := hexPair(hex[i:]); !ok {
				ber = false
				break
			}
		}
	}
	return newAVA(attribute, decodeDNValue(raw), ber)
}

// NewRDN creates a single-valued RDN from a type and unescaped value.
func NewRDN(attribute, value string) RDN {
	return RDN{attribute: attribute, value: value, assertions: []avaKey{newAVA(attribute, value, false)}}
}

// Attribute returns the first attribute type.
func (r RDN) Attribute() string { return r.attribute }

// Value returns the decoded value in LdapRecord's component representation.
func (r RDN) Value() string { return r.value }

// IsMultiValued reports whether the RDN has multiple assertions.
func (r RDN) IsMultiValued() bool { return len(r.assertions) > 1 }

// String returns the PHP component display form, such as cn=Doe\2c Jane.
func (r RDN) String() string { return r.attribute + "=" + EscapeDNValue(r.value) }

// Normalized returns a key that preserves assertion boundaries.
func (r RDN) Normalized() string {
	parts := make([]string, len(r.assertions))
	for i, item := range r.assertions {
		// Encode whitespace trimmed by DN parsing to keep the key unambiguous.
		value := encodeDNComponent(item.value)
		if item.ber {
			value = item.value
		}
		parts[i] = item.attribute + "=" + value
	}
	return strings.Join(parts, "+")
}

func encodeDNComponent(value string) string {
	return strings.NewReplacer("\t", `\09`, "\n", `\0a`, "\v", `\0b`).Replace(EscapeDNValue(value))
}

// Equal compares assertions by ASCII case-insensitive type and value.
func (r RDN) Equal(other RDN) bool { return slices.Equal(r.assertions, other.assertions) }

// DistinguishedName is a parsed LdapRecord DistinguishedName.
type DistinguishedName struct {
	raw  string
	rdns []RDN
}

// NewDistinguishedName mirrors DistinguishedName::make, preserving the trimmed input.
func NewDistinguishedName(value string) DistinguishedName {
	dn := DistinguishedName{raw: trimDN(value)}
	if !strings.ContainsRune(dn.raw, 0) {
		dn.rdns, _ = parseRDNs(dn.raw)
	}
	return dn
}

// ParseDistinguishedName parses a non-empty DN, for example "cn=Alice,dc=example".
func ParseDistinguishedName(value string) (DistinguishedName, error) {
	dn := NewDistinguishedName(value)
	if dn.IsEmpty() || strings.ContainsRune(value, 0) {
		return DistinguishedName{}, failure(ErrInvalidDN, "expected a non-empty distinguished name")
	}
	return dn, nil
}

func trimDN(value string) string {
	left := strings.TrimLeft(value, phpTrim)
	right := strings.TrimRight(left, phpTrim)
	// Preserve an escaped edge space at the end of the last RDN.
	backslashes := 0
	for i := len(right) - 1; i >= 0 && right[i] == '\\'; i-- {
		backslashes++
	}
	if len(right) < len(left) && backslashes%2 == 1 && strings.ContainsRune(dnSpace, rune(left[len(right)])) {
		return left[:len(right)+1]
	}
	return right
}

// String returns the trimmed DN as in DistinguishedName::get.
func (d DistinguishedName) String() string { return d.raw }

// AsString returns the trimmed input.
func (d DistinguishedName) AsString() string { return d.raw }

// IsEmpty reports whether DistinguishedName::isEmpty would find no non-empty components.
func (d DistinguishedName) IsEmpty() bool {
	for _, r := range d.rdns {
		if strings.Trim(r.value, phpTrim) != "" {
			return false
		}
	}
	return true
}

// IsValid reports whether the DN has non-empty parsed components.
func (d DistinguishedName) IsValid() bool { return !d.IsEmpty() }

// ParsedRDNs returns the parsed components in leaf-to-root order.
func (d DistinguishedName) ParsedRDNs() []RDN { return slices.Clone(d.rdns) }

// Components returns the escaped PHP DistinguishedName::components display forms.
func (d DistinguishedName) Components() []string {
	out := make([]string, len(d.rdns))
	for i, r := range d.rdns {
		out[i] = r.String()
	}
	return out
}

// RDNs returns the escaped components as in DistinguishedName::rdns.
func (d DistinguishedName) RDNs() []string { return d.Components() }

// Attributes returns the component types as in DistinguishedName::attributes.
func (d DistinguishedName) Attributes() []string {
	out := make([]string, len(d.rdns))
	for i, r := range d.rdns {
		out[i] = r.attribute
	}
	return out
}

// Values returns the decoded component values as in DistinguishedName::values.
func (d DistinguishedName) Values() []string {
	out := make([]string, len(d.rdns))
	for i, r := range d.rdns {
		out[i] = r.value
	}
	return out
}

// Assoc groups values by attribute like DistinguishedName::assoc.
func (d DistinguishedName) Assoc() map[string][]string {
	out := make(map[string][]string)
	for _, r := range d.rdns {
		key := asciiLower(r.attribute)
		out[key] = append(out[key], r.value)
	}
	return out
}

// FirstRDN returns the escaped first component, or an empty string.
func (d DistinguishedName) FirstRDN() string {
	if len(d.rdns) == 0 {
		return ""
	}
	return d.rdns[0].String()
}

// Relative mirrors DistinguishedName::relative.
func (d DistinguishedName) Relative() string { return d.FirstRDN() }

// FirstAttribute mirrors DistinguishedName::head.
func (d DistinguishedName) FirstAttribute() string {
	if len(d.rdns) == 0 {
		return ""
	}
	return d.rdns[0].attribute
}

// FirstValue returns the decoded first component value.
func (d DistinguishedName) FirstValue() string {
	if len(d.rdns) == 0 {
		return ""
	}
	return d.rdns[0].value
}

// Name mirrors DistinguishedName::name.
func (d DistinguishedName) Name() string { return d.FirstValue() }

// Parent returns the escaped parent display form as in DistinguishedName::parent.
func (d DistinguishedName) Parent() string {
	if len(d.rdns) < 2 {
		return ""
	}
	return strings.Join(d.Components()[1:], ",")
}

// ParentDN returns the parsed parent, retaining multi-valued RDN structure.
func (d DistinguishedName) ParentDN() DistinguishedName {
	if len(d.rdns) < 2 {
		return DistinguishedName{}
	}
	parts, _ := splitDN(d.raw, ',')
	if len(parts) < 2 {
		return DistinguishedName{}
	}
	return DistinguishedName{strings.TrimLeft(d.raw[len(parts[0])+1:], dnSpace), d.rdns[1:]}
}

// Normalized returns a case-insensitive comparison key preserving RDN and AVA boundaries.
func (d DistinguishedName) Normalized() string {
	parts := make([]string, len(d.rdns))
	for i, r := range d.rdns {
		parts[i] = r.Normalized()
	}
	return strings.Join(parts, ",")
}

// Equal reports whether both valid DNs have equal RDNs in order.
func (d DistinguishedName) Equal(other DistinguishedName) bool {
	return d.IsValid() && other.IsValid() && slices.EqualFunc(d.rdns, other.rdns, RDN.Equal)
}

// IsChildOf mirrors DistinguishedName::isChildOf using whole RDNs.
func (d DistinguishedName) IsChildOf(parent DistinguishedName) bool {
	return d.ParentDN().Equal(parent)
}

// IsParentOf mirrors DistinguishedName::isParentOf using whole RDNs.
func (d DistinguishedName) IsParentOf(child DistinguishedName) bool { return child.IsChildOf(d) }

// IsDescendantOf checks a strict RDN suffix as in DistinguishedName::isDescendantOf.
func (d DistinguishedName) IsDescendantOf(ancestor DistinguishedName) bool {
	offset := len(d.rdns) - len(ancestor.rdns)
	return offset > 0 && d.IsValid() && ancestor.IsValid() &&
		slices.EqualFunc(d.rdns[offset:], ancestor.rdns, RDN.Equal)
}

// InDN reports whether d is a strict descendant of ancestor.
func (d DistinguishedName) InDN(ancestor DistinguishedName) bool { return d.IsDescendantOf(ancestor) }

// IsAncestorOf mirrors DistinguishedName::isAncestorOf using whole RDNs.
func (d DistinguishedName) IsAncestorOf(descendant DistinguishedName) bool {
	return descendant.IsDescendantOf(d)
}

// IsSiblingOf reports whether the DNs share a parent, like DistinguishedName::isSiblingOf.
func (d DistinguishedName) IsSiblingOf(other DistinguishedName) bool {
	return d.ParentDN().Equal(other.ParentDN())
}

// DistinguishedNameBuilder builds a DN as in LdapRecord's DistinguishedNameBuilder.
type DistinguishedNameBuilder struct {
	rdns       []RDN
	reverse    bool
	initialErr error
}

// NewDistinguishedNameBuilder optionally seeds a builder from an existing DN.
func NewDistinguishedNameBuilder(initial ...string) *DistinguishedNameBuilder {
	b := &DistinguishedNameBuilder{}
	if len(initial) > 0 && strings.TrimSpace(initial[0]) != "" {
		dn, err := ParseDistinguishedName(initial[0])
		b.rdns, b.initialErr = dn.rdns, err
	}
	return b
}

// Prepend adds a leaf component as in DistinguishedNameBuilder::prepend.
func (b *DistinguishedNameBuilder) Prepend(attribute, value string) *DistinguishedNameBuilder {
	b.rdns = slices.Insert(b.rdns, 0, NewRDN(strings.Trim(attribute, phpTrim), strings.Trim(value, phpTrim)))
	return b
}

// Append adds a root component as in DistinguishedNameBuilder::append.
func (b *DistinguishedNameBuilder) Append(attribute, value string) *DistinguishedNameBuilder {
	b.rdns = append(b.rdns, NewRDN(strings.Trim(attribute, phpTrim), strings.Trim(value, phpTrim)))
	return b
}

// Pop removes up to count root components as in DistinguishedNameBuilder::pop.
func (b *DistinguishedNameBuilder) Pop(count int) *DistinguishedNameBuilder {
	b.rdns = b.rdns[:len(b.rdns)-min(max(0, count), len(b.rdns))]
	return b
}

// Shift removes up to count leaf components as in DistinguishedNameBuilder::shift.
func (b *DistinguishedNameBuilder) Shift(count int) *DistinguishedNameBuilder {
	b.rdns = b.rdns[min(max(0, count), len(b.rdns)):]
	return b
}

// Reverse requests reversed component order at build time.
func (b *DistinguishedNameBuilder) Reverse() *DistinguishedNameBuilder { b.reverse = true; return b }

// Build returns the constructed DN or the empty DN for invalid attribute types.
func (b *DistinguishedNameBuilder) Build() DistinguishedName {
	dn, _ := b.TryBuild()
	return dn
}

// TryBuild validates RFC 4514 attribute types before building the DN.
func (b *DistinguishedNameBuilder) TryBuild() (DistinguishedName, error) {
	if b.initialErr != nil {
		return DistinguishedName{}, b.initialErr
	}
	rdns := slices.Clone(b.rdns)
	for _, r := range rdns {
		if !validAttributeType(r.attribute) {
			return DistinguishedName{}, failure(ErrInvalidDN, "invalid RDN attribute type")
		}
	}
	if b.reverse {
		slices.Reverse(rdns)
	}
	dn := DistinguishedName{rdns: rdns}
	parts := make([]string, len(rdns))
	for i, r := range rdns {
		parts[i] = r.encoded
		if parts[i] == "" {
			parts[i] = r.attribute + "=" + encodeDNComponent(r.value)
		}
	}
	dn.raw = strings.Join(parts, ",")
	return dn, nil
}

func parseRDNs(raw string) ([]RDN, error) {
	if raw == "" {
		return nil, nil
	}
	segments, err := splitDN(raw, ',')
	if err != nil {
		return nil, err
	}
	rdns := make([]RDN, 0, len(segments))
	for _, segment := range segments {
		attr, value, ok := strings.Cut(segment, "=")
		attr = strings.Trim(attr, dnSpace)
		if !ok || !validAttributeType(attr) {
			return nil, failure(ErrInvalidDN, "invalid RDN attribute type")
		}
		assertions, err := parseAVAs(attr, value)
		if err != nil {
			return nil, err
		}
		rdn := RDN{attribute: attr, value: decodeDNValue(value), assertions: assertions}
		if len(assertions) > 1 || assertions[0].ber {
			rdn.encoded = strings.TrimLeft(segment, dnSpace)
		}
		rdns = append(rdns, rdn)
	}
	return rdns, nil
}

func parseAVAs(attr, raw string) ([]avaKey, error) {
	pieces, err := splitDN(raw, '+')
	if err != nil {
		return nil, err
	}
	assertions := []avaKey{parsedAVA(attr, pieces[0])}
	for _, piece := range pieces[1:] {
		key, value, ok := strings.Cut(piece, "=")
		key = strings.Trim(key, dnSpace)
		if !ok || !validAttributeType(key) {
			return nil, failure(ErrInvalidDN, "invalid multi-valued RDN")
		}
		assertions = append(assertions, parsedAVA(key, value))
	}
	slices.SortFunc(assertions, func(a, b avaKey) int {
		if c := strings.Compare(a.attribute, b.attribute); c != 0 {
			return c
		}
		if c := strings.Compare(a.value, b.value); c != 0 {
			return c
		}
		switch {
		case a.ber && !b.ber:
			return 1
		case b.ber && !a.ber:
			return -1
		default:
			return 0
		}
	})
	return assertions, nil
}

func asciiLetter(b byte) bool { return b|32 >= 'a' && b|32 <= 'z' }
func asciiDigit(b byte) bool  { return b >= '0' && b <= '9' }

func validAttributeType(attr string) bool {
	if attr == "" {
		return false
	}
	if asciiLetter(attr[0]) {
		for i := 1; i < len(attr); i++ {
			if b := attr[i]; !asciiLetter(b) && !asciiDigit(b) && b != '-' {
				return false
			}
		}
		return true
	}
	if !strings.Contains(attr, ".") {
		return false
	}
	for part := range strings.SplitSeq(attr, ".") {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return false
		}
		for i := range len(part) {
			if !asciiDigit(part[i]) {
				return false
			}
		}
	}
	return true
}

func splitDN(value string, separator byte) ([]string, error) {
	var parts []string
	var quoted bool
	start := 0
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
			if i == len(value) {
				return nil, failure(ErrInvalidDN, "dangling DN escape")
			}
		case '"':
			quoted = !quoted
		case separator:
			if !quoted {
				parts = append(parts, value[start:i])
				start = i + 1
			}
		}
	}
	if quoted {
		return nil, failure(ErrInvalidDN, "unterminated quoted DN value")
	}
	return append(parts, value[start:]), nil
}

func decodeDNValue(raw string) string {
	raw = strings.TrimLeft(raw, dnSpace)
	right := strings.TrimRight(raw, dnSpace)
	quoted := len(right) >= 2 && right[0] == '"' && right[len(right)-1] == '"'
	if quoted {
		raw = right[1 : len(right)-1]
	}
	out := make([]byte, 0, len(raw))
	last := 0
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		escaped := b == '\\' && i+1 < len(raw)
		if escaped {
			if decoded, ok := hexPair(raw[i+1:]); ok {
				b = decoded
				i += 2
			} else {
				i++
				b = raw[i]
			}
		}
		out = append(out, b)
		if quoted || escaped || strings.IndexByte(dnSpace, b) < 0 {
			last = len(out)
		}
	}
	return string(out[:last])
}
