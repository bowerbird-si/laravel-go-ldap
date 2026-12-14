package ldap

import (
	"strings"
	"unicode/utf8"
)

// EscapeFlags selects a PHP ldap_escape character set.
type EscapeFlags uint8

const (
	// EscapeAll hex-escapes every byte outside the ignore set.
	EscapeAll EscapeFlags = 0
	// EscapeFilter uses the RFC 4515 filter character set.
	EscapeFilter EscapeFlags = 1
	// EscapeDN uses the RFC 4514 DN character set.
	EscapeDN EscapeFlags = 2
	// EscapeDNAndFilterFlags combines both character sets.
	EscapeDNAndFilterFlags = EscapeDN | EscapeFilter
)

// EscapeFilterValue escapes an assertion value, like EscapedValue::forFilter.
func EscapeFilterValue(value string) string { return EscapeValue(value, "", EscapeFilter) }

// EscapeFilterWithIgnore escapes a filter value with the given ldap_escape ignore set.
func EscapeFilterWithIgnore(value, ignore string) string {
	return EscapeValue(value, ignore, EscapeFilter)
}

// EscapeFilterBytes escapes raw bytes for an RFC 4515 assertion value.
func EscapeFilterBytes(value, ignore []byte) string { return EscapeBytes(value, ignore, EscapeFilter) }

// EscapeDNValue escapes an RDN value, like EscapedValue::forDn.
func EscapeDNValue(value string) string { return EscapeValue(value, "", EscapeDN) }

// EscapeDNWithIgnore escapes an RDN value with the given ldap_escape ignore set.
func EscapeDNWithIgnore(value, ignore string) string { return EscapeValue(value, ignore, EscapeDN) }

// EscapeDNBytes escapes raw bytes for an RFC 4514 RDN value.
func EscapeDNBytes(value, ignore []byte) string { return EscapeBytes(value, ignore, EscapeDN) }

// EscapeDNAndFilter combines RFC 4514 and RFC 4515 escaping, like EscapedValue::forDnAndFilter.
func EscapeDNAndFilter(value string) string { return EscapeValue(value, "", EscapeDNAndFilterFlags) }

// EscapeValue applies the selected ldap_escape rules to a string.
func EscapeValue(value, ignore string, flags EscapeFlags) string {
	return EscapeBytes([]byte(value), []byte(ignore), flags)
}

// EscapeBytes applies ldap_escape character sets to bytes, preserving UTF-8 rune boundaries.
// DN mode always hex-escapes NUL and edge spaces.
func EscapeBytes(value, ignore []byte, flags EscapeFlags) string {
	var table [256]bool
	if flags&EscapeDNAndFilterFlags == 0 {
		for i := range table {
			table[i] = true
		}
	}
	if flags&EscapeFilter != 0 {
		for _, b := range []byte("\\*()\x00") {
			table[b] = true
		}
	}
	dn := flags&EscapeDN != 0
	if dn {
		for i := range "\\,=+<>;\"#\r\x00" {
			table["\\,=+<>;\"#\r\x00"[i]] = true
		}
	}
	for _, b := range ignore {
		table[b] = false
	}
	if dn {
		table[0] = true
	}

	var out strings.Builder
	out.Grow(len(value))
	for offset := 0; offset < len(value); {
		r, n := utf8.DecodeRune(value[offset:])
		escape := r == utf8.RuneError && n == 1 ||
			dn && r == ' ' && (offset == 0 || offset+n == len(value))
		for _, b := range value[offset : offset+n] {
			escape = escape || table[b]
		}
		if escape {
			const digits = "0123456789abcdef"
			for _, b := range value[offset : offset+n] {
				out.WriteByte('\\')
				out.WriteByte(digits[b>>4])
				out.WriteByte(digits[b&15])
			}
		} else {
			out.Write(value[offset : offset+n])
		}
		offset += n
	}
	return out.String()
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b|32 >= 'a' && b|32 <= 'f':
		return (b | 32) - 'a' + 10, true
	default:
		return 0, false
	}
}

func hexPair(s string) (byte, bool) {
	if len(s) < 2 {
		return 0, false
	}
	hi, okHi := hexNibble(s[0])
	lo, okLo := hexNibble(s[1])
	return hi<<4 | lo, okHi && okLo
}

// UnescapeHexBytes decodes hexadecimal escapes as in EscapedValue::unescape.
func UnescapeHexBytes(value string) []byte {
	out := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' {
			if b, ok := hexPair(value[i+1:]); ok {
				out = append(out, b)
				i += 2
				continue
			}
		}
		out = append(out, value[i])
	}
	return out
}

// UnescapeHex decodes hexadecimal escapes into a Go string, preserving the decoded bytes.
func UnescapeHex(value string) string { return string(UnescapeHexBytes(value)) }

// RenderUserFilter renders BookStack-style user placeholders with RFC 4515 escaping.
func RenderUserFilter(template, username string) (string, error) {
	return renderUserFilter(template, EscapeFilterValue(username))
}

// RenderUserFilterHex renders user placeholders using BookStack's byte-wise hex escaping.
func RenderUserFilterHex(template, username string) (string, error) {
	return renderUserFilter(template, EscapeValue(username, "", EscapeAll))
}

func renderUserFilter(template, escaped string) (string, error) {
	template = strings.TrimSpace(template)
	if !strings.Contains(template, "{user}") {
		return "", failure(ErrInvalidFilter, "user filter must contain a placeholder")
	}
	dummy := strings.NewReplacer("${user}", "x", "{user}", "x")
	if err := ValidateFilterSyntax(dummy.Replace(template)); err != nil {
		return "", err
	}
	// A hexadecimal escape is legal only inside an assertion value.
	valueOnly := strings.NewReplacer("${user}", `\78`, "{user}", `\78`)
	if err := ValidateFilterSyntax(valueOnly.Replace(template)); err != nil {
		return "", err
	}
	rendered := strings.NewReplacer("${user}", escaped, "{user}", escaped).Replace(template)
	if err := ValidateFilterSyntax(rendered); err != nil {
		return "", err
	}
	return rendered, nil
}

// ValidateFilterSyntax checks LDAP filter grammar and hexadecimal escape syntax.
// An empty AND or OR group is accepted for LdapRecord query compatibility.
func ValidateFilterSyntax(filter string) error {
	filter = strings.TrimSpace(filter)
	invalid := failure(ErrInvalidFilter, "malformed LDAP filter")
	if len(filter) < 3 || filter[0] != '(' || !utf8.ValidString(filter) || strings.ContainsRune(filter, 0) {
		return invalid
	}
	type group struct {
		kind     byte
		children int
	}
	var parents [256]group
	depth := 0
	for i := 0; i < len(filter); {
		switch filter[i] {
		case '(':
			if i+1 == len(filter) || depth == len(parents) {
				return invalid
			}
			if depth > 0 {
				parents[depth-1].children++
			}
			i++
			switch filter[i] {
			case '&', '|', '!':
				parents[depth] = group{kind: filter[i]}
				depth++
				i++
			default:
				end := strings.IndexAny(filter[i:], "()")
				if end < 0 || filter[i+end] != ')' || !validAssertion(filter[i:i+end]) {
					return invalid
				}
				i += end + 1
			}
		case ')':
			if depth == 0 {
				return invalid
			}
			depth--
			if g := parents[depth]; g.kind == '!' && g.children != 1 {
				return invalid
			}
			i++
		default:
			return invalid
		}
		if depth == 0 && i < len(filter) {
			return invalid
		}
	}
	if depth != 0 {
		return invalid
	}
	return nil
}

func validAssertion(assertion string) bool {
	field, value, ok := strings.Cut(assertion, "=")
	if !ok || field == "" {
		return false
	}
	operator := field[len(field)-1]
	if operator == '<' || operator == '>' || operator == '~' {
		field = field[:len(field)-1]
	} else {
		operator = '='
	}
	if !validAssertionType(field, operator) {
		return false
	}
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '*':
			if operator != '=' || strings.Contains(field, ":") {
				return false
			}
		case '\\':
			if _, ok := hexPair(value[i+1:]); !ok {
				return false
			}
			i += 2
		}
	}
	return true
}

func validAssertionType(field string, operator byte) bool {
	attr, rest, ext := strings.Cut(field, ":")
	if attr != "" {
		kind, options, hasOptions := strings.Cut(attr, ";")
		if !validAttributeType(kind) {
			return false
		}
		if hasOptions {
			for option := range strings.SplitSeq(options, ";") {
				if option == "" {
					return false
				}
				for i := range len(option) {
					if b := option[i]; !asciiLetter(b) && !asciiDigit(b) && b != '-' {
						return false
					}
				}
			}
		}
	} else if !ext {
		return false
	}
	if !ext {
		return true
	}
	if operator != '=' {
		return false
	}
	rule, terminated := strings.CutSuffix(rest, ":")
	if rest == "" {
		return attr != ""
	}
	if !terminated {
		return false
	}
	if rule == "dn" {
		return attr != ""
	}
	rule = strings.TrimPrefix(rule, "dn:")
	return validAttributeType(rule)
}

// RedactFilter replaces assertion values with question marks for logging.
// Invalid filters are fully redacted.
func RedactFilter(filter string) string {
	if ValidateFilterSyntax(filter) != nil {
		return redacted
	}
	var out strings.Builder
	inValue := false
	for i := 0; i < len(filter); i++ {
		switch b := filter[i]; b {
		case '=':
			if !inValue {
				out.WriteString("=?")
				inValue = true
			}
		case ')':
			out.WriteByte(b)
			inValue = false
		default:
			if !inValue {
				out.WriteByte(b)
			}
		}
	}
	return out.String()
}
