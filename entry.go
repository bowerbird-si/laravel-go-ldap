package ldap

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// AttributeValue holds a text or binary LdapRecord entry attribute.
type AttributeValue struct {
	raw    string
	binary bool
}

// TextValue creates a text attribute value.
func TextValue(value string) AttributeValue { return AttributeValue{raw: value} }

// BinaryValue copies a binary attribute value.
func BinaryValue(value []byte) AttributeValue {
	return AttributeValue{raw: string(value), binary: true}
}

// Bytes returns the exact attribute bytes.
func (a AttributeValue) Bytes() []byte { return []byte(a.raw) }

// Text returns the value if it is valid UTF-8.
func (a AttributeValue) Text() (string, bool) { return a.raw, utf8.ValidString(a.raw) }

// IsBinary reports whether the value is stored as binary.
func (a AttributeValue) IsBinary() bool { return a.binary }

// String returns metadata about the value.
func (a AttributeValue) String() string {
	return fmt.Sprintf("AttributeValue{bytes:%d, binary:%t}", len(a.raw), a.binary)
}

// GoString returns metadata about the value.
func (a AttributeValue) GoString() string { return a.String() }

// Format writes redacted metadata for all fmt verbs.
func (a AttributeValue) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, a.String()) }

// MarshalJSON emits redacted metadata.
func (a AttributeValue) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Bytes  int
		Binary bool
	}{len(a.raw), a.binary})
}

// LogValue returns metadata about the value.
func (a AttributeValue) LogValue() slog.Value { return slog.StringValue(a.String()) }

// Entry is a directory result with case-insensitive attributes, like LdapRecord's Entry model.
type Entry struct {
	dn         string
	attributes map[string][]AttributeValue
}

// NewEntry creates an entry for a distinguished name, for example "cn=Alice,dc=example".
func NewEntry(dn string) *Entry { return &Entry{dn: dn} }

// WithAttr sets a text attribute and returns the entry.
func (e *Entry) WithAttr(name string, values ...string) *Entry { e.SetAttr(name, values...); return e }

// WithBinaryAttr sets a binary attribute and returns the entry.
func (e *Entry) WithBinaryAttr(name string, values ...[]byte) *Entry {
	e.SetBinaryAttr(name, values...)
	return e
}

// SetAttr replaces a text attribute as in Model::setAttribute.
func (e *Entry) SetAttr(name string, values ...string) {
	out := make([]AttributeValue, len(values))
	for i, v := range values {
		out[i] = TextValue(v)
	}
	e.store(name, out)
}

// SetBinaryAttr replaces an attribute with binary values.
func (e *Entry) SetBinaryAttr(name string, values ...[]byte) {
	out := make([]AttributeValue, len(values))
	for i, v := range values {
		out[i] = BinaryValue(v)
	}
	e.store(name, out)
}

func (e *Entry) store(name string, values []AttributeValue) {
	if e.attributes == nil {
		e.attributes = make(map[string][]AttributeValue)
	}
	e.attributes[asciiLower(name)] = values
}

// InsertValues appends values to a case-insensitive attribute.
func (e *Entry) InsertValues(name string, values ...AttributeValue) {
	e.store(name, append(e.attributes[asciiLower(name)], values...))
}

// DN returns the raw DN like Model::getDn.
func (e Entry) DN() string { return e.dn }

// DistinguishedName returns the parsed DN.
func (e Entry) DistinguishedName() DistinguishedName { return NewDistinguishedName(e.dn) }

// Has reports whether the attribute has any values.
func (e Entry) Has(name string) bool { return len(e.attributes[asciiLower(name)]) != 0 }

// GetFirst returns the first UTF-8 value as in Model::getFirstAttribute.
func (e Entry) GetFirst(name string) (string, bool) {
	for _, value := range e.attributes[asciiLower(name)] {
		if text, ok := value.Text(); ok {
			return text, true
		}
	}
	return "", false
}

// GetAll returns all UTF-8 values as in Model::getAttribute.
func (e Entry) GetAll(name string) []string {
	var values []string
	for _, value := range e.attributes[asciiLower(name)] {
		if text, ok := value.Text(); ok {
			values = append(values, text)
		}
	}
	return values
}

// GetBinaryFirst returns the first value's octets or nil.
func (e Entry) GetBinaryFirst(name string) []byte {
	if values := e.attributes[asciiLower(name)]; len(values) > 0 {
		return values[0].Bytes()
	}
	return nil
}

// GetBinaryAll returns all attribute values as octets.
func (e Entry) GetBinaryAll(name string) [][]byte {
	values := e.attributes[asciiLower(name)]
	if len(values) == 0 {
		return nil
	}
	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = value.Bytes()
	}
	return out
}

// GetProperty supports BookStack's BIN; prefix for lowercase hexadecimal output.
func (e Entry) GetProperty(name string) (string, bool) {
	if attr, ok := strings.CutPrefix(name, "BIN;"); ok {
		return hex.EncodeToString(e.GetBinaryFirst(attr)), e.Has(attr)
	}
	return e.GetFirst(name)
}

// Attributes returns a snapshot keyed by ASCII-lowercased attribute names.
func (e Entry) Attributes() map[string][]AttributeValue {
	out := maps.Clone(e.attributes)
	for name, values := range out {
		out[name] = slices.Clone(values)
	}
	return out
}

// ObjectGUID converts objectGUID as in Model::getConvertedGuid.
// An absent value returns the zero GUID and nil.
func (e Entry) ObjectGUID() (GUID, error) {
	values := e.attributes["objectguid"]
	if len(values) == 0 {
		return GUID{}, nil
	}
	if len(values[0].raw) == 16 {
		return GUIDFromBytes(values[0].Bytes())
	}
	return ParseGUID(values[0].raw)
}

// EntryUUID returns a validated text or big-endian binary entryUUID.
func (e Entry) EntryUUID() (string, error) {
	values := e.attributes["entryuuid"]
	if len(values) == 0 {
		return "", nil
	}
	if len(values[0].raw) == 16 {
		return FormatBigEndianUUID(values[0].Bytes())
	}
	g, err := ParseGUID(values[0].raw)
	return g.String(), err
}

// String returns entry metadata.
func (e Entry) String() string {
	return fmt.Sprintf("Entry{DN:%s, attributes:%d}", redacted, len(e.attributes))
}

// GoString returns entry metadata.
func (e Entry) GoString() string { return e.String() }

// Format writes redacted metadata for all fmt verbs.
func (e Entry) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, e.String()) }

// MarshalJSON emits redacted metadata.
func (e Entry) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		DN         string
		Attributes int
	}{redacted, len(e.attributes)})
}

// LogValue returns entry metadata.
func (e Entry) LogValue() slog.Value { return slog.StringValue(e.String()) }
