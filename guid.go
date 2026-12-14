package ldap

import (
	"encoding/hex"
	"strings"
)

// GUID represents a canonical Active Directory identifier, like LdapRecord's Guid.
type GUID struct{ value string }

// ParseGUID parses a dashed GUID, preserving caller-supplied hex case.
func ParseGUID(value string) (GUID, error) {
	if !IsValidGUID(value) {
		return GUID{}, failure(ErrInvalidGUID, "expected the 8-4-4-4-12 hexadecimal form")
	}
	return GUID{value}, nil
}

// IsValidGUID mirrors Guid::isValid for the canonical dashed form.
func IsValidGUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := range len(value) {
		switch i {
		case 8, 13, 18, 23:
			if value[i] != '-' {
				return false
			}
		default:
			if _, ok := hexNibble(value[i]); !ok {
				return false
			}
		}
	}
	return true
}

func swapADOrder(b *[16]byte) {
	b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
	b[4], b[5] = b[5], b[4]
	b[6], b[7] = b[7], b[6]
}

// GUIDFromBytes decodes a 16-byte binary objectGUID, like the PHP Guid constructor.
func GUIDFromBytes(value []byte) (GUID, error) {
	if len(value) != 16 {
		return GUID{}, failure(ErrInvalidGUID, "expected 16 GUID bytes")
	}
	b := [16]byte(value)
	swapADOrder(&b)
	return GUID{formatUUID(b[:])}, nil
}

// String returns the dashed identifier, like Guid::getValue.
func (g GUID) String() string { return g.value }

// Hex returns the octets in Active Directory order, like Guid::getHex.
func (g GUID) Hex() string {
	if g.value == "" {
		return ""
	}
	value := strings.ReplaceAll(g.value, "-", "")
	order := [...]int{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}
	var out strings.Builder
	out.Grow(32)
	for _, i := range order {
		out.WriteString(value[i*2 : i*2+2])
	}
	return out.String()
}

// EncodedHex returns escaped octets in Active Directory order, like Guid::getEncodedHex.
func (g GUID) EncodedHex() string {
	value := g.Hex()
	var out strings.Builder
	out.Grow(48)
	for i := 0; i < len(value); i += 2 {
		out.WriteByte('\\')
		out.WriteString(value[i : i+2])
	}
	return out.String()
}

// Bytes returns the 16 Active Directory octets, like Guid::getBinary.
func (g GUID) Bytes() [16]byte {
	var out [16]byte
	_, _ = hex.Decode(out[:], []byte(g.Hex()))
	return out
}

// FormatBigEndianUUID formats a binary entryUUID in canonical dashed form.
func FormatBigEndianUUID(value []byte) (string, error) {
	if len(value) != 16 {
		return "", failure(ErrInvalidGUID, "expected 16 UUID bytes")
	}
	return formatUUID(value), nil
}

func formatUUID(value []byte) string {
	x := hex.EncodeToString(value)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}
