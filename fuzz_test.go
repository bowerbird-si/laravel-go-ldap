package ldap

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"unicode/utf8"

	wire "github.com/go-ldap/ldap/v3"
)

func FuzzEscapeFilter(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		escaped := EscapeFilterBytes(data, nil)
		if !utf8.ValidString(escaped) || strings.ContainsAny(escaped, "()*\x00") ||
			!bytes.Equal(UnescapeHexBytes(escaped), data) {
			t.Fatalf("invalid escape %q", escaped)
		}
		if err := ValidateFilterSyntax("(cn=" + escaped + ")"); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzEscapeDN(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		escaped := EscapeDNBytes(data, nil)
		if !utf8.ValidString(escaped) || strings.ContainsAny(escaped, ",=+<>;\"#\r\x00") ||
			strings.HasPrefix(escaped, " ") || strings.HasSuffix(escaped, " ") ||
			!bytes.Equal(UnescapeHexBytes(escaped), data) {
			t.Fatalf("invalid DN escape %q", escaped)
		}
		// Literal TAB and LF are treated as whitespace at RDN boundaries.
		if len(data) > 0 && !strings.ContainsAny(string([]byte{data[0], data[len(data)-1]}), "\t\n") {
			dn, err := ParseDistinguishedName("cn=" + escaped + ",dc=example")
			if err != nil || dn.FirstValue() != string(data) || len(dn.ParsedRDNs()) != 2 {
				t.Fatalf("escaped value did not parse: %q, %v", dn.String(), err)
			}
		}
	})
}

func FuzzParseDN(f *testing.F) {
	f.Fuzz(func(t *testing.T, value string) {
		dn, err := ParseDistinguishedName(value)
		if err != nil {
			return
		}
		normalized, err := ParseDistinguishedName(dn.Normalized())
		if err != nil || !dn.Equal(normalized) || normalized.Normalized() != dn.Normalized() {
			t.Fatalf("normalization round trip failed for %q: %v", dn.Normalized(), err)
		}
		if len(dn.ParsedRDNs()) > 1 {
			parent := dn.ParentDN()
			if parent.IsValid() && (!dn.IsChildOf(parent) || !parent.IsAncestorOf(dn)) {
				t.Fatal("inconsistent parent relationship")
			}
		}
	})
}

func FuzzValidateFilter(f *testing.F) {
	f.Fuzz(func(t *testing.T, filter string) {
		redacted := RedactFilter(filter)
		if ValidateFilterSyntax(filter) != nil {
			if redacted != "[REDACTED]" {
				t.Fatal("invalid filter was not redacted")
			}
			return
		}
		if err := ValidateFilterSyntax(redacted); err != nil {
			t.Fatalf("redaction produced invalid syntax: %v", err)
		}
		if again := RedactFilter(redacted); again != redacted {
			t.Fatal("filter redaction is not idempotent")
		}
	})
}

func FuzzRenderUserFilter(f *testing.F) {
	f.Fuzz(func(t *testing.T, template, username string) {
		baseline, baseErr := RenderUserFilter(template, "x")
		got, err := RenderUserFilter(template, username)
		if err != nil {
			return
		}
		if baseErr != nil || RedactFilter(got) != RedactFilter(baseline) {
			t.Fatal("substitution altered filter structure")
		}
		hexValue, err := RenderUserFilterHex(template, username)
		if err != nil || RedactFilter(hexValue) != RedactFilter(got) {
			t.Fatal("hex substitution altered filter structure")
		}
	})
}

func FuzzGUID(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		var g GUID
		var err error
		if len(data) == 16 {
			g, err = GUIDFromBytes(data)
			got := g.Bytes()
			if !bytes.Equal(got[:], data) {
				t.Fatal("binary GUID round trip failed")
			}
		} else {
			g, err = ParseGUID(string(data))
			if err != nil {
				if IsValidGUID(string(data)) {
					t.Fatal("GUID validators disagree")
				}
				return
			}
		}
		if err != nil || !IsValidGUID(g.String()) || len(g.Hex()) != 32 || len(g.EncodedHex()) != 48 {
			t.Fatalf("invalid canonical GUID %q: %v", g, err)
		}
		encoded := g.Bytes()
		roundTrip, err := GUIDFromBytes(encoded[:])
		if err != nil || !strings.EqualFold(g.String(), roundTrip.String()) {
			t.Fatal("GUID order changed in round trip")
		}
	})
}

// startTLSInput provides a deterministic, in-memory StartTLS peer.
type startTLSInput struct {
	net.Conn
	input *bytes.Reader
}

func (c startTLSInput) Read(p []byte) (int, error) { return c.input.Read(p) }
func (startTLSInput) Write(p []byte) (int, error)  { return len(p), nil }

func FuzzLDAPFrame(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := readLDAPFrame(bytes.NewReader(data))
		startTLSErr := requestStartTLS(startTLSInput{input: bytes.NewReader(data)})
		if err != nil {
			if startTLSErr == nil {
				t.Fatal("StartTLS accepted an invalid frame")
			}
			return
		}
		if !bytes.HasPrefix(data, frame) || len(frame) > maxLDAPFrame+6 {
			t.Fatal("invalid decoded frame boundary")
		}
		accepted := 0
		for _, op := range []uint32{wire.ApplicationBindResponse, wire.ApplicationSearchResultDone, wire.ApplicationExtendedResponse} {
			if validLDAPResponse(frame, op) {
				accepted++
				if ldapMessageID(frame) == 0 || !validLDAPResponse(withoutResponseControls(frame), op) {
					t.Fatal("valid response lost its envelope after dropping controls")
				}
			}
		}
		if accepted > 1 || startTLSErr == nil && !validLDAPResponse(frame, wire.ApplicationExtendedResponse) {
			t.Fatal("response was accepted for the wrong operation")
		}
	})
}
