package ldap_test

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-ldap"
)

func FuzzEscapeFilter(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		escaped := ldap.EscapeFilterBytes(data, nil)
		if !utf8.ValidString(escaped) || strings.ContainsAny(escaped, "()*\x00") ||
			!bytes.Equal(ldap.UnescapeHexBytes(escaped), data) {
			t.Fatalf("invalid escape %q", escaped)
		}
		if err := ldap.ValidateFilterSyntax("(cn=" + escaped + ")"); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzEscapeDN(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		escaped := ldap.EscapeDNBytes(data, nil)
		if !utf8.ValidString(escaped) || strings.ContainsAny(escaped, ",=+<>;\"#\r\x00") ||
			strings.HasPrefix(escaped, " ") || strings.HasSuffix(escaped, " ") ||
			!bytes.Equal(ldap.UnescapeHexBytes(escaped), data) {
			t.Fatalf("invalid DN escape %q", escaped)
		}
		// Literal TAB and LF are treated as whitespace at RDN boundaries.
		if len(data) > 0 && !strings.ContainsAny(string([]byte{data[0], data[len(data)-1]}), "\t\n") {
			dn, err := ldap.ParseDistinguishedName("cn=" + escaped + ",dc=example")
			if err != nil || dn.FirstValue() != string(data) || len(dn.ParsedRDNs()) != 2 {
				t.Fatalf("escaped value did not parse: %q, %v", dn.String(), err)
			}
		}
	})
}

func FuzzParseDN(f *testing.F) {
	f.Fuzz(func(t *testing.T, value string) {
		dn, err := ldap.ParseDistinguishedName(value)
		if err != nil {
			return
		}
		normalized, err := ldap.ParseDistinguishedName(dn.Normalized())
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
		redacted := ldap.RedactFilter(filter)
		if ldap.ValidateFilterSyntax(filter) != nil {
			if redacted != "[REDACTED]" {
				t.Fatal("invalid filter was not redacted")
			}
			return
		}
		if err := ldap.ValidateFilterSyntax(redacted); err != nil {
			t.Fatalf("redaction produced invalid syntax: %v", err)
		}
		if again := ldap.RedactFilter(redacted); again != redacted {
			t.Fatal("filter redaction is not idempotent")
		}
	})
}

func FuzzRenderUserFilter(f *testing.F) {
	f.Fuzz(func(t *testing.T, template, username string) {
		baseline, baseErr := ldap.RenderUserFilter(template, "x")
		got, err := ldap.RenderUserFilter(template, username)
		if err != nil {
			return
		}
		if baseErr != nil || ldap.RedactFilter(got) != ldap.RedactFilter(baseline) {
			t.Fatal("substitution altered filter structure")
		}
		hexValue, err := ldap.RenderUserFilterHex(template, username)
		if err != nil || ldap.RedactFilter(hexValue) != ldap.RedactFilter(got) {
			t.Fatal("hex substitution altered filter structure")
		}
	})
}

func FuzzGUID(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		var g ldap.GUID
		var err error
		if len(data) == 16 {
			g, err = ldap.GUIDFromBytes(data)
			got := g.Bytes()
			if !bytes.Equal(got[:], data) {
				t.Fatal("binary GUID round trip failed")
			}
		} else {
			g, err = ldap.ParseGUID(string(data))
			if err != nil {
				if ldap.IsValidGUID(string(data)) {
					t.Fatal("GUID validators disagree")
				}
				return
			}
		}
		if err != nil || !ldap.IsValidGUID(g.String()) || len(g.Hex()) != 32 || len(g.EncodedHex()) != 48 {
			t.Fatalf("invalid canonical GUID %q: %v", g, err)
		}
		encoded := g.Bytes()
		roundTrip, err := ldap.GUIDFromBytes(encoded[:])
		if err != nil || !strings.EqualFold(g.String(), roundTrip.String()) {
			t.Fatal("GUID order changed in round trip")
		}
	})
}
