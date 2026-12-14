package ldap

import (
	"bytes"
	"errors"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	wire "github.com/go-ldap/ldap/v3"
)

func testTLV(tag byte, data []byte) []byte {
	p := ber.Encode(ber.Class(tag&0xc0), ber.Type(tag&0x20), ber.Tag(tag&0x1f), nil, "")
	p.Data.Write(data)
	return p.Bytes()
}

func testResponse(op byte, fields, controls []byte) []byte {
	return testResponseWithCode(op, 0, fields, controls)
}

func testResponseWithCode(op, code byte, fields, controls []byte) []byte {
	body := append([]byte{0x0a, 1, code, 0x04, 0, 0x04, 0}, fields...)
	envelope := append([]byte{0x02, 1, 1}, testTLV(0x60|op, body)...)
	return testTLV(0x30, append(envelope, controls...))
}

func TestLDAPResultAndControlEnvelope(t *testing.T) {
	referral := testTLV(0xa3, testTLV(0x04, []byte("ldap://example.com")))
	validControl := testTLV(0x30, append(testTLV(0x04, []byte("1.2.3")), 0x01, 1, 0xff, 0x04, 0))
	for _, tc := range []struct {
		name             string
		op               byte
		code             byte
		fields, controls []byte
		valid            bool
	}{
		{"bind SASL", wire.ApplicationBindResponse, 0, []byte{0x87, 0}, nil, true},
		{"bind referral on referral code", wire.ApplicationBindResponse, wire.LDAPResultReferral, referral, nil, true},
		{"bind referral on success rejected", wire.ApplicationBindResponse, 0, referral, nil, false},
		{"search referral on success rejected", wire.ApplicationSearchResultDone, 0, referral, nil, false},
		{"search referral on referral code", wire.ApplicationSearchResultDone, wire.LDAPResultReferral, referral, nil, true},
		{"bind unexpected field", wire.ApplicationBindResponse, 0, []byte{0x04, 0}, nil, false},
		{"search SASL", wire.ApplicationSearchResultDone, 0, []byte{0x87, 0}, nil, false},
		{"search malformed referral", wire.ApplicationSearchResultDone, wire.LDAPResultReferral, []byte{0xa3, 2, 0x02, 0}, nil, false},
		{"extended name and value", wire.ApplicationExtendedResponse, 0, []byte{0x8a, 1, 'x', 0x8b, 0}, nil, true},
		{"extended reversed fields", wire.ApplicationExtendedResponse, 0, []byte{0x8b, 0, 0x8a, 1, 'x'}, nil, false},
		{"extended duplicate", wire.ApplicationExtendedResponse, 0, []byte{0x8a, 1, 'x', 0x8a, 1, 'y'}, nil, false},
		{"valid controls", wire.ApplicationSearchResultDone, 0, nil, testTLV(0xa0, validControl), true},
		{"empty controls", wire.ApplicationSearchResultDone, 0, nil, testTLV(0xa0, nil), false},
		{"malformed controls", wire.ApplicationSearchResultDone, 0, nil, []byte{0xa0, 2, 0x04, 0}, false},
		{"invalid criticality", wire.ApplicationSearchResultDone, 0, nil, testTLV(0xa0, testTLV(0x30, []byte{0x04, 1, 'x', 0x01, 0})), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := testResponseWithCode(tc.op, tc.code, tc.fields, tc.controls)
			if validLDAPResponse(frame, uint32(tc.op)) != tc.valid {
				t.Fatalf("unexpected LDAP envelope validation")
			}
		})
	}
}

func TestLDAPBERBudgetIncludesControls(t *testing.T) {
	// LDAPMessage, message ID, result tag, three result fields and [0] controls
	// use seven elements before counting the control sequences and their fields.
	control := testTLV(0x30, testTLV(0x04, []byte("1.2.3")))
	count := (maxBERElements - 7) / 2
	for _, n := range []int{count, count + 1} {
		frame := testResponse(wire.ApplicationSearchResultDone, nil, testTLV(0xa0, bytes.Repeat(control, n)))
		_, err := readLDAPFrame(bytes.NewReader(frame))
		if n == count && err != nil || n > count && !errors.Is(err, errMalformedFrame) {
			t.Fatalf("%d controls: %v", n, err)
		}
	}
}
