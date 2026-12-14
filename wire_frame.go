package ldap

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"

	ber "github.com/go-asn1-ber/asn1-ber"
	wire "github.com/go-ldap/ldap/v3"
)

const (
	maxLDAPFrame   = 16 << 20
	maxBERElements = 65536
	maxEntryAttrs  = 4096
	maxAttrValues  = 16384
	startTLSOID    = "1.3.6.1.4.1.1466.20037"
)

var errMalformedFrame = errors.New("invalid LDAP BER frame")

// ldapFrameConn checks framing and response types before passing complete LDAP
// messages to the wire client. TLS has already been negotiated at this point.
type ldapFrameConn struct {
	net.Conn
	raw       net.Conn
	buffer    []byte
	expected  atomic.Uint32
	messageID atomic.Uint32
	malformed atomic.Bool
}

func (c *ldapFrameConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.buffer) == 0 {
		frame, err := readLDAPFrame(c.Conn)
		if err == nil && (!validLDAPResponse(frame, c.expected.Load()) || ldapMessageID(frame) != c.messageID.Load()) {
			err = errMalformedFrame
		}
		if err != nil {
			if errors.Is(err, errMalformedFrame) {
				c.malformed.Store(true)
			}
			return 0, err
		}
		c.buffer = withoutResponseControls(frame)
	}
	n := copy(p, c.buffer)
	c.buffer = c.buffer[n:]
	return n, nil
}

func (c *ldapFrameConn) Write(p []byte) (int, error) {
	c.messageID.Store(ldapMessageID(p))
	return c.Conn.Write(p)
}

// The package sends no LDAP controls and exposes no response controls.
// Strip the validated envelope before the wire library interprets control values.
func withoutResponseControls(frame []byte) []byte {
	_, envelope, _, _ := takeTLV(frame)
	_, _, operation, _ := takeTLV(envelope)
	_, _, controls, _ := takeTLV(operation)
	if len(controls) == 0 {
		return frame
	}
	body := envelope[:len(envelope)-len(controls)]
	var header [6]byte
	header[0] = 0x30
	end := 2
	if len(body) < 128 {
		header[1] = byte(len(body))
	} else {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(body)))
		start := 0
		for size[start] == 0 {
			start++
		}
		header[1] = 0x80 | byte(len(size)-start)
		end += copy(header[2:], size[start:])
	}
	out := make([]byte, end+len(body))
	copy(out, header[:end])
	copy(out[end:], body)
	return out
}

func ldapMessageID(frame []byte) uint32 {
	_, envelope, _, _ := takeTLV(frame)
	tag, id, _, ok := takeTLV(envelope)
	if !ok || tag != 0x02 || len(id) == 0 || len(id) > 4 || id[0]&128 != 0 {
		return 0
	}
	var value uint32
	for _, b := range id {
		value = value<<8 | uint32(b)
	}
	return value
}

func readLDAPFrame(r io.Reader) ([]byte, error) {
	var header [6]byte
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return nil, err
	}
	if header[0] != 0x30 {
		return nil, errMalformedFrame
	}
	if err := readFramePart(r, header[1:2]); err != nil {
		return nil, err
	}
	size, bytes := int(header[1]), 2
	if size >= 128 {
		width := size & 127
		if width == 0 || width > 4 {
			return nil, errMalformedFrame
		}
		bytes += width
		if err := readFramePart(r, header[2:bytes]); err != nil {
			return nil, err
		}
		size = 0
		for _, next := range header[2:bytes] {
			if size > maxLDAPFrame>>8 {
				return nil, errMalformedFrame
			}
			size = size<<8 | int(next)
		}
	}
	if size == 0 || size > maxLDAPFrame {
		return nil, errMalformedFrame
	}
	frame := make([]byte, bytes+size)
	copy(frame, header[:bytes])
	if err := readFramePart(r, frame[bytes:]); err != nil {
		return nil, err
	}
	budget := maxBERElements - 1 // The outer SEQUENCE occupies one element.
	if !validBER(frame[bytes:], 0, &budget) {
		return nil, errMalformedFrame
	}
	return frame, nil
}

func readFramePart(r io.Reader, dst []byte) error {
	_, err := io.ReadFull(r, dst)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errMalformedFrame
	}
	return err
}

func takeTLV(data []byte) (tag byte, value, rest []byte, ok bool) {
	if len(data) < 2 || data[0]&31 == 31 {
		return 0, nil, nil, false
	}
	tag = data[0]
	size := int(data[1])
	data = data[2:]
	if size >= 128 {
		width := size & 127
		if width == 0 || width > 4 || width > len(data) {
			return 0, nil, nil, false
		}
		size = 0
		for _, next := range data[:width] {
			if size > maxLDAPFrame>>8 {
				return 0, nil, nil, false
			}
			size = size<<8 | int(next)
		}
		data = data[width:]
	}
	if size > len(data) {
		return 0, nil, nil, false
	}
	return tag, data[:size], data[size:], true
}

func validBER(data []byte, depth int, budget *int) bool {
	if depth > 32 {
		return false
	}
	for len(data) != 0 {
		if *budget == 0 {
			return false
		}
		*budget -= 1
		tag, body, rest, ok := takeTLV(data)
		if !ok || tag == 0 {
			return false
		}
		if tag&32 != 0 && !validBER(body, depth+1, budget) {
			return false
		}
		data = rest
	}
	return true
}

func validLDAPResponse(frame []byte, expected uint32) bool {
	tag, envelope, rest, ok := takeTLV(frame)
	if !ok || tag != 0x30 || len(rest) != 0 || len(envelope) > maxLDAPFrame {
		return false
	}
	tag, id, envelope, ok := takeTLV(envelope)
	if !ok || tag != 0x02 || len(id) == 0 || len(id) > 4 || id[0]&128 != 0 || ldapMessageID(frame) == 0 {
		return false
	}
	tag, body, controls, ok := takeTLV(envelope)
	if !ok || tag&0xe0 != 0x60 {
		return false
	}
	if len(controls) != 0 {
		controlTag, controlBody, rest, ok := takeTLV(controls)
		if !ok || controlTag != 0xa0 || len(rest) != 0 || !validResponseControls(controlBody) {
			return false
		}
	}
	op := uint32(tag & 31)
	if op == expected {
		code, remaining, ok := ldapResultCode(body)
		return ok && validResultFields(op, code, remaining)
	}
	if expected != wire.ApplicationSearchResultDone {
		return false
	}
	switch op {
	case wire.ApplicationSearchResultEntry:
		return validSearchEntry(body)
	case wire.ApplicationSearchResultReference:
		return validReferral(body)
	default:
		return false
	}
}

func validSearchEntry(body []byte) bool {
	tag, _, rest, ok := takeTLV(body)
	if !ok || tag != 0x04 {
		return false
	}
	tag, attrs, rest, ok := takeTLV(rest)
	if !ok || tag != 0x30 || len(rest) != 0 {
		return false
	}
	valueCount := 0
	for count := 0; len(attrs) != 0; count++ {
		if count == maxEntryAttrs {
			return false
		}
		tag, attr, rest, ok := takeTLV(attrs)
		if !ok || tag != 0x30 {
			return false
		}
		tag, name, attr, ok := takeTLV(attr)
		if !ok || tag != 0x04 || len(name) == 0 {
			return false
		}
		tag, values, attr, ok := takeTLV(attr)
		if !ok || tag != 0x31 || len(attr) != 0 {
			return false
		}
		for len(values) != 0 {
			valueCount++
			if valueCount > maxAttrValues {
				return false
			}
			tag, _, next, ok := takeTLV(values)
			if !ok || tag != 0x04 {
				return false
			}
			values = next
		}
		attrs = rest
	}
	return true
}

func validReferral(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	for len(body) != 0 {
		tag, ref, rest, ok := takeTLV(body)
		if !ok || tag != 0x04 || len(ref) == 0 {
			return false
		}
		body = rest
	}
	return true
}

func validResponseControls(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	for len(body) != 0 {
		tag, control, rest, ok := takeTLV(body)
		if !ok || tag != 0x30 {
			return false
		}
		tag, oid, control, ok := takeTLV(control)
		if !ok || tag != 0x04 || len(oid) == 0 {
			return false
		}
		if len(control) != 0 && control[0] == 0x01 {
			_, critical, next, ok := takeTLV(control)
			if !ok || len(critical) != 1 {
				return false
			}
			control = next
		}
		if len(control) != 0 {
			tag, _, next, ok := takeTLV(control)
			if !ok || tag != 0x04 || len(next) != 0 {
				return false
			}
		}
		body = rest
	}
	return true
}

func validResultFields(op, code uint32, rest []byte) bool {
	if len(rest) != 0 && rest[0] == 0xa3 {
		if code != wire.LDAPResultReferral {
			return false
		}
		_, referrals, next, ok := takeTLV(rest)
		if !ok || !validReferral(referrals) {
			return false
		}
		rest = next
	}
	switch op {
	case wire.ApplicationBindResponse:
		rest = skipOptionalField(rest, 0x87)
	case wire.ApplicationExtendedResponse:
		rest = skipOptionalField(rest, 0x8a)
		rest = skipOptionalField(rest, 0x8b)
	}
	return len(rest) == 0
}

func skipOptionalField(rest []byte, field byte) []byte {
	if len(rest) > 0 && rest[0] == field {
		if _, _, next, ok := takeTLV(rest); ok {
			return next
		}
	}
	return rest
}

func ldapResultCode(body []byte) (uint32, []byte, bool) {
	tag, value, rest, ok := takeTLV(body)
	if !ok || tag != 0x0a || len(value) == 0 || len(value) > 3 || value[0]&128 != 0 {
		return 0, nil, false
	}
	var code uint32
	for _, b := range value {
		code = code<<8 | uint32(b)
	}
	for range 2 {
		tag, _, next, ok := takeTLV(rest)
		if !ok || tag != 0x04 {
			return 0, nil, false
		}
		rest = next
	}
	return code, rest, code <= 65535
}

// requestStartTLS checks the response envelope before handing the stream to
// crypto/tls. Bind and search use go-ldap on the upgraded connection.
func requestStartTLS(conn net.Conn) error {
	message := ber.NewSequence("")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, wire.ApplicationExtendedRequest, nil, "")
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, startTLSOID, ""))
	message.AppendChild(op)
	if _, err := conn.Write(message.Bytes()); err != nil {
		return err
	}
	frame, err := readLDAPFrame(conn)
	if err != nil {
		return err
	}
	if !validLDAPResponse(frame, wire.ApplicationExtendedResponse) {
		return errMalformedFrame
	}
	_, body, _, _ := takeTLV(frame)
	_, _, body, _ = takeTLV(body)
	_, result, _, _ := takeTLV(body)
	code, fields, _ := ldapResultCode(result)
	if ldapMessageID(frame) != 1 || code != 0 {
		return errMalformedFrame
	}
	if len(fields) != 0 {
		tag, name, rest, ok := takeTLV(fields)
		if !ok || tag != 0x8a || string(name) != startTLSOID || len(rest) != 0 {
			return errMalformedFrame
		}
	}
	return nil
}
