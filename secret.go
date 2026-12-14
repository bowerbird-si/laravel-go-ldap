package ldap

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

const redacted = "[REDACTED]"

type secretBuffer struct {
	mu    sync.RWMutex
	bytes []byte
}

// Secret holds a password such as LDAP_PASSWORD and redacts its formatted representations.
// Copies share the mutable buffer cleared by Clear.
type Secret struct{ buffer *secretBuffer }

// NewSecret copies value into a mutable buffer.
func NewSecret(value string) Secret {
	return Secret{&secretBuffer{bytes: []byte(value)}}
}

// Value returns a string copy of the secret for use at the bind boundary.
func (s Secret) Value() string {
	if s.buffer == nil {
		return ""
	}
	s.buffer.mu.RLock()
	defer s.buffer.mu.RUnlock()
	return string(s.buffer.bytes)
}

// IsEmpty reports whether the secret is unset or cleared.
func (s Secret) IsEmpty() bool {
	if s.buffer == nil {
		return true
	}
	s.buffer.mu.RLock()
	defer s.buffer.mu.RUnlock()
	return len(s.buffer.bytes) == 0
}

// Clear zeros the mutable buffer. Previously returned string copies are unaffected.
func (s Secret) Clear() {
	if s.buffer == nil {
		return
	}
	s.buffer.mu.Lock()
	defer s.buffer.mu.Unlock()
	clear(s.buffer.bytes)
	s.buffer.bytes = nil
}

// String returns the redaction marker.
func (Secret) String() string { return redacted }

// GoString returns the redaction marker.
func (Secret) GoString() string { return redacted }

// Format writes the redaction marker for every format verb.
func (Secret) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, redacted) }

// MarshalText encodes the redaction marker.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// LogValue returns the redaction marker for slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }
