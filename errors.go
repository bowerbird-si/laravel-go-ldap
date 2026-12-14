package ldap

import (
	"errors"
	"fmt"
)

var (
	// ErrConfiguration indicates invalid LDAP configuration.
	ErrConfiguration = errors.New("ldap: invalid configuration")
	// ErrInvalidDN indicates an invalid distinguished name.
	ErrInvalidDN = errors.New("ldap: invalid distinguished name")
	// ErrInvalidFilter indicates an invalid LDAP filter.
	ErrInvalidFilter = errors.New("ldap: invalid filter")
	// ErrInvalidGUID indicates an invalid directory identifier.
	ErrInvalidGUID = errors.New("ldap: invalid GUID")
	// ErrUsernameRequired is LdapRecord's UsernameRequiredException equivalent.
	ErrUsernameRequired = errors.New("ldap: username or bind DN required")
	// ErrPasswordRequired is LdapRecord's PasswordRequiredException equivalent.
	ErrPasswordRequired = errors.New("ldap: password required")
	// ErrAmbiguousUser indicates multiple entries matched the user lookup.
	ErrAmbiguousUser = errors.New("ldap: ambiguous user")
	// ErrTLS indicates TLS configuration or negotiation failed.
	ErrTLS = errors.New("ldap: TLS failed")
	// ErrConnection indicates the client could not connect.
	ErrConnection = errors.New("ldap: connection failed")
	// ErrBindFailed indicates the server rejected a bind.
	ErrBindFailed = errors.New("ldap: bind failed")
	// ErrSearchFailed indicates a rejected or incomplete search.
	ErrSearchFailed = errors.New("ldap: search failed")
	// ErrTimeout indicates an operation exceeded its deadline.
	ErrTimeout = errors.New("ldap: operation timed out")
	// ErrTransport indicates a connection I/O failure.
	ErrTransport = errors.New("ldap: transport failed")
	// ErrProtocol indicates a malformed response.
	ErrProtocol = errors.New("ldap: malformed response")
)

// Error describes an LDAP failure using local, non-sensitive text.
type Error struct {
	// Kind identifies the failure for errors.Is.
	Kind error
	// Code is the LDAP result code when HasCode is true.
	Code uint32
	// HasCode reports whether Code is available.
	HasCode bool
	// Count is the number of matches for ErrAmbiguousUser.
	Count int
	// Message is an optional local description. Supply only safe text.
	Message string
}

// Error returns a description of the failure.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	message := "ldap: operation failed"
	if e.Kind != nil {
		message = e.Kind.Error()
	}
	if e.HasCode {
		message += fmt.Sprintf(" (code %d: %s)", e.Code, ResultCodeName(e.Code))
	}
	if e.Count > 0 {
		message += fmt.Sprintf(" (%d matches)", e.Count)
	}
	if e.Message != "" {
		message += ": " + e.Message
	}
	return message
}

// Unwrap returns the error category.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}

func failure(kind error, message string) *Error {
	return &Error{Kind: kind, Message: message}
}

func resultError(kind error, code uint32) *Error {
	return &Error{Kind: kind, Code: code, HasCode: true}
}

// ResultCodeName returns an RFC 4511 result name, such as "invalidCredentials" for 49.
func ResultCodeName(code uint32) string {
	switch code {
	case 0:
		return "success"
	case 1:
		return "operationsError"
	case 2:
		return "protocolError"
	case 3:
		return "timeLimitExceeded"
	case 4:
		return "sizeLimitExceeded"
	case 5:
		return "compareFalse"
	case 6:
		return "compareTrue"
	case 7:
		return "authMethodNotSupported"
	case 8:
		return "strongerAuthRequired"
	case 10:
		return "referral"
	case 11:
		return "adminLimitExceeded"
	case 12:
		return "unavailableCriticalExtension"
	case 13:
		return "confidentialityRequired"
	case 14:
		return "saslBindInProgress"
	case 16:
		return "noSuchAttribute"
	case 17:
		return "undefinedAttributeType"
	case 18:
		return "inappropriateMatching"
	case 19:
		return "constraintViolation"
	case 20:
		return "attributeOrValueExists"
	case 21:
		return "invalidAttributeSyntax"
	case 32:
		return "noSuchObject"
	case 33:
		return "aliasProblem"
	case 34:
		return "invalidDNSyntax"
	case 36:
		return "aliasDereferencingProblem"
	case 48:
		return "inappropriateAuthentication"
	case 49:
		return "invalidCredentials"
	case 50:
		return "insufficientAccessRights"
	case 51:
		return "busy"
	case 52:
		return "unavailable"
	case 53:
		return "unwillingToPerform"
	case 54:
		return "loopDetect"
	case 64:
		return "namingViolation"
	case 65:
		return "objectClassViolation"
	case 66:
		return "notAllowedOnNonLeaf"
	case 67:
		return "notAllowedOnRDN"
	case 68:
		return "entryAlreadyExists"
	case 69:
		return "objectModsProhibited"
	case 71:
		return "affectsMultipleDSAs"
	case 80:
		return "other"
	default:
		return "unknown result code"
	}
}
