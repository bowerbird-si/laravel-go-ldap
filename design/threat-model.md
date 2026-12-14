# Threat model for laravel-go-ldap

The package searches LDAP directories, checks passwords by simple bind, and resolves group membership.
Its trust boundary includes login input, operator-supplied configuration, and replies from a directory.
A directory is authoritative for password checks and membership. The client treats its connection,
message framing, and returned attribute values as fallible.

| Threat | Package behavior | Verification |
| --- | --- | --- |
| T1. Filter injection | Predicates escape assertion values and validate attribute descriptions. Templates require a user placeholder in an assertion value. The renderer validates a dummy substitution before doing a single pass with the escaped input. Raw filters require already-escaped values. | `TestConformance`, `TestRDNStructureAndFilterGuards`, `FuzzEscapeFilter`, `FuzzValidateFilter`, `FuzzRenderUserFilter` |
| T2. DN injection and ambiguous comparisons | The builder validates attribute types. DN escaping handles NUL, invalid UTF-8 bytes, and edge spaces. Parsing uses the OpenLDAP whitespace set around separators. Relations and group cycle detection use entire RDNs and sorted attribute value assertions. | `TestRDNStructureAndFilterGuards`, DN conformance cases, `FuzzEscapeDN`, `FuzzParseDN` |
| T3. Anonymous or unauthenticated login | A simple bind requires a non-blank DN and non-empty password without NUL bytes. A password-only service configuration fails validation, including during Laravel boot when no hosts are configured. Anonymous binds are explicit service or client operations. | `TestBindGuards`, `TestPasswordWithoutUsername` |
| T4. Connection downgrade and certificate forgery | StartTLS is mandatory for `ldap://` unless plaintext is explicitly selected. LDAPS negotiates TLS before LDAP messages. TLS starts at version 1.2 and verifies the peer and hostname using OS roots plus optional validated PEM CA certificates. A failed upgrade closes that endpoint. | `TestConfigEndpointResolution`, `TestWireTLSModesAndAuthentication`, `TestWireTLSFailsClosedAndFailover` |
| T5. Referral redirection | Search result references are discarded independently of `FollowReferrals`. A final referral result is a search error. Group traversal skips referral and missing-object results. | `TestWireTLSModesAndAuthentication`, `TestWireSearchLimitsAndProtocol`, `TestWireGroupSkipsDanglingDNs` |
| T6. Ambiguous account selection | User lookups always request two entries. Two entries are ambiguous and a size-limit result prevents a unique match even when it contains zero or one entry. | `TestSingleMatchFailsClosed`, `TestWireIncompleteLookup` |
| T7. Shared bind identity | Every client sharing a transport shares its session lock. Authentication marks the identity uncertain before the user bind and clears the mark after a successful service rebind or disconnection. Cancellation and failed service rebinds trigger disconnection. The next operation retries cleanup if required. Direct `BindUser` intentionally keeps the user identity on success. | `TestCancellationAndSharedSession`, `TestWireFailedServiceRebindAndDiagnosticRedaction`, `TestWireCancellationAndOverallDeadline` |
| T8. Cyclic or unbounded group membership | Breadth-first traversal deduplicates normalized DNs, skips malformed DNs, and bounds discovery at 256 groups and nested reads at eight levels by default. Reverse search uses the group count as its entry cap. | `TestGroupTraversal`, `TestWireGroupSkipsDanglingDNs` |
| T9. Malformed or oversized responses and slow servers | Each search has one deadline and an entry cap, independently enforced by the client. The wire reader bounds each BER message and validates framing and basic response shape. A malformed message, I/O failure, cancellation, timeout, or excess entry closes the connection. | `TestWireSearchLimitsAndProtocol`, `TestWireCancellationAndOverallDeadline` |
| T10. Sensitive data exposure | Passwords use a redacting `Secret` buffer. Configuration logs mask invalid host strings and CA contents. Entry and request logs show metadata with assertion values redacted. Laravel authentication result logs mask directory values and show counts and lengths. Errors use local text and result names. The fake records bind outcomes without passwords. | `TestEntryIdentifiersAndRedaction`, `TestOfflineAuthenticationAndLimits`, `TestWireFailedServiceRebindAndDiagnosticRedaction`, `TestAuthenticatorBookStackMapping` |
| T11. Invalid identifiers or attribute interpretation | Attribute names compare case-insensitively. Values keep their bytes. GUID and UUID conversions validate text shape and binary width. The BookStack `BIN;` prefix reads lowercase hexadecimal. | `TestEntryIdentifiersAndRedaction`, `TestConformance`, `FuzzGUID` |
| T12. Test transport used in production | The Laravel package accepts a marked test transport only in `APP_ENV=testing`. | `TestTestFakeGuard` |

Applications control request-level rate limits, directory ACLs, account linking, and group-to-role
mapping. Use a transport dedicated to one identity when calling `BindUser` directly. Treat a truncated
membership list according to the application's authorization policy.

The client caps each BER message at 16 MiB and ordinarily limits search results to 1,000 entries.
Memory still depends on the sizes of individual attributes and entries. The Go runtime and wire
encoder can hold password copies outside the mutable buffer cleared by `Secret.Clear`.
