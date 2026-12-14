# Security

Review StartTLS defaults, RFC 4513 empty-password bind guards, filter and DN injection defenses, session isolation, and secret handling in `laravel-go-ldap`.

## Enforced protections

| Boundary | Enforced check |
| --- | --- |
| Pure-Go TLS | Uses `github.com/go-ldap/ldap/v3` (MIT) and Go's standard `crypto/tls` with minimum TLS 1.2 and zero C `libldap` or OpenSSL bindings. |
| Transport default | `ldap.Config` and `laravelldap.Config` default to `TLSModeStartTLS` (`LDAP_STARTTLS=true`), negotiating mandatory RFC 4511 StartTLS before any bind. A failed StartTLS upgrade closes that endpoint without falling back to plaintext. `ldap://` URLs require StartTLS unless `TLSModePlain` (`LDAP_STARTTLS=false`) is set explicitly. `TLSModeLDAPS` (`ldaps://`) negotiates implicit TLS before LDAP messages. |
| Certificate verification | Strict certificate and hostname verification is always enabled against OS roots plus any custom PEM CA bundle supplied via `TLSCACertPEM`, `TLSCACertPath`, or `LDAP_TLS_CA_CERT`. Unreadable or invalid CA bundles and non-CA certificates fail closed when constructing the transport. |
| Host entries and credentials | Hosts must be `host`, `host:port`, `ldap://host[:port]`, or `ldaps://host[:port]`. User information (`user:password@`), paths, queries, fragments, and NUL bytes are rejected without repeating the raw host in the error message. `RedactHost` masks malformed hosts as `[REDACTED]` in logs and formatted output. A non-empty bind password with an empty bind DN is rejected as `ldap.ErrConfiguration`. |
| Empty-password bind guard (RFC 4513 §5.1.2) | `ValidateBindInputs` runs in `Client.BindUser`, `Client.AuthenticateUser`, `Client.AuthenticateQuery`, and `WireTransport.Bind`, rejecting blank usernames or DNs (`ErrUsernameRequired`), empty passwords (`ErrPasswordRequired`), and NUL bytes before any network I/O. Explicit anonymous binds require `BindAnonymous` or an unconfigured service bind pair. |
| Filter and DN injection | `QueryBuilder` escapes predicate values and validates attribute descriptions. `RenderUserFilter` and `RenderUserFilterHex` require a `${user}` or `{user}` placeholder, reject NUL bytes, validate the template with a probe value before substituting in one pass, and validate the final filter. `DistinguishedNameBuilder` validates RFC 4514 attribute types (`descr` or numeric OID); `EscapeDNValue` encodes NUL as `\00` and preserves leading/trailing space escaping. |
| Ambiguous user lookups | `FindUser`, `FindUserByFilter`, `AuthenticateUser`, and `AuthenticateQuery` always request two entries regardless of any caller limit, returning `ErrAmbiguousUser` when more than one entry matches and `ErrSearchFailed` (code `4`, `sizeLimitExceeded`) if the search did not complete. |
| Session bind isolation | Every `Client` sharing a `Transport` shares one `TransportSession` lock. `AuthenticateUser` and `AuthenticateQuery` mark the session before the user bind and clear the mark only after the service account rebinds cleanly. If context cancellation or a rebind failure occurs, the client closes the connection (or retries cleanup on the next call) so subsequent operations never run as the end user. |
| Referral suppression | Search result references are discarded regardless of `FollowReferrals` (`LDAP_FOLLOW_REFERRALS`). A final referral result code (`10`) returns `ErrSearchFailed`. |
| Recursive group bounds | `UserGroups` in `GroupStrategyMemberOf` mode deduplicates normalized whole-RDN DNs (with sorted AVA comparison), skips invalid DNs and dangling (`32`) or referred (`10`) groups, and bounds depth (default `8`) and discovered groups (default `256`). Reverse searches cap results at `MaxGroups`. |
| Framing, size, and deadlines | `WireTransport` caps each BER frame at 16 MiB, validates response envelopes and message IDs before handing frames to `go-ldap/ldap/v3`, enforces one overall deadline per operation (default `5s`), and applies a default entry cap of `1000` on both wire and client sides. Malformed frames, timeouts, cancellations, I/O errors, or excess entries drop the connection. |
| Secret and PII hygiene | `ldap.Secret` redacts passwords as `[REDACTED]` across `String`, `GoString`, `Format`, `MarshalText`, `MarshalJSON`, and `LogValue`, with `Clear()` zeroing its mutable buffer. `Config`, `Entry`, `AttributeValue`, `SearchRequest`, and `laravelldap.AuthResult` emit redacted metadata only. Server diagnostic strings are discarded; errors carry only local text and RFC 4511 result names. |
| Test fake guard | `laravelldap.Package.Register` rejects any `Transport` implementing `IsLDAPTestFake() bool` (such as `ldaptest.MockTransport`) unless `APP_ENV=testing`. |

## What your application must still do

- **Use a dedicated transport for `BindUser`:** `Client.BindUser` keeps the transport bound as the authenticated user on success. Prefer `AuthenticateUser`, `AuthenticateQuery`, or `laravelldap.Authenticator.Attempt` when sharing one client across requests.
- **Keep TLS enabled in production:** Never set `TLSModePlain` (`LDAP_STARTTLS=false` with `LDAP_SSL=false`) outside an isolated test network. For private corporate CAs, pass the CA bundle through `TLSCACertPEM`, `TLSCACertPath`, or `LDAP_TLS_CA_CERT`.
- **Rate-limit login endpoints:** Apply per-IP and per-account rate limiting before calling `Attempt` so attackers cannot trigger directory account lockouts or password spraying.
- **Use a least-privilege service account:** Grant the service bind DN read-only access to the user and group subtrees only.
- **Keep `LDAP_USER_FILTER` operator-controlled:** Treat filter templates as trusted configuration, never as request input.
- **Link local accounts by immutable ID:** Prefer `objectGUID` (`BIN;objectGUID`) or `entryUUID` over mutable `mail` or `cn` attributes, and handle truncated group lists according to your authorization policy.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for private vulnerability reporting and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Copy Active Directory, custom CA, and offline test patterns from the [Cookbook](cookbook.md).
- Diagnose TLS, bind, and lookup errors in [Troubleshooting](troubleshooting.md).
