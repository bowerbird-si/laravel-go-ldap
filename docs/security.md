# Security

Review StartTLS defaults, RFC 4513 empty-password bind guards, filter and DN injection defenses, session isolation, and secret handling in `laravel-go-ldap`.

## Enforced protections

| Boundary | Enforced check |
| --- | --- |
| Pure-Go TLS | Uses `github.com/go-ldap/ldap/v3` (MIT) and Go's standard `crypto/tls` with minimum TLS 1.2 and zero C `libldap` or OpenSSL bindings. |
| Transport default | The zero-value `TLSMode` in `ldap.Config` and `laravelldap.Config` requires StartTLS on LDAP endpoints before any LDAP operations. A failed upgrade closes that endpoint. `TLSModePlain` explicitly permits plaintext. LDAPS negotiates implicit TLS before LDAP messages. |
| Certificate verification | Strict certificate and hostname verification is always enabled against OS roots plus any custom PEM CA bundle supplied via `TLSCACertPEM`, `TLSCACertPath`, or `LDAP_TLS_CA_CERT`. Unreadable or invalid CA bundles and non-CA certificates fail closed when constructing the transport. |
| Host entries and credentials | Use a hostname, IP address, or authority-only LDAP URL with an optional port. DNS labels must be nonempty and cannot start or end with a hyphen. Malformed hosts, user information, and other invalid LDAP configuration values are omitted from errors. Startup parsing identifies the variable and accepted format. A bind password requires a bind DN. |
| Empty-password bind guard (RFC 4513 §5.1.2) | `ValidateBindInputs` runs in `Client.BindUser`, `Client.AuthenticateUser`, `Client.AuthenticateQuery`, and `WireTransport.Bind`, rejecting blank usernames or DNs (`ErrUsernameRequired`), empty passwords (`ErrPasswordRequired`), and NUL bytes before any network I/O. Explicit anonymous binds require `BindAnonymous` or an unconfigured service bind pair. |
| Filter and DN injection | `QueryBuilder` escapes predicate values and validates attribute descriptions. The user filter renderers require a placeholder in an assertion value and reject literal NUL in template syntax. The renderer encodes NUL in supplied values as `\00`. The authentication entry points reject NUL in credentials. DN escaping encodes NUL and edge spaces. The DN builder validates attribute types and rejects invalid seeds. |
| Ambiguous user lookups | Single-user lookups request two entries and require a completed search. Multiple matches return `ErrAmbiguousUser`. An entry limit or discarded reference can prevent unique selection with zero or one local match, returning `ErrSearchFailed` with code `4` or `10`. |
| Session bind isolation | Clients sharing a transport serialize complete authentication flows under one `TransportSession` lock. `Authenticator.Attempt` and `Authenticator.FindUser` hold the same lock across service bind, user lookup, and optional group sync so competing clients cannot change the bind identity mid-profile. Failed service restoration after a user bind triggers disconnection. Before a wire search or read, the client checks the recorded bind against the connection generation. It restores a service bind on a replacement connection. A replaced user-bound connection returns `ErrTransport` and requires re-authentication. |
| Referral suppression | The transport discards search result references and never visits the referred hosts. `SearchResponse.ReferralsReceived` records discarded references. Ordinary searches can return the local entries. A final referral result returns `ErrSearchFailed` with code `10`. |
| Group resolution | `UserGroups` uses one overall deadline, including session lock acquisition. Active Directory ranges are read in order until the final range, the group or page limit, or the deadline. Empty, repeated and missing pages mark the result incomplete. Recursive traversal deduplicates normalized DNs and bounds depth, group count, and examined membership values. Empty, missing, referred, and size-limited group reads are skipped, and undecodable or invalid group DNs mark results incomplete. Depth or count exhaustion, skipped reads, incomplete ranges or invalid entries, and partial reverse searches set `ResolvedGroups.Truncated`. The adapter surfaces it as `AuthResult.GroupsTruncated`. |
| Framing, size, and deadlines | The wire transport checks response IDs, operation tags, optional result fields (including requiring code `10` for referral fields), and control envelopes. It caps a BER frame at 16 MiB and 65,536 elements, and a search entry at 4,096 attributes and 16,384 values. A search can decode up to 32 MiB of DN, attribute, value, and structural overhead bytes across entries. The default operation timeout is 5 seconds and the default search cap is 1,000 entries. The client also enforces the entry cap for custom transports. Malformed or oversized frames and excess search bytes disconnect the transport. |
| Secret and PII hygiene | Both `Config` types, `Entry`, `AttributeValue`, `SearchRequest`, and `laravelldap.AuthResult` expose redacted metadata through JSON, `fmt.Formatter`, and structured logs. `ldap.Secret` masks passwords in these representations and clears its mutable buffer with `Clear()`. Errors use local text and result names. The API still gives callers access to directory values when needed. |
| Test fake guard | `laravelldap.Package.Register` rejects any `Transport` implementing `IsLDAPTestFake() bool` (such as `ldaptest.MockTransport`) unless `APP_ENV=testing`. |

## What your application must still do

- **Use a dedicated transport for `BindUser`:** `Client.BindUser` keeps the transport bound as the authenticated user on success. Prefer `AuthenticateUser`, `AuthenticateQuery`, or `laravelldap.Authenticator.Attempt` when sharing one client across requests.
- **Keep TLS enabled in production:** Never set `TLSModePlain` (`LDAP_STARTTLS=false` with `LDAP_SSL=false`) outside an isolated test network. For private corporate CAs, pass the CA bundle through `TLSCACertPEM`, `TLSCACertPath`, or `LDAP_TLS_CA_CERT`.
- **Rate-limit login endpoints:** Apply per-IP and per-account rate limiting before calling `Attempt` so attackers cannot trigger directory account lockouts or password spraying.
- **Use a least-privilege service account:** Grant the service bind DN read-only access to the user and group subtrees only.
- **Keep `LDAP_USER_FILTER` operator-controlled:** Treat filter templates as trusted configuration, never as request input.
- **Link local accounts by immutable ID:** Prefer `objectGUID` (`BIN;objectGUID`) or `entryUUID` over mutable `mail` or `cn` attributes, and check `GroupsTruncated` before using memberships for authorization.
- **Avoid unexported sensitive fields in `fmt`-printed wrapper structs:** Go's `fmt` package skips `Format` and `String` methods on unexported fields of an enclosing struct when formatting with `%+v` or `%#v`. Keep `Config`, `Entry`, `SearchRequest`, and `AuthResult` in exported fields or implement `Format` on any enclosing wrapper struct.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for private vulnerability reporting and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Copy Active Directory, custom CA, and offline test patterns from the [Cookbook](cookbook.md).
- Diagnose TLS, bind, and lookup errors in [Troubleshooting](troubleshooting.md).
