# Troubleshooting

Diagnose `ldap.Error` sentinel errors, StartTLS and custom CA failures, password-only configurations, ambiguous user lookups, and referral errors.

## Sentinel error reference

Match errors returned by `ldap` and `laravelldap` with `errors.Is` and extract structured fields (`Code`, `HasCode`, `Count`) with `errors.As` into `*ldap.Error`:

| Sentinel | Trigger | Typical fix |
| --- | --- | --- |
| `ldap.ErrConfiguration` | Empty hosts (when validating a connection), malformed host URL (`user:pass@`, path, query, or fragment), `LDAP_PASSWORD` without `LDAP_USERNAME`, unknown connection name, invalid env var, or marked test fake outside `APP_ENV=testing`. | Fix `LDAP_*` env vars or `ldap.Config`; use bare `host[:port]` or authority-only `ldap(s)://host[:port]`. |
| `ldap.ErrInvalidDN` | Empty or malformed Distinguished Name, NUL byte in DN, or invalid attribute type in `DistinguishedNameBuilder.TryBuild`. | Pass a valid RFC 4514 DN and alphanumeric or numeric OID attribute types. |
| `ldap.ErrInvalidFilter` | Unbalanced parentheses, empty `()`, invalid `\XX` escape, raw NUL byte, or missing `{user}` / `${user}` placeholder in `LDAP_USER_FILTER`. | Validate filter syntax and include `{user}` or `${user}` in an assertion value. |
| `ldap.ErrInvalidGUID` | Malformed UUID string or byte slice length other than 16 passed to `GUIDFromBytes`, `ParseGUID`, or `FormatBigEndianUUID`. | Pass a 16-byte binary `objectGUID` or a canonical `8-4-4-4-12` UUID string. |
| `ldap.ErrUsernameRequired` | Empty, whitespace-only, or NUL-containing username or DN passed to bind or authentication. | Validate non-empty login usernames before calling `Attempt` or `AuthenticateUser`. |
| `ldap.ErrPasswordRequired` | Empty or NUL-containing password passed to user or service bind (RFC 4513 §5.1.2). | Require a non-empty password; call `BindAnonymous` explicitly when anonymous access is intended. |
| `ldap.ErrAmbiguousUser` | User lookup filter matched two or more entries (`Count >= 2`). | Narrow `LDAP_USER_FILTER` or `LDAP_BASE_DN`, or deduplicate conflicting directory accounts. |
| `ldap.ErrTLS` | Untrusted server certificate, hostname mismatch, StartTLS negotiation failure, unreadable PEM file, or non-CA certificate in `LDAP_TLS_CA_CERT`. | Supply the signing CA certificate via `LDAP_TLS_CA_CERT` (`TLSCACertPEM` / `TLSCACertPath`) and match the certificate SAN to the configured hostname. |
| `ldap.ErrConnection` | TCP dial failure or DNS resolution error across all failover hosts. | Check hostname, port (`389` for StartTLS, `636` for LDAPS), firewall rules, and reachability. |
| `ldap.ErrBindFailed` | Directory rejected bind (`49` `invalidCredentials`, `8` `strongerAuthRequired`, `13` `confidentialityRequired`). | Verify service credentials and TLS mode; `AuthenticateUser` and `Attempt` map user `ErrBindFailed` to `(nil, nil)`. |
| `ldap.ErrSearchFailed` | Search failed (`32` `noSuchObject`, `4` `sizeLimitExceeded` on user lookup, `10` `referral`, `50` `insufficientAccessRights`). | Verify `LDAP_BASE_DN`, service account read permissions, and OU scoping. |
| `ldap.ErrTimeout` | Connect, StartTLS, bind, streamed search, or group traversal exceeded `Timeout` (`LDAP_TIMEOUT`, default `5s`) or context deadline. | Raise `LDAP_TIMEOUT` or index the search attribute on the directory server. |
| `ldap.ErrTransport` | Underlying socket I/O error, unexpected disconnect, or replaced connection after a user bind. | Inspect directory idle-disconnect timeouts and bind again if the user connection was replaced. |
| `ldap.ErrProtocol` | Malformed BER frame, mismatched message ID, unexpected LDAP response, or exceeded BER or search byte budget. | Check port and TLS alignment (for example, pointing plaintext `ldap://` at an LDAPS port). |

## Common symptoms and fixes

### Connection fails with `ldap.ErrTLS` against a local plaintext directory

- **Cause:** `ldap.Config` and `laravelldap.Config` default to mandatory StartTLS (`TLSModeStartTLS`, `LDAP_STARTTLS=true`) and close the connection instead of falling back to plaintext when StartTLS is unavailable.
- **Fix:** Enable StartTLS or LDAPS (`LDAP_SSL=true`, port `636`) in staging and production. For an isolated local test container that does not support TLS, disable StartTLS explicitly:

```dotenv
LDAP_STARTTLS=false
```

### `ldap.ErrTLS` with a private corporate or self-signed CA

- **Cause:** Strict TLS 1.2+ certificate and hostname verification rejects certificates not chained to OS roots, and `TLSCACertPEM` / `TLSCACertPath` require valid PEM CA certificates (`IsCA: true`).
- **Fix:** Provide the signing CA PEM file path or inline PEM block (`-----BEGIN CERTIFICATE-----`) in `LDAP_TLS_CA_CERT` (or `TLSCACertPath` / `TLSCACertPEM`), and ensure the server certificate includes the configured hostname or IP in its SAN extension.

### Application fails to boot with `ldap.ErrConfiguration` mentioning `LDAP_PASSWORD`

- **Cause:** `LDAP_PASSWORD` (or `LDAP_PASS`) is non-empty while `LDAP_USERNAME` (or `LDAP_DN`) is empty. `laravelldap` rejects password-only configurations rather than binding anonymously.
- **Fix:** Set both `LDAP_USERNAME` and `LDAP_PASSWORD`, or leave both unset when anonymous service binds are intended.

### Login fails with `ldap.ErrAmbiguousUser` or `ldap.ErrSearchFailed` (code `4`)

- **Cause:** User lookups always request two entries and fail closed if two or more entries match (`ErrAmbiguousUser`) or if the search stopped at `sizeLimitExceeded` (`code == 4`) before completing.
- **Fix:** Match on a unique login attribute (`(&(sAMAccountName={user}))` or `(&(uid={user}))`) and scope `LDAP_BASE_DN` to the users OU.

### `ErrBindFailed` does not include Active Directory sub-error text

- **Cause:** Errors carry only the numeric RFC 4511 result code and fixed local name (`ldap.ResultCodeName`), omitting raw server diagnostic messages for secret and PII hygiene.
- **Fix:** Inspect the directory server's audit logs when diagnosing account lockouts, disabled accounts, or expired passwords.

### `ErrSearchFailed` with code `10` (`referral`)

- **Cause:** A unique-user lookup encountered a discarded reference, or the directory returned a final referral result. Ordinary search results expose discarded references through `SearchResponse.ReferralsReceived`.
- **Fix:** Set `LDAP_BASE_DN` to the specific users OU (such as `ou=Users,dc=example,dc=com`) instead of a forest root, or query an Active Directory Global Catalog port (`3268` with StartTLS or `3269` with LDAPS).

### Subsequent operations run as the end user after calling `BindUser`

- **Cause:** `Client.BindUser` intentionally leaves the transport bound as that user on success.
- **Fix:** Use `Client.AuthenticateUser`, `Client.AuthenticateQuery`, or `laravelldap.Attempt`, which run lookup, user bind, and service-account rebind atomically under the shared `TransportSession` lock. If you call `BindUser` directly, use a dedicated transport.

## Next steps

- Copy Active Directory, multi-connection, and offline test recipes from the [Cookbook](cookbook.md).
- Review security boundaries in [Security](security.md).
- Map PHP `directorytree/ldaprecord-laravel` calls in [Migrating from PHP](migrating-from-php.md).
