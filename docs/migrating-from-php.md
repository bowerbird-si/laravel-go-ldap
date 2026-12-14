# Migrating from PHP

Map `directorytree/ldaprecord-laravel`, `directorytree/ldaprecord`, and BookStack LDAP calls, environment variables, and deliberate differences to `laravel-go-ldap`.

## API mapping

| PHP (`directorytree/ldaprecord` / BookStack) | Go (`laravel-go-ldap`) |
| --- | --- |
| `ldap_escape($val, '', LDAP_ESCAPE_FILTER)` / `(new EscapedValue($val))->forFilter()` | `ldap.EscapeFilterValue(val)` |
| `ldap_escape($val, $ignore, LDAP_ESCAPE_FILTER)` | `ldap.EscapeFilterWithIgnore(val, ignore)` |
| `ldap_escape($val, '', LDAP_ESCAPE_DN)` / `(new EscapedValue($val))->forDn()` | `ldap.EscapeDNValue(val)` |
| `ldap_escape($val, $ignore, LDAP_ESCAPE_DN)` | `ldap.EscapeDNWithIgnore(val, ignore)` |
| `ldap_escape($val, '', LDAP_ESCAPE_FILTER \| LDAP_ESCAPE_DN)` | `ldap.EscapeDNAndFilter(val)` |
| `ldap_escape($val, $ignore, 0)` | `ldap.EscapeValue(val, ignore, ldap.EscapeAll)` |
| `EscapedValue::unescape($val)` | `ldap.UnescapeHex(val)` / `ldap.UnescapeHexBytes(val)` |
| `DistinguishedName::make($dn)` | `ldap.NewDistinguishedName(dn)` / `ldap.ParseDistinguishedName(dn)` |
| `$dn->components()`, `values()`, `attributes()`, `name()`, `head()`, `relative()`, `parent()` | `dn.Components()`, `Values()`, `Attributes()`, `Name()`, `FirstAttribute()`, `Relative()`, `Parent()` |
| `$dn->isChildOf($p)`, `isParentOf($c)`, `isDescendantOf($a)`, `isAncestorOf($d)`, `isSiblingOf($s)` | `dn.IsChildOf(p)`, `IsParentOf(c)`, `IsDescendantOf(a)`, `IsAncestorOf(d)`, `IsSiblingOf(s)` |
| `DistinguishedName::build($dn)->prepend(...)->append(...)->get()` | `ldap.NewDistinguishedNameBuilder(dn).Prepend(...).Append(...).Build()` |
| `Query\Builder` (`where`, `orWhere`, `whereContains`, `whereStartsWith`, `whereEndsWith`, `whereHas`, `whereNotHas`, `whereIn`, `andFilter`, `orFilter`, `notFilter`, `rawFilter`) | `ldap.NewQuery()` (`WhereEquals`, `OrWhere`, `WhereContains`, `WhereStartsWith`, `WhereEndsWith`, `WhereHas`, `WhereNotHas`, `WhereIn`, `AndGroup`, `OrGroup`, `NotGroup`, `RawFilter`) |
| `new Guid($bin)` / `getValue()`, `getHex()`, `getEncodedHex()`, `getBinary()` | `ldap.GUIDFromBytes(bin)` / `String()`, `Hex()`, `EncodedHex()`, `Bytes()` |
| `Guard::attempt($dn, $password)` | `client.BindUser(ctx, dn, password)` / `client.AuthenticateUser(...)` |
| `Container::getConnection($name)` | `manager.Connection(name)` / `laravelldap.ConnectionFrom(ctx, name)` |
| `LdapService::buildFilter($tpl, ['user' => $u])` | `ldap.RenderUserFilterHex(tpl, user)` or `ldap.RenderUserFilter(tpl, user)` |
| `LdapService::getUserGroups($user)` | `client.UserGroups(ctx, entry, ldap.MemberOfGroupOptions("memberOf", true))` |
| `DirectoryEmulator` | `ldaptest.NewMockTransport()` / `ldaptest.NewMockServer(...)` |

## Configuration mapping

`laravelldap.Config` reads both `directorytree/ldaprecord-laravel` and BookStack environment variables:

| Purpose | `ldaprecord-laravel` variable | BookStack alias | Go package default |
| --- | --- | --- | --- |
| Default connection | `LDAP_CONNECTION` | — | `default` |
| Server host(s) | `LDAP_HOSTS` / `LDAP_HOST` | `LDAP_SERVER` | `[]` |
| Port | `LDAP_PORT` | (parsed from host URL if present) | `389` for LDAP, `636` for LDAPS |
| Base DN | `LDAP_BASE_DN` | `LDAP_BASE_DN` | `""` |
| Service bind DN | `LDAP_USERNAME` | `LDAP_DN` | `""` |
| Service bind password | `LDAP_PASSWORD` | `LDAP_PASS` | `""` (redacted `ldap.Secret`) |
| Timeout | `LDAP_TIMEOUT` | `LDAP_TIMEOUT` | `5s` |
| StartTLS | `LDAP_STARTTLS` / `LDAP_TLS` | `LDAP_START_TLS` | `TLSModeStartTLS` |
| Implicit LDAPS | `LDAP_SSL` | `ldaps://` scheme in host | `TLSModeLDAPS` for LDAPS-only hosts |
| Custom CA PEM or path | `LDAP_TLS_CA_CERT` | `LDAP_TLS_CA_CERT` | `""` |
| Referrals | `LDAP_FOLLOW_REFERRALS` (accepted; referrals discarded) | `LDAP_FOLLOW_REFERRALS` | `false` |
| Default search size limit | `LDAP_DEFAULT_SIZE_LIMIT` | — | `1000` |
| User lookup filter | `LDAP_USER_FILTER` | `LDAP_USER_FILTER` | `(&(uid={user}))` |
| Identifier attribute | `LDAP_ID_ATTRIBUTE` (`BIN;objectGUID`) | `LDAP_ID_ATTRIBUTE` | `uid` |
| Email attribute | `LDAP_EMAIL_ATTRIBUTE` | `LDAP_EMAIL_ATTRIBUTE` | `mail` |
| Display name attribute(s) | `LDAP_DISPLAY_NAME_ATTRIBUTE` | `LDAP_DISPLAY_NAME_ATTRIBUTE` (`givenName\|sn`) | `cn` |
| Group membership attribute | `LDAP_GROUP_ATTRIBUTE` | `LDAP_GROUP_ATTRIBUTE` | `memberOf` |
| Binary thumbnail attribute | `LDAP_THUMBNAIL_ATTRIBUTE` | `LDAP_THUMBNAIL_ATTRIBUTE` | `""` |
| Resolve user groups on login | `LDAP_USER_TO_GROUPS` | `LDAP_USER_TO_GROUPS` | `false` |

## Deliberate differences

- The zero-value `TLSMode` in `ldap.Config` and `laravelldap.Config` requires verified StartTLS on LDAP endpoints. Set `TLSModeLDAPS` in Go or `LDAP_SSL=true` to select implicit TLS for bare hosts. An explicit `LDAP_PORT` is honored for endpoints using the configured scheme. Otherwise LDAPS uses port `636`. Set `TLSModePlain` in Go or `LDAP_STARTTLS=false` to permit plaintext on LDAP endpoints. `LDAP_SSL=true` takes precedence over the StartTLS environment flags. Explicit `ldaps://` endpoints use implicit TLS in every mode.
- Register `laravelldap.New` in `laravel.Options.Packages` to install a per-application registry. Configure callbacks run after environment parsing and can set `Config.TLSMode`. Scalar environment parsing errors name the invalid variable and describe the accepted format without echoing its value; malformed host entries return a generic redacted error. Marked test transports require `APP_ENV=testing`.
- Filter and all-byte escaping hex-encode invalid UTF-8 octets. If the ignore set covers only part of a valid UTF-8 character, escaping operates on the whole character. `UnescapeHexBytes` preserves the decoded octets.
- **Minimal RFC 4515 escaping in `QueryBuilder.Compile()`:** `Compile()` escapes only RFC 4515 filter metacharacters (`\`, `*`, `(`, `)`, and NUL) so queries remain readable. Call `CompileHex()` when full-byte hex encoding is needed, and `CompileUnescaped()` for debug display only.
- **User filter templates:** `RenderUserFilter` escapes RFC 4515 filter metacharacters and `RenderUserFilterHex` hex-encodes every byte of the username. Both replace `${user}` and `{user}` in a single pass and require a valid template containing a placeholder in an assertion value.
- **RFC 4514 NUL escaping:** `EscapeDNValue` encodes NUL bytes as `\00` and preserves UTF-8 character boundaries. Decoded DN values retain their original bytes while serialized DN components encode embedded NUL as `\00`.
- **Whole-RDN comparisons and builder validation:** `DistinguishedName` relations compare complete RDNs and sorted attribute value assertions (keeping multi-valued RDNs distinct from single values containing `+`). The builder preserves seeded multi-valued RDNs and BER hexstrings. `Build` returns an empty DN and `TryBuild` returns `ErrInvalidDN` for invalid seeds or attribute types.
- **Decoded group names and bounded traversal:** `ExtractGroupNames` and `UserGroups` return decoded first RDN values (`Engineering, Core`). Recursive `memberOf` traversal enforces cycle detection, a default depth limit of `8`, and a default group cap of `256`. Missing or referred groups are omitted. Inspect `ResolvedGroups.Truncated` or `AuthResult.GroupsTruncated` before using memberships for authorization.
- **Fail-closed authentication and lookups:** Simple binds reject empty or whitespace-only DNs, empty passwords, and NUL bytes (`ErrUsernameRequired` / `ErrPasswordRequired`). User lookups request two entries and fail closed on multiple matches (`ErrAmbiguousUser`) or incomplete results (`ErrSearchFailed` with code `4`). A password-only service config returns `ErrConfiguration`.
- **No referral following and fixed error text:** Search result references are discarded. `SearchResponse.ReferralsReceived` reports local results with discarded references. Unique-user lookups reject these results with `ErrSearchFailed` (code `10`), as they do for a final referral result. Bind and search errors expose numeric RFC 4511 result codes and fixed local names rather than raw server diagnostic text.
- **Read-and-authenticate scope:** `laravel-go-ldap` covers escaping, DN parsing, fluent queries, LDAPv3 simple and anonymous binds, directory reads, and group resolution. Applications synchronize users into their own storage, provide their own CLI commands, and handle SSO or directory mutations outside this package.

## Next steps

- Copy working Go recipes from the [Cookbook](cookbook.md).
- Review TLS, bind guards, and redaction guarantees in [Security](security.md).
- Diagnose `ldap.Error` sentinels and configuration errors in [Troubleshooting](troubleshooting.md).
