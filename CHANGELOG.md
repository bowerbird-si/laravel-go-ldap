# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-30

### Changed

- **Breaking:** `UserGroups` follows Active Directory membership ranges under the lookup deadline. A completed range no longer sets `Truncated`.

### Migration from 0.3

Before, applications could request missing pages separately:

```go
groups, err := client.UserGroups(ctx, user, options)
if err == nil && groups.Truncated { fetchMore(ctx, user) }
```

After, handle any remaining gaps explicitly:

```go
groups, err := client.UserGroups(ctx, user, options)
if err != nil || groups.Truncated { return }
```

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-ldap v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-ldap@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-ldap v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-ldap v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-ldap@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-ldap v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

Requires Go 1.27 and `go.laravel.com` v0.3.0 (for the `laravelldap` adapter package).

### Added

- Core framework-free `ldap` package (`github.com/bowerbird-si/laravel-go-ldap`, builds on `GOARCH=386`):
  - RFC 4515 filter escaping, RFC 4514 DN escaping (including NUL as `\00`), hex unescaping, and one-pass `${user}` / `{user}` filter rendering.
  - RFC 4514 Distinguished Name parser, structural whole-RDN and sorted-AVA comparison, and validated `DistinguishedNameBuilder`.
  - Fluent `QueryBuilder` with minimal RFC 4515 `Compile()` and byte-for-byte PHP `CompileHex()` / `CompileUnescaped()`.
  - Active Directory mixed-endian `GUID`, RFC 4530 `entryUUID`, and case-insensitive `Entry` attributes with `BIN;` hex support.
  - Pure-Go `WireTransport` on `github.com/go-ldap/ldap/v3` (MIT) and `crypto/tls` (TLS 1.2+), defaulting to mandatory StartTLS with strict CA verification, referral suppression, BER frame/element/byte budgets, and operation deadlines.
  - Cancellation-safe `Client` authentication with RFC 4513 empty-password bind guards, single-match user lookups, shared `TransportSession` lock, atomic service-bound group sync, and bounded recursive/reverse group traversal with explicit `Truncated` reporting.
  - Redacted `Secret`, `Config`, `SearchRequest`, `Entry`, `AttributeValue`, and error formatting across `fmt.Formatter`, `log/slog`, and `encoding/json`.
- Laravel for Go v0.3.0 adapter (`github.com/bowerbird-si/laravel-go-ldap/laravelldap`):
  - `Package`, `Config` (`LDAP_*` and BookStack env aliases, StartTLS zero-value default, redacted startup errors, `APP_ENV=testing` fake guard), `Manager`, `Authenticator`, and `AuthResult`.
- Testing helpers (`github.com/bowerbird-si/laravel-go-ldap/ldaptest`):
  - In-memory `MockTransport` and in-process RFC 4511 BER `MockServer` supporting Plain, StartTLS, and LDAPS with ephemeral CA certificates.
- 100 PHP 8.4 conformance fixtures (synced from `bowerbird-si/laravel-rust-ldap`), 7 Go fuzz targets with committed corpora, user docs under `docs/`, and `design/threat-model.md`.
