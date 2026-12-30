# laravel-go-ldap

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-ldap/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-ldap/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-ldap) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-ldap/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20100%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`directorytree/ldaprecord-laravel`](https://github.com/DirectoryTree/LdapRecord-Laravel): pure-Go LDAP client, RFC 4515/4514 escaping, directory queries, and Laravel auth adapter. Community package, not affiliated with Laravel.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-ldap
```

```go
package ldap_test

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	const dn = "uid=alice,dc=example,dc=com"
	fake := ldaptest.NewMockTransport().
		WithCredential(dn, "example-password").
		WithSearchResult("(uid=alice)", ldap.NewEntry(dn).WithAttr("cn", "Alice Doe"))
	client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
	if err != nil {
		fmt.Println(err)
		return
	}
	entry, err := client.AuthenticateUser(context.Background(), "(uid={user})", "alice", "example-password")
	if err != nil || entry == nil {
		fmt.Println("authentication failed")
		return
	}
	name, _ := entry.GetFirst("cn")
	fmt.Println(name)
	// Output: Alice Doe
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [directorytree/ldaprecord-laravel](https://github.com/DirectoryTree/LdapRecord-Laravel) 4.0.6 (commit `edd39506707e`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 15 | 2 | 13 | 0 | 100 | 2026-12-14 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-ldap/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- Filter and all-byte escaping hex-encode invalid UTF-8 octets and keep UTF-8 characters intact when applying an ignore set. Unescaping preserves decoded bytes.
- DN output escapes NUL as `\00`. DN comparisons distinguish BER hexstrings from literal hashes. The builder validates its seed and preserves multi-valued RDNs.
- `Compile` uses minimal RFC 4515 escaping. `CompileHex` and `CompileUnescaped` match the PHP query fixtures.
- User templates require a placeholder in an assertion value. Group lookup returns decoded names and marks incomplete memberships.
- Authentication requires a completed unique match. Regular searches can return local entries with a discarded-reference flag. The wire transport bounds operation time, response bytes, and search entries.
- The Laravel for Go provider installs a per-application registry, redacts invalid LDAP environment values in startup errors, and restricts marked test transports to `APP_ENV=testing`. The zero-value `TLSMode` uses verified StartTLS for LDAP endpoints. Set `TLSModeLDAPS` for implicit TLS on bare hosts or `TLSModePlain` to explicitly permit plaintext.
- Applications handle user synchronization and command integration in their own storage and command layers.
- The package supports LDAPv3 simple and anonymous binds and provides directory reads and password verification.

## Installation and configuration

See the [guide](docs/index.md), including [Getting started](docs/getting-started.md), the [Cookbook](docs/cookbook.md), [Migrating from PHP](docs/migrating-from-php.md), [Security](docs/security.md), and [Troubleshooting](docs/troubleshooting.md).

Pure-Go wire support uses [`github.com/go-ldap/ldap/v3`](https://github.com/go-ldap/ldap) (MIT) and [`github.com/go-asn1-ber/asn1-ber`](https://github.com/go-asn1-ber/asn1-ber) (MIT) with Go's standard `crypto/tls`.

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-ldap` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

The core `ldap` and `ldaptest` packages are tested on `GOARCH=386`. The `laravelldap` adapter targets 64-bit platforms.

<!-- kit:counts -->
71 tests · 100 PHP fixtures · 7 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-ldap`](https://github.com/bowerbird-si/laravel-rust-ldap): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [directorytree/ldaprecord](https://github.com/DirectoryTree/LdapRecord) and [directorytree/ldaprecord-laravel](https://github.com/DirectoryTree/LdapRecord-Laravel). Built on [go-ldap/ldap](https://github.com/go-ldap/ldap) (MIT) and [go-asn1-ber/asn1-ber](https://github.com/go-asn1-ber/asn1-ber) (MIT). Upstream licence notices are in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
