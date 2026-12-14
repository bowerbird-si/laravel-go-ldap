# laravel-go-ldap

Go port of [`directorytree/ldaprecord-laravel`](https://github.com/DirectoryTree/LdapRecord-Laravel): pure-Go LDAPv3 client, RFC 4515 and RFC 4514 escaping, Distinguished Name parsing, directory queries, and Laravel for Go auth adapter.

## Guides

| If you want to... | Read |
| --- | --- |
| Install the module and run your first authentication flow | [Getting started](getting-started.md) |
| Copy Active Directory, custom CA, group sync, and offline test recipes | [Cookbook](cookbook.md) |
| Review StartTLS defaults, bind guards, session isolation, and secret redaction | [Security](security.md) |
| Map PHP `directorytree/ldaprecord-laravel` and BookStack calls and env vars | [Migrating from PHP](migrating-from-php.md) |
| Diagnose `ldap.Error` sentinels, TLS failures, and lookup errors | [Troubleshooting](troubleshooting.md) |

## Architecture and dependencies

The module splits into three Go packages:

- `github.com/bowerbird-si/laravel-go-ldap` (`ldap`): framework-free core client, RFC 4515/4514 escaping, Distinguished Name parser and builder, `QueryBuilder`, Active Directory `GUID`, `Entry`, and `WireTransport`.
- `github.com/bowerbird-si/laravel-go-ldap/laravelldap`: Laravel for Go (`go.laravel.com v0.3.0`) package, `LDAP_*` configuration loader, multi-connection `Manager`, and `Authenticator`.
- `github.com/bowerbird-si/laravel-go-ldap/ldaptest`: offline `MockTransport` fake and in-process RFC 4511 `MockServer` for testing without a live directory.

The wire transport uses pure-Go [`github.com/go-ldap/ldap/v3`](https://github.com/go-ldap/ldap) (MIT) and [`github.com/go-asn1-ber/asn1-ber`](https://github.com/go-asn1-ber/asn1-ber) (MIT) with Go's standard `crypto/tls`, requiring no C `libldap` or OpenSSL bindings.

Community package, not affiliated with Laravel.
