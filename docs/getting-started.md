# Getting started

Install `laravel-go-ldap`, run an offline authentication example, and register the `laravelldap` package in a Laravel for Go application.

## Prerequisites

- Go 1.27 or newer
- Laravel for Go (`go.laravel.com v0.3.0`) when using the `laravelldap` adapter package

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-ldap
```

Import the core client without framework dependencies as `github.com/bowerbird-si/laravel-go-ldap`, and import the Laravel for Go adapter as `github.com/bowerbird-si/laravel-go-ldap/laravelldap`.

## Minimal offline example

Use `ldaptest.MockTransport` to verify filter escaping, lookup, credential checking, and service-account rebind without running an LDAP directory:

```go
package ldap_test

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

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

## Laravel for Go setup

Register `laravelldap.New()` in `laravel.Options.Packages`. It reads `LDAP_*` variables from the application environment, validates settings on boot, and exposes `ManagerFrom`, `ClientFrom`, `AuthenticatorFrom`, and `Attempt`.

```go
options := laravel.Options{
	Packages: []laravel.Package{
		laravelldap.New(func(cfg *laravelldap.Config) {
			cfg.Hosts = []string{"ldap.example.com"}
			cfg.BaseDN = "dc=example,dc=com"
		}),
	},
}
```

Configure the directory connection through environment variables:

```dotenv
LDAP_HOSTS=ldap.example.com
LDAP_PORT=389
LDAP_BASE_DN=dc=example,dc=com
LDAP_USERNAME=cn=svc,dc=example,dc=com
LDAP_PASSWORD=replace-with-service-password
LDAP_STARTTLS=true
LDAP_USER_FILTER=(&(uid={user}))
```

Then authenticate users inside a request handler using `laravelldap.Attempt(ctx, username, password)`. A missing user or invalid password returns `(nil, nil)`. Invalid input, ambiguous lookups, or transport errors return a typed `*ldap.Error` matching a package sentinel such as `ldap.ErrUsernameRequired`, `ldap.ErrPasswordRequired`, `ldap.ErrAmbiguousUser`, or `ldap.ErrTLS`.

## Next steps

- Copy Active Directory, custom CA, group resolution, and test recipes from the [Cookbook](cookbook.md).
- Review TLS defaults, empty-password bind guards, and secret hygiene in [Security](security.md).
- Map PHP `directorytree/ldaprecord-laravel` calls and env vars in [Migrating from PHP](migrating-from-php.md).
