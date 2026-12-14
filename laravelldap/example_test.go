package laravelldap_test

import (
	"context"
	"fmt"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/laravelldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

func ExampleNew() {
	options := laravel.Options{
		Packages: []laravel.Package{
			laravelldap.New(func(cfg *laravelldap.Config) {
				cfg.Hosts = []string{"ldap.example.com"}
				cfg.BaseDN = "dc=example,dc=com"
			}),
		},
	}
	// Pass options to laravel.New when starting the application.
	_ = options
}

func ExampleAuthenticator_Attempt() {
	dn := "uid=alice,dc=example,dc=com"
	fake := ldaptest.NewMockTransport().
		WithCredential(dn, "synthetic-password").
		WithSearchResult("(&(uid=alice))", ldap.NewEntry(dn).
			WithAttr("uid", "alice").
			WithAttr("cn", "Alice Doe"))
	client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
	if err != nil {
		panic(err)
	}
	authenticator := laravelldap.NewAuthenticator(client, laravelldap.DefaultUserMapping())
	result, err := authenticator.Attempt(context.Background(), "alice", "synthetic-password")
	if err != nil {
		panic(err)
	}
	if result != nil {
		fmt.Println(result.DisplayName)
	}
	// Output: Alice Doe
}
