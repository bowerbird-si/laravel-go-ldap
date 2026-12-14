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

func ExampleEscapeFilterValue() {
	fmt.Println(ldap.EscapeFilterValue("alice)(uid=*"))
	// Output: alice\29\28uid=\2a
}

func ExampleParseDistinguishedName() {
	dn, err := ldap.ParseDistinguishedName(`cn=Doe\, Alice,ou=Users,dc=example,dc=com`)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(dn.Name())
	fmt.Println(dn.Parent())
	// Output:
	// Doe, Alice
	// ou=Users,dc=example,dc=com
}

func ExampleNewQuery() {
	query := ldap.NewQuery().WhereEquals("objectClass", "person").WhereStartsWith("cn", "Alice ")
	fmt.Println(query.Compile())
	// Output: (&(objectClass=person)(cn=Alice *))
}
