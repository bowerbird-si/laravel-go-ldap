package ldap_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-ldap"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(ldap.Version != "")
	// Output: true
}
