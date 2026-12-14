// Package laravelldap registers LDAP connections and user authentication in
// Laravel for Go. It provides the integration of LdapRecord's Laravel service
// providers and supports BookStack's LDAP environment and attribute mappings.
//
// Register [New] in laravel.Options.Packages, then call [Attempt] or use
// [ManagerFrom] with a request or application context.
package laravelldap
