# Cookbook

Complete, runnable Go recipes for Active Directory logins, custom CA verification, recursive and reverse group resolution, fluent queries, and offline testing.

## Recipe 1: Active Directory login with StartTLS, custom CA, and binary `objectGUID`

**Goal:** Authenticate an Active Directory user over verified StartTLS with an internal CA, decode a binary `objectGUID` using the `BIN;` prefix, combine `givenName|sn` into a display name, and read a binary thumbnail photo.

**Setup:** Import `github.com/bowerbird-si/laravel-go-ldap`, `github.com/bowerbird-si/laravel-go-ldap/laravelldap`, and `github.com/bowerbird-si/laravel-go-ldap/ldaptest` (for local testing with an in-process mock server).

```go
guidBytes := []byte{
	0x27, 0x01, 0x2b, 0x2f, 0x56, 0xb4, 0xc8, 0x45,
	0xb8, 0xe3, 0x25, 0xc8, 0x9e, 0x4a, 0x1f, 0x90,
}
userDN := "cn=Alice Doe,ou=Users,dc=example,dc=com"
userEntry := ldap.NewEntry(userDN).
	WithAttr("sAMAccountName", "alice").
	WithAttr("givenName", "Alice").
	WithAttr("sn", "Doe").
	WithBinaryAttr("objectGUID", guidBytes).
	WithBinaryAttr("thumbnailPhoto", []byte{0xff, 0xd8, 0xff, 0xe0})

server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
	TLSMode: ldap.TLSModeStartTLS,
	Credentials: map[string]ldap.Secret{
		"cn=svc,dc=example,dc=com": ldap.NewSecret("svc-password"),
		userDN:                     ldap.NewSecret("user-password"),
	},
	Search: func(req ldap.SearchRequest, _ string) ldaptest.SearchReply {
		if req.Filter == "(&(sAMAccountName=alice))" {
			return ldaptest.SearchReply{Entries: []*ldap.Entry{userEntry}}
		}
		return ldaptest.SearchReply{}
	},
})
if err != nil {
	return err
}
defer server.Close()

cfg := ldap.NewConfig(server.Addr())
cfg.BaseDN = "dc=example,dc=com"
cfg.BindDN = "cn=svc,dc=example,dc=com"
cfg.BindPassword = ldap.NewSecret("svc-password")
cfg.TLSCACertPEM = server.CAPEM()

client, err := ldap.New(cfg)
if err != nil {
	return err
}
defer client.Unbind(ctx)

mapping := laravelldap.UserMapping{
	UserFilter:           "(&(sAMAccountName={user}))",
	IDAttribute:          "BIN;objectGUID",
	EmailAttribute:       "mail",
	DisplayNameAttribute: "givenName|sn",
	ThumbnailAttribute:   "thumbnailPhoto",
}
auth := laravelldap.NewAuthenticator(client, mapping)
result, err := auth.Attempt(ctx, "alice", "user-password")
if err != nil {
	return err
}
// result.UID == "27012b2f56b4c845b8e325c89e4a1f90"
// result.DisplayName == "Alice Doe"
// len(result.Thumbnail) == 4
```

**How it works and pitfalls:** `ldap.NewConfig` defaults to `TLSModeStartTLS`, so the client negotiates RFC 4511 StartTLS before sending the service bind credentials. `TLSCACertPEM` appends the internal CA to the OS root store and fails closed if the PEM bundle is unreadable or contains a non-CA certificate. To format `objectGUID` as a canonical dashed UUID string instead of lowercase hex, call `result.Entry.ObjectGUID()`.

## Recipe 2: Register `laravelldap` with multi-connection routing

**Goal:** Boot a Laravel for Go application with a primary connection from `LDAP_*` environment variables plus an extra named connection, and authenticate via `laravelldap.Attempt`.

**Setup:** With the primary test directory seeded for Alice, import `errors`, `go.laravel.com` (`laravel`), `go.laravel.com/config`, `github.com/bowerbird-si/laravel-go-ldap`, and `github.com/bowerbird-si/laravel-go-ldap/laravelldap`.

```go
app, err := laravel.New(laravel.Options{
	Env: config.NewEnv(map[string]string{
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.com",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
		"LDAP_HOST": primaryServer.Addr(),
		"LDAP_BASE_DN": "dc=example,dc=com",
		"LDAP_USERNAME": "cn=svc,dc=example,dc=com",
		"LDAP_PASSWORD": "svc-password",
	}),
	Packages: []laravel.Package{
		laravelldap.New(func(cfg *laravelldap.Config) {
			cfg.TLSCACert = primaryServer.CAPEM()

			audit := ldap.NewConfig(auditServer.Addr())
			audit.TLSMode = ldap.TLSModeLDAPS
			audit.BaseDN = "dc=audit,dc=example,dc=com"
			audit.TLSCACertPEM = auditServer.CAPEM()
			cfg.Connections = map[string]ldap.Config{
				"audit": audit,
			}
		}),
	},
})
if err != nil {
	return err
}
defer app.Close()

appCtx := app.Context(ctx)
auditClient, err := laravelldap.ConnectionFrom(appCtx, "audit")
if err != nil {
	return err
}
_ = auditClient

result, err := laravelldap.Attempt(appCtx, "alice", "alice-password")
if err != nil {
	return err
}
if result == nil {
	return errors.New("LDAP login did not match a valid account")
}
```

**How it works and pitfalls:** `laravelldap.Package.Register` validates all primary and named connections at boot. If a named connection repeats the primary `DefaultConnection` name, or if `LDAP_PASSWORD` is set without `LDAP_USERNAME`, `laravel.New` returns an error matching `ldap.ErrConfiguration` and refuses to start.

## Recipe 3: Resolve nested `memberOf` and reverse `groupOfNames` memberships

**Goal:** Sync a user's directory groups using either recursive `memberOf` traversal (Active Directory / OpenLDAP `memberof` overlay) or reverse group search (standard POSIX / OpenLDAP `groupOfNames`).

**Setup:** Use `ldap.MemberOfGroupOptions` or `ldap.ReverseSearchGroupOptions` with `Client.UserGroups`.

```go
childGroup := "cn=Engineering\\, Core,ou=Groups,dc=example,dc=com"
parentGroup := "cn=All Staff,ou=Groups,dc=example,dc=com"
user := ldap.NewEntry("uid=alice,ou=Users,dc=example,dc=com").
	WithAttr("uid", "alice").
	WithAttr("memberOf", childGroup)

fake := ldaptest.NewMockTransport().
	WithEntry(ldap.NewEntry(childGroup).WithAttr("memberOf", parentGroup)).
	WithEntry(ldap.NewEntry(parentGroup).WithAttr("memberOf", childGroup))

client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
if err != nil {
	return err
}

// 1. Recursive memberOf with cycle detection and decoded RDN names:
memberGroups, err := client.UserGroups(ctx, user, ldap.MemberOfGroupOptions("memberOf", true))
if err != nil {
	return err
}
// memberGroups.Names == []string{"Engineering, Core", "All Staff"}

// 2. Reverse search by member DN:
reverseOpts := ldap.ReverseSearchGroupOptions("member", "groupOfNames")
reverseOpts.BaseDN = "ou=Groups,dc=example,dc=com"
reverseGroups, err := client.UserGroups(ctx, user, reverseOpts)
if err != nil {
	return err
}
_ = reverseGroups
```

**How it works and pitfalls:** Recursive `memberOf` traversal deduplicates normalized whole-RDN DNs so cycles (`child -> parent -> child`) terminate safely, caps depth at `MaxDepth` (default `8`) and total groups at `MaxGroups` (default `256`), and skips missing or referred groups. Check `Truncated` before using the memberships for authorization.

## Recipe 4: Build injection-safe filters and inspect Distinguished Names

**Goal:** Compose compound RFC 4515 filters from untrusted user input and scope the directory search to the users OU.

**Setup:** Import `github.com/bowerbird-si/laravel-go-ldap`.

```go
q := ldap.NewQuery().
	BaseDN("ou=Users,dc=example,dc=com").
	WhereEquals("objectClass", "person").
	OrGroup(func(g *ldap.QueryBuilder) *ldap.QueryBuilder {
		return g.WhereEquals("uid", "alice)(|(uid=*").
			WhereEndsWith("sn", "Doe")
	}).
	Select("cn", "sn").
	Limit(25)

filter, err := q.TryCompile()
if err != nil {
	return err
}
// filter == `(&(objectClass=person)(|(uid=alice\29\28|\28uid=\2a)(sn=*Doe)))`

userDN, err := ldap.ParseDistinguishedName(`cn=Doe\, Alice,ou=Users,dc=example,dc=com`)
if err != nil {
	return err
}
usersOU, err := ldap.ParseDistinguishedName("ou=Users,dc=example,dc=com")
if err != nil {
	return err
}
// userDN.IsDescendantOf(usersOU) == true
```

Set `BaseDN` to the intended OU so the directory server scopes the search. Use `IsDescendantOf` for structural DN comparisons in application code. It compares complete RDNs using the package's normalization rules.

## Recipe 5: Offline tests with `ldaptest.MockTransport` inside `APP_ENV=testing`

**Goal:** Test login flows inside a Laravel for Go application without a directory server while keeping the production fake guard active.

**Setup:** Set `APP_ENV=testing` in the test environment and inject `ldaptest.NewMockTransport()` into `laravelldap.Config.Transport`.

```go
fake := ldaptest.NewMockTransport().
	WithCredential("cn=svc,dc=example,dc=com", "svc-password").
	WithCredential("uid=alice,dc=example,dc=com", "alice-password").
	WithSearchResult("(&(uid=alice))", ldap.NewEntry("uid=alice,dc=example,dc=com").
		WithAttr("uid", "alice").
		WithAttr("cn", "Alice Doe"))

app, err := laravel.New(laravel.Options{
	Env: config.NewEnv(map[string]string{
		"APP_ENV":          "testing",
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.com",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
		"LDAP_HOST":        "ldap.example.com",
		"LDAP_BASE_DN":     "dc=example,dc=com",
		"LDAP_USERNAME":    "cn=svc,dc=example,dc=com",
		"LDAP_PASSWORD":    "svc-password",
	}),
	Packages: []laravel.Package{
		laravelldap.New(func(cfg *laravelldap.Config) {
			cfg.Transport = fake
		}),
	},
})
if err != nil {
	return err
}
defer app.Close()

result, err := laravelldap.Attempt(app.Context(ctx), "alice", "alice-password")
if err != nil || result == nil {
	return fmt.Errorf("expected authenticated user, got err=%v", err)
}
// result.DisplayName == "Alice Doe"
// fake.RecordedBinds() records bind DNs and outcomes without storing passwords.
```

**How it works and pitfalls:** `ldaptest.MockTransport` implements `IsLDAPTestFake() bool`. If `APP_ENV` is anything other than `testing`, `laravelldap.Package.Register` fails closed with `ldap.ErrConfiguration`.

## Next steps

- Review all enforced protections in [Security](security.md).
- Check `ldap.Error` sentinels and common fixes in [Troubleshooting](troubleshooting.md).
