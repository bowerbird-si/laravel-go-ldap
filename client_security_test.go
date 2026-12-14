package ldap_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

const (
	serviceDN       = "cn=service,dc=example,dc=com"
	userDN          = "uid=alice,dc=example,dc=com"
	servicePassword = "synthetic-service-token"
	userPassword    = "synthetic-user-token"
	userFilter      = "(uid=alice)"
)

func testConfig() ldap.Config {
	c := ldap.NewConfig("ldap.example.com")
	c.BaseDN, c.BindDN, c.BindPassword = "dc=example,dc=com", serviceDN, ldap.NewSecret(servicePassword)
	return c
}

func testClient(t *testing.T, transport ldap.Transport) *ldap.Client {
	t.Helper()
	c, err := ldap.NewWithTransport(testConfig(), transport)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func authFake() *ldaptest.MockTransport {
	return ldaptest.NewMockTransport().WithCredential(serviceDN, servicePassword).
		WithCredential(userDN, userPassword).WithSearchResult(userFilter, ldap.NewEntry(userDN))
}

func TestBindGuards(t *testing.T) {
	fake := authFake()
	client := testClient(t, fake)
	wire, err := ldap.NewWireTransport(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	binders := map[string]func(context.Context, string, string) error{
		"client": client.BindUser, "transport": wire.Bind,
	}
	for name, bind := range binders {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				dn, password string
				want         error
			}{
				{"", userPassword, ldap.ErrUsernameRequired},
				{" \t", userPassword, ldap.ErrUsernameRequired},
				{"cn=a\x00b", userPassword, ldap.ErrUsernameRequired},
				{userDN, "", ldap.ErrPasswordRequired},
				{userDN, "a\x00b", ldap.ErrPasswordRequired},
			} {
				if err := bind(t.Context(), tc.dn, tc.password); !errors.Is(err, tc.want) {
					t.Fatalf("bind: %v, want %v", err, tc.want)
				}
			}
		})
	}
	if _, err := client.AuthenticateUser(t.Context(), "(uid={user})", "alice", ""); !errors.Is(err, ldap.ErrPasswordRequired) {
		t.Fatal(err)
	}
	if _, err := client.AuthenticateUser(t.Context(), "(uid={user})", "a\x00b", userPassword); !errors.Is(err, ldap.ErrUsernameRequired) {
		t.Fatal(err)
	}
	if _, err := client.AuthenticateQuery(t.Context(), ldap.NewQuery(), "a\x00b"); !errors.Is(err, ldap.ErrPasswordRequired) {
		t.Fatal(err)
	}
	if len(fake.RecordedBinds()) != 0 {
		t.Fatal("guard contacted transport")
	}
	cfg := testConfig()
	cfg.BindDN = ""
	if _, err := ldap.NewWithTransport(cfg, fake); !errors.Is(err, ldap.ErrConfiguration) {
		t.Fatal(err)
	}
	cfg = testConfig()
	cfg.BindPassword = ldap.Secret{}
	c, err := ldap.NewWithTransport(cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.BindService(t.Context()); !errors.Is(err, ldap.ErrPasswordRequired) {
		t.Fatal(err)
	}
	if len(fake.RecordedBinds()) != 0 {
		t.Fatal("missing service password caused a bind")
	}
}

func TestOfflineAuthenticationAndLimits(t *testing.T) {
	fake := authFake()
	client := testClient(t, fake)
	entry, err := client.AuthenticateUser(t.Context(), "(uid={user})", "alice", userPassword, "BIN;objectGUID")
	if err != nil || entry == nil || entry.DN() != userDN || fake.BoundAs() != serviceDN {
		t.Fatalf("authentication: %v %v", entry, err)
	}
	binds := fake.RecordedBinds()
	if len(binds) != 3 || binds[1].DN != userDN || binds[2].DN != serviceDN {
		t.Fatalf("unexpected binds: %v", binds)
	}
	search := fake.RecordedSearches()[0]
	if search.SizeLimit != 2 || search.BoundAs != serviceDN || !reflect.DeepEqual(search.Attributes, []string{"objectGUID"}) {
		t.Fatal(search)
	}
	entry, err = client.AuthenticateQuery(t.Context(), ldap.NewQuery().Where("uid", "alice"), "synthetic-wrong-password")
	if err != nil || entry != nil || fake.BoundAs() != serviceDN {
		t.Fatalf("wrong password: %v %v", entry, err)
	}

	if _, err := client.Search(t.Context(), ldap.NewQuery()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Search(t.Context(), ldap.NewQuery().Limit(ldap.UnlimitedSizeLimit)); err != nil {
		t.Fatal(err)
	}
	searches := fake.RecordedSearches()
	if searches[len(searches)-2].SizeLimit != ldap.DefaultSizeLimit || searches[len(searches)-1].SizeLimit != ldap.UnlimitedSizeLimit {
		t.Fatal("wrong search limits")
	}
}

func TestSingleMatchFailsClosed(t *testing.T) {
	q := ldap.NewQuery().WhereEquals("uid", "alice").Limit(1)
	first, second := ldap.NewEntry(userDN), ldap.NewEntry("uid=alice,ou=other,dc=example")
	for _, tc := range []struct {
		name    string
		entries []*ldap.Entry
		partial bool
		want    error
	}{
		{"ambiguous", []*ldap.Entry{first, second}, false, ldap.ErrAmbiguousUser},
		{"partial-one", []*ldap.Entry{first}, true, ldap.ErrSearchFailed},
		{"partial-zero", nil, true, ldap.ErrSearchFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := authFake()
			if tc.partial {
				fake.WithPartialSearchResult(userFilter, tc.entries...)
			} else {
				fake.WithSearchResult(userFilter, tc.entries...)
			}
			client := testClient(t, fake)
			_, err := client.FindUser(t.Context(), q)
			checkLookupError(t, err, tc.want)
			_, err = client.AuthenticateQuery(t.Context(), q, userPassword)
			checkLookupError(t, err, tc.want)
			for _, req := range fake.RecordedSearches() {
				if req.SizeLimit != 2 {
					t.Fatalf("unsafe lookup limit %d", req.SizeLimit)
				}
			}
			if len(fake.RecordedBinds()) != 1 {
				t.Fatal("lookup attempted user bind")
			}
			if _, err := client.Search(t.Context(), q); err != nil {
				t.Fatal(err)
			}
			searches := fake.RecordedSearches()
			if searches[len(searches)-1].SizeLimit != 1 {
				t.Fatal("lookup mutated caller query")
			}
		})
	}
}

func checkLookupError(t *testing.T, err, want error) {
	t.Helper()
	var typed *ldap.Error
	if !errors.Is(err, want) || !errors.As(err, &typed) {
		t.Fatalf("lookup: %v, want %v", err, want)
	}
	if want == ldap.ErrSearchFailed && (!typed.HasCode || typed.Code != 4) {
		t.Fatal(typed)
	}
	if want == ldap.ErrAmbiguousUser && typed.Count != 2 {
		t.Fatal(typed)
	}
}

func waitForEvent(t *testing.T, event func() bool) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for !event() {
		select {
		case <-deadline.C:
			t.Fatal("event did not occur")
		case <-poll.C:
		}
	}
}

func TestCancellationAndSharedSession(t *testing.T) {
	for _, test := range []struct {
		name, stalled     string
		occurrence, binds int
		applied           bool
	}{
		{"during_user_bind", userDN, 1, 2, true},
		{"during_service_rebind", serviceDN, 2, 3, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := authFake().WithStalledBind(test.stalled, test.occurrence, test.applied)
			auth, other := testClient(t, fake), testClient(t, fake)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			authDone := make(chan error, 1)
			go func() {
				_, err := auth.AuthenticateQuery(ctx, ldap.NewQuery().Where("uid", "alice"), userPassword)
				authDone <- err
			}()
			waitForEvent(t, func() bool { return len(fake.RecordedBinds()) == test.binds })
			if fake.BoundAs() != userDN {
				t.Fatal("expected applied user bind")
			}

			blocked, release := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer release()
			if _, err := other.Search(blocked, ldap.NewQuery()); !errors.Is(err, ldap.ErrTimeout) {
				t.Fatalf("concurrent search: %v", err)
			}
			if len(fake.RecordedSearches()) != 1 {
				t.Fatal("search interleaved with auth")
			}
			done := make(chan error, 1)
			go func() { _, err := other.Search(t.Context(), ldap.NewQuery()); done <- err }()
			cancel()
			if err := <-authDone; !errors.Is(err, context.Canceled) {
				t.Fatalf("authentication: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			searches := fake.RecordedSearches()
			if fake.UnbindCount() == 0 || searches[len(searches)-1].BoundAs != "" {
				t.Fatal("identity leaked across clients")
			}
		})
	}
}

func TestRDNStructureAndFilterGuards(t *testing.T) {
	multi := ldap.NewDistinguishedName("cn=a+uid=B,dc=example")
	reordered := ldap.NewDistinguishedName("UID=b+CN=A,dc=Example")
	literal := ldap.NewDistinguishedName(`cn=a\+uid\=b,dc=example`)
	if !multi.Equal(reordered) || multi.Normalized() != reordered.Normalized() ||
		multi.Equal(literal) || multi.Normalized() == literal.Normalized() {
		t.Fatal("RDN assertion boundaries lost")
	}
	child := ldap.NewDistinguishedName("cn=child," + multi.String())
	if !child.IsChildOf(child.ParentDN()) || child.IsChildOf(literal) || !child.IsDescendantOf(multi) {
		t.Fatal("invalid structural relation")
	}

	builder := ldap.NewDistinguishedNameBuilder().Append("cn=x,ou=Admins,dc", "example")
	if _, err := builder.TryBuild(); !errors.Is(err, ldap.ErrInvalidDN) || !builder.Build().IsEmpty() {
		t.Fatal("builder allowed invalid attribute")
	}
	for _, attribute := range []string{"1", "1.02", " a b ", "1..2"} {
		if _, err := ldap.NewDistinguishedNameBuilder().Append(attribute, "a").TryBuild(); !errors.Is(err, ldap.ErrInvalidDN) {
			t.Fatal(attribute, err)
		}
	}
	if d, err := ldap.ParseDistinguishedName(`cn=a\ `); err != nil || d.Name() != "a " {
		t.Fatalf("escaped edge: %q, %v", d.Name(), err)
	}
	if got := ldap.EscapeDNWithIgnore(" a\x00 ", " \x00"); got != `\20a\00\20` {
		t.Fatal(got)
	}
	if got := ldap.EscapeValue("é", string([]byte{0xc3}), ldap.EscapeAll); got != `\c3\a9` {
		t.Fatal(got)
	}
	if got := ldap.EscapeFilterValue("\xff"); got != `\ff` || !utf8.ValidString(got) {
		t.Fatal(got)
	}
	got, err := ldap.RenderUserFilter("(&(uid=${user})(cn={user}))", "{user}${user}*")
	if err != nil || got != `(&(uid={user}${user}\2a)(cn={user}${user}\2a))` {
		t.Fatalf("template: %q %v", got, err)
	}
	for _, bad := range []string{"", "(uid=static)", "(uid={user}\x00)", `(uid=\{user})`, "({user}=x)", "(uid={user})(cn=x)"} {
		if _, err := ldap.RenderUserFilter(bad, "af"); !errors.Is(err, ldap.ErrInvalidFilter) {
			t.Fatalf("accepted invalid template %q", bad)
		}
	}
	if _, err := ldap.NewQuery().WhereEquals("uid)(cn", "x").TryCompile(); !errors.Is(err, ldap.ErrInvalidFilter) {
		t.Fatal(err)
	}
}

func TestEntryIdentifiersAndRedaction(t *testing.T) {
	entry := ldap.NewEntry(userDN).WithAttr("Cn", "Alice Doe").WithBinaryAttr("objectGUID", []byte{
		0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	}).WithBinaryAttr("entryUUID", []byte("0123456789abcdef"))
	if name, ok := entry.GetFirst("CN"); !ok || name != "Alice Doe" {
		t.Fatal(entry)
	}
	if got, ok := entry.GetProperty("BIN;OBJECTGUID"); !ok || got != "ff0102030405060708090a0b0c0d0e0f" {
		t.Fatal(got)
	}
	if g, err := entry.ObjectGUID(); err != nil || g.String() != "030201ff-0504-0706-0809-0a0b0c0d0e0f" {
		t.Fatal(g, err)
	}
	if u, err := entry.EntryUUID(); err != nil || u != "30313233-3435-3637-3839-616263646566" {
		t.Fatal(u, err)
	}
	entry.WithAttr("entryUUID", "invalid")
	if _, err := entry.EntryUUID(); !errors.Is(err, ldap.ErrInvalidGUID) {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.Hosts = []string{"ldap://service:synthetic-url-token@example.com", "ldap://example.com/synthetic-path-token"}
	cfg.TLSCACertPEM = "synthetic-ca-token"
	req := ldap.SearchRequest{BaseDN: userDN, Filter: "(&(uid=synthetic-filter-token)(cn=Alice Doe))", Attributes: []string{"cn"}}
	secret := ldap.NewSecret(servicePassword)
	rawJSON, err := json.Marshal(secret)
	if err != nil || string(rawJSON) != `"[REDACTED]"` {
		t.Fatalf("secret JSON: %s %v", rawJSON, err)
	}
	rawText, err := secret.MarshalText()
	if err != nil || string(rawText) != "[REDACTED]" {
		t.Fatal("secret text encoding")
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	for _, object := range []any{secret, cfg, req, entry, ldap.TextValue("Alice Doe"), authFake()} {
		logger.Info("test", "object", object)
		fmt.Fprintf(&logs, "%v %+v %#v %s\n", object, object, object, object)
	}
	for _, marker := range []string{servicePassword, userPassword, userDN, "Alice Doe", "synthetic-url-token", "synthetic-path-token", "synthetic-ca-token", "synthetic-filter-token"} {
		if strings.Contains(logs.String(), marker) {
			t.Fatalf("logs exposed %q", marker)
		}
	}
	if cfg.Validate() == nil || strings.Contains(cfg.Validate().Error(), "synthetic-") {
		t.Fatal("unsafe validation error")
	}
	if got := ldap.RedactFilter(req.Filter); got != "(&(uid=?)(cn=?))" {
		t.Fatal(got)
	}
	copy := secret
	secret.Clear()
	if !secret.IsEmpty() || copy.Value() != "" {
		t.Fatal("secret buffer was not cleared")
	}
}

func TestGroupTraversal(t *testing.T) {
	const (
		direct = "cn=Direct,dc=example"
		parent = `cn=Engineering\, Core,dc=example`
		deep   = "cn=Deep,dc=example"
	)
	user := ldap.NewEntry(userDN).WithAttr("memberOf", direct, "CN=DIRECT,dc=example", "invalid", "cn=no\x00pe,dc=example")
	fake := authFake().
		WithEntry(ldap.NewEntry(direct).WithAttr("memberof", parent, "CN=DIRECT,dc=example")).
		WithEntry(ldap.NewEntry(parent).WithAttr("memberof", deep, direct))
	client := testClient(t, fake)
	options := ldap.MemberOfGroupOptions("memberOf", true)
	options.MaxDepth = 1
	res, err := client.UserGroups(t.Context(), user, options)
	if err != nil || !reflect.DeepEqual(res.DNs, []string{direct, parent}) ||
		!reflect.DeepEqual(res.Names, []string{"Direct", "Engineering, Core"}) || len(fake.RecordedSearches()) != 1 {
		t.Fatalf("depth cap: %+v %v", res, err)
	}
	options.MaxDepth, options.MaxGroups = 8, 2
	res, err = client.UserGroups(t.Context(), user, options)
	if err != nil || len(res.DNs) != 2 {
		t.Fatalf("size cap: %+v %v", res, err)
	}

	reverse := ldap.ReverseSearchGroupOptions("member", "groupOfNames")
	reverse.MaxGroups = 3
	fake.WithDefaultSearchResults(ldap.NewEntry(direct).WithAttr("CN", "Explicit"), ldap.NewEntry(parent), ldap.NewEntry("invalid"), ldap.NewEntry(deep))
	res, err = client.UserGroups(t.Context(), user, reverse)
	if err != nil || !reflect.DeepEqual(res.Names, []string{"Explicit", "Engineering, Core"}) {
		t.Fatalf("reverse results: %+v %v", res, err)
	}
	searches := fake.RecordedSearches()
	last := searches[len(searches)-1]
	if last.SizeLimit != 3 || last.Filter != "(&(member="+userDN+")(objectClass=groupOfNames))" {
		t.Fatal(last)
	}
}
