package ldap_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

type scriptedTransport struct {
	*ldaptest.MockTransport
	search func(context.Context, ldap.SearchRequest) (ldap.SearchResponse, error)
}

func (s scriptedTransport) Search(ctx context.Context, req ldap.SearchRequest) (ldap.SearchResponse, error) {
	return s.search(ctx, req)
}

func TestClientEnforcesCustomTransportLimit(t *testing.T) {
	fake := ldaptest.NewMockTransport()
	transport := scriptedTransport{fake, func(_ context.Context, req ldap.SearchRequest) (ldap.SearchResponse, error) {
		if req.SizeLimit != 1 {
			t.Fatalf("size limit: %d", req.SizeLimit)
		}
		return ldap.SearchResponse{Entries: []*ldap.Entry{ldap.NewEntry(userDN), ldap.NewEntry("uid=second,dc=example")}}, nil
	}}
	client, err := ldap.NewWithTransport(testConfig(), transport)
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.SearchResponse(t.Context(), ldap.NewQuery().Limit(1))
	if err != nil || len(out.Entries) != 1 || cap(out.Entries) != 1 || !out.SizeLimitExceeded || fake.UnbindCount() != 1 {
		t.Fatalf("client cap: %+v, %v, unbinds: %d", out, err, fake.UnbindCount())
	}
}

func TestGroupTraversalTruncation(t *testing.T) {
	const group, parent = "cn=Team,dc=example", "cn=Parent,dc=example"
	user := ldap.NewEntry(userDN).WithAttr("memberOf", group)
	opts := ldap.MemberOfGroupOptions("memberOf", true)
	fake := ldaptest.NewMockTransport().WithEntry(ldap.NewEntry(group).WithAttr("memberOf", parent))
	client, err := ldap.NewWithTransport(testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}

	opts.MaxDepth = 1
	out, err := client.UserGroups(t.Context(), user, opts)
	if err != nil || !out.Truncated || len(out.DNs) != 2 || len(fake.RecordedSearches()) != 1 {
		t.Fatalf("depth cap: %+v, %v", out, err)
	}

	opts.Recursive, opts.MaxGroups = false, 1
	out, err = client.UserGroups(t.Context(), user.WithAttr("memberOf", group, group), opts)
	if err != nil || out.Truncated || len(out.DNs) != 1 {
		t.Fatalf("duplicates at group cap: %+v, %v", out, err)
	}
	out, err = client.UserGroups(t.Context(), user.WithAttr("memberOf", group, parent), opts)
	if err != nil || !out.Truncated || len(out.DNs) != 1 {
		t.Fatalf("group cap: %+v, %v", out, err)
	}

	memberships := make([]string, 4097)
	for i := range memberships {
		memberships[i] = group
	}
	memberships[len(memberships)-1] = parent
	opts.MaxGroups = 2
	out, err = client.UserGroups(t.Context(), user.WithAttr("memberOf", memberships...), opts)
	if err != nil || !out.Truncated || len(out.DNs) != 1 {
		t.Fatalf("examined cap: %+v, %v", out, err)
	}
}

func TestReverseGroupsSignalsPartialResults(t *testing.T) {
	const group = "cn=Team,dc=example"
	for _, reply := range []ldap.SearchResponse{
		{Entries: []*ldap.Entry{ldap.NewEntry(group)}, SizeLimitExceeded: true},
		{Entries: []*ldap.Entry{ldap.NewEntry(group)}, ReferralsReceived: true},
	} {
		client, err := ldap.NewWithTransport(testConfig(), scriptedTransport{ldaptest.NewMockTransport(),
			func(context.Context, ldap.SearchRequest) (ldap.SearchResponse, error) { return reply, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := client.UserGroups(t.Context(), ldap.NewEntry(userDN), ldap.ReverseSearchGroupOptions("member", ""))
		if err != nil || !out.Truncated || len(out.DNs) != 1 || out.Names[0] != "Team" {
			t.Fatalf("reverse lookup: %+v, %v", out, err)
		}
	}
}

func TestGroupsShareOneDeadline(t *testing.T) {
	const group, parent = "cn=Team,dc=example", "cn=Parent,dc=example"
	cfg := testConfig()
	cfg.Timeout = 500 * time.Millisecond
	var firstDeadline time.Time
	calls := 0
	transport := scriptedTransport{ldaptest.NewMockTransport(), func(ctx context.Context, _ ldap.SearchRequest) (ldap.SearchResponse, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("group traversal has no deadline")
		}
		calls++
		if calls == 1 {
			firstDeadline = deadline
			return ldap.SearchResponse{Entries: []*ldap.Entry{ldap.NewEntry(group).WithAttr("memberOf", parent)}}, nil
		}
		if deadline != firstDeadline {
			t.Fatal("group traversal replaced its deadline")
		}
		<-ctx.Done()
		// The client must still enforce its deadline if a custom transport returns success.
		return ldap.SearchResponse{Entries: []*ldap.Entry{ldap.NewEntry(parent)}}, nil
	}}
	client, err := ldap.NewWithTransport(cfg, transport)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.UserGroups(t.Context(), ldap.NewEntry(userDN).WithAttr("memberOf", group), ldap.MemberOfGroupOptions("", true))
	if !errors.Is(err, ldap.ErrTimeout) || calls != 2 {
		t.Fatalf("overall deadline: %v, calls=%d", err, calls)
	}
}

func TestDistinguishedNameBuilderSeedPreservesAssertions(t *testing.T) {
	const seed = "cn=Jane+sn=Doe,ou=Users,dc=example"
	source, err := ldap.ParseDistinguishedName(seed)
	if err != nil {
		t.Fatal(err)
	}
	builder := ldap.NewDistinguishedNameBuilder(seed)
	built, err := builder.TryBuild()
	if err != nil || !built.Equal(source) || built.String() != seed {
		t.Fatalf("seeded DN: %s, %v", built, err)
	}
	built = builder.Prepend("uid", "alice").Build()
	parsed, err := ldap.ParseDistinguishedName(built.String())
	if err != nil || !parsed.Equal(built) || !parsed.IsChildOf(source) {
		t.Fatalf("multi-valued serialization: %s, %v", built, err)
	}
	invalid := ldap.NewDistinguishedNameBuilder("bogus").Append("cn", "alice")
	if _, err := invalid.TryBuild(); !errors.Is(err, ldap.ErrInvalidDN) || invalid.Build().String() != "" {
		t.Fatalf("invalid seed accepted: %v", err)
	}
	ber := ldap.NewDistinguishedName("cn=#04024869")
	for _, raw := range []string{`cn=\#04024869`, `cn=\2304024869`} {
		literal := ldap.NewDistinguishedName(raw)
		if ber.Equal(literal) || ber.Normalized() == literal.Normalized() || ber.Name() != literal.Name() {
			t.Fatalf("BER/literal value confused: %s and %s", ber, literal)
		}
	}
	if built := ldap.NewDistinguishedNameBuilder(ber.String()).Build(); !built.Equal(ber) || built.String() != ber.String() {
		t.Fatalf("BER seed changed: %s", built)
	}
}

func TestCoreJSONAndFormatterRedaction(t *testing.T) {
	const canary = "canary-example-839"
	cfg := ldap.Config{
		Hosts:  []string{"ldap.example.com", "[" + canary + "]:389", "ldap://u:" + canary + "@ldap.example.com"},
		BindDN: "cn=" + canary, BaseDN: "dc=" + canary, BindPassword: ldap.NewSecret(canary), TLSCACertPEM: canary, TLSCACertPath: canary,
	}
	req := ldap.SearchRequest{BaseDN: "dc=" + canary, Filter: "(uid=" + canary + ")", Attributes: []string{canary}}
	attr := ldap.TextValue(canary)
	entry := ldap.NewEntry("uid="+canary).WithAttr(canary, canary).WithBinaryAttr("photo", []byte(canary))
	nested := struct {
		Config  *ldap.Config
		Request ldap.SearchRequest
		Entry   *ldap.Entry
		Value   ldap.AttributeValue
	}{&cfg, req, entry, attr}
	for _, value := range []any{cfg, &cfg, req, &req, attr, &attr, *entry, entry, nested} {
		assertSafeEncoding(t, value, canary)
	}
}

func assertSafeEncoding(t *testing.T, value any, canary string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil || strings.Contains(string(encoded), canary) || string(encoded) == "{}" {
		t.Fatalf("unsafe or empty JSON for %T", value)
	}
	for _, verb := range []string{"%+v", "%#v", "%v", "%s", "%q", "%x"} {
		if strings.Contains(fmt.Sprintf(verb, value), canary) {
			t.Fatalf("unsafe formatted %T using %s", value, verb)
		}
	}
}

func TestByteEscapingWithPartialUTF8Ignore(t *testing.T) {
	value := []byte{0xc3, 0xbc, 0xff}
	ignore := []byte{0xc3, 0xff}
	if got := ldap.EscapeBytes(value, ignore, ldap.EscapeAll); got != `\c3\bc\ff` ||
		string(ldap.UnescapeHexBytes(got)) != string(value) {
		t.Fatalf("all-byte escaping did not preserve the encoding: %q", got)
	}
	if got := ldap.EscapeFilterBytes(value, ignore); got != `ü\ff` {
		t.Fatalf("filter escaping did not preserve the encoding: %q", got)
	}
}
