package ldap_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	wire "github.com/go-ldap/ldap/v3"

	"github.com/bowerbird-si/laravel-go-ldap"
	"github.com/bowerbird-si/laravel-go-ldap/ldaptest"
)

func TestAbsoluteDNSNamesAndInvalidDots(t *testing.T) {
	cfg := ldap.NewConfig("ldap.example.com.")
	url, starttls, err := cfg.ResolveEndpoint("ldap.example.com.")
	if err != nil || url != "ldap://ldap.example.com.:389" || !starttls {
		t.Fatalf("absolute DNS failed: url=%q starttls=%v err=%v", url, starttls, err)
	}
	if ldap.RedactHost("ldap.example.com.") != "ldap.example.com." {
		t.Fatalf("RedactHost masked valid absolute DNS name")
	}
	for _, bad := range []string{".", "..", "ldap..example.com", "ldap.example.com..", ".ldap.example.com"} {
		if _, _, err := cfg.ResolveEndpoint(bad); !errors.Is(err, ldap.ErrConfiguration) {
			t.Fatalf("expected ErrConfiguration for %q, got %v", bad, err)
		}
	}
}

func TestGroupRangedAndInvalidAndSizeLimitedReads(t *testing.T) {
	const (
		groupA = "cn=GroupA,ou=Groups,dc=example,dc=com"
		groupB = "cn=GroupB,ou=Groups,dc=example,dc=com"
		groupC = "cn=GroupC,ou=Groups,dc=example,dc=com"
	)

	t.Run("ranged_user_and_group_attributes", func(t *testing.T) {
		user := ldap.NewEntry("uid=alice,dc=example,dc=com").
			WithAttr("memberOf;range=0-0", groupA)
		fake := ldaptest.NewMockTransport().
			WithEntry(ldap.NewEntry(groupA).WithAttr("memberOf;range=0-0", groupB)).
			WithEntry(ldap.NewEntry(groupB))
		client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.UserGroups(t.Context(), user, ldap.MemberOfGroupOptions("memberOf", true))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Truncated || !slices.Equal(got.Names, []string{"GroupA", "GroupB"}) {
			t.Fatalf("ranged memberOf: %+v", got)
		}

		// Complete 0-* range on user with non-recursive lookup is not truncated.
		completeUser := ldap.NewEntry("uid=alice,dc=example,dc=com").
			WithAttr("memberOf;range=0-*", groupA)
		got, err = client.UserGroups(t.Context(), completeUser, ldap.MemberOfGroupOptions("memberOf", false))
		if err != nil {
			t.Fatal(err)
		}
		if got.Truncated || !slices.Equal(got.Names, []string{"GroupA"}) {
			t.Fatalf("complete range: %+v", got)
		}
	})

	t.Run("undecodable_and_invalid_member_dns_mark_truncated", func(t *testing.T) {
		user := ldap.NewEntry("uid=alice,dc=example,dc=com")
		user.InsertValues("memberOf",
			ldap.TextValue(groupA),
			ldap.BinaryValue([]byte{0xff, 0xfe}),
			ldap.TextValue("not-a-valid-dn"),
		)
		fake := ldaptest.NewMockTransport()
		client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.UserGroups(t.Context(), user, ldap.MemberOfGroupOptions("memberOf", false))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Truncated || !slices.Equal(got.Names, []string{"GroupA"}) {
			t.Fatalf("invalid memberOf: %+v", got)
		}
	})

	t.Run("reverse_search_malformed_entry_dn_marks_truncated", func(t *testing.T) {
		user := ldap.NewEntry("uid=alice,dc=example,dc=com")
		fake := ldaptest.NewMockTransport().
			WithSearchResult("(member=uid=alice,dc=example,dc=com)",
				ldap.NewEntry(groupA).WithAttr("cn", "GroupA"),
				ldap.NewEntry("malformed-group-dn").WithAttr("cn", "Bad"),
			)
		client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.UserGroups(t.Context(), user, ldap.ReverseSearchGroupOptions("member", ""))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Truncated || !slices.Equal(got.Names, []string{"GroupA"}) {
			t.Fatalf("reverse malformed DN: %+v", got)
		}
	})

	t.Run("recursive_base_read_size_limit_exceeded_omits_and_truncates", func(t *testing.T) {
		server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
			TLSMode: ldap.TLSModePlain,
			Search: func(req ldap.SearchRequest, _ string) ldaptest.SearchReply {
				switch req.BaseDN {
				case groupA:
					return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(groupA)}}
				case groupC:
					return ldaptest.SearchReply{Entries: []*ldap.Entry{ldap.NewEntry(groupC)}, Code: 4}
				default:
					return ldaptest.SearchReply{}
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()

		cfg := ldap.NewConfig(server.Addr())
		cfg.TLSMode = ldap.TLSModePlain
		cfg.Timeout = 30 * time.Second
		client, err := ldap.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Unbind(t.Context()) }()

		user := ldap.NewEntry("uid=alice,dc=example,dc=com").WithAttr("memberOf", groupA, groupC)
		got, err := client.UserGroups(t.Context(), user, ldap.MemberOfGroupOptions("memberOf", true))
		if err != nil {
			t.Fatalf("UserGroups returned error on size-limited base read: %v", err)
		}
		if !got.Truncated || !slices.Equal(got.DNs, []string{groupA}) {
			t.Fatalf("size-limited recursive read: %+v", got)
		}
	})
}

func TestWireStructuralOverheadAndContradictoryReferral(t *testing.T) {
	t.Run("structural_overhead_budget_catches_empty_value_flood", func(t *testing.T) {
		// Each entry has 100 attributes with 100 empty values (~326 KB overhead per entry).
		// 110 entries exceed the 32 MiB search decoded budget even though payload bytes are tiny.
		makeFloodEntry := func() *ldap.Entry {
			e := ldap.NewEntry("uid=a,dc=example")
			emptyVals := make([]string, 100)
			for i := range 100 {
				e.WithAttr("a"+string(rune('a'+i/26))+string(rune('a'+i%26)), emptyVals...)
			}
			return e
		}
		entries := make([]*ldap.Entry, 110)
		for i := range entries {
			entries[i] = makeFloodEntry()
		}
		server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
			TLSMode: ldap.TLSModePlain,
			Search: func(ldap.SearchRequest, string) ldaptest.SearchReply {
				return ldaptest.SearchReply{Entries: entries}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()

		cfg := ldap.NewConfig(server.Addr())
		cfg.TLSMode = ldap.TLSModePlain
		cfg.Timeout = 30 * time.Second
		client, err := ldap.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Unbind(t.Context()) }()

		resp, err := client.SearchResponse(t.Context(), ldap.NewQuery().WhereEquals("uid", "a"))
		if !errors.Is(err, ldap.ErrProtocol) || len(resp.Entries) != 0 {
			t.Fatalf("expected ErrProtocol with empty entries on empty-value flood, got entries=%d err=%v", len(resp.Entries), err)
		}
	})

	t.Run("contradictory_success_with_referral_field_rejected", func(t *testing.T) {
		// Send one valid SearchResultEntry followed by a SearchResultDone with code=0 (success) AND [3] referral field.
		entryOp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, wire.ApplicationSearchResultEntry, nil, "")
		entryOp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=alice,dc=example", ""))
		entryOp.AppendChild(ber.NewSequence(""))
		entryMsg := ber.NewSequence("")
		entryMsg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
		entryMsg.AppendChild(entryOp)

		done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, wire.ApplicationSearchResultDone, nil, "")
		done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		ref := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "")
		ref.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://other.example.com", ""))
		done.AppendChild(ref)

		doneMsg := ber.NewSequence("")
		doneMsg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
		doneMsg.AppendChild(done)

		wireBytes := append(entryMsg.Bytes(), doneMsg.Bytes()...)

		server, err := ldaptest.NewMockServer(ldaptest.MockServerConfig{
			TLSMode: ldap.TLSModePlain,
			Search: func(ldap.SearchRequest, string) ldaptest.SearchReply {
				return ldaptest.SearchReply{Malformed: wireBytes}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()

		cfg := ldap.NewConfig(server.Addr())
		cfg.TLSMode = ldap.TLSModePlain
		cfg.Timeout = 30 * time.Second
		client, err := ldap.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Unbind(t.Context()) }()

		if _, err := client.FindUser(t.Context(), ldap.NewQuery().WhereEquals("uid", "alice")); !errors.Is(err, ldap.ErrProtocol) {
			t.Fatalf("expected ErrProtocol on contradictory referral field, got %v", err)
		}
	})
}

func TestClippedCustomTransportCopiesPrefix(t *testing.T) {
	extra := ldap.NewEntry("uid=extra,dc=example")
	tr := &excessEntryTransport{entries: []*ldap.Entry{ldap.NewEntry("uid=one,dc=example"), extra}}
	client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), tr)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.SearchResponse(t.Context(), ldap.NewQuery().Limit(1))
	if err != nil || !resp.SizeLimitExceeded || len(resp.Entries) != 1 || cap(resp.Entries) != 1 {
		t.Fatalf("unexpected clipped response: %+v err=%v", resp, err)
	}
	// Mutating the transport's slice must not affect the copied result.
	tr.entries[0] = extra
	if resp.Entries[0].DN() != "uid=one,dc=example" {
		t.Fatalf("clipped slice shared backing array with transport")
	}
}

type excessEntryTransport struct {
	session ldap.TransportSession
	entries []*ldap.Entry
}

func (t *excessEntryTransport) Session() *ldap.TransportSession            { return &t.session }
func (t *excessEntryTransport) Bind(context.Context, string, string) error { return nil }
func (t *excessEntryTransport) BindAnonymous(context.Context) error        { return nil }
func (t *excessEntryTransport) Unbind(context.Context) error               { return nil }
func (t *excessEntryTransport) Search(context.Context, ldap.SearchRequest) (ldap.SearchResponse, error) {
	return ldap.SearchResponse{Entries: t.entries}, nil
}

func TestMemberRangeContinuation(t *testing.T) {
	const dn = "uid=test,dc=example"
	const a = "cn=A,dc=example"
	const b = "cn=B,dc=example"
	user := ldap.NewEntry(dn).WithAttr("memberOf;range=0-0", a)
	for _, tc := range []struct {
		name, key               string
		values                  []string
		maxGroups, reads, count int
		truncated               bool
	}{
		{"complete", "memberOf;range=1-*", []string{b}, 2, 1, 2, false},
		{"duplicate final", "memberOf;range=1-*", []string{a}, 2, 1, 1, false},
		{"repeated", "memberOf;range=0-0", []string{b}, 3, 1, 1, true},
		{"empty", "memberOf;range=1-*", nil, 3, 1, 1, true},
		{"missing final", "memberOf;range=1-1", []string{b}, 3, 2, 2, true},
		{"gap", "memberOf;range=2-*", []string{b}, 3, 1, 1, true},
		{"limit", "memberOf;range=1-*", []string{b}, 1, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := ldaptest.NewMockTransport().WithEntry(ldap.NewEntry(dn).WithAttr(tc.key, tc.values...))
			client, err := ldap.NewWithTransport(ldap.NewConfig("ldap.example.com"), fake)
			if err != nil {
				t.Fatal(err)
			}
			opts := ldap.MemberOfGroupOptions("memberOf", false)
			opts.MaxGroups = tc.maxGroups
			got, err := client.UserGroups(t.Context(), user, opts)
			reads := fake.RecordedSearches()
			if err != nil || len(reads) != tc.reads || got.Truncated != tc.truncated || len(got.DNs) != tc.count {
				t.Fatalf("groups=%+v reads=%d err=%v", got, len(reads), err)
			}
			if len(reads) > 0 && !slices.Equal(reads[0].Attributes, []string{"memberof;range=1-*"}) {
				t.Fatal(reads[0].Attributes)
			}
		})
	}
}
