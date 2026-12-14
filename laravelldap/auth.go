package laravelldap

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/bowerbird-si/laravel-go-ldap"
)

// UserMapping configures the BookStack-style profile returned by Authenticator.
type UserMapping struct {
	// UserFilter contains a {user} or ${user} placeholder in an assertion value.
	UserFilter string
	// IDAttribute selects the identifier, with optional BIN; hexadecimal encoding.
	IDAttribute string
	// EmailAttribute selects the email attribute.
	EmailAttribute string
	// DisplayNameAttribute can combine attributes such as givenName|sn.
	DisplayNameAttribute string
	// ThumbnailAttribute selects an optional binary thumbnail.
	ThumbnailAttribute string
	// GroupAttribute supplies the default membership attribute for GroupOptions.
	GroupAttribute string
	// SyncGroups enables group lookup.
	SyncGroups bool
	// GroupOptions controls membership lookup. A zero value selects recursive memberOf traversal.
	GroupOptions ldap.GroupQueryOptions
}

// DefaultUserMapping looks up users by uid and maps uid, mail, and cn.
func DefaultUserMapping() UserMapping {
	return UserMapping{
		UserFilter:           "(&(uid={user}))",
		IDAttribute:          "uid",
		EmailAttribute:       "mail",
		DisplayNameAttribute: "cn",
		GroupAttribute:       "memberOf",
		GroupOptions:         ldap.MemberOfGroupOptions("", true),
	}
}

// AuthResult is the LDAP profile returned by Attempt or FindUser.
type AuthResult struct {
	// Entry is the directory entry returned with the requested attributes.
	Entry *ldap.Entry
	// DN is the user's distinguished name.
	DN string
	// UID is the mapped identifier, or the DN if the attribute is absent.
	UID string
	// DisplayName is the mapped name, with fallbacks to cn and the DN.
	DisplayName string
	// Email is the mapped email attribute, if present.
	Email string
	// Groups contains resolved group names when group lookup is enabled.
	Groups []string
	// GroupDNs contains resolved group DNs when group lookup is enabled.
	GroupDNs []string
	// GroupsTruncated indicates that some group memberships could not be verified or explored.
	GroupsTruncated bool
	// Thumbnail contains a copy of the configured binary attribute, if present.
	Thumbnail []byte
}

// String shows profile metadata with all directory values redacted.
func (r AuthResult) String() string {
	return fmt.Sprintf("laravelldap.AuthResult{Entry:%s, DN:%s, UID:%s, DisplayName:%s, Email:%s, Groups:%d, GroupDNs:%d, ThumbnailBytes:%d, GroupsTruncated:%t}",
		redacted, redacted, redacted, redacted, redacted, len(r.Groups), len(r.GroupDNs), len(r.Thumbnail), r.GroupsTruncated)
}

// GoString shows redacted profile metadata.
func (r AuthResult) GoString() string { return r.String() }

// Format writes redacted metadata for all fmt verbs.
func (r AuthResult) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// MarshalJSON emits redacted metadata.
func (r AuthResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		EntryPresent                     bool
		DN, UID, DisplayName, Email      string
		Groups, GroupDNs, ThumbnailBytes int
		GroupsTruncated                  bool
	}{r.Entry != nil, redacted, redacted, redacted, redacted, len(r.Groups), len(r.GroupDNs), len(r.Thumbnail), r.GroupsTruncated})
}

// LogValue shows redacted profile metadata to slog.
func (r AuthResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// Authenticator combines LdapRecord's LdapUserAuthenticator::attempt with
// BookStack's LDAP profile and group mapping.
type Authenticator struct {
	client  *ldap.Client
	mapping UserMapping
}

// NewAuthenticator creates an authenticator using client and mapping.
func NewAuthenticator(client *ldap.Client, mapping UserMapping) *Authenticator {
	return &Authenticator{client: client, mapping: mapping}
}

// Client returns the underlying LDAP client.
func (a *Authenticator) Client() *ldap.Client { return a.client }

// Mapping returns a copy of the active user mapping.
func (a *Authenticator) Mapping() UserMapping { return a.mapping }

// Attempt checks a login as in LdapUserAuthenticator::attempt and maps the
// authenticated entry. A missing user or wrong password returns nil, nil.
func (a *Authenticator) Attempt(ctx context.Context, username, password string) (*AuthResult, error) {
	if a.client == nil {
		return nil, invalidConfig("authenticator requires an LDAP client")
	}
	if a.mapping.SyncGroups {
		entry, groups, err := a.client.AuthenticateUserWithGroups(
			ctx, a.mapping.UserFilter, username, password, a.mapping.groupOptions(), a.requestedAttributes()...,
		)
		if err != nil || entry == nil {
			return nil, err
		}
		return a.buildResult(entry, groups), nil
	}
	entry, err := a.client.AuthenticateUser(ctx, a.mapping.UserFilter, username, password, a.requestedAttributes()...)
	if err != nil || entry == nil {
		return nil, err
	}
	return a.buildResult(entry, ldap.ResolvedGroups{}), nil
}

// FindUser maps the sole matching entry using the service account. It does
// not check the user's password and returns nil, nil when no entry matches.
func (a *Authenticator) FindUser(ctx context.Context, username string) (*AuthResult, error) {
	if a.client == nil {
		return nil, invalidConfig("authenticator requires an LDAP client")
	}
	if a.mapping.SyncGroups {
		entry, groups, err := a.client.FindUserAsServiceWithGroups(
			ctx, a.mapping.UserFilter, username, a.mapping.groupOptions(), a.requestedAttributes()...,
		)
		if err != nil || entry == nil {
			return nil, err
		}
		return a.buildResult(entry, groups), nil
	}
	entry, err := a.client.FindUserAsServiceByFilter(ctx, a.mapping.UserFilter, username, a.requestedAttributes()...)
	if err != nil || entry == nil {
		return nil, err
	}
	return a.buildResult(entry, ldap.ResolvedGroups{}), nil
}

func (a *Authenticator) requestedAttributes() []string {
	mapping := a.mapping
	attrs := []string{"cn"}
	appendAttribute := func(name string) {
		name = strings.TrimPrefix(strings.TrimSpace(name), "BIN;")
		if name == "" {
			return
		}
		for _, attribute := range attrs {
			if strings.EqualFold(name, attribute) {
				return
			}
		}
		attrs = append(attrs, name)
	}
	appendAttribute(mapping.IDAttribute)
	appendAttribute(mapping.EmailAttribute)
	for attr := range strings.SplitSeq(mapping.DisplayNameAttribute, "|") {
		appendAttribute(attr)
	}
	appendAttribute(mapping.ThumbnailAttribute)
	if mapping.SyncGroups {
		options := mapping.groupOptions()
		switch options.Strategy {
		case ldap.GroupStrategyMemberOf:
			appendAttribute(options.Attribute)
		case ldap.GroupStrategyReverseSearch:
			appendAttribute(options.UserMatchAttribute)
		}
	}
	return attrs
}

func (m UserMapping) groupOptions() ldap.GroupQueryOptions {
	options := m.GroupOptions
	if options == (ldap.GroupQueryOptions{}) {
		options = ldap.MemberOfGroupOptions("", true)
	}
	options.Attribute = cmp.Or(options.Attribute, m.GroupAttribute, "memberOf")
	return options
}

func (a *Authenticator) buildResult(entry *ldap.Entry, groups ldap.ResolvedGroups) *AuthResult {
	mapping := a.mapping
	dn := entry.DN()
	uid, ok := entry.GetProperty(strings.TrimSpace(mapping.IDAttribute))
	if !ok || strings.TrimSpace(uid) == "" {
		uid = dn
	}
	email, _ := entry.GetProperty(strings.TrimSpace(mapping.EmailAttribute))
	result := &AuthResult{
		Entry:       entry,
		DN:          dn,
		UID:         uid,
		DisplayName: displayName(entry, mapping.DisplayNameAttribute),
		Email:       email,
	}
	if attr := strings.TrimPrefix(strings.TrimSpace(mapping.ThumbnailAttribute), "BIN;"); attr != "" {
		result.Thumbnail = entry.GetBinaryFirst(attr)
	}
	if mapping.SyncGroups {
		result.Groups, result.GroupDNs, result.GroupsTruncated = groups.Names, groups.DNs, groups.Truncated
	}
	return result
}

func displayName(entry *ldap.Entry, attributes string) string {
	var parts []string
	for attribute := range strings.SplitSeq(attributes, "|") {
		if value, _ := entry.GetProperty(strings.TrimSpace(attribute)); strings.TrimSpace(value) != "" {
			parts = append(parts, value)
		}
	}
	if len(parts) != 0 {
		return strings.Join(parts, " ")
	}
	if cn, _ := entry.GetFirst("cn"); strings.TrimSpace(cn) != "" {
		return cn
	}
	return cmp.Or(entry.DistinguishedName().FirstValue(), entry.DN())
}
