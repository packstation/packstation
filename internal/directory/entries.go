package directory

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

func (d *Directory) idAttribute() string {
	if d.ActiveDirectory {
		return "objectGUID"
	}
	return "entryUUID"
}

func (d *Directory) groupID() string {
	if d.ActiveDirectory {
		return "objectSid" // tokenGroups has only these
	}
	return "entryUUID"
}

func (d *Directory) groupName() string {
	if d.ActiveDirectory {
		return "sAMAccountName"
	}
	return "cn"
}

// find returns the only entry of a user with a value.
func (d *Directory) find(c *conn, name, value string) (*ldap.Entry, error) {
	entries, err := c.search(d.BaseDN, ldap.ScopeWholeSubtree, "(&"+d.Filter+"("+name+"="+ldap.EscapeFilter(value)+"))", 2, d.userAttributes()...)
	switch {
	case len(entries) > 1 && (err == nil || ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)):
		return nil, ErrAmbiguous
	case err != nil:
		return nil, d.below(d.BaseDN, err)
	case len(entries) == 0:
		return nil, ErrNotFound
	}
	return entries[0], nil
}

// below returns the error of a search below a DN of the settings.
func (d *Directory) below(dn string, err error) error {
	if !ldap.IsErrorAnyOf(err, ldap.LDAPResultNoSuchObject, ldap.LDAPResultInsufficientAccessRights) {
		return noAnswer(err)
	}
	setting := "baseDn"
	if dn != d.BaseDN {
		setting = "groupBaseDn"
	}
	return noAnswer(&BaseError{setting, dn})
}

// base checks that a search below a DN of the settings is possible. It does not ask for the entry: an account may be allowed to
// read only what is below it.
func (d *Directory) base(c *conn, dn string) error {
	if _, err := c.search(dn, ldap.ScopeBaseObject, "(objectClass=*)", 0, "1.1"); err != nil {
		return d.below(dn, err)
	}
	return nil
}

// bases checks the DNs without which nobody can sign in.
func (d *Directory) bases(c *conn) error {
	if err := d.base(c, d.BaseDN); err != nil || d.ActiveDirectory || d.GroupBaseDN == d.BaseDN {
		return err
	}
	return d.base(c, d.GroupBaseDN)
}

func (d *Directory) userAttributes() []string {
	if d.ActiveDirectory {
		return []string{"objectGUID", "objectSid", "userAccountControl", "accountExpires", "pwdLastSet", "msDS-ResultantPSO", d.NameAttribute, d.UsernameAttribute, d.EmailAttribute}
	}
	return []string{"entryUUID", "pwdChangedTime", "pwdReset", "pwdPolicySubentry", d.NameAttribute, d.UsernameAttribute, d.EmailAttribute}
}

// texts returns the values of an attribute that the database can store. A user with another one can still sign in, without it.
func texts(e *ldap.Entry, attribute string) (all []string) {
	for _, v := range e.GetEqualFoldAttributeValues(attribute) {
		if v != "" && utf8.ValidString(v) && !strings.Contains(v, "\x00") {
			all = append(all, v)
		}
	}
	return all
}

func (d *Directory) user(e *ldap.Entry) (User, error) {
	u := User{DN: e.DN, Name: cmp.Or(texts(e, d.NameAttribute)...), Emails: texts(e, d.EmailAttribute)}
	if names := texts(e, d.UsernameAttribute); len(names) > 0 {
		u.Username = slices.Min(names) // always the same one, see Emails
	}
	slices.SortFunc(u.Emails, func(a, b string) int {
		return cmp.Or(strings.Compare(strings.ToLower(a), strings.ToLower(b)), strings.Compare(a, b))
	})
	u.Emails = slices.CompactFunc(u.Emails, strings.EqualFold)
	var ok bool
	if u.ID, ok = d.id(e); !ok || e.DN == "" {
		return User{}, &AttributeError{d.idAttribute()}
	}
	if !d.ActiveDirectory {
		u.MustChange = strings.EqualFold(e.GetEqualFoldAttributeValue("pwdReset"), "TRUE")
		u.OwnPolicy = e.GetEqualFoldAttributeValue("pwdPolicySubentry") != ""
		if changed := e.GetEqualFoldAttributeValue("pwdChangedTime"); changed != "" {
			t, err := time.Parse("20060102150405Z0700", changed)
			if err != nil {
				return User{}, &AttributeError{"pwdChangedTime"}
			}
			u.PasswordChanged = t
		}
		return u, nil
	}
	if _, ok := sid(raw(e, "objectSid")); !ok {
		return User{}, &AttributeError{"objectSid"}
	}
	control, ok := number(e, "userAccountControl")
	if !ok {
		return User{}, &AttributeError{"userAccountControl"}
	}
	expires, ok := number(e, "accountExpires")
	if !ok || expires < 0 {
		return User{}, &AttributeError{"accountExpires"}
	}
	u.Disabled = control&2 != 0
	u.Expired = expires != 0 && expires != 1<<63-1 && !windowsTime(expires).After(time.Now())
	u.OwnPolicy = e.GetEqualFoldAttributeValue("msDS-ResultantPSO") != ""
	if e.GetEqualFoldAttributeValue("pwdLastSet") != "" {
		set, ok := number(e, "pwdLastSet")
		if !ok || set < 0 {
			return User{}, &AttributeError{"pwdLastSet"}
		}
		if u.MustChange = set == 0; set > 0 {
			u.PasswordChanged = windowsTime(set)
		}
	}
	return u, nil
}

// tokenGroups reads the groups that Active Directory puts into a token: the primary one and groups inside groups included,
// and without groups for email, which people can often join by themselves.
func (d *Directory) tokenGroups(c *conn, u User) ([]string, error) {
	entries, err := c.search(u.DN, ldap.ScopeBaseObject, "(objectClass=*)", 0, "objectGUID", "tokenGroups")
	if err != nil {
		return nil, noAnswer(err)
	}
	if err := d.same(entries, u); err != nil {
		return nil, err
	}
	values := entries[0].GetEqualFoldRawAttributeValues("tokenGroups")
	if len(values) == 0 {
		return nil, &AttributeError{"tokenGroups"} // everybody has a primary group
	}
	var groups []string
	for _, v := range values {
		id, ok := sid(v)
		if !ok {
			return nil, &AttributeError{"tokenGroups"}
		}
		if d.has(id) {
			groups = append(groups, id)
		}
	}
	slices.Sort(groups)
	return slices.Compact(groups), nil
}

// groupsOf searches the groups that have the user as a member, then the groups that have those, and so on.
func (d *Directory) groupsOf(c *conn, u *User) ([]string, error) {
	seen := map[string]bool{}
	members := []string{u.DN}
	for depth := 0; len(members) > 0; depth++ {
		if depth == maxDepth {
			return nil, noAnswer(fmt.Errorf("groups inside groups are more than %d levels deep", maxDepth))
		}
		var next []string
		for part := range slices.Chunk(members, perSearch) {
			var filter strings.Builder
			for _, dn := range part {
				filter.WriteString("(" + d.MemberAttribute + "=" + ldap.EscapeFilter(dn) + ")")
			}
			entries, err := c.search(d.GroupBaseDN, ldap.ScopeWholeSubtree, "(&"+d.GroupFilter+"(|"+filter.String()+"))", 0, "entryUUID")
			if err != nil {
				return nil, d.below(d.GroupBaseDN, err)
			}
			for _, e := range entries {
				id, ok := d.id(e)
				if !ok {
					return nil, &AttributeError{"entryUUID"}
				}
				if !seen[id] {
					seen[id] = true
					next = append(next, e.DN)
				}
			}
		}
		members = next
	}
	// An entry that was moved in the meantime is a member of nothing under its old name.
	entries, err := c.search(u.DN, ldap.ScopeBaseObject, "(objectClass=*)", 0, "entryUUID")
	if err != nil {
		return nil, noAnswer(err)
	}
	if err := d.same(entries, *u); err != nil {
		return nil, err
	}
	if len(seen) == 0 {
		var err error
		if u.NoGroupsVisible, err = d.noGroups(c); err != nil {
			return nil, err
		}
	}
	groups := make([]string, 0, len(seen))
	for id := range seen {
		groups = append(groups, id)
	}
	slices.Sort(groups)
	return groups, nil
}

// noGroups reports whether the search account cannot see a single group. If it sees groups but no member of any, that is an
// error: without the right, a search for members finds nothing and says that all went well. Single groups that are hidden
// cannot be noticed.
func (d *Directory) noGroups(c *conn) (bool, error) {
	for _, filter := range []string{"(&" + d.GroupFilter + "(" + d.MemberAttribute + "=*))", d.GroupFilter} {
		entries, err := c.search(d.GroupBaseDN, ldap.ScopeWholeSubtree, filter, 1, "entryUUID")
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return false, d.below(d.GroupBaseDN, err)
		}
		if len(entries) > 0 {
			if filter == d.GroupFilter {
				return false, &AttributeError{d.MemberAttribute}
			}
			return false, nil
		}
	}
	return true, nil
}

// same checks that a DN still belongs to the user.
func (d *Directory) same(entries []*ldap.Entry, u User) error {
	if len(entries) == 1 {
		if id, ok := d.id(entries[0]); ok && id == u.ID {
			return nil
		}
	}
	return noAnswer(errors.New("the entry of the user was changed during the search"))
}

func (d *Directory) group(e *ldap.Entry) (Group, error) {
	g := Group{Name: e.GetEqualFoldAttributeValue(d.groupName()), DN: e.DN}
	if !d.ActiveDirectory {
		var ok bool
		if g.ID, ok = d.id(e); !ok {
			return Group{}, &AttributeError{"entryUUID"}
		}
		return g, nil
	}
	id, ok := sid(raw(e, "objectSid"))
	if !ok {
		return Group{}, &AttributeError{"objectSid"}
	}
	if !d.has(id) {
		return Group{}, ErrNotFound
	}
	g.ID = id
	return g, nil
}

// top reads the entry at the top of the directory.
func (d *Directory) top(c *conn) (*ldap.Entry, error) {
	list := "namingContexts"
	if d.ActiveDirectory {
		list = "defaultNamingContext"
	}
	entries, err := c.search("", ldap.ScopeBaseObject, "(objectClass=*)", 0, list)
	if err != nil {
		return nil, noAnswer(err)
	}
	base, err := ldap.ParseDN(d.BaseDN)
	if err != nil {
		return nil, err
	}
	var name string
	for _, e := range entries {
		for _, v := range e.GetEqualFoldAttributeValues(list) {
			if dn, err := ldap.ParseDN(v); err == nil && len(dn.RDNs) > 0 && (dn.EqualFold(base) || dn.AncestorOfFold(base)) && len(v) > len(name) {
				name = v
			}
		}
	}
	if name == "" {
		return nil, noAnswer(&BaseError{"baseDn", d.BaseDN})
	}
	entries, err = c.search(name, ldap.ScopeBaseObject, "(objectClass=*)", 0, d.groupID(), "lockoutThreshold", "lockOutObservationWindow")
	if err == nil && len(entries) != 1 {
		err = errors.New("the search account cannot read the top entry " + name)
	}
	if err != nil {
		return nil, noAnswer(err)
	}
	if _, err := d.topID(entries[0]); err != nil {
		return nil, noAnswer(err)
	}
	return entries[0], nil
}

func (d *Directory) topID(e *ldap.Entry) (string, error) {
	id, ok := d.id(e)
	if d.ActiveDirectory {
		id, ok = sid(raw(e, "objectSid"))
	}
	if !ok {
		return "", &AttributeError{d.groupID()}
	}
	return id, nil
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

var domainSID = regexp.MustCompile(`^S-1(-[0-9]+){2,}$`)

// IsID reports whether this can be the permanent ID of a directory, as Identity returns it.
func IsID(s string) bool { return validUUID(s) || domainSID.MatchString(s) }

func validUUID(s string) bool { return uuid.MatchString(s) }

func (d *Directory) id(e *ldap.Entry) (string, bool) {
	if !d.ActiveDirectory {
		id := strings.ToLower(e.GetEqualFoldAttributeValue("entryUUID"))
		return id, validUUID(id)
	}
	b := raw(e, "objectGUID")
	if len(b) != 16 {
		return "", false
	}
	// The first three numbers have their lowest byte first.
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint16(b[4:]), binary.LittleEndian.Uint16(b[6:]), b[8:10], b[10:]), true
}

// rawID returns an ID as the directory has it.
func (d *Directory) rawID(id string) (string, bool) {
	if !validUUID(id) || !d.ActiveDirectory {
		return id, validUUID(id)
	}
	b, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil {
		return "", false
	}
	slices.Reverse(b[:4])
	slices.Reverse(b[4:6])
	slices.Reverse(b[6:8])
	return string(b), true
}

// rawGroupID returns the ID of a group as the directory has it.
func (d *Directory) rawGroupID(id string) (string, bool) {
	if d.ActiveDirectory {
		return sidBytes(id)
	}
	return id, validUUID(id)
}

// sid returns the text of a security identifier, such as S-1-5-21-1-2-3-513.
func sid(b []byte) (string, bool) {
	if len(b) < 8 || b[0] != 1 || len(b) != 8+4*int(b[1]) {
		return "", false
	}
	s := "S-1-" + strconv.FormatUint(binary.BigEndian.Uint64(append([]byte{0, 0}, b[2:8]...)), 10)
	for i := 8; i < len(b); i += 4 {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[i:])), 10)
	}
	return s, true
}

// has reports whether an identifier is from this domain: the one of the domain, and one more number. The built-in ones are the
// same in every domain, and a user can also be in groups of another domain. A connection was checked before, so ID is known.
func (d *Directory) has(sid string) bool {
	d.mu.Lock()
	domain := d.ID
	d.mu.Unlock()
	number, ok := strings.CutPrefix(sid, domain+"-")
	return ok && domain != "" && !strings.Contains(number, "-")
}

func sidBytes(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "S-1-5-")
	if !ok {
		return "", false
	}
	parts := strings.Split(rest, "-")
	if len(parts) > 15 {
		return "", false
	}
	b := []byte{1, byte(len(parts)), 0, 0, 0, 0, 0, 5} //nolint:gosec // at most 15
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return "", false
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(n))
	}
	again, _ := sid(b)
	return string(b), again == s // one way to write each
}

func raw(e *ldap.Entry, name string) []byte { return e.GetEqualFoldRawAttributeValue(name) }

func number(e *ldap.Entry, name string) (int64, bool) {
	n, err := strconv.ParseInt(e.GetEqualFoldAttributeValue(name), 10, 64)
	return n, err == nil
}

// windowsTime converts a number of 100 nanoseconds since 1601.
func windowsTime(n int64) time.Time { return time.Unix(n/1e7-11644473600, n%1e7*100) }
