// Package directory asks an LDAP directory who somebody is, whether a password is right, and which groups a user is in.
//
// An answer that is missing or not complete is always an error and never a "no". Otherwise a directory that is down, or a
// search account without a right, would take away roles or lift a restriction.
package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/packstation/packstation/internal/legible"
)

const (
	maxUsername = 256
	maxFound    = 200 // groups in one answer
	maxDepth    = 10  // groups inside groups
	perSearch   = 50  // members or groups in one filter
)

var (
	// ErrNotFound means that there is no such entry, or that the filter leaves it out.
	ErrNotFound = errors.New("not in the directory")
	// ErrAmbiguous means that more than one entry has the username.
	ErrAmbiguous = errors.New("more than one entry has this username")
	// ErrPassword means that the directory refuses the password, or that it was not sent because it cannot be one.
	ErrPassword = errors.New("the directory refuses the password")
	// ErrSearchAccount means that the directory refuses the search account, or that it has no password.
	ErrSearchAccount = errors.New("the directory refuses the search account, or no password is set for it")
	// ErrNoAnswer means that the directory said neither yes nor no.
	ErrNoAnswer = errors.New("no complete answer from the directory")
	// ErrNotSent means that the password of a user was not sent, so the directory has counted nothing.
	ErrNotSent = errors.New("the password was not sent to the directory")
	// ErrLockoutUnknown means that the search account cannot read when the directory locks an account.
	ErrLockoutUnknown = errors.New("the directory does not provide its lockout policy")
)

// AttributeError means that an entry has no usable value for an attribute that decides something. Most often the search
// account may not read it: a directory leaves it out and says nothing.
type AttributeError struct{ Name string }

func (e *AttributeError) Error() string {
	return "the search account cannot read the attribute " + e.Name + ", or its value is wrong"
}

// BaseError means that a search below a DN of the settings is not possible. A server gives the same answer if the entry does not
// exist and if the search account may not know about it.
type BaseError struct{ Setting, DN string }

func (e *BaseError) Error() string {
	return fmt.Sprintf("%s %q is not in the directory, or the search account cannot read it", e.Setting, e.DN)
}

// OtherError means that a server belongs to another directory. It got the password of the search account, and nothing else.
type OtherError struct{ Address, ID string }

func (e *OtherError) Error() string {
	return e.Address + " is a server of another directory, with the ID " + e.ID
}

// Settings are the settings of a directory. New fills in the ones that can be empty. Its errors use the names in the
// configuration file.
type Settings struct {
	Addresses       []string // ldaps://, or ldap:// which always uses StartTLS. All are servers of the same directory.
	CAFile          string   // empty: the CAs of the system
	ID              string   // what Identity has to return. Empty: the first server that answers decides.
	ActiveDirectory bool     // It is not found out: a wrong guess would skip the check for disabled users.

	SearchDN    string // the search account. Active Directory also takes user@domain.
	BaseDN      string
	GroupBaseDN string // BaseDN if empty

	UsernameAttribute string
	EmailAttribute    string
	NameAttribute     string
	Filter            string // for users. It only restricts: the username is added to it.

	// Not for Active Directory, which has its own list of the groups of a user.
	// Groups of the class groupOfUniqueNames need both settings: their members are in uniqueMember.
	GroupFilter     string
	MemberAttribute string // with the DN of each member

	Refusals Refusals     // nil: they are forgotten with a restart, and only another password is tried
	Log      *slog.Logger // for servers that are left out
}

// Refusals remembers which servers have refused the password of the search account, see attempts.SearchAccounts.
type Refusals interface {
	// Wait returns how long this password must not be sent to a server. stored says that the server has refused one.
	Wait(ctx context.Context, server, account, password string) (wait time.Duration, stored bool, err error)
	// Refused stores a refusal, and returns how long the password must not be sent to these servers.
	Refused(ctx context.Context, servers []string, account, password string) (wait time.Duration, err error)
	Accepted(ctx context.Context, server, account string) error
	KeepQuiet(ctx context.Context, servers []string, account string, quiet time.Duration) error
}

// User is a user of the directory.
type User struct {
	ID       string // never changes and is never used again
	DN       string // changes when the entry is renamed or moved
	Name     string // can be empty
	Username string // can be empty
	// Emails are all addresses, in alphabetical order: a directory can return them in another order each time.
	Emails []string

	Disabled        bool // only Active Directory has a mark for it. Elsewhere the filter has to leave them out.
	Expired         bool
	PasswordChanged time.Time // zero if the directory does not say it
	MustChange      bool      // the password, at the next sign-in
	NoGroupsVisible bool      // Read cannot see a single group. If there have been some, the search account has lost a right.
	OwnPolicy       bool      // The rules for locking are not the ones that Lockout returns.
}

// Group is a group of the directory.
type Group struct{ ID, Name, DN string }

// Place is the DN of the entry that the group is in.
func (g Group) Place() string {
	for i := 0; i < len(g.DN); i++ {
		switch g.DN[i] {
		case '\\':
			i++
		case ',':
			return strings.TrimSpace(g.DN[i+1:])
		}
	}
	return ""
}

// Lockout says when the directory locks an account.
type Lockout struct {
	Threshold int // wrong passwords. 0: never
	Window    time.Duration
}

// ForEver is the Window of a directory that never forgets a wrong password.
const ForEver time.Duration = 1<<63 - 1

// Directory is an LDAP directory.
type Directory struct {
	Settings
	servers []*server
	roots   *x509.CertPool

	users, looks *pool         // Read has connections of its own, so that the sign-in form cannot use them up.
	passwords    chan struct{} // see Place

	binding    chan struct{} // held while the password of the search account is sent
	mu         sync.Mutex
	password   string
	generation int                  // of the password
	accepted   bool                 // the password, by any server
	refused    map[*server]*refusal // the password. Without an entry, Refusals was not asked yet.
}

type refusal struct {
	until  time.Time // the server does not get the password before this
	stored bool      // in Refusals
}

var attribute = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,99}$`)

// New checks the settings. It does not connect. SetPassword has to follow.
func New(s Settings) (*Directory, error) {
	d := &Directory{Settings: s, users: newPool(), looks: newPool(), passwords: make(chan struct{}, connections), binding: make(chan struct{}, 1)}
	if len(s.Addresses) == 0 {
		return nil, errors.New("addresses: at least one is needed")
	}
	for _, a := range s.Addresses {
		v, err := parseAddress(a)
		if err != nil {
			return nil, fmt.Errorf("addresses: %q %w", a, err)
		}
		d.servers = append(d.servers, v)
	}
	if s.CAFile != "" {
		b, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, fmt.Errorf("caFile: %w", err)
		}
		if d.roots = x509.NewCertPool(); !d.roots.AppendCertsFromPEM(b) {
			return nil, errors.New("caFile: no certificate in it")
		}
	}
	if s.Log == nil {
		d.Log = slog.Default()
	}
	if s.SearchDN == "" {
		return nil, errors.New("searchAccount is not set")
	}
	or := func(value *string, other string) {
		if *value == "" {
			*value = other
		}
	}
	or(&d.GroupBaseDN, s.BaseDN)
	or(&d.EmailAttribute, "mail")
	if s.ActiveDirectory {
		if s.GroupFilter != "" || s.MemberAttribute != "" {
			return nil, errors.New("groupFilter and memberAttribute: not for Active Directory")
		}
		or(&d.UsernameAttribute, "sAMAccountName")
		or(&d.NameAttribute, "displayName")
		or(&d.Filter, "(&(objectCategory=person)(objectClass=user))")
		d.GroupFilter = "(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=2147483648))" // security groups
	} else {
		or(&d.UsernameAttribute, "uid")
		or(&d.NameAttribute, "cn")
		or(&d.Filter, "(objectClass=person)")
		or(&d.GroupFilter, "(objectClass=groupOfNames)")
		or(&d.MemberAttribute, "member")
	}
	for _, base := range [][2]string{{"baseDn", d.BaseDN}, {"groupBaseDn", d.GroupBaseDN}} { // in this order: the second one can be the first
		if p, err := ldap.ParseDN(base[1]); err != nil || len(p.RDNs) == 0 {
			return nil, fmt.Errorf("%s: %q must be like dc=example,dc=com", base[0], base[1])
		}
	}
	for name, a := range map[string]string{"usernameAttribute": d.UsernameAttribute, "emailAttribute": d.EmailAttribute, "nameAttribute": d.NameAttribute, "memberAttribute": d.MemberAttribute} {
		if !attribute.MatchString(a) && (name != "memberAttribute" || !s.ActiveDirectory) {
			return nil, fmt.Errorf("%s: %q is not the name of an attribute", name, a)
		}
	}
	for name, f := range map[string]string{"userFilter": d.Filter, "groupFilter": d.GroupFilter} {
		if _, err := ldap.CompileFilter(f); err != nil { // so it cannot end early and turn into "or"
			return nil, fmt.Errorf("%s: %q is not a filter: %w", name, f, err)
		}
	}
	// Otherwise such a group could get a role or a rule, and it would apply to nobody.
	for class, other := range map[string]string{"groupofnames": "uniquemember", "groupofuniquenames": "member"} {
		if strings.Contains(strings.ToLower(d.GroupFilter), class) && strings.EqualFold(d.MemberAttribute, other) {
			return nil, fmt.Errorf("groupFilter: a group of the class %s has no attribute %s, so it would never have members", class, d.MemberAttribute)
		}
	}
	return d, nil
}

func parseAddress(a string) (*server, error) {
	u, err := url.Parse(a)
	if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("must be like ldaps://dc1.example.com")
	}
	port := u.Port()
	switch {
	case port == "3268" || port == "3269":
		return nil, errors.New("is a global catalog, and its lists of groups can be incomplete")
	case port == "" && u.Scheme == "ldaps":
		port = "636"
	case port == "":
		port = "389"
	}
	return &server{address: net.JoinHostPort(u.Hostname(), port), name: u.Hostname(), startTLS: u.Scheme == "ldap"}, nil
}

func (d *Directory) tls(name string) *tls.Config {
	return &tls.Config{RootCAs: d.roots, ServerName: name, MinVersion: tls.VersionTLS12}
}

// KeepQuiet stores the quiet time that follows from Lockout, for a later start with a wrong password of the search account.
func (d *Directory) KeepQuiet(ctx context.Context, quiet time.Duration) error {
	if d.Refusals == nil {
		return nil
	}
	return d.Refusals.KeepQuiet(ctx, addresses(d.servers), d.SearchDN, quiet)
}

func addresses(servers []*server) (all []string) {
	for _, s := range servers {
		all = append(all, s.address)
	}
	return all
}

// SetPassword sets the password of the search account. After the directory has refused it, nothing is sent until the quiet time
// is over or SetPassword sets another one: each attempt counts, and enough of them lock the account for every program that
// uses it. If one server has accepted the password and another refuses it, only that one is left out.
func (d *Directory) SetPassword(password string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.password = password
	d.generation++
	d.accepted, d.refused = false, map[*server]*refusal{}
}

// Close closes the connections that nobody uses. The directory cannot be used after it.
func (d *Directory) Close() {
	d.SetPassword("")
	d.users.clear()
	d.looks.clear()
}

// Identities asks each address for the permanent ID of its directory. found has the addresses by ID. silent has an error for each
// address without an ID. After ErrSearchAccount, no other address gets the password.
func (d *Directory) Identities(ctx context.Context) (found map[string][]string, silent []error, err error) {
	found = map[string][]string{}
	for i, s := range d.servers {
		id, err := d.identity(ctx, s)
		switch {
		case errors.Is(err, ErrSearchAccount):
			return nil, nil, err
		case err != nil:
			silent = append(silent, fmt.Errorf("%s: %w", d.Addresses[i], err))
		default:
			found[id] = append(found[id], d.Addresses[i])
		}
	}
	return found, silent, nil
}

func (d *Directory) identity(ctx context.Context, s *server) (string, error) {
	if err := d.mayNotSend(s); err != nil {
		return "", noAnswer(err)
	}
	c, err := d.dial(ctx, s)
	if err != nil {
		return "", noAnswer(err)
	}
	defer c.close()
	err = d.check(ctx, c, s)
	if other := (*OtherError)(nil); errors.As(err, &other) {
		return other.ID, nil
	}
	if err == nil {
		err = d.bases(c)
	}
	if err != nil {
		return "", noAnswer(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ID, nil
}

// GroupBase returns a *BaseError if nobody can search for groups in an Active Directory. Its users can still sign in, because
// their entries name the groups. For another directory, Identities has checked it.
func (d *Directory) GroupBase(ctx context.Context) error {
	if !d.ActiveDirectory {
		return nil
	}
	return d.with(ctx, d.users, func(c *conn) error { return d.base(c, d.GroupBaseDN) })
}

// Identity returns the permanent ID of the top entry. Another directory has another one, also with the same names.
func (d *Directory) Identity(ctx context.Context) (id string, err error) {
	err = d.with(ctx, d.users, func(c *conn) error {
		top, err := d.top(c)
		if err == nil {
			id, err = d.topID(top)
		}
		return err
	})
	return id, err
}

// Lockout reads when the directory locks an account. An error is not "never".
func (d *Directory) Lockout(ctx context.Context) (l Lockout, err error) {
	if !d.ActiveDirectory {
		return l, ErrLockoutUnknown
	}
	err = d.with(ctx, d.users, func(c *conn) error {
		top, err := d.top(c)
		if err == nil {
			l, err = lockout(top)
		}
		return err
	})
	return l, err
}

// lockout reads the rule from the top entry of an Active Directory.
func lockout(top *ldap.Entry) (Lockout, error) {
	threshold, ok := number(top, "lockoutThreshold")
	window, ok2 := number(top, "lockOutObservationWindow")
	if !ok || !ok2 || threshold < 0 || threshold > 1<<16 || window > 0 {
		return Lockout{}, ErrLockoutUnknown
	}
	// It is a negative number of 100 nanoseconds. The lowest one means for ever.
	l := Lockout{Threshold: int(threshold), Window: ForEver}
	if window > -(1<<63-1)/100 {
		l.Window = time.Duration(-window) * 100
	}
	return l, nil
}

// Answers checks that the directory answers and accepts the search account, with one small search. It also returns when the
// directory locks an account, or nil if that is not known. It uses the connections of Read.
func (d *Directory) Answers(ctx context.Context) (l *Lockout, err error) {
	err = d.with(ctx, d.looks, func(c *conn) error {
		top, err := d.top(c)
		if err != nil || !d.ActiveDirectory {
			return err
		}
		if known, err := lockout(top); err == nil {
			l = &known
		}
		return nil
	})
	return l, err
}

// Find looks for the user with a username. The user can be disabled or expired.
func (d *Directory) Find(ctx context.Context, username string) (u User, err error) {
	if !utf8.ValidString(username) || utf8.RuneCountInString(username) > maxUsername || !legible.All(username) {
		return u, ErrNotFound
	}
	err = d.with(ctx, d.users, func(c *conn) error {
		e, err := d.find(c, d.UsernameAttribute, username)
		if err == nil {
			u, err = d.user(e)
		}
		return err
	})
	return u, err
}

// Place waits until a password can be checked: only a few are at the same time. CheckPassword needs it. It comes before Find, so
// that a busy directory gives the same answer for every username.
func (d *Directory) Place(ctx context.Context) (done func(), err error) {
	select {
	case d.passwords <- struct{}{}:
		return func() { <-d.passwords }, nil
	case <-ctx.Done():
		return nil, noAnswer(ctx.Err())
	}
}

// CheckPassword sends a password to the directory once, on a new connection that is closed afterwards. ErrPassword is the only
// "no". With another error than ErrNotSent, the directory may still have counted an attempt.
//
// changed is when the password was set, or zero if the directory does not say it. It is read just before the password is sent,
// from the same server: another one can have a newer password already, while this one still accepts the old one.
//
// id is from Find. Call ReadForSignIn with it afterwards, and use only what that returns: Find was before the password.
func (d *Directory) CheckPassword(ctx context.Context, id, password string) (changed time.Time, err error) {
	notSent := func(err error) (time.Time, error) { return time.Time{}, fmt.Errorf("%w: %w", ErrNotSent, err) }
	// Many directories answer "yes" to an empty password, because they take it as a sign-in without a name.
	if strings.TrimSpace(password) == "" || strings.ContainsRune(password, 0) {
		return notSent(ErrPassword)
	}
	raw, ok := d.rawID(id)
	if !ok {
		return notSent(ErrNotFound)
	}
	c, err := d.connect(ctx)
	if err != nil {
		return notSent(err)
	}
	defer c.close()
	defer context.AfterFunc(ctx, c.cut)()
	e, err := d.find(c, d.idAttribute(), raw)
	if err != nil {
		return notSent(err)
	}
	u, err := d.user(e)
	if err != nil {
		return notSent(err)
	}
	result, err := c.bind(u.DN, password)
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
		return time.Time{}, ErrPassword
	case err != nil:
		return time.Time{}, noAnswer(err)
	}
	// OpenLDAP says yes to a password that has to be changed, and allows nothing else then.
	if p, ok := ldap.FindControl(result.Controls, ldap.ControlTypeBeheraPasswordPolicy).(*ldap.ControlBeheraPasswordPolicy); ok && p.Error >= 0 {
		return time.Time{}, ErrPassword
	}
	return u.PasswordChanged, nil
}

// Read returns the user with an ID and the IDs of all groups, those that have the user through another group included.
// ErrNotFound is a real "no": the search account can still read the top of the directory.
func (d *Directory) Read(ctx context.Context, id string) (u User, groups []string, err error) {
	return d.read(ctx, d.looks, id)
}

// ReadForSignIn is Read with the connections for sign-ins: somebody who keeps the form busy must not stop the others from
// losing their rights.
func (d *Directory) ReadForSignIn(ctx context.Context, id string) (u User, groups []string, err error) {
	return d.read(ctx, d.users, id)
}

func (d *Directory) read(ctx context.Context, p *pool, id string) (u User, groups []string, err error) {
	raw, ok := d.rawID(id)
	if !ok {
		return u, nil, ErrNotFound
	}
	err = d.with(ctx, p, func(c *conn) error {
		e, err := d.find(c, d.idAttribute(), raw)
		if errors.Is(err, ErrNotFound) {
			if _, topErr := d.top(c); topErr != nil {
				return topErr
			}
		}
		if err != nil {
			return err
		}
		if u, err = d.user(e); err != nil {
			return err
		}
		if d.ActiveDirectory {
			groups, err = d.tokenGroups(c, u)
		} else {
			groups, err = d.groupsOf(c, &u)
		}
		return err
	})
	if err != nil {
		return User{}, nil, err
	}
	return u, groups, nil
}

// SearchGroups looks for groups with a text in their name. more says that there are more than it returns.
func (d *Directory) SearchGroups(ctx context.Context, text string) (groups []Group, more bool, err error) {
	part := "*"
	if text != "" {
		part = "*" + ldap.EscapeFilter(text) + "*"
	}
	err = d.with(ctx, d.users, func(c *conn) error {
		entries, err := c.search(d.GroupBaseDN, ldap.ScopeWholeSubtree, "(&"+d.GroupFilter+"("+d.groupName()+"="+part+"))", maxFound, d.groupID(), d.groupName())
		if more = ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded); err != nil && !more {
			return d.below(d.GroupBaseDN, err)
		}
		groups = nil
		for _, e := range entries {
			g, err := d.group(e)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			groups = append(groups, g)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	slices.SortFunc(groups, func(a, b Group) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return groups, more, nil
}

// ReadGroup returns the group with an ID.
func (d *Directory) ReadGroup(ctx context.Context, id string) (g Group, err error) {
	raw, ok := d.rawGroupID(id)
	if !ok {
		return g, ErrNotFound
	}
	err = d.with(ctx, d.users, func(c *conn) error {
		entries, err := c.search(d.GroupBaseDN, ldap.ScopeWholeSubtree, "(&"+d.GroupFilter+"("+d.groupID()+"="+ldap.EscapeFilter(raw)+"))", 2, d.groupID(), d.groupName())
		switch {
		case err != nil:
			return d.below(d.GroupBaseDN, err)
		case len(entries) == 0:
			if _, err := d.top(c); err != nil {
				return err
			}
			return ErrNotFound
		case len(entries) > 1:
			return ErrAmbiguous
		}
		g, err = d.group(entries[0])
		return err
	})
	return g, err
}

// AnyGroup returns one of these IDs that belongs to a group of the directory, or "" if none does. It needs one search for 50 of
// them, so with thousands it is much faster than ReadGroup. progress gets the IDs of each search that has found nothing.
func (d *Directory) AnyGroup(ctx context.Context, ids []string, progress func(none []string)) (found string, err error) {
	for part := range slices.Chunk(ids, perSearch) {
		if filter := d.groupsWith(part); filter != "" {
			err := d.with(ctx, d.users, func(c *conn) error {
				entries, err := c.search(d.GroupBaseDN, ldap.ScopeWholeSubtree, filter, 0, d.groupID(), d.groupName())
				if err != nil {
					return d.below(d.GroupBaseDN, err)
				}
				if len(entries) == 0 {
					_, err := d.top(c)
					return err
				}
				g, err := d.group(entries[0])
				found = g.ID
				return err
			})
			if err != nil || found != "" {
				return found, err
			}
		}
		progress(part)
	}
	return "", nil
}

// ReadGroups returns the groups with these IDs, in no particular order. It needs one search for 50 of them. Those that the
// search account cannot see are left out.
func (d *Directory) ReadGroups(ctx context.Context, ids []string) (groups []Group, err error) {
	for part := range slices.Chunk(ids, perSearch) {
		filter := d.groupsWith(part)
		if filter == "" {
			continue
		}
		var found []Group
		err := d.with(ctx, d.users, func(c *conn) error {
			entries, err := c.search(d.GroupBaseDN, ldap.ScopeWholeSubtree, filter, 0, d.groupID(), d.groupName())
			if err != nil {
				return d.below(d.GroupBaseDN, err)
			}
			found = nil
			for _, e := range entries {
				g, err := d.group(e)
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				found = append(found, g)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		groups = append(groups, found...)
	}
	return groups, nil
}

// groupsWith is the filter for the groups with one of these IDs, or "" if none can be one.
func (d *Directory) groupsWith(ids []string) string {
	var parts strings.Builder
	for _, id := range ids {
		if raw, ok := d.rawGroupID(id); ok {
			parts.WriteString("(" + d.groupID() + "=" + ldap.EscapeFilter(raw) + ")")
		}
	}
	if parts.Len() == 0 {
		return ""
	}
	return "(&" + d.GroupFilter + "(|" + parts.String() + "))"
}
