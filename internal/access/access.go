// Package access knows the users and decides what they may do.
package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/id"
)

// Permission allows one kind of action.
type Permission string

// The permissions.
const (
	SubmissionsCreate      Permission = "submissions:create"
	SubmissionsReadOwn     Permission = "submissions:read-own"
	SubmissionsCancelOwn   Permission = "submissions:cancel-own"
	SubmissionsRead        Permission = "submissions:read"
	SubmissionsRelease     Permission = "submissions:release"
	SubmissionsReleaseOwn  Permission = "submissions:release-own"
	SubmissionsReject      Permission = "submissions:reject"
	SubmissionsRetry       Permission = "submissions:retry"
	ReleasesRead           Permission = "releases:read"
	ReleasesRevoke         Permission = "releases:revoke"
	ReleasesConfirmAll     Permission = "releases:confirm-all"
	AuditRead              Permission = "audit:read"
	AccessManage           Permission = "access:manage"
	PolicyManage           Permission = "policy:manage"
	PolicyAutomaticRelease Permission = "policy:automatic-release"
	ComponentsManage       Permission = "components:manage"
	FormsManage            Permission = "forms:manage"
)

// Admin is the role that can give roles to others.
const Admin = "admin"

// roles are the default roles. The custom ones are in the database, see Role. Admins do not get submissions:release-own: nobody has it unless it is granted. self_release and
// automatic_release are extra rights: they have an effect only together with another role, see extraRights.
var roles = map[string][]Permission{
	"submitter": {SubmissionsCreate, SubmissionsReadOwn, SubmissionsCancelOwn},
	"releaser": {
		SubmissionsRead, SubmissionsRelease, SubmissionsReject, SubmissionsRetry, ReleasesRead, ReleasesRevoke,
	},
	"auditor":           {AuditRead},
	"security_officer":  {PolicyManage, FormsManage},
	"self_release":      {SubmissionsReleaseOwn},
	"automatic_release": {PolicyAutomaticRelease},
	Admin: {
		SubmissionsCreate, SubmissionsReadOwn, SubmissionsCancelOwn, SubmissionsRead, SubmissionsRelease, SubmissionsReject,
		SubmissionsRetry, ReleasesRead, ReleasesRevoke, ReleasesConfirmAll, AuditRead, AccessManage, PolicyManage, PolicyAutomaticRelease, ComponentsManage, FormsManage,
	},
}

// extraRights are the roles that do nothing alone, by name. No service account can have one: it must not decide what is
// released.
var extraRights = map[string]extraRight{
	"self_release":      {SubmissionsRelease, SubmissionsReleaseOwn},
	"automatic_release": {PolicyManage, PolicyAutomaticRelease},
}

// extraRight adds a permission to the roles that have another one.
type extraRight struct{ to, adds Permission }

// belongsTo reports whether the right adds something to a role with these permissions. It adds nothing to a role that has the
// permission already, such as admin with the one for automatic releases.
func (x extraRight) belongsTo(role []Permission) bool {
	return slices.Contains(role, x.to) && !slices.Contains(role, x.adds)
}

// IsExtraRight reports whether a role only adds something to another one.
func IsExtraRight(role string) bool { _, is := extraRights[role]; return is }

// forEveryone reports whether the group with every user can have a role with these permissions: only one for own uploads.
func forEveryone(role []Permission) bool {
	return !slices.ContainsFunc(role, func(p Permission) bool { return p != SubmissionsCreate && !own(p) })
}

// canBeLimited reports whether a grant of this role can have a limit. Admins can give themselves any role, so a limit would
// stop nothing. An extra right needs none: it has an effect only for files that the other role covers too.
func canBeLimited(role string, permissions []Permission) bool {
	return role != Admin && !IsExtraRight(role) && slices.ContainsFunc(permissions, func(p Permission) bool { return !slices.Contains(unlimited, p) })
}

// User is a signed-in person or a program with a token of its own.
type User struct {
	ID              string
	Name            string
	Source          string   // where they signed in: the issuer of the token, Local or Service
	Username        string   // for display and search only, like the name. Empty: not known.
	Directory       []string // groups in the token of this request; nil if it does not name them, see GroupsUnknown
	Groups          []string // all groups: those and the ones of Packstation
	Permissions     []Permission
	Restoring       bool      // restore mode is on, so only admins can work
	PasswordChanged time.Time // of a user of a directory, as it was at the sign-in. Zero: not known.

	scopes map[Permission]scope // of the Permissions. Copies of a user share it, so it never changes.
	token  string               // ID of the token of a service account
	setups int                  // of a local user: how many setup codes there were when the request began
	// Only for a user who can release files:
	accounts  []account // the others with the same email address
	sources   []string  // where this person has an account: see ownSources
	noAddress bool      // see person
	unknown   []string  // prefixes of the providers whose groups the user can be in, but the token does not say it
	missing   []string  // groups of Packstation with one of these as a member
}

// GroupsUnknown reports whether the token did not say in which groups of the identity provider the user is. That is not
// the same as being in none: it never gives a right, but a restriction for a group can apply.
func (u User) GroupsUnknown() bool {
	return u.Directory == nil && u.Source != Local && u.Source != Service
}

// Can reports whether the user has at least one of the permissions.
func (u User) Can(any ...Permission) bool {
	return slices.ContainsFunc(any, func(p Permission) bool { return slices.Contains(u.Permissions, p) })
}

// ErrBlocked means that this user was blocked. For a change it can also mean that the user got a new setup code, or that
// the token was revoked, since the request began.
var ErrBlocked = errors.New("the user is blocked")

// Identify returns the user a token belongs to, with the permissions they have right now. It remembers new users
// and groups, so that a release can name them. Two tokens belong to the same user if issuer, claim and subject are equal.
// background marks a request that the person did not make.
func Identify(ctx context.Context, db *pgxpool.Pool, t auth.Token, background bool) (User, error) {
	u := User{Source: t.Issuer}
	var email string
	var blocked, used, inUse, moved bool
	var tokenAt *time.Time
	var tokenGroups, addresses, prefixes []string
	var prefix string
	read := func() error {
		return db.QueryRow(ctx, `
			SELECT id, coalesce(name, ''), coalesce(username, ''), coalesce(email, ''), blocked_at IS NOT NULL, token_at, token_groups,
				coalesce(used_at > clock_timestamp() - make_interval(secs => $4), false), `+sourceInUse+`, moved_at IS NOT NULL, ARRAY(SELECT address FROM user_addresses WHERE user_id = w.id),
				coalesce((SELECT prefix FROM sources WHERE issuer = w.issuer), ''), `+Prefixes+`
			FROM users w WHERE issuer = $1 AND claim = $2 AND subject = $3`,
			t.Issuer, t.Claim, t.Subject, usedStep.Seconds()).Scan(&u.ID, &u.Name, &u.Username, &email, &blocked, &tokenAt, &tokenGroups, &used, &inUse, &moved, &addresses, &prefix, &prefixes)
	}
	err := read()
	if errors.Is(err, pgx.ErrNoRows) {
		// Only a single provider without a prefix is not remembered at the start, see UseProviders. It does nothing if
		// another one is in use or has the groups: this server has an older configuration.
		if _, err := db.Exec(ctx, `
			INSERT INTO sources (issuer, prefix, claim)
			SELECT $1, '', $2 WHERE $3 = '' AND NOT EXISTS (SELECT FROM sources WHERE claim IS NOT NULL)
			ON CONFLICT DO NOTHING`, t.Issuer, t.Claim, t.Prefix); err != nil {
			return User{}, fmt.Errorf("remember the identity provider: %w", err)
		}
		username := t.Username
		if username == "" {
			if username, err = freeUsername(ctx, db, t.Issuer, "", t.Email); err != nil {
				return User{}, fmt.Errorf("identify user: %w", err)
			}
		}
		_, err = db.Exec(ctx, `
			INSERT INTO users (id, issuer, claim, subject, name, email, username)
			SELECT $1, $2, $3, $4, $5, nullif($6, ''), nullif($8, '') FROM sources WHERE issuer = $2 AND claim = $3 AND prefix = $7 FOR SHARE
			ON CONFLICT (issuer, claim, subject) DO NOTHING`, id.New("usr"), t.Issuer, t.Claim, t.Subject, cmp.Or(t.Name, t.Subject), t.Email, t.Prefix, username)
		if err == nil {
			err = read() // another request may have been faster
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, checkPrefix(ctx, db, t)
		}
	}
	if err != nil {
		return User{}, fmt.Errorf("identify user: %w", err)
	}
	if inUse && t.Prefix != prefix {
		return User{}, checkPrefix(ctx, db, t)
	}
	fresh := slices.DeleteFunc(t.Addresses(), func(a string) bool { return slices.Contains(addresses, sameAddress(a)) })
	if inUse && len(fresh) > 0 { // also of a blocked user: it blocks their next account
		if blocked, err = signedInWith(ctx, db, u.ID, fresh); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
	}
	if blocked {
		return u, ErrBlocked
	}
	if !inUse { // another server has another configuration
		return u, ErrNoSource
	}
	t.Groups = ofSource(t.Groups, prefix, prefixes)
	u.Directory = t.Groups
	if moved { // the provider has the same person at the new address
		if _, err := db.Exec(ctx, "UPDATE sources SET moved_at = NULL WHERE issuer = $1 AND moved_at IS NOT NULL", t.Issuer); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
		if _, err := db.Exec(ctx, "UPDATE users SET moved_at = NULL WHERE id = $1 AND issuer = $2", u.ID, t.Issuer); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
	}
	if !used && !background {
		if _, err := db.Exec(ctx, markUsed, u.ID); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
	}
	// A token without a name, a username or an email says nothing about them: not every token of a user has to carry them.
	mail := cmp.Or(t.Email, email)
	if slices.Contains(t.Emails, email) { // a directory has no order for them, and it should not change each time
		mail = email
	}
	username := cmp.Or(t.Username, u.Username)
	if username == "" && mail != email { // not with each request
		if username, err = freeUsername(ctx, db, t.Issuer, u.ID, mail); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
	}
	if name := cmp.Or(t.Name, u.Name); name != u.Name || username != u.Username || mail != email {
		if _, err := db.Exec(ctx, "UPDATE users SET name = $2, email = nullif($3, ''), username = nullif($4, '') WHERE id = $1", u.ID, name, mail, username); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
		u.Name, u.Username = name, username
	}
	// Before they are stored with the user, see groupsWith.
	if err := rememberGroups(ctx, db, t); errors.Is(err, ErrNoSource) || errors.Is(err, ErrOtherDirectory) {
		return u, err
	} else if err != nil {
		return User{}, fmt.Errorf("remember groups: %w", err)
	}
	// A person can use an older token of another application at the same time. Only the newest one is kept. One that does
	// not name the groups says nothing about them.
	if at := issuedAt(t, time.Now()); t.Groups != nil && (tokenAt == nil || at.After(*tokenAt) || at.Equal(*tokenAt) && !slices.Equal(t.Groups, tokenGroups)) {
		if _, err := db.Exec(ctx, "UPDATE users SET token_groups = $2, token_at = $3 WHERE id = $1 AND (token_at IS NULL OR token_at <= $3)", u.ID, t.Groups, at); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
	}
	return u, u.readRights(ctx, db)
}

// freeUsername is what is shown for a user whose provider sends no username: the first of usernamesFrom that no other user of the
// same source has now, or nothing. Two at the same moment can get the same one.
func freeUsername(ctx context.Context, db rower, source, user, email string) (free string, err error) {
	from := usernamesFrom(email)
	if len(from) == 0 {
		return "", nil
	}
	err = db.QueryRow(ctx, `
		SELECT coalesce((SELECT one FROM unnest($1::text[]) WITH ORDINALITY u (one, n)
			WHERE NOT EXISTS (SELECT FROM users WHERE issuer = $2 AND id <> $3 AND lower(username) = lower(one)) ORDER BY n LIMIT 1), '')`, from, source, user).Scan(&free)
	return free, err
}

// usernamesFrom returns the part of an email address before the @, and the same with a hint of the domain. The number of stars does
// not say how long it is.
func usernamesFrom(email string) []string {
	at := strings.LastIndexByte(email, '@')
	domain := strings.Trim(email[at+1:], ".")
	if at < 1 || domain == "" {
		return nil
	}
	first, _ := utf8.DecodeRuneInString(domain)
	hint := string(first) + "***"
	if dot := strings.LastIndexByte(domain, '.'); dot > 0 {
		hint += domain[dot:]
	}
	return []string{email[:at], email[:at+1] + hint}
}

const markUsed = "UPDATE users SET used_at = clock_timestamp() WHERE id = $1"

// issuedAt returns when a token was issued. If the token does not say, it is about now, in steps, so that not every
// request changes it.
func issuedAt(t auth.Token, now time.Time) time.Time {
	switch {
	case t.IssuedAt.Year() < 2000:
		return now.Truncate(5 * time.Minute)
	case t.IssuedAt.After(now): // the clock of the provider is ahead
		return now
	}
	return t.IssuedAt
}

// readGroups works out the groups of users as they are now. Nothing else decides who is in a group.
func readGroups(ctx context.Context, db querier, users ...*User) error {
	var ids, directory []string
	for _, u := range users {
		ids, directory = append(ids, u.ID), append(directory, u.Directory...)
	}
	rows, err := db.Query(ctx, `
		SELECT group_name, user_id, member_group FROM group_members WHERE user_id = ANY ($1) OR member_group = ANY ($2)
		UNION ALL SELECT '`+Everyone+`', w.id, NULL FROM users w WHERE w.id = ANY ($1) AND `+inEveryone("w"), ids, directory)
	if err != nil {
		return fmt.Errorf("read groups: %w", err)
	}
	ofUser, ofGroup := map[string][]string{}, map[string][]string{}
	var name string
	var user, group *string
	if _, err := pgx.ForEachRow(rows, []any{&name, &user, &group}, func() error {
		if user != nil {
			ofUser[*user] = append(ofUser[*user], name)
		} else {
			ofGroup[*group] = append(ofGroup[*group], name)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("read groups: %w", err)
	}
	for _, u := range users {
		u.Groups = slices.Concat(u.Directory, ofUser[u.ID])
		for _, d := range u.Directory {
			u.Groups = append(u.Groups, ofGroup[d]...)
		}
		slices.Sort(u.Groups)
		u.Groups = slices.Compact(u.Groups)
	}
	return nil
}

// readRights works out the groups and the permissions as they are now.
func (u *User) readRights(ctx context.Context, db querier) (err error) {
	if err := readGroups(ctx, db, u); err != nil {
		return err
	}
	if err := u.readGrants(ctx, db); err != nil {
		return err
	}
	u.accounts, u.sources, u.noAddress, u.unknown, u.missing = nil, nil, false, nil, nil
	if !u.Can(SubmissionsRelease) {
		return nil
	}
	if u.GroupsUnknown() {
		rows, err := db.Query(ctx, "SELECT n.sources, "+missingGroups+" FROM users w CROSS JOIN LATERAL (SELECT "+UnknownSources+" AS sources) n WHERE w.id = $1", u.ID)
		if err != nil {
			return fmt.Errorf("read groups: %w", err)
		}
		if _, err := pgx.ForEachRow(rows, []any{&u.unknown, &u.missing}, func() error { return nil }); err != nil {
			return fmt.Errorf("read groups: %w", err)
		}
	}
	if u.accounts, err = otherAccounts(ctx, db, u.ID); err != nil {
		return err
	}
	rows, err := db.Query(ctx, "SELECT "+inSource+" AS source, w.email, "+noAddress+" AS silent FROM users w WHERE w.id = $1", u.ID)
	if err != nil {
		return fmt.Errorf("read the source of a user: %w", err)
	}
	self, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[struct {
		Source string
		Email  *string
		Silent bool
	}])
	if err != nil {
		return fmt.Errorf("read the source of a user: %w", err)
	}
	u.sources, u.noAddress = ownSources(self.Source, self.Email, u.accounts), self.Silent
	return nil
}

// missingGroups are the groups of Packstation that somebody can be in whose token does not name any: those with a member
// from n.sources, see UnknownSources.
var missingGroups = "ARRAY(SELECT DISTINCT group_name FROM group_members WHERE member_group IS NOT NULL AND " + sourceOf("member_group") + " = ANY (n.sources))"

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

type rower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (u *User) readGrants(ctx context.Context, db querier) error {
	// The mode comes with the grants, or every request would need one more query.
	rows, err := db.Query(ctx, `
		SELECT i.restoring, coalesce(g.role, ''), r.permissions, g.from_groups, g.from_users FROM instance i LEFT JOIN grants g
		ON (g.group_name = ANY ($1) OR g.user_id = $2) AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
		LEFT JOIN roles r ON r.id = g.custom_role ORDER BY g.id`, u.Groups, u.ID)
	if err != nil {
		return fmt.Errorf("read grants: %w", err)
	}
	scopes := map[Permission]scope{}
	u.Permissions, u.scopes, u.Restoring = nil, nil, true
	var role string
	var custom []Permission
	var fromGroups, fromUsers []string
	_, err = pgx.ForEachRow(rows, []any{&u.Restoring, &role, &custom, &fromGroups, &fromUsers}, func() error {
		// A permission that this version does not know gives nothing.
		permissions := append(slices.Clip(roles[role]), slices.DeleteFunc(custom, func(p Permission) bool { return !inCustomRoles(p) })...)
		for _, p := range permissions {
			if p == PolicyAutomaticRelease && u.Source == Service && role != Admin { // see below. An admin can change every rule anyway.
				continue
			}
			scopes[p] = scopes[p].with(p, fromGroups, fromUsers)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read grants: %w", err)
	}
	if u.Source == Service {
		// Else somebody could upload a file and release it alone, with an account that they are responsible for. A file
		// that needs no person is a case for the policy.
		for _, p := range []Permission{SubmissionsRelease, SubmissionsReleaseOwn, ReleasesConfirmAll} {
			delete(scopes, p)
		}
	}
	u.Permissions, u.scopes = slices.Sorted(maps.Keys(scopes)), scopes
	return nil
}

// ErrNotPermitted means that the user does not have the permission any more.
var ErrNotPermitted = errors.New("the user does not have the permission")

// lockUser waits until no change of this user runs any more, and then lets nobody start one until tx ends. Everything
// that blocks or unblocks a user needs it, and so does a new setup code.
//
// It is shared for the changes themselves, so that those of one user do not wait for each other. A shared lock on the row
// would not do: each new one is given at once, and a user who makes changes all the time could not be blocked. Here, new
// ones wait behind a block.
//
// The order of the locks: Recheck for the caller, then lockUser for somebody else or grantsLock and groupsLock, then the
// table sources, then rows.
// Two admins who block each other at the same time still wait for each other. The database ends one of the two, and it
// runs again.
func lockUser(ctx context.Context, tx pgx.Tx, user string, shared bool) error {
	lock := "pg_advisory_xact_lock"
	if shared {
		lock += "_shared"
	}
	_, err := tx.Exec(ctx, "SELECT "+lock+"(hashtextextended($1, 0))", "user "+user)
	return err
}

// Recheck reports in the transaction of a change whether the user may still make it: between Identify and the change,
// the user can take as long as they like to send the request. needs lists permissions, one of which is enough. Until
// the transaction ends, the user cannot be blocked. A token that has expired since then does not matter: the request
// began in time.
func Recheck(ctx context.Context, tx pgx.Tx, u User, needs ...Permission) error {
	if err := lockUser(ctx, tx, u.ID, true); err != nil {
		return fmt.Errorf("check user: %w", err)
	}
	var blocked, earlier bool
	if err := tx.QueryRow(ctx, `
		SELECT blocked_at IS NOT NULL OR EXISTS (SELECT FROM service_accounts WHERE user_id = $1 AND disabled_at IS NOT NULL)
			OR EXISTS (SELECT FROM directory_users WHERE user_id = $1 AND state <> 'active'),
			EXISTS (SELECT FROM directory_users WHERE user_id = $1 AND password_changed_at IS NOT NULL AND ($2::timestamptz IS NULL OR $2 < password_changed_at))
		FROM users WHERE id = $1`, u.ID, orNull(u.PasswordChanged)).Scan(&blocked, &earlier); err != nil {
		return fmt.Errorf("check user: %w", err)
	}
	if !blocked && earlier {
		return ErrPasswordChanged
	}
	if !blocked && u.Source == Local {
		// Only now, with the lock, this sees a new setup code that somebody made at the same time.
		if err := tx.QueryRow(ctx, "SELECT password IS NULL OR setups <> $2 FROM local_users WHERE user_id = $1", u.ID, u.setups).Scan(&blocked); err != nil {
			return fmt.Errorf("check user: %w", err)
		}
	}
	if !blocked && u.token != "" {
		if err := tx.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM service_tokens WHERE id = $1", u.token).Scan(&blocked); err != nil {
			return fmt.Errorf("check user: %w", err)
		}
	}
	if blocked {
		return ErrBlocked
	}
	if err := u.readRights(ctx, tx); err != nil {
		return err
	}
	if len(needs) > 0 && !u.Can(needs...) {
		return ErrNotPermitted
	}
	return nil
}

// ErrHostBlock means that a command on the host has blocked the user. Only the host can undo that.
var ErrHostBlock = errors.New("the user was blocked on the host")

// SetBlocked blocks a user for an admin, or undoes the block of an admin or of addAddresses, and records it. Blocking ends all sessions.
func SetBlocked(ctx context.Context, tx pgx.Tx, user string, block bool, by audit.Source) error {
	if err := lockUser(ctx, tx, user, false); err != nil {
		return fmt.Errorf("block user: %w", err)
	}
	var blocked, onHost bool
	err := tx.QueryRow(ctx, "SELECT blocked_at IS NOT NULL, blocked_by IS NULL AND blocked_for IS NULL FROM users WHERE id = $1", user).Scan(&blocked, &onHost)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnknownUser
	}
	if err != nil {
		return fmt.Errorf("block user: %w", err)
	}
	if block == blocked {
		return nil
	}
	action := "user.block"
	if block {
		_, err = tx.Exec(ctx, "UPDATE users SET blocked_at = now(), blocked_by = nullif($2, '') WHERE id = $1", user, by.Actor.ID)
		if err == nil {
			err = endSessions(ctx, tx, user) // unblocked later, the user has to sign in again
		}
	} else {
		if onHost {
			return ErrHostBlock
		}
		action = "user.unblock"
		_, err = tx.Exec(ctx, "UPDATE users SET blocked_at = NULL, blocked_by = NULL, blocked_for = NULL WHERE id = $1", user)
	}
	if err != nil {
		return fmt.Errorf("block user: %w", err)
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{"user_id": user}})
}

// Match is a user that an operator may have meant.
type Match struct{ ID, Name, Username, Source, Subject, Email string }

// Block refuses every request of a user, or allows them again. who is an ID, or the exact subject, username or email address,
// because an operator may not be able to look up the ID. It returns the users it fits; if there is not exactly one,
// nothing is changed.
func Block(ctx context.Context, db *pgxpool.Pool, who string, block bool, by audit.Source) ([]Match, error) {
	var found []Match
	errNotOne := errors.New("not exactly one user")
	action := map[bool]string{true: "user.block", false: "user.unblock"}[block]
	err := audit.Change(ctx, db, func(tx pgx.Tx) (audit.Event, error) {
		// An ID belongs to one user. The others come from the provider, where somebody may be able to choose
		// theirs, so they count only if there is no such ID.
		rows, err := tx.Query(ctx, `
			SELECT id, coalesce(name, ''), coalesce(username, ''), issuer, subject, coalesce(email, '') FROM users
			WHERE id = $1 OR (subject = $1 OR lower(username) = lower($1) OR lower(email) = lower($1)) AND NOT EXISTS (SELECT FROM users WHERE id = $1) ORDER BY id`, who)
		if err != nil {
			return audit.Event{}, err
		}
		if found, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Match]); err != nil {
			return audit.Event{}, err
		}
		if len(found) != 1 {
			return audit.Event{}, errNotOne
		}
		if err := lockUser(ctx, tx, found[0].ID, false); err != nil {
			return audit.Event{}, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE users SET blocked_by = NULL, blocked_for = NULL,
				blocked_at = CASE WHEN $2 THEN CASE WHEN blocked_by IS NULL AND blocked_for IS NULL THEN coalesce(blocked_at, now()) ELSE now() END END WHERE id = $1`, found[0].ID, block); err != nil {
			return audit.Event{}, err
		}
		if block { // unblocked later, the user has to sign in again
			if err := endSessions(ctx, tx, found[0].ID); err != nil {
				return audit.Event{}, err
			}
		}
		return audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{"user_id": found[0].ID}}, nil
	})
	if err != nil && !errors.Is(err, errNotOne) {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	return found, nil
}

// checkPrefix is for a token that this server must not accept. If the reason is that it was started with another prefix than
// the one in the database, the source is turned off as at a start: the names of the groups would be wrong, and people would
// seem to be in none.
func checkPrefix(ctx context.Context, db *pgxpool.Pool, t auth.Token) error {
	var remembered string
	err := db.QueryRow(ctx, "UPDATE sources SET claim = NULL WHERE issuer = $1 AND prefix <> $2 RETURNING prefix", t.Issuer, t.Prefix).Scan(&remembered)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNoSource
	case err != nil:
		return fmt.Errorf("check the prefix: %w", err)
	}
	return fmt.Errorf("%w: %w", ErrNoSource, &PrefixError{remembered})
}
