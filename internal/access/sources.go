package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// Provider is an identity provider as it is configured.
type Provider struct {
	Issuer string
	Name   string // for people, or empty
	Claim  string // the user ID claim
	Prefix string // of the names of its groups, see auth.Config
	// Separate means that its people without an email address have no other account here.
	Separate bool
	// Everyone says whether its people are in the group Everyone. Nil: only while there is no other source.
	Everyone *bool
	// Directory means that it is an LDAP directory. Issuer is its permanent ID, and empty if it has not answered yet.
	Directory bool
}

// SourceError means that the configured provider cannot be used, because the names of the groups belong to another one.
type SourceError struct{ Expected, Configured string }

func (e *SourceError) Error() string {
	return fmt.Sprintf("the groups in the database belong to the issuer %s, but %s is configured", e.Expected, e.Configured)
}

// PrefixError means that the groups of the configured provider have another prefix in this database. This one stays.
type PrefixError struct{ Remembered string }

func (e *PrefixError) Error() string {
	if e.Remembered == "" {
		return "the groups of this identity provider have no prefix in the database"
	}
	return fmt.Sprintf("the groups of this identity provider have the prefix %q in the database", e.Remembered)
}

// source is a row of the table.
type source struct {
	Issuer         string
	Prefix, Former *string
	Passed         bool // a command has passed on the prefix to it
	Used           bool // it has users
	Directory      bool
	Successor      *string
	Named          bool `db:"-"` // Packstation knows a group with its prefix, see groupsWith
}

// loose means that nobody has signed in yet, so the row follows the configuration. A typing mistake leaves nothing behind.
// But the prefix stays if it is Named: otherwise the people of another provider could get what these groups have.
func (s *source) loose() bool { return s != nil && s.Prefix != nil && !s.Passed && !s.Used }

// UseProviders records which sources are in use from now on. Everybody from another one is away, see Away. refused says by
// issuer why a provider is not in use. It must not sign anybody in: a group with the same name would get the roles of
// another source. inPolicy has the groups that the policy in force names.
//
// Several providers are remembered here, and so is one with a prefix: an admin can give their groups a role before anybody has
// signed in. A single one without a prefix is remembered at the first sign-in, unless it says something about Everyone.
func UseProviders(ctx context.Context, db *pgxpool.Pool, inPolicy []string, by audit.Source, all ...Provider) (refused map[string]error, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		refused = map[string]error{}
		// A first sign-in locks its row, see Identify. It has to be before this or after it.
		if _, err := tx.Exec(ctx, "LOCK TABLE sources IN EXCLUSIVE MODE"); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, "SELECT issuer, prefix, former_prefix, since IS NOT NULL, EXISTS (SELECT FROM users u WHERE u.issuer = s.issuer), directory, successor FROM sources s")
		known, err := pgx.CollectRows(rows, pgx.RowToAddrOfStructByPos[source])
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE sources SET claim = NULL, successor = NULL"); err != nil {
			return err
		}
		several := len(all) > 1 // also with one that has no row
		all := resolve(all, known)
		find := func(fits func(*source) bool) *source {
			if i := slices.IndexFunc(known, fits); i >= 0 {
				return known[i]
			}
			return nil
		}
		configured := func(s *source) bool {
			return slices.ContainsFunc(all, func(p Provider) bool { return p.Issuer == s.Issuer })
		}
		var prefixes []string
		for _, s := range known {
			if s.Prefix != nil {
				prefixes = append(prefixes, *s.Prefix)
			}
		}
		for _, s := range known {
			if s.loose() {
				names := inPolicy
				if s.Directory { // its names mean nothing at another one, and the policy can have some before the first start
					names = nil
				}
				if s.Named, err = groupsWith(ctx, tx, *s.Prefix, names, prefixes); err != nil {
					return err
				}
			}
		}
		var fresh []Provider
		gone := map[string]bool{}
		for _, p := range all {
			own := find(func(s *source) bool { return s.Issuer == p.Issuer })
			holder := find(func(s *source) bool { return s.Prefix != nil && *s.Prefix == p.Prefix })
			switch {
			case own != nil && own == holder:
				continue
			case own != nil && own.Former != nil && *own.Former != p.Prefix:
				refused[p.Issuer] = &PrefixError{*own.Former}
				continue
			case own != nil && own.Prefix != nil && (!own.loose() || own.Named):
				refused[p.Issuer] = &PrefixError{*own.Prefix}
				continue
			case p.Directory && holder != nil && holder.Directory && !configured(holder) && (!holder.loose() || holder.Named):
				refused[p.Issuer] = &ReplacedError{holder.Issuer, p.Issuer}
				if _, err := tx.Exec(ctx, "UPDATE sources SET successor = $2 WHERE issuer = $1", holder.Issuer, p.Issuer); err != nil {
					return err
				}
				continue
			case holder != nil && (!holder.loose() || holder.Named && configured(holder)):
				refused[p.Issuer] = &SourceError{holder.Issuer, p.Issuer}
				continue
			case holder != nil: // the issuer was corrected
				gone[holder.Issuer] = true
				if err := audit.Record(ctx, tx, audit.Event{Source: by, Action: "identity_provider.move", Result: audit.OK, Details: map[string]any{
					"previous_issuer": holder.Issuer, "issuer": p.Issuer, "ended_sessions": 0, "users": 0,
				}}); err != nil {
					return err
				}
			case p.Directory:
			case p.Prefix != "":
				if used, err := groupsWith(ctx, tx, p.Prefix, inPolicy, prefixes); err != nil {
					return err
				} else if used {
					refused[p.Issuer] = ErrPrefixUsed
					continue
				}
			case !several && own == nil && p.Everyone == nil:
				continue
			}
			if own != nil {
				gone[own.Issuer] = true
			}
			fresh = append(fresh, p)
		}
		for _, s := range known {
			if s.loose() && !s.Named && !configured(s) {
				gone[s.Issuer] = true
			}
		}
		for issuer := range gone {
			if _, err := tx.Exec(ctx, "DELETE FROM sources WHERE issuer = $1", issuer); err != nil {
				return err
			}
		}
		for _, p := range fresh {
			if _, err := tx.Exec(ctx, "INSERT INTO sources (issuer, prefix, directory) VALUES ($1, $2, $3)", p.Issuer, p.Prefix, p.Directory); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE instance SET several_sources = $1", several); err != nil {
			return err
		}
		for _, p := range all {
			if _, err := tx.Exec(ctx, "UPDATE sources SET configured_name = nullif($2, '') WHERE issuer = $1", p.Issuer, p.Name); err != nil {
				return err
			}
			if refused[p.Issuer] != nil {
				continue
			}
			if _, err := tx.Exec(ctx, "UPDATE sources SET claim = $2, separate = $3, everyone = $4 WHERE issuer = $1", p.Issuer, p.Claim, p.Separate, p.Everyone); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("record the identity providers: %w", err)
	}
	return refused, nil
}

// Remember records the source of a group before the group gets the first role, because a new source cannot get a prefix that
// a stored name begins with. all are the configured providers. It only adds a source, and does not say that it is in use:
// a server can run with another configuration. An error says why the people of this group could not sign in.
func Remember(ctx context.Context, tx pgx.Tx, group string, inPolicy []string, all ...Provider) error {
	if len(all) == 0 || strings.HasPrefix(group, local) {
		return nil
	}
	var prefixes []string
	for _, p := range all {
		prefixes = append(prefixes, p.Prefix)
	}
	prefix := SourceOf(group, prefixes)
	i := slices.Index(prefixes, prefix)
	if i < 0 {
		return fmt.Errorf("the groups of all configured identity providers begin with a prefix: %s", strings.Join(prefixes, ", "))
	}
	p := all[i]
	// In the order of AddGrant, which follows in the same transaction. A sign-in with a new group has the lock for groups
	// when it needs the table.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
		return fmt.Errorf("remember the identity provider: %w", err)
	}
	if err := lockGroups(ctx, tx); err != nil {
		return fmt.Errorf("remember the identity provider: %w", err)
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE sources IN EXCLUSIVE MODE"); err != nil {
		return fmt.Errorf("remember the identity provider: %w", err)
	}
	rows, _ := tx.Query(ctx, "SELECT issuer, coalesce(prefix, former_prefix), prefix IS NULL FROM sources WHERE issuer = $1 OR prefix = $2 ORDER BY issuer <> $1", p.Issuer, p.Prefix)
	known, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
		Issuer, Prefix string
		PassedOn       bool
	}])
	switch {
	case err != nil:
		return fmt.Errorf("remember the identity provider: %w", err)
	case len(known) > 0 && known[0].Issuer == p.Issuer && known[0].Prefix != p.Prefix:
		return &PrefixError{known[0].Prefix}
	case len(known) == 1 && known[0].Issuer == p.Issuer, len(known) > 0 && known[0].Issuer == p.Issuer && !known[0].PassedOn:
		return nil // whether it is in use is decided at the start
	case len(known) > 0:
		return &SourceError{known[len(known)-1].Issuer, p.Issuer}
	case p.Prefix == "": // it needs no row yet, see UseProviders
		return nil
	}
	if used, err := groupsWith(ctx, tx, p.Prefix, inPolicy, nil); err != nil {
		return fmt.Errorf("remember the identity provider: %w", err)
	} else if used {
		return ErrPrefixUsed
	}
	if _, err := tx.Exec(ctx, "INSERT INTO sources (issuer, prefix) VALUES ($1, $2)", p.Issuer, p.Prefix); err != nil {
		return fmt.Errorf("remember the identity provider: %w", err)
	}
	return nil
}

// groupsWith reports whether Packstation knows a group with this prefix, or names has one. Otherwise what was given to it
// before would apply to the people of a new provider. A name is in groups before it is stored anywhere else, and stays there.
// Only the policy does not add its names. Without a prefix, it is about the groups that no source in prefixes has, and that
// are not of Packstation.
func groupsWith(ctx context.Context, tx pgx.Tx, prefix string, names, prefixes []string) (found bool, err error) {
	has, where := func(g string) bool { return strings.HasPrefix(g, prefix) }, ""
	if prefix == "" {
		has = func(g string) bool { return !strings.HasPrefix(g, local) && SourceOf(g, prefixes) == "" }
		where = " AND NOT starts_with(name, 'local:') AND " + sourceOf("name") + " = ''"
	}
	if slices.ContainsFunc(names, has) {
		return true, nil
	}
	err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM groups WHERE starts_with(name, $1)"+where+")", prefix).Scan(&found)
	return found, err
}

var (
	// ErrNoSource means that a token is from a provider that is not in use, or that cannot have users in this database.
	ErrNoSource = errors.New("the identity provider is not in use")
	// ErrPrefixUsed means that the prefix of a new provider is not free.
	ErrPrefixUsed = errors.New("there are groups in the database whose names begin with this prefix")
	// ErrFormerPrefix means that NEW had its own prefix before, and that OLD has another one.
	ErrFormerPrefix = errors.New("this issuer has passed on another prefix, and can only get that one back")
	// ErrUnknownSource and ErrSourceExists are about the addresses for Move and Replace.
	ErrUnknownSource = errors.New("nobody has signed in with this issuer, or another one has replaced it")
	ErrSourceExists  = errors.New("this issuer is already in the database")
)

// Moved is what Move or Replace has changed.
type Moved struct {
	Users, Sessions int64
	Groups          []string // Replace: what applies to the groups of NEW with these names, such as "admin: ops"
	Blocked         []string // Replace: names of the blocked users of OLD. Their new accounts are blocked only with the same email address.
	Connected       []string // Replace: names of the local users who are connected with an account of OLD
	Accounts        []string // Replace: names of the service accounts for which an admin has to confirm who is responsible
}

// Known reports whether a source has the prefix of its groups, and whether it is an LDAP directory.
func Known(ctx context.Context, db rower, source string) (known, directory bool, err error) {
	err = db.QueryRow(ctx, "SELECT count(*) > 0, coalesce(bool_or(directory), false) FROM sources WHERE issuer = $1 AND prefix IS NOT NULL", source).Scan(&known, &directory)
	if err != nil {
		return false, false, fmt.Errorf("read source: %w", err)
	}
	return known, directory, nil
}

// Move gives a provider another address, or a directory another ID. The caller has checked that both are of the same kind.
// Its users, groups and roles stay. Nobody can check that it is the same provider, so everybody counts as away until a
// token comes from the new address. Their browser sessions end, because the refresh tokens would go there. The source is
// not in use before the server starts with the new address. Its groups count as away until the first of its users is back:
// at another provider, nobody is.
func Move(ctx context.Context, tx pgx.Tx, from, to string, by audit.Source) (Moved, error) {
	return change(ctx, tx, from, to, false, nil, by)
}

// Replace gives the names of the groups to another provider. All roles of groups stay, but its users are new ones, and
// those of the old provider stay away. A file from before that stays away too if one of the groups is responsible for it.
// Nobody at the new one has to be in a group of this name, so an admin has to confirm the service accounts, see Confirm.
// The old provider can get the names back in the same way. Then its users are the same as before. inPolicy has the names of
// the rules in the policy in force for each group that they name.
func Replace(ctx context.Context, tx pgx.Tx, from, to string, inPolicy map[string][]string, by audit.Source) (Moved, error) {
	if _, directory, err := Known(ctx, tx, from); err != nil {
		return Moved{}, err
	} else if directory {
		return Moved{}, ErrDirectory
	}
	return change(ctx, tx, from, to, true, inPolicy, by)
}

func change(ctx context.Context, tx pgx.Tx, from, to string, replace bool, inPolicy map[string][]string, by audit.Source) (m Moved, err error) {
	fail := func(err error) (Moved, error) { return Moved{}, fmt.Errorf("change the identity provider: %w", err) }
	// Before the accounts are read: somebody can be changing one, or a token of OLD can be marking groups as seen.
	if err := lockGroups(ctx, tx); err != nil {
		return fail(err)
	}
	var prefix string
	err = tx.QueryRow(ctx, "SELECT prefix FROM sources WHERE issuer = $1 AND prefix IS NOT NULL FOR UPDATE", from).Scan(&prefix)
	if errors.Is(err, pgx.ErrNoRows) {
		return Moved{}, ErrUnknownSource
	} else if err != nil {
		return fail(err)
	}
	var known bool
	var former *string // of NEW, if it has passed on its prefix
	err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM sources WHERE issuer = $1) OR EXISTS (SELECT FROM users WHERE issuer = $1), (SELECT former_prefix FROM sources WHERE issuer = $1)", to).Scan(&known, &former)
	if err != nil {
		return fail(err)
	}
	if known && (!replace || former == nil) {
		return Moved{}, ErrSourceExists
	} else if known && *former != prefix {
		return Moved{}, ErrFormerPrefix
	}
	// A sign-in that is not finished has to be before this or after it, or its session would stay.
	if _, err := tx.Exec(ctx, "SELECT FROM users WHERE issuer = $1 FOR UPDATE", from); err != nil {
		return fail(err)
	}
	tag, err := tx.Exec(ctx, "DELETE FROM sessions USING users u WHERE u.id = user_id AND u.issuer = $1", from)
	if err != nil {
		return fail(err)
	}
	m.Sessions = tag.RowsAffected()
	action, details := "identity_provider.move", map[string]any{"previous_issuer": from, "issuer": to, "ended_sessions": m.Sessions}
	if !replace {
		// An answer of the previous directory says nothing about the users of the next one.
		if _, err := tx.Exec(ctx, "DELETE FROM directory_users USING users u WHERE u.id = user_id AND u.issuer = $1", from); err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx, "UPDATE sources SET issuer = $2, claim = NULL, successor = NULL WHERE issuer = $1", from, to); err != nil {
			return fail(err)
		}
		if tag, err = tx.Exec(ctx, "UPDATE users SET issuer = $2, moved_at = clock_timestamp() WHERE issuer = $1", from, to); err != nil {
			return fail(err)
		}
		m.Users = tag.RowsAffected()
		// Later than each confirmation, also if the clock has stepped back: an admin has confirmed the provider before this.
		if _, err := tx.Exec(ctx, "UPDATE sources SET moved_at = CASE WHEN $2 THEN greatest(clock_timestamp(), (SELECT max(move_confirmed_at) FROM service_accounts) + interval '1 microsecond') END WHERE issuer = $1", to, m.Users > 0); err != nil {
			return fail(err)
		}
	} else {
		if _, err := tx.Exec(ctx, "UPDATE sources SET former_prefix = prefix, prefix = NULL, claim = NULL, successor = NULL WHERE issuer = $1", from); err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO sources (issuer, prefix, since, directory) SELECT $1, $2, clock_timestamp(), directory FROM sources WHERE issuer = $3
			ON CONFLICT (issuer) DO UPDATE SET prefix = excluded.prefix, former_prefix = NULL, since = excluded.since`, to, prefix, from); err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx, "UPDATE groups SET seen = false, orphaned = true WHERE NOT starts_with(name, 'local:') AND "+sourceOf("name")+" = $1", prefix); err != nil {
			return fail(err)
		}
		rows, _ := tx.Query(ctx, "WITH a AS (UPDATE service_accounts SET confirmed_at = 'infinity' WHERE "+orphaned("responsible_groups", " AND "+sourceOf("name")+" = $1")+" RETURNING user_id) SELECT u.name FROM a JOIN users u ON u.id = a.user_id ORDER BY 1", prefix)
		if m.Accounts, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail(err)
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE issuer = $1", from).Scan(&m.Users); err != nil {
			return fail(err)
		}
		// Not listed: responsible groups of service accounts, because being responsible only restricts. And from_groups of a
		// role, because it gives the members of those groups nothing.
		named, rules := []string{}, []string{}
		for g, names := range inPolicy {
			for _, rule := range names {
				named, rules = append(named, g), append(rules, rule)
			}
		}
		rows, _ = tx.Query(ctx, `
			SELECT role || ': ' || group_name FROM grants
			WHERE NOT starts_with(group_name, 'local:') AND `+sourceOf("group_name")+` = $1 AND (expires_at IS NULL OR expires_at > clock_timestamp())
			UNION SELECT 'member of ' || group_name || ': ' || member_group FROM group_members WHERE `+sourceOf("member_group")+` = $1
			UNION SELECT 'policy rule ' || rule || ': ' || g FROM unnest($2::text[], $3::text[]) p (g, rule) WHERE NOT starts_with(g, 'local:') AND `+sourceOf("g")+` = $1
			ORDER BY 1`, prefix, named, rules)
		if m.Groups, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail(err)
		}
		blocked := []string{}
		rows, _ = tx.Query(ctx, "SELECT name || coalesce(' <' || email || '>', ''), id FROM users WHERE issuer = $1 AND blocked_at IS NOT NULL ORDER BY 1, 2", from)
		var name, id string
		if _, err = pgx.ForEachRow(rows, []any{&name, &id}, func() error { m.Blocked, blocked = append(m.Blocked, name), append(blocked, id); return nil }); err != nil {
			return fail(err)
		}
		rows, _ = tx.Query(ctx, "SELECT l.subject FROM same_persons c JOIN users w ON w.id = c.user_id JOIN users l ON l.id = c.local_user WHERE w.issuer = $1 AND c.until IS NULL ORDER BY 1", from)
		if m.Connected, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail(err)
		}
		action, details["groups"], details["service_accounts"], details["blocked_user_ids"] = "identity_provider.replace", m.Groups, m.Accounts, blocked
	}
	details["users"] = m.Users
	return m, audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.OK, Details: details})
}

// The name of a group of an identity provider begins with the prefix of the provider. A prefix ends with its only colon, so
// none is the start of another. The names of the provider without a prefix are all others.

// Prefixes selects those of all sources, also of those that are not in use.
const Prefixes = "ARRAY(SELECT prefix FROM sources WHERE prefix IS NOT NULL)"

// SourceOf returns the prefix of the provider that a group belongs to. It is not for groups of Packstation.
func SourceOf(group string, prefixes []string) string {
	if prefix := group[:strings.IndexByte(group, ':')+1]; slices.Contains(prefixes, prefix) {
		return prefix
	}
	return ""
}

// sourceOf is SourceOf for SQL. No group, such as a member that is a user, has no source.
func sourceOf(group string) string {
	return "(CASE WHEN " + group + " IS NOT NULL THEN coalesce((SELECT prefix FROM sources WHERE prefix = left(" + group + ", strpos(" + group + ", ':'))), '') END)"
}

// ofSource leaves out the groups that a provider must not name, because they belong to another one or look like it. It
// keeps nil, which means that the token does not name the groups.
func ofSource(groups []string, prefix string, prefixes []string) []string {
	return slices.DeleteFunc(slices.Clone(groups), func(g string) bool {
		return SourceOf(strings.ToLower(strings.TrimLeftFunc(g, unicode.IsSpace)), prefixes) != prefix
	})
}

// UnknownSources selects the prefixes of the providers whose groups a user w can be in, although the last token did not name
// them. Those are of their own provider, also after another one has got its prefix. Without a row, they can be of any.
const UnknownSources = `ARRAY(SELECT coalesce(prefix, former_prefix) FROM sources WHERE issuer = w.issuer
	UNION SELECT coalesce(prefix, '') FROM sources WHERE NOT ` + hasRow + ` UNION SELECT '' WHERE NOT ` + hasRow + `)`

const hasRow = "EXISTS (SELECT FROM sources WHERE issuer = w.issuer)"

// Conditions for a user w and for the name of a group: the source is in use. Without a row for it, it is not. After Move,
// nobody knows whether the provider is still the same until the user has signed in again.
const (
	UserInUse   = "(" + sourceInUse + " AND w.moved_at IS NULL)"
	sourceInUse = "(w.issuer IN ('" + Local + "', '" + Service + "') OR EXISTS (SELECT FROM sources x WHERE x.issuer = w.issuer AND x.claim = w.claim))"
	ofItsTime   = " AND (x.since IS NULL OR s.created_at >= x.since)" // the group had its members from the same source as now
)

func groupInUse(group, when string) string {
	return "EXISTS (SELECT FROM sources x WHERE x.claim IS NOT NULL AND x.prefix = " + sourceOf(group) + when + ")"
}

// notBack is a condition for a submission s: the group is of a provider that was moved, and none of its users has signed in
// since. Nobody knows whether it is the same provider. An admin can confirm it for a service account and its later files.
func notBack(group string) string {
	return "EXISTS (SELECT FROM sources x WHERE x.moved_at IS NOT NULL AND x.prefix = " + sourceOf(group) + ` AND NOT EXISTS (SELECT FROM service_accounts c
		WHERE c.user_id = s.uploader AND c.move_confirmed_at >= x.moved_at AND s.created_at >= c.move_confirmed_at))`
}

// Away is a condition for a submission s: its uploader, or somebody responsible for the service account that uploaded it,
// is from a source that is not in use. They can have another account now, and nobody knows which one. So the file counts
// as an own upload of everybody.
//
// It counts too if one of these people has a connected account from such a source, now or at the time of the upload: the
// connection does not say who has a new account there. For a group of Packstation, these are its members. The members of
// a group of a provider are not known here, so accounts connected with them do not count.
//
// The name of a group says nothing about who was in it before Replace, and nothing about who is in it now. So a file counts
// too if it is from before an admin has confirmed who is responsible for the service account, see Confirm.
//
// The groups of Packstation with such a member are read once for a query and not for each file.
var Away = withAccount(away)

var away = "(" + sourceAway + " OR " + unconfirmed + ")"

const unconfirmed = "coalesce(s.created_at < account.confirmed_at, false)"

var sourceAway = `(EXISTS (SELECT FROM users w WHERE w.id = ANY (s.uploader || s.responsible_users || ` + ofAccount("responsible_users") + `) AND NOT ` + UserInUse + `)
	OR EXISTS (SELECT FROM unnest(s.responsible_groups || ` + ofAccount("responsible_groups") + `) g WHERE CASE WHEN starts_with(g, 'local:')
		THEN g = ANY (ARRAY(SELECT m.group_name FROM group_members m LEFT JOIN users w ON w.id = m.user_id
			WHERE CASE WHEN m.member_group IS NULL THEN NOT ` + UserInUse + ` ELSE NOT ` + groupInUse("m.member_group", "") + ` END))
			OR g = ANY (ARRAY(SELECT m.group_name FROM group_members m JOIN sources x ON x.prefix = ` + sourceOf("m.member_group") + ` WHERE x.moved_at IS NOT NULL))
				AND EXISTS (SELECT FROM group_members m WHERE m.group_name = g AND ` + notBack("m.member_group") + `)
			OR s.created_at < (SELECT max(since) FROM sources) AND g = ANY (ARRAY(SELECT m.group_name FROM group_members m JOIN sources x ON x.prefix = ` + sourceOf("m.member_group") + ` WHERE x.since IS NOT NULL))
			OR g = ANY (ARRAY(SELECT m.group_name FROM ` + awayConnections + ` JOIN group_members m ON m.user_id = o.one))
				AND EXISTS (SELECT FROM ` + awayConnections + ` JOIN group_members m ON m.user_id = o.one WHERE m.group_name = g AND s.created_at >= o.since AND s.created_at < o.until)
		ELSE NOT ` + groupInUse("g", ofItsTime) + ` OR ` + notBack("g") + ` END)
	OR EXISTS (SELECT FROM ` + awayConnections + ` WHERE o.one = ANY (s.uploader || s.responsible_users || ` + ofAccount("responsible_users") + `) AND s.created_at >= o.since AND s.created_at < o.until))`

// awayConnections are the connections with an account from a source that is not in use. Local users are always in use.
const awayConnections = connections + " o JOIN users w ON w.id = o.id AND NOT o.local AND NOT " + UserInUse

// JoinAccount adds the service account that uploaded a submission s, if it was one. The conditions in this package read it
// from there, also those that are only a part of WhereReleasable and Away.
const JoinAccount = " LEFT JOIN service_accounts account ON account.user_id = s.uploader "

// withAccount makes a condition complete, so that a query needs no JoinAccount for it.
func withAccount(condition string) string {
	return "EXISTS (SELECT FROM (SELECT) one" + JoinAccount + "WHERE " + condition + ")"
}

func ofAccount(column string) string { return "coalesce(account." + column + ", '{}')" }
