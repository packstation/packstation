package access

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// Provider is an identity provider as it is configured.
type Provider struct {
	Issuer string
	Claim  string // the user ID claim
}

// SourceError means that the configured provider cannot be used, because the names of the groups belong to another one.
type SourceError struct{ Expected, Configured string }

func (e *SourceError) Error() string {
	return fmt.Sprintf("the groups in the database belong to the issuer %s, but %s is configured", e.Expected, e.Configured)
}

// UseProvider records which source is in use from now on: p, or none if it is nil. Everybody from another one is away, see
// Away. With a SourceError, no source is in use, and p must not sign anybody in: a group with the same name would get the
// roles of the old one.
//
// A new provider is not recorded here but when the first person signs in, so a typing mistake leaves nothing behind.
func UseProvider(ctx context.Context, db *pgxpool.Pool, p *Provider) error {
	var issuer, claim *string
	if p != nil {
		issuer, claim = &p.Issuer, &p.Claim
	}
	// Not in one transaction with the check: the old source is away in any case.
	if _, err := db.Exec(ctx, "UPDATE sources SET claim = CASE WHEN issuer = $1 AND prefix IS NOT NULL THEN $2 END", issuer, claim); err != nil {
		return fmt.Errorf("record the identity provider: %w", err)
	}
	if p == nil {
		return nil
	}
	var other string
	err := db.QueryRow(ctx, "SELECT issuer FROM sources WHERE prefix = '' AND issuer <> $1", issuer).Scan(&other)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("record the identity provider: %w", err)
	}
	return &SourceError{other, p.Issuer}
}

var (
	// ErrNoSource means that a token is from a provider that is not in use, or that cannot have users in this database.
	ErrNoSource = errors.New("the identity provider is not in use")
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
}

// Move gives a provider another address. Its users, groups and roles stay. Nobody can check that it is the same provider,
// so everybody counts as away until a token comes from the new address. Their browser sessions end, because the refresh
// tokens would go there. The source is not in use before the server starts with the new address.
func Move(ctx context.Context, tx pgx.Tx, from, to string, by audit.Source) (Moved, error) {
	return change(ctx, tx, from, to, false, nil, by)
}

// Replace gives the names of the groups to another provider. All roles of groups stay, but its users are new ones, and
// those of the old provider stay away. A file from before that stays away too if one of the groups is responsible for it.
// The old provider can get the names back in the same way. Then its users are the same as before. inPolicy has the names of
// the rules in the policy in force for each group that they name.
func Replace(ctx context.Context, tx pgx.Tx, from, to string, inPolicy map[string][]string, by audit.Source) (Moved, error) {
	return change(ctx, tx, from, to, true, inPolicy, by)
}

func change(ctx context.Context, tx pgx.Tx, from, to string, replace bool, inPolicy map[string][]string, by audit.Source) (m Moved, err error) {
	fail := func(err error) (Moved, error) { return Moved{}, fmt.Errorf("change the identity provider: %w", err) }
	var prefix string
	err = tx.QueryRow(ctx, "SELECT prefix FROM sources WHERE issuer = $1 AND prefix IS NOT NULL FOR UPDATE", from).Scan(&prefix)
	if errors.Is(err, pgx.ErrNoRows) {
		return Moved{}, ErrUnknownSource
	} else if err != nil {
		return fail(err)
	}
	var known, replaced bool
	err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM sources WHERE issuer = $1) OR EXISTS (SELECT FROM users WHERE issuer = $1), EXISTS (SELECT FROM sources WHERE issuer = $1 AND prefix IS NULL)", to).Scan(&known, &replaced)
	if err != nil {
		return fail(err)
	}
	if known && (!replace || !replaced) {
		return Moved{}, ErrSourceExists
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
		if _, err := tx.Exec(ctx, "UPDATE sources SET issuer = $2, claim = NULL WHERE issuer = $1", from, to); err != nil {
			return fail(err)
		}
		if tag, err = tx.Exec(ctx, "UPDATE users SET issuer = $2, moved_at = clock_timestamp() WHERE issuer = $1", from, to); err != nil {
			return fail(err)
		}
		m.Users = tag.RowsAffected()
	} else {
		if _, err := tx.Exec(ctx, "UPDATE sources SET prefix = NULL, claim = NULL WHERE issuer = $1", from); err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO sources (issuer, prefix, since) VALUES ($1, $2, clock_timestamp())
			ON CONFLICT (issuer) DO UPDATE SET prefix = excluded.prefix, since = excluded.since`, to, prefix); err != nil {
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
		rows, _ := tx.Query(ctx, `
			SELECT role || ': ' || group_name FROM grants
			WHERE NOT starts_with(group_name, 'local:') AND starts_with(group_name, $1) AND (expires_at IS NULL OR expires_at > clock_timestamp())
			UNION SELECT 'member of ' || group_name || ': ' || member_group FROM group_members WHERE starts_with(member_group, $1)
			UNION SELECT 'policy rule ' || rule || ': ' || g FROM unnest($2::text[], $3::text[]) p (g, rule) WHERE NOT starts_with(g, 'local:') AND starts_with(g, $1)
			ORDER BY 1`, prefix, named, rules)
		if m.Groups, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail(err)
		}
		rows, _ = tx.Query(ctx, "SELECT name || coalesce(' <' || email || '>', '') FROM users WHERE issuer = $1 AND blocked_at IS NOT NULL ORDER BY 1", from)
		if m.Blocked, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail(err)
		}
		rows, _ = tx.Query(ctx, "SELECT l.subject FROM same_persons c JOIN users w ON w.id = c.user_id JOIN users l ON l.id = c.local_user WHERE w.issuer = $1 AND c.until IS NULL ORDER BY 1", from)
		if m.Connected, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail(err)
		}
		action, details["groups"] = "identity_provider.replace", m.Groups
	}
	details["users"] = m.Users
	return m, audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.OK, Details: details})
}

// Conditions for a user w and for the name of a group: the source is in use. Without a row for it, it is not. After Move,
// nobody knows whether the provider is still the same until the user has signed in again.
const (
	UserInUse   = "(" + sourceInUse + " AND w.moved_at IS NULL)"
	sourceInUse = "(w.issuer IN ('" + Local + "', '" + Service + "') OR EXISTS (SELECT FROM sources x WHERE x.issuer = w.issuer AND x.claim = w.claim))"
	groupInUse  = "EXISTS (SELECT FROM sources x WHERE x.claim IS NOT NULL AND starts_with(%s, x.prefix)%s)"
	ofItsTime   = " AND (x.since IS NULL OR s.created_at >= x.since)" // the group had its members from the same source as now
)

// Away is a condition for a submission s: its uploader, or somebody responsible for the service account that uploaded it,
// is from a source that is not in use. They can have another account now, and nobody knows which one. So the file counts
// as an own upload of everybody.
//
// It counts too if one of these people has a connected account from such a source, now or at the time of the upload: the
// connection does not say who has a new account there. For a group of Packstation, these are its members. The members of
// a group of a provider are not known here, so accounts connected with them do not count.
//
// The name of a group says nothing about who was in it before Replace.
//
// The groups of Packstation with such a member are read once for a query and not for each file.
var Away = `(EXISTS (SELECT FROM users w WHERE w.id = ANY (s.uploader || s.responsible_users || ` + ofAccount("responsible_users") + `) AND NOT ` + UserInUse + `)
	OR EXISTS (SELECT FROM unnest(s.responsible_groups || ` + ofAccount("responsible_groups") + `) g WHERE CASE WHEN starts_with(g, 'local:')
		THEN g = ANY (ARRAY(SELECT m.group_name FROM group_members m LEFT JOIN users w ON w.id = m.user_id
			WHERE CASE WHEN m.member_group IS NULL THEN NOT ` + UserInUse + ` ELSE NOT ` + fmt.Sprintf(groupInUse, "m.member_group", "") + ` END))
			OR s.created_at < (SELECT max(since) FROM sources) AND g = ANY (ARRAY(SELECT m.group_name FROM group_members m JOIN sources x ON starts_with(m.member_group, x.prefix) WHERE x.since IS NOT NULL))
			OR g = ANY (ARRAY(SELECT m.group_name FROM ` + awayConnections + ` JOIN group_members m ON m.user_id = o.one))
				AND EXISTS (SELECT FROM ` + awayConnections + ` JOIN group_members m ON m.user_id = o.one WHERE m.group_name = g AND s.created_at >= o.since AND s.created_at < o.until)
		ELSE NOT ` + fmt.Sprintf(groupInUse, "g", ofItsTime) + ` END)
	OR EXISTS (SELECT FROM ` + awayConnections + ` WHERE o.one = ANY (s.uploader || s.responsible_users || ` + ofAccount("responsible_users") + `) AND s.created_at >= o.since AND s.created_at < o.until))`

// awayConnections are the connections with an account from a source that is not in use. Local users are always in use.
const awayConnections = connections + " o JOIN users w ON w.id = o.id AND NOT o.local AND NOT " + UserInUse

func ofAccount(column string) string {
	return "coalesce((SELECT " + column + " FROM service_accounts WHERE user_id = s.uploader), '{}')"
}
