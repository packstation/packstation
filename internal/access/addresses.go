package access

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// ErrOwnBlock means that an admin would block their own account with an email address.
var ErrOwnBlock = errors.New("the email address belongs to a blocked account")

// sameAddress returns an email address as it is compared. SQL does not do that: there it depends on the locale of the database.
func sameAddress(address string) string { return strings.ToLower(address) }

func sameAddresses(addresses []string) (compared []string) {
	for _, a := range addresses {
		compared = append(compared, sameAddress(a))
	}
	return compared
}

// blockedWith returns the blocked account because of which a user is blocked when they get these addresses, or "". Only the first
// addresses of a user do that. The user can be "", for somebody who does not have an account yet.
func blockedWith(ctx context.Context, db rower, user string, compared []string) (blocked string, err error) {
	err = db.QueryRow(ctx, `
		SELECT u.id FROM user_addresses a JOIN users u ON u.id = a.user_id
		WHERE a.address = ANY ($2) AND u.blocked_at IS NOT NULL AND NOT EXISTS (SELECT FROM user_addresses WHERE user_id = $1)
		ORDER BY u.blocked_at, u.id LIMIT 1`, user, compared).Scan(&blocked)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return blocked, err
}

// ReadBlock returns whether the next sign-in of a user with these addresses is refused because of a block. by is the blocked
// account with the same address if the user is not blocked yet, and only this sign-in would do it. The user can be "", see
// blockedWith.
func ReadBlock(ctx context.Context, db *pgxpool.Pool, user string, addresses []string) (blocked bool, by *Person, err error) {
	fail := func(err error) (bool, *Person, error) {
		return false, nil, fmt.Errorf("read the block of a user: %w", err)
	}
	if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM users WHERE id = $1 AND blocked_at IS NOT NULL)", user).Scan(&blocked); err != nil {
		return fail(err)
	} else if blocked {
		return true, nil, nil
	}
	other, err := blockedWith(ctx, db, user, sameAddresses(addresses))
	if err != nil {
		return fail(err)
	} else if other == "" {
		return false, nil, nil
	}
	people, err := People(ctx, db, []string{other})
	if err != nil || len(people) == 0 {
		return fail(cmp.Or(err, ErrUnknownUser))
	}
	return true, &people[0], nil
}

// addAddresses remembers email addresses of a user. It never forgets one: the accounts with an address count as one person
// for own uploads, and people can change theirs in many providers.
//
// If these are the first ones of the user and one belongs to a blocked account, the user is blocked too. Otherwise a new
// account would be a way around the block. Later ones do not block, so an admin can undo it for good. It reports whether one
// is new and not among the first ones.
//
// The caller needs the lock of the user.
func addAddresses(ctx context.Context, tx pgx.Tx, user string, addresses []string, by audit.Source) (later bool, err error) {
	compared := sameAddresses(addresses)
	blocked, err := blockedWith(ctx, tx, user, compared)
	if err != nil {
		return false, fmt.Errorf("add email address: %w", err)
	}
	err = tx.QueryRow(ctx, `
		WITH added AS (INSERT INTO user_addresses (address, user_id) SELECT unnest($2::text[]), $1 ON CONFLICT DO NOTHING RETURNING 1)
		SELECT EXISTS (SELECT FROM added) AND EXISTS (SELECT FROM user_addresses WHERE user_id = $1)`, user, compared).Scan(&later) // the table as it was before
	if err != nil {
		return false, fmt.Errorf("add email address: %w", err)
	}
	if blocked == "" {
		return later, nil
	}
	tag, err := tx.Exec(ctx, "UPDATE users SET blocked_at = now(), blocked_for = $2 WHERE id = $1 AND blocked_at IS NULL", user, blocked)
	if err != nil {
		return false, fmt.Errorf("block user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return later, nil
	}
	if by.Actor.ID == user {
		return false, ErrOwnBlock
	}
	if err := endSessions(ctx, tx, user); err != nil {
		return false, fmt.Errorf("block user: %w", err)
	}
	return later, audit.Record(ctx, tx, audit.Event{Source: by, Action: "user.block", Result: audit.OK, Details: map[string]any{"user_id": user, "same_address_as": blocked}})
}

// blockedFor is the blocked account with the same address, with what an admin needs to recognize it.
func blockedFor(p *Person, email *string) *Found {
	if p == nil {
		return nil
	}
	return &Found{ID: p.ID, Name: p.Name, Source: p.Source, Email: email, Username: p.Username}
}

// signedInWith remembers the new email addresses of a token, and reports whether the user is blocked now. An address after the
// first one is an event, because it changes which files count as own uploads.
func signedInWith(ctx context.Context, db *pgxpool.Pool, user string, addresses []string) (blocked bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, user, false); err != nil {
			return err
		}
		by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
		if err := addNewAddresses(ctx, tx, user, addresses, by); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT blocked_at IS NOT NULL FROM users WHERE id = $1", user).Scan(&blocked)
	})
	return blocked, err
}

func addNewAddresses(ctx context.Context, tx pgx.Tx, user string, addresses []string, by audit.Source) error {
	later, err := addAddresses(ctx, tx, user, addresses, by)
	if err != nil || !later {
		return err
	}
	for _, address := range addresses {
		if err := audit.Record(ctx, tx, audit.Event{Source: by, Action: "user.add_email", Result: audit.OK, Details: map[string]any{"user_id": user, "email": address}}); err != nil {
			return err
		}
	}
	return nil
}

// addEmails is addNewAddresses for a list that can have addresses that are known.
func addEmails(ctx context.Context, tx pgx.Tx, user string, addresses []string, by audit.Source) error {
	rows, err := tx.Query(ctx, "SELECT address FROM user_addresses WHERE user_id = $1", user)
	if err != nil {
		return err
	}
	known, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if addresses = slices.DeleteFunc(slices.Clone(addresses), func(a string) bool { return slices.Contains(known, sameAddress(a)) }); len(addresses) == 0 {
		return nil
	}
	return addNewAddresses(ctx, tx, user, addresses, by)
}

// Without an email address, nobody knows whether two accounts from different sources are the same person. So a file counts
// as an own upload if a person of the file and an account of the releaser are from different sources, and one of the two has
// no address. Otherwise a token without the address would be a way around the rule.
//
// A local user never counts for this: an admin has made it, and was asked for the other account. That one counts. Sources
// that are not in use have rules of their own, see Away and unknownUntil.
//
// Conditions for a user w. A source can be separate: then its people without an address have no other account here.
const (
	fromSource = "EXISTS (SELECT FROM sources x WHERE x.issuer = w.issuer AND x.claim = w.claim)" // in use, and not local
	noAddress  = "EXISTS (SELECT FROM sources x WHERE x.issuer = w.issuer AND x.claim = w.claim AND NOT x.separate) AND NOT EXISTS (SELECT FROM user_addresses e WHERE e.user_id = w.id)"
)

// SeveralSources selects whether more than one provider is configured. One that is turned off because of a mistake counts, or
// the mistake would turn off what applies to several. It is false in most installations. Then nobody has to look at the people
// of a file.
const SeveralSources = "((SELECT several_sources FROM instance) OR (SELECT count(*) > 1 FROM sources WHERE claim IS NOT NULL))"

// The people of a submission s are the uploader and everybody responsible for the service account that uploaded it, with the
// accounts that are connected with them now or were at the time of the upload. Of a group, only the members that have
// signed in are known.
const connectedThen = "NOT o.local AND s.created_at >= o.since AND s.created_at < o.until"

// origins selects where the people of a file come from, for File: the source, with a minus sign in front if this person has
// no email address.
var origins = func() string {
	groups := "(s.responsible_groups || " + ofAccount("responsible_groups") + ")"
	people := "s.uploader || s.responsible_users || " + ofAccount("responsible_users") + " || ARRAY(SELECT user_id FROM group_members WHERE group_name = ANY (" + groups + ") AND user_id IS NOT NULL)"
	return "CASE WHEN " + SeveralSources + " THEN ARRAY(SELECT DISTINCT CASE WHEN " + noAddress + ` THEN '-' ELSE '+' END || w.issuer FROM users w WHERE ` + fromSource + ` AND w.id = ANY (` + people + `
		|| ARRAY(SELECT o.id FROM ` + connections + ` o WHERE o.one = ANY (` + people + `) AND ` + connectedThen + `)
		|| ARRAY(SELECT id FROM users WHERE token_groups && (` + groups + ` || ARRAY(SELECT member_group FROM group_members WHERE group_name = ANY (` + groups + `) AND member_group IS NOT NULL))))) ELSE '{}' END`
}()

// person is the same for a list, as a condition: one of the people w of a file fits. The groups are looked up once for all
// files, or each file would read the members of its groups. Only a group that no open file and no service account has any
// more is looked up for its file.
func person(fits string) string {
	people := "(s.uploader || s.responsible_users || " + ofAccount("responsible_users") + ")"
	once := func(condition string) string {
		return "ARRAY(SELECT r.g FROM (" + usualGroups + ") r (g) WHERE " + condition + ")"
	}
	return SeveralSources + ` AND (EXISTS (SELECT FROM users w WHERE w.id = ANY ` + people + ` AND ` + fits + `)
		OR EXISTS (SELECT FROM ` + connections + ` o JOIN users w ON w.id = o.id WHERE o.one = ANY ` + people + ` AND ` + connectedThen + ` AND ` + fits + `)
		OR EXISTS (SELECT FROM unnest(s.responsible_groups || ` + ofAccount("responsible_groups") + `) g WHERE g = ANY (` + once(member("r.g", fits)) + `)
			OR g = ANY (` + once(connectedMember("r.g", fits, "NOT o.local")) + `) AND ` + connectedMember("g", fits, connectedThen) + `
			OR g <> ALL (` + once("true") + `) AND (` + member("g", fits) + ` OR ` + connectedMember("g", fits, connectedThen) + `)))`
}

// usualGroups selects the groups that are responsible for a service account or for a file that is still open.
const usualGroups = `SELECT unnest(responsible_groups) FROM service_accounts
	UNION SELECT unnest(responsible_groups) FROM submissions WHERE state NOT IN ('RELEASED', 'REJECTED', 'CANCELLED', 'REVOKED', 'EXPIRED')`

// member is a condition for a group: one of its known members w fits. The IDs are read into an array first. Otherwise
// PostgreSQL expects to find somebody soon, and reads all users.
func member(group, fits string) string {
	return `EXISTS (SELECT FROM users w WHERE w.id = ANY (
			ARRAY(SELECT id FROM users WHERE token_groups && (ARRAY[` + group + `] || ARRAY(SELECT member_group FROM group_members WHERE group_name = ` + group + ` AND member_group IS NOT NULL)))
			|| ARRAY(SELECT user_id FROM group_members WHERE group_name = ` + group + ` AND user_id IS NOT NULL)) AND ` + fits + `)`
}

// connectedMember is the same for an account o that is connected with a member.
func connectedMember(group, fits, connected string) string {
	return `EXISTS (SELECT FROM group_members m JOIN ` + connections + ` o ON o.one = m.user_id JOIN users w ON w.id = o.id
		WHERE m.group_name = ` + group + ` AND ` + connected + ` AND ` + fits + `)`
}
