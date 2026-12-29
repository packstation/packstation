package access

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// shownPrevious is how long KnownSource.Previous stays after a directory has replaced another one.
const shownPrevious = "30 days"

// KnownSource is what the database knows about a source of users.
type KnownSource struct {
	Issuer    string
	Name      *string // the last configured one
	Directory bool
	Users     int
	// Addresses says whether any of its users has ever had an email address here.
	Addresses bool
	// Successor is the directory that replaces this one at its first sign-in.
	Successor *string
	// Previous is the directory that this one has replaced in the last days.
	Previous *string
	// LastLookup is the newest answer of the directory about a user who has an open session. Nil: nobody has one.
	LastLookup *time.Time
}

// KnownSources returns all sources by their issuer, also those that are not in use any more, and Local if there are local users.
// A session is open if it began after created and had a request after seen.
func KnownSources(ctx context.Context, db querier, created, seen time.Time) (map[string]KnownSource, error) {
	rows, _ := db.Query(ctx, `
		WITH counted AS (SELECT issuer, count(*) AS users FROM users WHERE issuer <> '`+Service+`' GROUP BY issuer)
		SELECT coalesce(s.issuer, c.issuer), s.configured_name, coalesce(s.directory, false), coalesce(c.users, 0),
			EXISTS (SELECT FROM users w JOIN user_addresses e ON e.user_id = w.id WHERE w.issuer = coalesce(s.issuer, c.issuer)),
			s.successor,
			CASE WHEN s.directory AND s.prefix IS NOT NULL AND s.since > clock_timestamp() - interval '`+shownPrevious+`' THEN
				(SELECT p.issuer FROM sources p WHERE p.directory AND p.former_prefix = s.prefix ORDER BY p.since DESC NULLS LAST LIMIT 1) END,
			CASE WHEN s.directory THEN
				(SELECT max(d.looked_at) FROM directory_users d JOIN users w ON w.id = d.user_id
				WHERE w.issuer = s.issuer AND d.state = 'active' AND EXISTS (SELECT FROM sessions x WHERE x.user_id = w.id AND x.created_at > $1 AND x.seen_at > $2)) END
		FROM sources s FULL JOIN counted c ON c.issuer = s.issuer`, created, seen)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[KnownSource])
	if err != nil {
		return nil, fmt.Errorf("read the sources of users: %w", err)
	}
	known := map[string]KnownSource{}
	for _, s := range all {
		known[s.Issuer] = s
	}
	return known, nil
}
