package access

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// A recipient is the same person as a releaser if an upload of theirs would be an own upload of the releaser: the account
// itself, another one with the same email address, or a service account that the releaser is responsible for, also until recently
// with a token that still works. An account that only could be theirs does not count, see Own.Certain.

// asUploader is the account in %s as if it uploaded a file s now.
const asUploader = "(SELECT %s AS uploader, '{}'::text[] AS responsible_groups, '{}'::text[] AS responsible_users, statement_timestamp() AS created_at) s" + JoinAccount

// Among returns those of these users that are the same person as u. It is only known for a user with SubmissionsRelease.
func (u User) Among(ctx context.Context, db querier, users []string) (same []string, err error) {
	rows, err := db.Query(ctx, "SELECT f.* FROM unnest($1::text[]) one CROSS JOIN LATERAL (SELECT s.uploader, '{}'::text[], "+
		ResponsibleColumns+", s.created_at FROM "+fmt.Sprintf(asUploader, "one")+") f", users)
	if err != nil {
		return nil, fmt.Errorf("compare users: %w", err)
	}
	files, err := pgx.CollectRows(rows, pgx.RowToStructByPos[File])
	if err != nil {
		return nil, fmt.Errorf("compare users: %w", err)
	}
	for _, f := range files {
		if u.samePerson(f) != "" {
			same = append(same, f.Uploader)
		}
	}
	return same, nil
}

// IsNot is the same as a condition, seen from the recipient: u is another person than the releaser in this column. It does not
// need the permissions of anybody, so it also holds when the releaser has lost theirs. PostgreSQL reads the accounts once for
// a query, and only if it needs them. It adds its values to args, as Where does.
func (u User) IsNot(releaser string, args pgx.NamedArgs) string {
	args["access_self"] = u.ID
	people := "SELECT @access_self::text"
	if u.Source == Service {
		people = responsible
	}
	return releaser + " NOT IN (WITH p (id) AS (" + people + `) SELECT id FROM p
		UNION SELECT b.user_id FROM p JOIN user_addresses a ON a.user_id = p.id JOIN user_addresses b ON b.address = a.address)`
}

// responsible selects everybody who is responsible for the service account @access_self. If the newest token of somebody did
// not name their groups, they count if they could be in one of them, as in WhyOwn.
var responsible = `
	WITH named AS (SELECT s.responsible_users || ` + ofAccount("responsible_users") + " || " + former("user_id") + " AS users, " + responsibleGroups + " || " + former("group_name") + ` AS groups
		FROM ` + fmt.Sprintf(asUploader, "@access_self::text") + `),
	inside AS (SELECT groups || ARRAY(SELECT member_group FROM group_members WHERE group_name = ANY (groups) AND member_group IS NOT NULL) AS groups FROM named)
	SELECT unnest(users) FROM named
	UNION SELECT m.user_id FROM named JOIN group_members m ON m.group_name = ANY (named.groups) WHERE m.user_id IS NOT NULL
	UNION SELECT w.id FROM inside JOIN users w ON w.token_groups && inside.groups
	UNION SELECT w.id FROM inside JOIN users w ON w.token_groups IS NULL AND w.issuer NOT IN ('` + Local + `', '` + Service + `')
		AND ` + UnknownSources + ` && ARRAY(SELECT ` + sourceOf("g") + directoryGroups("inside.groups") + ")"
