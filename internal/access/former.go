package access

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Somebody who is no longer responsible for a service account can still know a token from before that. So they count as
// responsible for each file that was created before the last of these tokens has ended, also if it was created before they became
// responsible: its content can come later.
//
// They are only compared with the user who wants to release the file. Unlike those who are responsible now, they are not in Away and
// not in person: somebody who has left may never sign in again, and that would keep the files from everybody.

// lateRequest is how long after the end of a token a file can still be from it: the request began in time, or the clock has stepped back.
const lateRequest = "interval '5 minutes'"

// former selects the users or groups that are no longer responsible for the service account that uploaded a submission s, but still count.
func former(column string) string {
	return "ARRAY(SELECT f." + column + formerOf + " AND f." + column + " IS NOT NULL)"
}

const formerOf = ` FROM former_responsible f WHERE f.account = s.uploader AND EXISTS (SELECT FROM service_tokens t
	WHERE t.user_id = f.account AND t.created_at <= f.removed_at AND s.created_at <= least(t.expires_at, t.revoked_at) + ` + lateRequest + ")"

// removedNow is the time of a removal from an account a, whose row is locked. A token that exists is from before it, also if the clock
// has stepped back.
const removedNow = "greatest(clock_timestamp(), (SELECT max(created_at) FROM service_tokens WHERE user_id = a.user_id))"

const removedAgain = " ON CONFLICT (account, user_id, group_name) DO UPDATE SET removed_at = greatest(former_responsible.removed_at, excluded.removed_at)"

// rememberRemoved needs the lock for groups. It stores who is responsible for a service account, but not in these new groups and users.
func rememberRemoved(ctx context.Context, tx pgx.Tx, account string, groups, users []string) error {
	// A statement of its own: the next one has to see a token that was being created.
	if _, err := tx.Exec(ctx, "SELECT FROM service_accounts WHERE user_id = $1 FOR UPDATE", account); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO former_responsible (account, user_id, group_name, removed_at)
		SELECT a.user_id, r.user_id, r.group_name, `+removedNow+` FROM service_accounts a CROSS JOIN LATERAL (
			SELECT u, NULL FROM unnest(a.responsible_users) u WHERE u <> ALL ($3::text[])
			UNION ALL SELECT NULL, g FROM unnest(a.responsible_groups) g WHERE g <> ALL ($2::text[])) r (user_id, group_name)
		WHERE a.user_id = $1`+removedAgain, account, groups, users)
	return err
}

// rememberMembers needs the lock for groups. It does the same for the members of a group of Packstation before they are removed, for
// each account that the group is or was responsible for. member is the ID of one member, empty for all.
func rememberMembers(ctx context.Context, tx pgx.Tx, group, member string) error {
	if _, err := tx.Exec(ctx, "SELECT FROM service_accounts WHERE $1 = ANY (responsible_groups) ORDER BY user_id FOR UPDATE", group); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO former_responsible (account, user_id, group_name, removed_at)
		SELECT r.account, m.user_id, m.member_group, max(r.at) FROM group_members m CROSS JOIN (
			SELECT a.user_id, `+removedNow+` FROM service_accounts a WHERE $1 = ANY (a.responsible_groups)
			UNION ALL SELECT account, removed_at FROM former_responsible WHERE group_name = $1) r (account, at)
		WHERE m.group_name = $1 AND ($2 = '' OR m.id = $2) GROUP BY 1, 2, 3`+removedAgain, group, member)
	return err
}
