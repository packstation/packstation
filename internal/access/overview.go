package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Overview says what a user can do and why.
type Overview struct {
	User       Person
	Email      *string
	Earlier    []string   // all other email addresses that the user has had here, as they are compared
	UsedAt     *time.Time // nil: never
	Accounts   []Person   // that are connected with this one now
	BlockedAt  *time.Time // nil: not blocked
	BlockedBy  *Person    // nil: a command on the host, or BlockedFor is set
	BlockedFor *Found     // the account with the same email address, if that is why
	Disabled   bool       // a service account that was turned off
	Rights     User       // as if the user sent the newest token again now
	Groups     []Group
	GroupsAt   *time.Time // when the newest token was issued; nil if there was none
	Uploads    *Uploads   // nil: all, or the user is no releaser
	Grants     []Grant    // all that are in force for this user, newest first
}

// ReadOverview returns the overview of a user. The groups of the identity provider are those of the newest token:
// nothing else tells Packstation about them.
func ReadOverview(ctx context.Context, db *pgxpool.Pool, user string) (Overview, error) {
	var o Overview
	err := snapshot(ctx, db, func(tx pgx.Tx) error {
		var by, of [4]*string
		var email *string
		err := tx.QueryRow(ctx, `
			SELECT `+PersonColumns("u")+`, u.blocked_at, `+PersonColumns("b")+`, `+PersonColumns("f")+`, f.email, a.disabled_at IS NOT NULL, u.token_groups, u.token_at, u.email, u.used_at,
				ARRAY(SELECT address FROM user_addresses WHERE user_id = u.id ORDER BY address)
			FROM users u LEFT JOIN users b ON b.id = u.blocked_by LEFT JOIN users f ON f.id = u.blocked_for LEFT JOIN service_accounts a ON a.user_id = u.id WHERE u.id = $1`, user).
			Scan(&o.User.ID, &o.User.Name, &o.User.Source, &o.User.Username, &o.BlockedAt, &by[0], &by[1], &by[2], &by[3], &of[0], &of[1], &of[2], &of[3], &email, &o.Disabled, &o.Rights.Directory, &o.GroupsAt, &o.Email, &o.UsedAt, &o.Earlier)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownUser
		}
		if err != nil {
			return err
		}
		if o.Email != nil {
			o.Earlier = slices.DeleteFunc(o.Earlier, func(a string) bool { return a == sameAddress(*o.Email) })
		}
		o.BlockedBy, o.BlockedFor = NewPerson(by[0], by[1], by[2], by[3]), blockedFor(NewPerson(of[0], of[1], of[2], of[3]), email)
		o.Rights.ID, o.Rights.Name, o.Rights.Source = o.User.ID, o.User.Name, o.User.Source
		if err := o.Rights.readRights(ctx, tx); err != nil {
			return err
		}
		if o.Groups, _, err = ShownGroups(ctx, tx, o.Rights.Groups); err != nil {
			return err
		}
		if o.Uploads, err = o.Rights.ShowUploads(ctx, tx); err != nil {
			return err
		}
		accounts, err := connected(ctx, tx, []string{user})
		if err != nil {
			return err
		}
		o.Accounts = append([]Person{}, accounts[user]...)
		grants, err := grantsOf(ctx, tx, &o.Rights)
		if err != nil {
			return err
		}
		o.Grants = grants[0]
		return nil
	})
	if err != nil {
		return Overview{}, fmt.Errorf("read the access of a user: %w", err)
	}
	return o, nil
}
