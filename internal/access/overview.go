package access

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Overview says what a user can do and why.
type Overview struct {
	User     Person
	Blocked  bool
	Rights   User // as if the user sent the newest token again now
	Groups   []Group
	GroupsAt *time.Time // when the newest token was issued; nil if there was none
	Uploads  *Uploads   // nil: all, or the user is no releaser
	Grants   []Grant    // all that are in force for this user, newest first
}

// ReadOverview returns the overview of a user. The groups of the identity provider are those of the newest token:
// nothing else tells Packstation about them.
func ReadOverview(ctx context.Context, db *pgxpool.Pool, user string) (Overview, error) {
	var o Overview
	// One state of the database for all queries, so that the rights fit the grants.
	err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT `+PersonColumns("users")+`, blocked_at IS NOT NULL OR EXISTS (SELECT FROM service_accounts WHERE user_id = $1 AND disabled_at IS NOT NULL), token_groups, token_at
			FROM users WHERE id = $1`, user).
			Scan(&o.User.ID, &o.User.Name, &o.User.Source, &o.User.Username, &o.Blocked, &o.Rights.Directory, &o.GroupsAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownUser
		}
		if err != nil {
			return err
		}
		o.Rights.ID, o.Rights.Name, o.Rights.Source = o.User.ID, o.User.Name, o.User.Source
		if err := o.Rights.readRights(ctx, tx); err != nil {
			return err
		}
		if o.Groups, err = Groups(ctx, tx, o.Rights.Groups); err != nil {
			return err
		}
		if o.Uploads, err = o.Rights.ShowUploads(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, selectGrants+`
			WHERE (g.group_name = ANY ($1) OR g.user_id = $2) AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
			ORDER BY g.created_at DESC, g.id DESC`, o.Rights.Groups, user)
		if err != nil {
			return err
		}
		o.Grants, err = pgx.CollectRows(rows, scanGrant)
		return err
	})
	if err != nil {
		return Overview{}, fmt.Errorf("read the access of a user: %w", err)
	}
	return o, nil
}
