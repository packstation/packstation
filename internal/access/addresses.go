package access

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// ErrOwnBlock means that an admin would block their own account with an email address.
var ErrOwnBlock = errors.New("the email address belongs to a blocked account")

// sameAddress returns an email address as it is compared. SQL does not do that: there it depends on the locale of the database.
func sameAddress(address string) string { return strings.ToLower(address) }

// addAddresses remembers email addresses of a user. It never forgets one: the accounts with an address count as one person
// for own uploads, and people can change theirs in many providers.
//
// If these are the first ones of the user and one belongs to a blocked account, the user is blocked too. Otherwise a new
// account would be a way around the block. Later ones do not block, so an admin can undo it for good.
//
// The caller needs the lock of the user.
func addAddresses(ctx context.Context, tx pgx.Tx, user string, addresses []string, by audit.Source) error {
	var compared []string
	for _, a := range addresses {
		compared = append(compared, sameAddress(a))
	}
	var blocked string
	err := tx.QueryRow(ctx, `
		SELECT u.id FROM user_addresses a JOIN users u ON u.id = a.user_id
		WHERE a.address = ANY ($2) AND u.blocked_at IS NOT NULL AND NOT EXISTS (SELECT FROM user_addresses WHERE user_id = $1)
		ORDER BY u.blocked_at, u.id LIMIT 1`, user, compared).Scan(&blocked)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("add email address: %w", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO user_addresses (address, user_id) SELECT unnest($2::text[]), $1 ON CONFLICT DO NOTHING", user, compared); err != nil {
		return fmt.Errorf("add email address: %w", err)
	}
	if blocked == "" {
		return nil
	}
	tag, err := tx.Exec(ctx, "UPDATE users SET blocked_at = now(), blocked_for = $2 WHERE id = $1 AND blocked_at IS NULL", user, blocked)
	if err != nil {
		return fmt.Errorf("block user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if by.Actor.ID == user {
		return ErrOwnBlock
	}
	if err := endSessions(ctx, tx, user); err != nil {
		return fmt.Errorf("block user: %w", err)
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "user.block", Result: audit.OK, Details: map[string]any{"user_id": user, "same_address_as": blocked}})
}

// blockedFor is the blocked account with the same address, with what an admin needs to recognize it.
func blockedFor(p *Person, email *string) *Found {
	if p == nil {
		return nil
	}
	return &Found{ID: p.ID, Name: p.Name, Source: p.Source, Email: email, Username: p.Username}
}

// signedInWith remembers the email address of a token, and reports whether the user is blocked now.
func signedInWith(ctx context.Context, db *pgxpool.Pool, user, address string) (blocked bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if err := lockUser(ctx, tx, user, false); err != nil {
			return err
		}
		if err := addAddresses(ctx, tx, user, []string{address}, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT blocked_at IS NOT NULL FROM users WHERE id = $1", user).Scan(&blocked)
	})
	return blocked, err
}
