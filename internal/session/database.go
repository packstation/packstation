package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
)

// Database is the Store of Central Packstation.
type Database struct{ Pool *pgxpool.Pool }

// Add implements Store. The error is access.ErrBlocked if the user was blocked meanwhile, and access.ErrNoSource if the
// provider got another address: the session would count as one from there.
func (d Database) Add(ctx context.Context, s Session, old []byte, created, seen time.Time, claim Claim, by audit.Source) error {
	err := audit.Change(ctx, d.Pool, func(tx pgx.Tx) (audit.Event, error) {
		if err := access.Recheck(ctx, tx, access.User{ID: s.UserID, PasswordChanged: s.PasswordChanged}); err != nil {
			return audit.Event{}, err
		}
		var from string
		if err := tx.QueryRow(ctx, "SELECT issuer FROM users WHERE id = $1 FOR SHARE", s.UserID).Scan(&from); err != nil {
			return audit.Event{}, err
		}
		if from != s.Token.Issuer {
			return audit.Event{}, access.ErrNoSource
		}
		if claim != nil {
			if err := claim(ctx, tx); err != nil {
				return audit.Event{}, err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE id_hash = $1 OR created_at <= $2 OR seen_at <= $3", old, created, seen); err != nil {
			return audit.Event{}, err
		}
		var changed *time.Time
		if !s.PasswordChanged.IsZero() {
			changed = &s.PasswordChanged
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO sessions (id_hash, user_id, client_id, token_groups, token_at, token_expires_at, refresh_token, created_at, seen_at, password_changed_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			s.hash, s.UserID, s.Token.ClientID, s.Token.Groups, s.Token.IssuedAt, s.Token.Expires, s.refresh, s.Created, s.Seen, changed)
		return audit.Event{Source: by, Action: "session.create", Result: audit.OK}, err
	})
	return wrap("start session", err)
}

// Read implements Store. A session has ended if the source of the user is not in use any more.
func (d Database) Read(ctx context.Context, hash []byte) (Session, error) {
	s := Session{hash: hash}
	var changed *time.Time
	err := d.Pool.QueryRow(ctx, `
		SELECT w.id, coalesce(w.name, ''), coalesce(w.username, ''), w.issuer, w.claim, w.subject, s.client_id, s.token_groups, s.token_at, s.token_expires_at, s.refresh_token, s.created_at, s.seen_at, coalesce(l.setups, 0), s.password_changed_at
		FROM sessions s JOIN users w ON w.id = s.user_id LEFT JOIN local_users l ON l.user_id = w.id WHERE s.id_hash = $1 AND `+access.UserInUse, hash).
		Scan(&s.UserID, &s.UserName, &s.Username, &s.Token.Issuer, &s.Token.Claim, &s.Token.Subject, &s.Token.ClientID, &s.Token.Groups, &s.Token.IssuedAt, &s.Token.Expires, &s.refresh, &s.Created, &s.Seen, &s.Setups, &changed)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrEnded
	}
	if changed != nil {
		s.PasswordChanged = *changed
	}
	return s, wrap("read session", err)
}

// Refresh implements Store.
func (d Database) Refresh(ctx context.Context, s Session) error {
	tag, err := d.Pool.Exec(ctx, `
		UPDATE sessions SET client_id = $2, token_groups = $3, token_at = $4, token_expires_at = $5, refresh_token = $6
		WHERE id_hash = $1`, s.hash, s.Token.ClientID, s.Token.Groups, s.Token.IssuedAt, s.Token.Expires, s.refresh)
	if err == nil && tag.RowsAffected() == 0 { // signed out or blocked meanwhile
		return ErrEnded
	}
	return wrap("refresh session", err)
}

// Seen implements Store.
func (d Database) Seen(ctx context.Context, hash []byte, at time.Time) error {
	_, err := d.Pool.Exec(ctx, "UPDATE sessions SET seen_at = greatest(seen_at, $2) WHERE id_hash = $1", hash, at)
	return wrap("update session", err)
}

// Remove implements Store.
func (d Database) Remove(ctx context.Context, hash []byte, by *audit.Source) error {
	if by == nil {
		_, err := d.Pool.Exec(ctx, "DELETE FROM sessions WHERE id_hash = $1", hash)
		return wrap("end session", err)
	}
	err := audit.Change(ctx, d.Pool, func(tx pgx.Tx) (audit.Event, error) {
		tag, err := tx.Exec(ctx, "DELETE FROM sessions WHERE id_hash = $1", hash)
		if err == nil && tag.RowsAffected() == 0 {
			err = ErrEnded
		}
		return audit.Event{Source: *by, Action: "session.end", Result: audit.OK}, err
	})
	return wrap("end session", err)
}

func wrap(what string, err error) error {
	if err == nil || errors.Is(err, ErrEnded) {
		return err
	}
	return fmt.Errorf("%s: %w", what, err)
}
