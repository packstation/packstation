package attempts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
)

// SignIn says where a user can still sign in.
type SignIn string

const (
	Possible     SignIn = "possible"
	KnownBrowser SignIn = "known_browser" // only where this user has signed in before
	Impossible   SignIn = "impossible"
)

// Failed are the failed sign-ins of a user of the directory.
type Failed struct {
	Count  int       `json:"count"`
	Until  time.Time `json:"until"` // then they are over
	SignIn SignIn    `json:"sign_in"`
}

// ErrRunning means that the directory checks a password of this user at the moment.
var ErrRunning = errors.New("a sign-in of this user is running")

type rower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// EntryOf returns the directory and the entry of a user, for ReadFailed and ResetFailed. They have nothing for a user of another
// source or one that does not exist.
func EntryOf(ctx context.Context, db rower, user string) (source, entry string, err error) {
	err = db.QueryRow(ctx, "SELECT issuer, subject FROM users WHERE id = $1", user).Scan(&source, &entry)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("read the entry of a user: %w", err)
	}
	return source, entry, nil
}

// ReadFailed returns the failed sign-ins for an entry of a directory, or nil if there are none. It uses the rules of the last
// attempt, so it does not need the directory.
func ReadFailed(ctx context.Context, db rower, source, entry string) (*Failed, error) {
	var c count
	var r Rules
	var f Failed
	err := db.QueryRow(ctx, `
		SELECT n, least(strangers, n), allowed, until + quiet FROM directory_attempts,
			LATERAL (SELECT used - (until > clock_timestamp())::int n) -- without a running one, which can be correct
		WHERE directory = $1 AND entry = $2 AND n > 0 AND until + quiet > clock_timestamp()`, source, entry).Scan(&c.used, &c.strangers, &r.Attempts, &f.Until)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("read the failed sign-ins: %w", err)
	}
	f.Count, f.SignIn = c.used, Possible
	if c.none(r, true) {
		f.SignIn = Impossible
	} else if c.none(r, false) {
		f.SignIn = KnownBrowser
	}
	return &f, nil
}

// ResetFailed forgets the failed sign-ins for an entry of a directory, and records it if there were some. The user does not have
// to exist: somebody can be blocked before their first sign-in. The directory still has its own count.
//
// Names keeps its count on purpose. If the waiting time on the page ended with the reset, a stranger who tries a username would
// see that an admin has reset it, so that it exists. Memory keeps its counts for the same reason, and nobody knows from which
// network the right person has tried. So a correct password works at once, except where there were too many attempts.
func ResetFailed(ctx context.Context, tx pgx.Tx, source, entry string, by audit.Source) error {
	var used int
	var user *string
	var running, over bool
	err := tx.QueryRow(ctx, `
		SELECT used, until > clock_timestamp(), until + quiet <= clock_timestamp(), id FROM directory_attempts LEFT JOIN users ON issuer = directory AND subject = entry
		WHERE directory = $1 AND entry = $2 FOR UPDATE OF directory_attempts`, source, entry).Scan(&used, &running, &over, &user)
	switch {
	case errors.Is(err, pgx.ErrNoRows), err == nil && (used == 0 || over):
		return nil
	case err != nil:
		return fmt.Errorf("reset the failed sign-ins: %w", err)
	case running:
		return ErrRunning
	}
	// With another time, the end of an old attempt does not bring the count back.
	if _, err := tx.Exec(ctx, "UPDATE directory_attempts SET used = 0, strangers = 0, until = clock_timestamp() WHERE directory = $1 AND entry = $2", source, entry); err != nil {
		return fmt.Errorf("reset the failed sign-ins: %w", err)
	}
	details := map[string]any{"source": source, "entry": entry, "count": used}
	if user != nil {
		details["user_id"] = *user
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "user.reset_failed_sign_ins", Result: audit.OK, Details: details})
}
