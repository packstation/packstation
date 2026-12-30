package access

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// ErrNotActive means that the directory of a user does not have them any more, or that they are disabled or expired there or
// have to change the password.
var ErrNotActive = errors.New("the user is not active in the directory")

// ErrPasswordChanged means that the user has signed in with a password from before. It is an ErrBlocked too.
var ErrPasswordChanged error = passwordChanged{}

type passwordChanged struct{}

func (passwordChanged) Error() string { return "the password was changed after the sign-in" }
func (passwordChanged) Unwrap() error { return ErrBlocked }

// LookupState is what a directory says about a user.
type LookupState string

// The states. A user who is left out by the filter is NotFound.
const (
	Active     LookupState = "active"
	NotFound   LookupState = "not_found"
	Disabled   LookupState = "disabled"
	Expired    LookupState = "expired"
	MustChange LookupState = "must_change" // the password, before the next sign-in
)

// Lookup is a complete answer of a directory about one of its users. An error is not an answer and is never stored.
type Lookup struct {
	Start time.Time // when the directory was asked, by the clock of the database
	State LookupState

	// Only of an active user:
	Name, Username  string
	Emails          []string
	Groups          []string  // with the prefix
	PasswordChanged time.Time // zero if the directory does not say it
}

// LastLookup is what Packstation remembers about a user of a directory.
type LastLookup struct {
	Source, Subject string
	State           LookupState // empty if there was no lookup yet
	Now             time.Time   // the clock of the database
	Age             time.Duration
	Groups          bool // whether there are groups that a lookup should see: stored with the user, or seen in the directory
}

// ReadLookup returns the last lookup of a user. The error is ErrNoSource if the directory is not in use, or if the user has
// to sign in again because the directory was moved.
func ReadLookup(ctx context.Context, db querier, user string) (l LastLookup, err error) {
	var at *time.Time
	rows, err := db.Query(ctx, `
		SELECT w.issuer, w.subject, coalesce(d.state, ''), clock_timestamp(), d.looked_at,
			coalesce(cardinality(w.token_groups), 0) > 0 OR EXISTS (SELECT FROM groups g WHERE g.directory = w.issuer AND g.seen)
		FROM users w LEFT JOIN directory_users d ON d.user_id = w.id
		WHERE w.id = $1 AND EXISTS (SELECT FROM sources WHERE issuer = w.issuer AND directory) AND `+UserInUse, user)
	if err != nil {
		return l, fmt.Errorf("read lookup: %w", err)
	}
	if !rows.Next() {
		rows.Close()
		return l, cmp.Or(rows.Err(), ErrNoSource)
	}
	err = rows.Scan(&l.Source, &l.Subject, &l.State, &l.Now, &at, &l.Groups)
	rows.Close()
	if err = cmp.Or(err, rows.Err()); err != nil {
		return l, fmt.Errorf("read lookup: %w", err)
	}
	if at != nil {
		l.Age = l.Now.Sub(*at)
	}
	return l, nil
}

// ResponsibleToAsk returns the users of the directory source who are named as responsible for a service account with a valid
// token, and whose last lookup is older than age. After a change of the clock, its real age is not known. The order is random, so
// that the same users are not always the last ones.
func ResponsibleToAsk(ctx context.Context, db querier, source string, age time.Duration) ([]string, error) {
	rows, err := db.Query(ctx, `
		SELECT w.id FROM users w LEFT JOIN directory_users d ON d.user_id = w.id
		WHERE w.issuer = $1 AND `+UserInUse+`
			AND (d.looked_at IS NULL OR d.looked_at NOT BETWEEN clock_timestamp() - make_interval(secs => $2) AND clock_timestamp())
			AND w.id IN (SELECT unnest(a.responsible_users) FROM service_accounts a
				WHERE EXISTS (SELECT FROM service_tokens t WHERE t.user_id = a.user_id AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()))
		ORDER BY random()`, source, age.Seconds())
	if err != nil {
		return nil, fmt.Errorf("read who is responsible: %w", err)
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read who is responsible: %w", err)
	}
	return users, nil
}

// Newcomer is what Packstation knows about somebody who signs in with a directory.
type Newcomer struct {
	ID, Name, Username string    // of the user, empty if this is the first sign-in
	Now                time.Time // the clock of the database
	Groups             bool      // see LastLookup
	Successor          bool      // the directory was found by the last start and has not replaced the previous one yet, see TakeOver
}

// ReadNewcomer returns what is known about an entry of the directory p.
func ReadNewcomer(ctx context.Context, db rower, p Provider, entry string) (n Newcomer, err error) {
	err = db.QueryRow(ctx, `
		SELECT coalesce(w.id, ''), coalesce(w.name, ''), coalesce(w.username, ''), clock_timestamp(),
			coalesce(cardinality(w.token_groups), 0) > 0 OR EXISTS (SELECT FROM groups g WHERE g.directory = $1 AND g.seen),
			EXISTS (SELECT FROM sources WHERE prefix = $4 AND successor = $1)
		FROM (SELECT) one LEFT JOIN users w ON w.issuer = $1 AND w.claim = $2 AND w.subject = $3`, p.Issuer, p.Claim, entry, p.Prefix).
		Scan(&n.ID, &n.Name, &n.Username, &n.Now, &n.Groups, &n.Successor)
	if err != nil {
		return n, fmt.Errorf("read user of the directory: %w", err)
	}
	return n, nil
}

// KnownKey returns the key for attempts.Browsers.
func KnownKey(ctx context.Context, db rower) (key []byte, err error) {
	if err = db.QueryRow(ctx, "SELECT known_key FROM instance").Scan(&key); err != nil {
		return nil, fmt.Errorf("read the key for known browsers: %w", err)
	}
	return key, nil
}

// StoreLookup stores an answer of the directory source about a user, and ends their sessions if it says so. It is stored
// completely or not at all. It does nothing if there is one from a later start: a slow answer must not bring back a right.
//
// The error is ErrNoSource if the user or the groups belong to another directory by now, and ErrOtherDirectory if one of the
// groups does, see ErrOtherDirectory. A lookup is not a sign-in: after Move, it does not show that the directory is the same.
func StoreLookup(ctx context.Context, db *pgxpool.Pool, source, user string, l Lookup) error {
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// The order of the locks is the one of lockUser. Changes that the user has begun are finished first.
		if err := lockUser(ctx, tx, user, false); err != nil {
			return err
		}
		if l.State == Active {
			if err := addGroupsOf(ctx, tx, source, l.Groups); err != nil {
				return err
			}
		}
		var name, email string
		// Move and Replace lock the users too. So the source is still the same when this is stored.
		err := tx.QueryRow(ctx, "SELECT coalesce(w.name, ''), coalesce(w.email, '') FROM users w WHERE w.id = $1 AND w.issuer = $2 FOR NO KEY UPDATE", user, source).Scan(&name, &email)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSource
		} else if err != nil {
			return err
		}
		var inUse bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM users w WHERE w.id = $1 AND "+UserInUse+")", user).Scan(&inUse); err != nil {
			return err
		} else if !inUse {
			return ErrNoSource
		}
		changed := orNull(l.PasswordChanged)
		// One in the future is from before the clock was set back, and would stop all others until then.
		tag, err := tx.Exec(ctx, `
			INSERT INTO directory_users (user_id, looked_at, state, password_changed_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (user_id) DO UPDATE SET looked_at = excluded.looked_at, state = excluded.state, password_changed_at = excluded.password_changed_at
				WHERE directory_users.looked_at < excluded.looked_at OR directory_users.looked_at > clock_timestamp()`, user, l.Start, l.State, changed)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
		if l.State == MustChange {
			return endSessionsBecause(ctx, tx, user, "The password has to be changed.", by, "true")
		} else if l.State != Active {
			return endSessionsBecause(ctx, tx, user, "The user is "+strings.ReplaceAll(string(l.State), "_", " ")+" in the directory.", by, "true")
		}
		if err := addEmails(ctx, tx, user, l.Emails, by); err != nil {
			return err
		}
		if !slices.Contains(l.Emails, email) { // a directory has no order for them, and it should not change each time
			email = ""
			if len(l.Emails) > 0 {
				email = l.Emails[0]
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET name = nullif($2, ''), username = coalesce(nullif($6, ''), username), email = coalesce(nullif($3, ''), email), token_groups = $4, token_at = $5
			WHERE id = $1`, user, cmp.Or(l.Name, name), email, append([]string{}, l.Groups...), l.Start, l.Username); err != nil {
			return err
		}
		// A server that is behind has an earlier time or none, and ends nothing.
		return endSessionsBecause(ctx, tx, user, "The password was changed.", by, "$2::timestamptz IS NOT NULL AND (password_changed_at IS NULL OR password_changed_at < $2)", changed)
	})
	if err != nil {
		return fmt.Errorf("store lookup: %w", err)
	}
	return nil
}

// orNull returns NULL for a time that a directory did not say.
func orNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func endSessionsBecause(ctx context.Context, tx pgx.Tx, user, reason string, by audit.Source, which string, args ...any) error {
	tag, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1 AND "+which, append([]any{user}, args...)...)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "session.end", Result: audit.OK, Reason: reason, Details: map[string]any{"user_id": user, "ended_sessions": tag.RowsAffected()}})
}

// IdentifyDirectory returns a user of a directory with the permissions they have right now, from the last lookup. The caller
// has made sure that it is not too old. passwordChanged is from the session. background marks a request that the person did
// not make.
func IdentifyDirectory(ctx context.Context, db *pgxpool.Pool, user string, passwordChanged time.Time, background bool) (User, error) {
	u := User{ID: user, PasswordChanged: passwordChanged}
	var blocked, used, active, earlier bool
	err := db.QueryRow(ctx, `
		SELECT coalesce(w.name, ''), coalesce(w.username, ''), w.issuer, coalesce(w.token_groups, '{}'), w.blocked_at IS NOT NULL, coalesce(w.used_at > clock_timestamp() - make_interval(secs => $2), false), d.state = 'active',
			d.password_changed_at IS NOT NULL AND ($3::timestamptz IS NULL OR $3 < d.password_changed_at)
		FROM users w JOIN directory_users d ON d.user_id = w.id WHERE w.id = $1 AND `+UserInUse, user, usedStep.Seconds(), orNull(passwordChanged)).
		Scan(&u.Name, &u.Username, &u.Source, &u.Directory, &blocked, &used, &active, &earlier)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return u, ErrNoSource
	case err != nil:
		return User{}, fmt.Errorf("identify user: %w", err)
	case blocked:
		return u, ErrBlocked
	case !active:
		return u, ErrNotActive
	case earlier:
		return u, ErrPasswordChanged
	}
	if !used && !background {
		if _, err := db.Exec(ctx, markUsed, user); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
	}
	return u, u.readRights(ctx, db)
}
