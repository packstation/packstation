package local

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/session"
)

const (
	maxHashing = 4               // passwords at the same time, 19 MiB each
	hashWait   = 3 * time.Second // for one of these places
	// failures are answered at the next multiple of this time, so that the time does not say what was wrong.
	failureStep = 250 * time.Millisecond
)

var (
	// ErrBusy means that too many people are signing in at the moment.
	ErrBusy = errors.New("too many sign-ins at the same time")
	// ErrSetupCode means that a setup code is unknown, used or too old, or that the user is blocked.
	ErrSetupCode = errors.New("the setup code is not valid")
)

// RefusedError is a failed sign-in. The reason is only for the log and the audit trail.
type RefusedError struct {
	UserID, Name string // empty if there is no such user
	Reason       string
}

func (e *RefusedError) Error() string { return e.Reason }

// WaitError means that there were too many failed sign-ins.
type WaitError struct{ Wait time.Duration }

func (e *WaitError) Error() string { return "too many attempts" }

// InvalidError is a mistake in what a person chose or typed while setting up.
type InvalidError struct{ Field, Message string }

func (e *InvalidError) Error() string { return e.Field + ": " + e.Message }

// Users are the local users of one place.
type Users struct {
	db       *pgxpool.Pool
	sessions *session.Sessions
	box      cipher.AEAD
	host     string // shown in the authenticator app
	now      func() time.Time
	attempts attempts
	hashing  chan struct{}
}

// ReadKey reads the key for the secrets of the second factors: 32 random bytes as base64.
func ReadKey(path string) ([]byte, error) {
	text, err := os.ReadFile(path) //nolint:gosec // the path is from the configuration
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s does not contain 32 bytes as base64, create it with: openssl rand -base64 32", path)
	}
	return key, nil
}

// New returns the sign-in for local users. key is from ReadKey, and host names this instance. now is for tests.
func New(db *pgxpool.Pool, sessions *session.Sessions, key []byte, host string, now func() time.Time) (*Users, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Users{
		db: db, sessions: sessions, box: box, host: host, now: now, hashing: make(chan struct{}, maxHashing),
		attempts: attempts{now: now, all: map[[32]byte]*failed{}},
	}, nil
}

// seal and open connect a secret with its user, so that it cannot be moved to another one in the database.
func (l *Users) seal(secret []byte, user string) []byte {
	return l.box.Seal(nil, nil, secret, []byte(user)) //nolint:gosec // it makes the nonce itself
}

func (l *Users) open(secret []byte, user string) ([]byte, error) {
	plain, err := l.box.Open(nil, nil, secret, []byte(user))
	if err != nil {
		return nil, errors.New("the second factor cannot be decrypted: auth.local.keyFile is not the key it was stored with")
	}
	return plain, nil
}

// place waits for one of the few places for work with a password. The caller gives it back with done.
func (l *Users) place(ctx context.Context) (done func(), err error) {
	select {
	case l.hashing <- struct{}{}:
		return func() { <-l.hashing }, nil
	case <-time.After(hashWait):
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// nobody is a password for users who do not exist or have none, so that they take the same time.
var nobody = sync.OnceValue(func() string { return hashPassword("nobody") })

// SignIn checks the username, the password and the code, and starts a session. old is the ID of the session that the
// browser had before. The error is a *RefusedError, a *WaitError or ErrBusy if the person cannot sign in.
func (l *Users) SignIn(ctx context.Context, username, password, code, old string, by audit.Source) (string, session.Session, error) {
	if wait := l.attempts.waiting(username, by.IP); wait > 0 {
		return "", session.Session{}, &WaitError{wait}
	}
	began := time.Now()
	id, s, err := l.signIn(ctx, username, password, code, old, by)
	if no := (*RefusedError)(nil); errors.As(err, &no) {
		if no.UserID != "" { // for others there is only the log, or a stranger could fill the audit trail
			by.Actor = audit.Actor{Type: audit.User, ID: no.UserID, Name: no.Name, Source: access.Local}
			e := audit.Event{Source: by, Action: "session.create", Result: audit.Refused, Reason: no.Reason}
			if err := pgx.BeginFunc(ctx, l.db, func(tx pgx.Tx) error { return audit.Record(ctx, tx, e) }); err != nil {
				return "", session.Session{}, err
			}
		}
		time.Sleep(failureStep - time.Since(began)%failureStep)
	}
	return id, s, err
}

func (l *Users) signIn(ctx context.Context, username, password, code, old string, by audit.Source) (string, session.Session, error) {
	done, err := l.place(ctx)
	if err != nil {
		return "", session.Session{}, err
	}
	free := sync.OnceFunc(done)
	defer free()
	if wait := l.attempts.begin(username, by.IP); wait > 0 {
		return "", session.Session{}, &WaitError{wait}
	}
	var user, name, destination, stored string
	var secret []byte
	var used int64
	var blocked bool
	if !access.ValidUsername(username) {
		username = "" // nobody has this one, and the text may be a password that was typed into the wrong field
	}
	err = l.db.QueryRow(ctx, `
		SELECT u.id, u.name, l.destination, coalesce(l.password, ''), l.secret, l.used_step, u.blocked_at IS NOT NULL
		FROM users u JOIN local_users l ON l.user_id = u.id WHERE u.issuer = $1 AND u.subject = $2`, access.Local, username).
		Scan(&user, &name, &destination, &stored, &secret, &used, &blocked)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", session.Session{}, fmt.Errorf("sign in: %w", err)
	}
	ready := stored != ""
	if !ready {
		stored = nobody()
	}
	same, err := samePassword(password, stored)
	free()
	if err != nil {
		return "", session.Session{}, fmt.Errorf("sign in: %w", err)
	}
	refuse := func(reason string) (string, session.Session, error) {
		return "", session.Session{}, &RefusedError{user, name, reason}
	}
	switch {
	case user == "":
		return refuse("there is no such local user")
	case !ready:
		return refuse("the user is not set up")
	case !same:
		return refuse("wrong password")
	case blocked:
		return refuse("the user is blocked")
	case destination != access.Main:
		return refuse("the user is for another destination")
	}
	if secret, err = l.open(secret, user); err != nil {
		return "", session.Session{}, err
	}
	step, ok := matchCode(secret, code, used, l.now())
	if !ok {
		return refuse("wrong or used code")
	}
	by.Actor = audit.Actor{Type: audit.User, ID: user, Name: name, Source: access.Local}
	id, s, err := l.sessions.StartLocal(ctx, user, old, func(ctx context.Context, tx pgx.Tx) error {
		// Again, because another request may have used the code, or an admin may have made a new setup code.
		tag, err := tx.Exec(ctx, "UPDATE local_users SET used_step = $2, used_at = clock_timestamp() WHERE user_id = $1 AND used_step < $2 AND password = $3", user, step, stored)
		if err == nil && tag.RowsAffected() == 0 {
			err = &RefusedError{user, name, "the code or the password was replaced or used by another request"}
		}
		return err
	}, by)
	if errors.Is(err, access.ErrBlocked) {
		return refuse("the user is blocked")
	}
	if err != nil {
		return "", session.Session{}, err
	}
	l.attempts.succeeded(username, by.IP)
	return id, s, nil
}

// Setup is what a person needs to add the second factor to their app.
type Setup struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Secret   string `json:"secret"`
	URI      string `json:"otpauth_uri"`
}

type pending struct {
	user, username, name string
	secret               []byte // encrypted, nil before StartSetup
}

func readPending(ctx context.Context, tx pgx.Tx, code string) (p pending, err error) {
	err = tx.QueryRow(ctx, `
		SELECT u.id, u.subject, u.name, l.setup_secret FROM users u JOIN local_users l ON l.user_id = u.id
		WHERE l.setup_hash = $1 AND l.setup_expires_at > clock_timestamp() AND u.blocked_at IS NULL FOR UPDATE`, access.SetupHash(code)).
		Scan(&p.user, &p.username, &p.name, &p.secret)
	if errors.Is(err, pgx.ErrNoRows) {
		return pending{}, ErrSetupCode
	}
	return p, err
}

// StartSetup makes a new second factor for the person with this setup code. An earlier one does not work any more:
// whoever saw the setup code before could otherwise have a copy.
func (l *Users) StartSetup(ctx context.Context, setupCode string) (Setup, error) {
	secret := newSecret()
	var p pending
	err := pgx.BeginFunc(ctx, l.db, func(tx pgx.Tx) (err error) {
		if p, err = readPending(ctx, tx, setupCode); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE local_users SET setup_secret = $2 WHERE user_id = $1", p.user, l.seal(secret, p.user))
		return err
	})
	if err != nil {
		return Setup{}, fmt.Errorf("start setup: %w", err)
	}
	return Setup{p.username, p.name, secretText(secret), secretURI(secret, l.host, p.username)}, nil
}

// FinishSetup stores the password, if the code shows that the second factor works. The setup code is used up. The
// error is an *InvalidError if the person can try again.
func (l *Users) FinishSetup(ctx context.Context, setupCode, password, code string, by audit.Source) error {
	done, err := l.place(ctx) // also while nothing is hashed: a check of the code costs little, but holds a row
	if err != nil {
		return err
	}
	defer done()
	err = pgx.BeginFunc(ctx, l.db, func(tx pgx.Tx) error {
		p, err := readPending(ctx, tx, setupCode)
		if err != nil {
			return err
		}
		if wrong := checkPassword(password, p.username); wrong != "" {
			return &InvalidError{"password", wrong}
		}
		if p.secret == nil {
			return &InvalidError{"code", "Add the account to your authenticator app first."}
		}
		secret, err := l.open(p.secret, p.user)
		if err != nil {
			return err
		}
		step, ok := matchCode(secret, code, 0, l.now())
		if !ok {
			return &InvalidError{"code", "This is not the current code. Check the clock of your device."}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE local_users SET password = $2, secret = setup_secret, used_step = $3, setup_hash = NULL, setup_expires_at = NULL, setup_secret = NULL
			WHERE user_id = $1`, p.user, hashPassword(password), step); err != nil {
			return err
		}
		by.Actor = audit.Actor{Type: audit.User, ID: p.user, Name: p.name, Source: access.Local}
		return audit.Record(ctx, tx, audit.Event{Source: by, Action: "local_user.setup", Result: audit.OK, Details: map[string]any{"user_id": p.user, "username": p.username}})
	})
	if err != nil {
		return fmt.Errorf("finish setup: %w", err)
	}
	return nil
}
