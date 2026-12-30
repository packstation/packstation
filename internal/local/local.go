package local

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/session"
)

const (
	maxHashing     = 4               // passwords at the same time, 19 MiB each
	maxHashingFrom = 2               // of these from one network
	hashWait       = 3 * time.Second // for one of these places
	// Failures are answered at a multiple of this time, so that the time does not say what was wrong. It has to be far above the
	// work, which takes up to 0.3 seconds with maxHashing passwords on one slow CPU. Otherwise a small difference between two
	// kinds of failures can become a whole step.
	failureStep = time.Second
)

var (
	// ErrBusy means that too many people are signing in at the moment.
	ErrBusy = errors.New("too many sign-ins at the same time")
	// ErrSetupCode means that a setup code is unknown, used or too old, or that the user is blocked.
	ErrSetupCode = errors.New("the setup code is not valid")

	errOtherKey = errors.New("the second factor cannot be decrypted: the key in auth.local.keyFile, or in keysDir, is not the one it was stored with")
)

// RefusedError is a failed sign-in. The reason is only for the log and the audit trail.
type RefusedError struct {
	UserID, Name string // empty if there is no such user
	Reason       string
	Broken       bool // the mistake is in the configuration, not in what the person typed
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
	knownKey []byte
	host     string // shown in the authenticator app
	now      func() time.Time
	attempts *attempts.Memory
	hashing  places
}

// KeyFile is the name of the key in keysDir.
const KeyFile = "local.key"

// CreateKey writes a new key that ReadKey can read. It never replaces a file: the error is then fs.ErrExist.
func CreateKey(path string) error {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // it never fails
	return pki.CreatePrivate(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"))
}

// NeedKey returns the usernames whose second factor is encrypted with the key.
func NeedKey(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, _ := tx.Query(ctx, "SELECT u.subject FROM local_users l JOIN users u ON u.id = l.user_id WHERE l.secret IS NOT NULL OR l.setup_secret IS NOT NULL ORDER BY 1")
	return pgx.CollectRows(rows, pgx.RowTo[string])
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

// New returns the sign-in for local users. secret is from ReadKey, and host names this instance. now is for tests.
func New(db *pgxpool.Pool, sessions *session.Sessions, secret []byte, host string, now func() time.Time) (*Users, error) {
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	knownKey, err := hkdf.Key(sha256.New, secret, nil, "packstation known browser", sha256.Size)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Users{
		db: db, sessions: sessions, box: box, knownKey: knownKey, host: host, now: now, hashing: newPlaces(),
		attempts: attempts.NewMemory(now),
	}, nil
}

// seal and open connect a secret with its user, so that it cannot be moved to another one in the database.
func (l *Users) seal(secret []byte, user string) []byte {
	return l.box.Seal(nil, nil, secret, []byte(user)) //nolint:gosec // it makes the nonce itself
}

func (l *Users) open(secret []byte, user string) ([]byte, error) {
	plain, err := l.box.Open(nil, nil, secret, []byte(user))
	if err != nil {
		return nil, errOtherKey
	}
	return plain, nil
}

// nobody is a password for users who do not exist or have none, so that they take the same time.
var nobody = sync.OnceValue(func() string { return hashPassword("nobody") })

// CheckKey reports whether the secrets were stored with another key. It tries the one that was used last: older ones can
// be from a key that was lost.
func (l *Users) CheckKey(ctx context.Context) error {
	var user string
	var secret []byte
	err := l.db.QueryRow(ctx, "SELECT user_id, secret FROM local_users l JOIN users u ON u.id = l.user_id WHERE secret IS NOT NULL ORDER BY used_at DESC NULLS LAST LIMIT 1").Scan(&user, &secret)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err == nil {
		_, err = l.open(secret, user)
	}
	return err
}

// Attempt is what a browser sends to sign in.
type Attempt struct {
	Username, Password, Code string
	Known                    string // from Known, or anything
	Session                  string // the ID of the session that the browser had before
}

// SignIn checks the username, the password and the code, and starts a session. The error is a *RefusedError, a
// *WaitError or ErrBusy if the person cannot sign in.
func (l *Users) SignIn(ctx context.Context, try Attempt, by audit.Source) (string, session.Session, error) {
	limits := l.limits(try.Username, by.IP, try.Known)
	if wait := l.attempts.Waiting(limits); wait > 0 {
		return "", session.Session{}, &WaitError{wait}
	}
	began := time.Now()
	id, s, err := l.signIn(ctx, try, limits, by)
	if no := (*RefusedError)(nil); errors.As(err, &no) {
		// Only the event below takes longer for a user who exists. So the time of the answer is set before it, with enough left.
		answer := began.Add((time.Since(began) + failureStep/2).Truncate(failureStep) + failureStep)
		if no.UserID != "" { // for others there is only the log, or a stranger could fill the audit trail
			by.Actor = audit.Actor{Type: audit.User, ID: no.UserID, Name: no.Name, Username: try.Username, Source: access.Local}
			e := audit.Event{Source: by, Action: "session.create", Result: audit.Refused, Reason: no.Reason}
			if err := pgx.BeginFunc(ctx, l.db, func(tx pgx.Tx) error { return audit.Record(ctx, tx, e) }); err != nil {
				return "", session.Session{}, err
			}
		}
		time.Sleep(time.Until(answer))
	}
	return id, s, err
}

func (l *Users) signIn(ctx context.Context, try Attempt, limits []attempts.Limit, by audit.Source) (id string, s session.Session, err error) {
	done, err := l.hashing.enter(ctx, attempts.Network(by.IP))
	if err != nil {
		return "", session.Session{}, err
	}
	free := sync.OnceFunc(done)
	defer free()
	if wait := l.attempts.Begin(limits); wait > 0 {
		return "", session.Session{}, &WaitError{wait}
	}
	defer func() {
		if no := (*RefusedError)(nil); err != nil && !errors.As(err, &no) {
			l.attempts.Undo(limits) // the person did nothing wrong
		}
	}()
	var user, name, stored string
	var secret []byte
	var used int64
	var blocked bool
	username := try.Username
	if !access.ValidUsername(username) {
		username = "" // nobody has this one, and the text may be a password that was typed into the wrong field
	}
	err = l.db.QueryRow(ctx, `
		SELECT u.id, u.name, coalesce(l.password, ''), l.secret, l.used_step, u.blocked_at IS NOT NULL
		FROM users u JOIN local_users l ON l.user_id = u.id WHERE u.issuer = $1 AND u.subject = $2`, access.Local, username).
		Scan(&user, &name, &stored, &secret, &used, &blocked)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", session.Session{}, fmt.Errorf("sign in: %w", err)
	}
	ready := stored != ""
	if !ready {
		stored = nobody()
	}
	same, err := samePassword(try.Password, stored)
	free()
	if err != nil {
		return "", session.Session{}, fmt.Errorf("sign in: %w", err)
	}
	refuse := func(reason string) (string, session.Session, error) {
		return "", session.Session{}, &RefusedError{UserID: user, Name: name, Reason: reason}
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
	}
	if secret, err = l.open(secret, user); err != nil { // another answer would say that the password is right
		return "", session.Session{}, &RefusedError{UserID: user, Name: name, Reason: err.Error(), Broken: true}
	}
	step, ok := matchCode(secret, try.Code, used, l.now())
	if !ok {
		return refuse("wrong or used code")
	}
	by.Actor = audit.Actor{Type: audit.User, ID: user, Name: name, Username: username, Source: access.Local}
	id, s, err = l.sessions.StartLocal(ctx, user, try.Session, func(ctx context.Context, tx pgx.Tx) error {
		// Again, because another request may have used the code, or an admin may have made a new setup code.
		tag, err := tx.Exec(ctx, "UPDATE local_users SET used_step = $2 WHERE user_id = $1 AND used_step < $2 AND password = $3", user, step, stored)
		if err == nil && tag.RowsAffected() == 0 {
			err = &RefusedError{UserID: user, Name: name, Reason: "the code or the password was replaced or used by another request"}
		}
		return err
	}, by)
	if errors.Is(err, access.ErrBlocked) {
		return refuse("the user is blocked")
	}
	if err != nil {
		return "", session.Session{}, err
	}
	l.attempts.Succeeded(limits)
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
func (l *Users) FinishSetup(ctx context.Context, setupCode, password, code string, by audit.Source) (username string, err error) {
	done, err := l.hashing.enter(ctx, attempts.Network(by.IP)) // also while nothing is hashed: a check of the code costs little, but holds a row
	if err != nil {
		return "", err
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
		username = p.username
		by.Actor = audit.Actor{Type: audit.User, ID: p.user, Name: p.name, Username: p.username, Source: access.Local}
		return audit.Record(ctx, tx, audit.Event{Source: by, Action: "local_user.setup", Result: audit.OK, Details: map[string]any{"user_id": p.user, "username": p.username}})
	})
	if err != nil {
		return "", fmt.Errorf("finish setup: %w", err)
	}
	return username, nil
}
