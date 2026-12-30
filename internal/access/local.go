package access

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
)

// Local is the source of users who sign in with a password in Packstation. No provider can have it: an issuer is a URL.
const Local = "local"

const setupTime = 3 * 24 * time.Hour

var (
	// ErrNoLocalUser means that there is no local user with this ID.
	ErrNoLocalUser = errors.New("there is no such local user")
	// ErrUsernameTaken means that the username belongs to somebody, or did so before.
	ErrUsernameTaken = errors.New("this username is taken")
)

// ValidUsername reports whether a local user can have this username.
func ValidUsername(s string) bool { return ownName.MatchString(s) }

// LocalUser is a person who signs in with a password in Packstation.
type LocalUser struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Source     string     `json:"source"`
	Username   string     `json:"username"`
	Email      *string    `json:"email"`
	State      string     `json:"state"` // not_set_up or ready
	SetupEnds  *time.Time `json:"setup_code_expires_at"`
	Blocked    bool       `json:"blocked"`
	BlockedAt  *time.Time `json:"blocked_at"`
	BlockedBy  *Person    `json:"blocked_by"`
	BlockedFor *Found     `json:"blocked_for"` // the account with the same email address, if that is why
	CreatedAt  time.Time  `json:"created_at"`
	UsedAt     *time.Time `json:"last_used_at"`
}

var selectLocalUsers = `
	SELECT u.id, u.name, u.issuer, u.subject, u.email, CASE WHEN l.password IS NULL THEN 'not_set_up' ELSE 'ready' END, l.setup_expires_at,
		u.blocked_at, u.created_at, u.used_at, ` + PersonColumns("b") + `, ` + PersonColumns("f") + `, f.email
	FROM local_users l JOIN users u ON u.id = l.user_id LEFT JOIN users b ON b.id = u.blocked_by LEFT JOIN users f ON f.id = u.blocked_for`

func scanLocalUser(row pgx.CollectableRow) (LocalUser, error) {
	var u LocalUser
	var by, of [4]*string
	var email *string
	err := row.Scan(&u.ID, &u.Name, &u.Source, &u.Username, &u.Email, &u.State, &u.SetupEnds, &u.BlockedAt, &u.CreatedAt, &u.UsedAt,
		&by[0], &by[1], &by[2], &by[3], &of[0], &of[1], &of[2], &of[3], &email)
	u.Blocked = u.BlockedAt != nil
	u.BlockedBy, u.BlockedFor = NewPerson(by[0], by[1], by[2], by[3]), blockedFor(NewPerson(of[0], of[1], of[2], of[3]), email)
	return u, err
}

// ReadLocalUser returns a local user.
func ReadLocalUser(ctx context.Context, db querier, user string) (LocalUser, error) {
	rows, err := db.Query(ctx, selectLocalUsers+" WHERE u.id = $1", user)
	if err != nil {
		return LocalUser{}, fmt.Errorf("read local user: %w", err)
	}
	u, err := pgx.CollectExactlyOneRow(rows, scanLocalUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalUser{}, ErrNoLocalUser
	}
	if err != nil {
		return LocalUser{}, fmt.Errorf("read local user: %w", err)
	}
	return u, nil
}

// ListLocalUsers returns local users, newest first. after is the last one of the page before.
func ListLocalUsers(ctx context.Context, db *pgxpool.Pool, after *LocalUser, limit int) ([]LocalUser, error) {
	var at *time.Time
	last := ""
	if after != nil {
		at, last = &after.CreatedAt, after.ID
	}
	rows, err := db.Query(ctx, selectLocalUsers+`
		WHERE $1::timestamptz IS NULL OR (u.created_at, u.id) < ($1, $2) ORDER BY u.created_at DESC, u.id DESC LIMIT $3`, at, last, limit)
	if err != nil {
		return nil, fmt.Errorf("list local users: %w", err)
	}
	return pgx.CollectRows(rows, scanLocalUser)
}

func (u LocalUser) event(action string, by audit.Source) audit.Event {
	return audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{"user_id": u.ID, "username": u.Username, "name": u.Name, "email": u.Email}}
}

// NewLocalUser is a local user to add. Email is empty for none.
type NewLocalUser struct{ Username, Name, Email string }

// AddLocalUser creates a local user and records it. It returns the setup code, which is stored nowhere. The user is blocked
// at once if the email address belongs to a blocked account.
func AddLocalUser(ctx context.Context, tx pgx.Tx, n NewLocalUser, by audit.Source) (u LocalUser, code string, err error) {
	if !ValidUsername(n.Username) {
		return LocalUser{}, "", errors.New("a username has 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and starts with a letter or digit")
	}
	user := id.New("usr")
	tag, err := tx.Exec(ctx, "INSERT INTO users (id, issuer, subject, username, name, email) VALUES ($1, $2, $3, $3, $4, nullif($5, '')) ON CONFLICT (issuer, claim, subject) DO NOTHING",
		user, Local, n.Username, cmp.Or(n.Name, n.Username), n.Email)
	if err != nil {
		return LocalUser{}, "", fmt.Errorf("add local user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return LocalUser{}, "", ErrUsernameTaken
	}
	code, hash := newSetupCode()
	_, err = tx.Exec(ctx, "INSERT INTO local_users (user_id, setup_hash, setup_expires_at) VALUES ($1, $2, $3)", user, hash, time.Now().Add(setupTime))
	if err != nil {
		return LocalUser{}, "", fmt.Errorf("add local user: %w", err)
	}
	if u, err = ReadLocalUser(ctx, tx, user); err != nil {
		return LocalUser{}, "", err
	}
	if err := audit.Record(ctx, tx, u.event("local_user.create", by)); err != nil || n.Email == "" {
		return u, code, err
	}
	if _, err := addAddresses(ctx, tx, user, []string{n.Email}, by); err != nil { // no lock: nobody else sees this user yet
		return LocalUser{}, "", err
	}
	u, err = ReadLocalUser(ctx, tx, user)
	return u, code, err
}

// LocalUserChange says what to change. nil: nothing.
type LocalUserChange struct {
	Name    *string
	Email   *string // empty: none
	Blocked *bool
}

// ChangeLocalUser changes a local user and records it. Blocking ends all sessions. An email address can block the user, see
// addAddresses. For the account of the admin that is ErrOwnBlock.
func ChangeLocalUser(ctx context.Context, tx pgx.Tx, user string, c LocalUserChange, by audit.Source) (LocalUser, error) {
	if err := lockLocalUser(ctx, tx, user); err != nil {
		return LocalUser{}, err
	}
	before, err := ReadLocalUser(ctx, tx, user)
	if err != nil {
		return LocalUser{}, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE users SET name = coalesce($2, name), email = CASE WHEN $3::text IS NULL THEN email ELSE nullif($3, '') END WHERE id = $1`, user, c.Name, c.Email); err != nil {
		return LocalUser{}, fmt.Errorf("change local user: %w", err)
	}
	after, err := ReadLocalUser(ctx, tx, user)
	if err != nil {
		return LocalUser{}, err
	}
	if e := after.event("local_user.update", by); !reflect.DeepEqual(e.Details, before.event("", by).Details) {
		if err := audit.Record(ctx, tx, e); err != nil {
			return LocalUser{}, err
		}
	}
	if c.Email != nil && *c.Email != "" {
		if _, err := addAddresses(ctx, tx, user, []string{*c.Email}, by); err != nil {
			return LocalUser{}, err
		}
	}
	if c.Blocked != nil {
		if err := SetBlocked(ctx, tx, user, *c.Blocked, by); err != nil {
			return LocalUser{}, err
		}
	}
	return ReadLocalUser(ctx, tx, user)
}

// lockLocalUser lets one transaction at a time change a local user, a block on the host included.
func lockLocalUser(ctx context.Context, tx pgx.Tx, user string) error {
	if err := lockUser(ctx, tx, user, false); err != nil {
		return fmt.Errorf("change local user: %w", err)
	}
	tag, err := tx.Exec(ctx, "SELECT FROM users WHERE id = $1 AND issuer = $2 FOR UPDATE", user, Local)
	if err != nil {
		return fmt.Errorf("change local user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNoLocalUser
	}
	return nil
}

func endSessions(ctx context.Context, tx pgx.Tx, user string) error {
	_, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", user)
	return err
}

// NewSetupCode replaces the password and the second factor of a local user by a setup code, and ends their sessions.
func NewSetupCode(ctx context.Context, tx pgx.Tx, user string, by audit.Source) (u LocalUser, code string, err error) {
	if err := lockLocalUser(ctx, tx, user); err != nil {
		return LocalUser{}, "", err
	}
	code, hash := newSetupCode()
	_, err = tx.Exec(ctx, "UPDATE local_users SET setup_hash = $2, setup_expires_at = $3, setup_secret = NULL, password = NULL, secret = NULL, setups = setups + 1 WHERE user_id = $1", user, hash, time.Now().Add(setupTime))
	if err == nil {
		err = endSessions(ctx, tx, user)
	}
	if err != nil {
		return LocalUser{}, "", fmt.Errorf("new setup code: %w", err)
	}
	if u, err = ReadLocalUser(ctx, tx, user); err != nil {
		return LocalUser{}, "", err
	}
	return u, code, audit.Record(ctx, tx, audit.Event{Source: by, Action: "local_user.setup_code", Result: audit.OK, Details: map[string]any{"user_id": user, "username": u.Username, "expires_at": u.SetupEnds}})
}

// FindLocalUser returns the ID of a local user. who is a username or an ID.
func FindLocalUser(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, who string,
) (user string, err error) {
	err = db.QueryRow(ctx, "SELECT u.id FROM users u WHERE u.issuer = $1 AND (u.id = $2 OR u.subject = $2)", Local, who).Scan(&user) // no ID is a username: it has upper case
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoLocalUser
	}
	return user, err
}

// newSetupCode returns 140 random bits that can be read aloud and typed.
func newSetupCode() (code string, hash []byte) {
	random := make([]byte, 20)
	_, _ = rand.Read(random) // it never fails
	text := base32.StdEncoding.EncodeToString(random)[:28]
	return strings.Join(slices.Collect(func(yield func(string) bool) {
		for part := range slices.Chunk([]byte(text), 4) {
			if !yield(string(part)) {
				return
			}
		}
	}), "-"), SetupHash(text)
}

// SetupHash returns what is stored of a setup code. Case, spaces and hyphens make no difference.
func SetupHash(code string) []byte {
	code = strings.NewReplacer(" ", "", "-", "").Replace(strings.ToUpper(code))
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// IdentifyLocal returns a local user who has a session, with the permissions they have right now. setups is from the
// session. background marks a request that the person did not make.
func IdentifyLocal(ctx context.Context, db *pgxpool.Pool, user string, setups int, background bool) (User, error) {
	u := User{ID: user, Source: Local, setups: setups}
	var blocked, used bool
	err := db.QueryRow(ctx, `
		SELECT u.name, u.subject, u.blocked_at IS NOT NULL OR l.password IS NULL OR l.setups <> $3, coalesce(u.used_at > clock_timestamp() - make_interval(secs => $2), false)
		FROM users u JOIN local_users l ON l.user_id = u.id WHERE u.id = $1`, user, usedStep.Seconds(), setups).Scan(&u.Name, &u.Username, &blocked, &used)
	if err != nil {
		return User{}, fmt.Errorf("identify local user: %w", err)
	}
	if blocked {
		return u, ErrBlocked
	}
	if !used && !background {
		if _, err := db.Exec(ctx, markUsed, user); err != nil {
			return User{}, fmt.Errorf("identify local user: %w", err)
		}
	}
	return u, u.readRights(ctx, db)
}

// account is another account with the same email address.
type account struct {
	ID      string
	Groups  []string // all of them, those of the provider from its newest token. If no token named them, also the missing ones.
	Unknown []string // see User.unknown
	Source  string   // see inSource
	Email   *string  // the current one
}

// otherAccounts returns the accounts that count as the same person: those that have or had one of the email addresses of the
// user. An address never leads to another address, or a stranger could make two others one person.
func otherAccounts(ctx context.Context, db querier, user string) ([]account, error) {
	rows, err := db.Query(ctx, `
		SELECT w.id, ARRAY(SELECT unnest(w.token_groups) UNION SELECT group_name FROM group_members m WHERE m.user_id = w.id OR m.member_group = ANY (w.token_groups)) ||
				CASE WHEN n.sources IS NOT NULL THEN `+missingGroups+` END,
			n.sources, `+inSource+`, w.email
		FROM (SELECT DISTINCT b.user_id FROM user_addresses a JOIN user_addresses b ON b.address = a.address WHERE a.user_id = $1 AND b.user_id <> $1) o JOIN users w ON w.id = o.user_id
			CROSS JOIN LATERAL (SELECT CASE WHEN w.token_groups IS NULL AND w.issuer NOT IN ('local', 'service') THEN `+UnknownSources+` END AS sources) n
		ORDER BY w.id`, user)
	if err != nil {
		return nil, fmt.Errorf("read other accounts: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[account])
	if err != nil {
		return nil, fmt.Errorf("read other accounts: %w", err)
	}
	return all, nil
}

// ownSources are the sources where a person has an account, for person. source is the one of the account that they use now.
//
// This allows something, so only the current addresses count: an earlier one can belong to somebody else by now.
func ownSources(source string, email *string, others []account) []string {
	all := []string{source}
	for _, a := range others {
		if a.Source != "" && email != nil && a.Email != nil && sameAddress(*a.Email) == sameAddress(*email) && !slices.Contains(all, a.Source) {
			all = append(all, a.Source)
		}
	}
	return all
}

// maxAccounts is how many accounts with the same address are shown for a user. A shared mailbox can have many.
const maxAccounts = 20

// SameAddress is the accounts that have or had one of the email addresses of a user, for people to see.
type SameAddress struct {
	Accounts []Person `json:"other_accounts"`
	More     bool     `json:"more_accounts"` // there are others
}

// withSameAddress returns the other accounts for each of these users.
func withSameAddress(ctx context.Context, db querier, users []string) (map[string]SameAddress, error) {
	rows, err := db.Query(ctx, `
		SELECT one, `+PersonColumns("u")+` FROM unnest($1::text[]) one
			CROSS JOIN LATERAL (SELECT DISTINCT b.user_id FROM user_addresses a
				CROSS JOIN LATERAL (SELECT user_id FROM user_addresses WHERE address = a.address AND user_id <> one ORDER BY user_id LIMIT $2) b -- not all of a shared mailbox
				WHERE a.user_id = one ORDER BY b.user_id LIMIT $2) o
			JOIN users u ON u.id = o.user_id
		ORDER BY u.id`, users, maxAccounts+1)
	if err != nil {
		return nil, fmt.Errorf("read accounts with the same address: %w", err)
	}
	all := map[string]SameAddress{}
	for _, u := range users {
		all[u] = SameAddress{Accounts: []Person{}}
	}
	var one string
	var p Person
	if _, err := pgx.ForEachRow(rows, []any{&one, &p.ID, &p.Name, &p.Source, &p.Username}, func() error {
		s := all[one]
		if len(s.Accounts) == maxAccounts {
			s.More = true
		} else {
			s.Accounts = append(s.Accounts, p)
		}
		all[one] = s
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read accounts with the same address: %w", err)
	}
	return all, nil
}

// ownName is for names that Packstation gives. Without upper case and other alphabets, no two of them look the same.
var ownName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
