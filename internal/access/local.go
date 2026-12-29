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
	// ErrNotOfProvider means that the other account of a person is not one of the identity provider.
	ErrNotOfProvider = errors.New("this is not a user of the identity provider")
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
	SamePerson *Person    `json:"same_person"`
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
		u.blocked_at, u.created_at, u.used_at, ` + PersonColumns("p") + `, ` + PersonColumns("b") + `, ` + PersonColumns("f") + `, f.email
	FROM local_users l JOIN users u ON u.id = l.user_id LEFT JOIN users b ON b.id = u.blocked_by LEFT JOIN users f ON f.id = u.blocked_for
		LEFT JOIN same_persons s ON s.local_user = u.id AND s.until IS NULL LEFT JOIN users p ON p.id = s.user_id`

func scanLocalUser(row pgx.CollectableRow) (LocalUser, error) {
	var u LocalUser
	var same, by, of [4]*string
	var email *string
	err := row.Scan(&u.ID, &u.Name, &u.Source, &u.Username, &u.Email, &u.State, &u.SetupEnds, &u.BlockedAt, &u.CreatedAt, &u.UsedAt,
		&same[0], &same[1], &same[2], &same[3], &by[0], &by[1], &by[2], &by[3], &of[0], &of[1], &of[2], &of[3], &email)
	u.Blocked = u.BlockedAt != nil
	u.SamePerson, u.BlockedBy = NewPerson(same[0], same[1], same[2], same[3]), NewPerson(by[0], by[1], by[2], by[3])
	u.BlockedFor = blockedFor(NewPerson(of[0], of[1], of[2], of[3]), email)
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
	details := map[string]any{"user_id": u.ID, "username": u.Username, "name": u.Name, "email": u.Email, "same_person": nil}
	if u.SamePerson != nil {
		details["same_person"] = u.SamePerson.ID
	}
	return audit.Event{Source: by, Action: action, Result: audit.OK, Details: details}
}

// NewLocalUser is a local user to add. Email and SamePerson are empty for none.
type NewLocalUser struct{ Username, Name, Email, SamePerson string }

// AddLocalUser creates a local user and records it. It returns the setup code, which is stored nowhere. The user is blocked
// at once if the email address belongs to a blocked account.
func AddLocalUser(ctx context.Context, tx pgx.Tx, n NewLocalUser, by audit.Source) (u LocalUser, code string, err error) {
	if !ValidUsername(n.Username) {
		return LocalUser{}, "", errors.New("a username has 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and starts with a letter or digit")
	}
	user := id.New("usr")
	tag, err := tx.Exec(ctx, "INSERT INTO users (id, issuer, subject, name, email) VALUES ($1, $2, $3, $4, nullif($5, '')) ON CONFLICT (issuer, claim, subject) DO NOTHING",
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
	if err := connect(ctx, tx, user, n.SamePerson); err != nil {
		return LocalUser{}, "", err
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

// connect names the user of the provider that is the same person, or none.
func connect(ctx context.Context, tx pgx.Tx, user, same string) error {
	if same != "" {
		var source string
		err := tx.QueryRow(ctx, "SELECT issuer FROM users WHERE id = $1", same).Scan(&source)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownUser
		}
		if err != nil {
			return fmt.Errorf("connect accounts: %w", err)
		}
		if source == Local || source == Service {
			return ErrNotOfProvider
		}
	}
	_, err := tx.Exec(ctx, "UPDATE same_persons SET until = clock_timestamp() WHERE local_user = $1 AND until IS NULL AND user_id <> $2", user, same)
	if err == nil && same != "" {
		_, err = tx.Exec(ctx, "INSERT INTO same_persons (local_user, user_id, since) VALUES ($1, $2, clock_timestamp()) ON CONFLICT (local_user) WHERE until IS NULL DO NOTHING", user, same)
	}
	if err != nil {
		return fmt.Errorf("connect accounts: %w", err)
	}
	return nil
}

// LocalUserChange says what to change. nil: nothing.
type LocalUserChange struct {
	Name              *string
	Email, SamePerson *string // empty: none
	Blocked           *bool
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
	if c.SamePerson != nil {
		if err := connect(ctx, tx, user, *c.SamePerson); err != nil {
			return LocalUser{}, err
		}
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

// account is another account of the same person.
type account struct {
	ID           string
	Groups       []string  // all of them, those of the provider from its newest token. If no token named them, also the missing ones.
	Unknown      []string  // see User.unknown
	Since, Until time.Time // the uploads that it counts for: all, or those from the time of connections that have ended
	Away         bool      // it is from a source that is not in use
	SameAddress  bool      // an email address connects the two, and not only an admin
	origin
}

// origin is what person asks about an account of the releaser.
type origin struct {
	Source    string // empty if it is a local user, or from a source that is not in use
	NoAddress bool
}

const originColumns = "CASE WHEN " + fromSource + " THEN w.issuer ELSE '' END, " + noAddress

func (a account) counts(upload time.Time) bool {
	return !upload.Before(a.Since) && upload.Before(a.Until)
}

// connections is a table of the accounts (id) that are or were connected with a user (one), for FROM or JOIN. local says
// whether id is a local user. A user of the provider connects all of their local users with each other, too. A local user
// never connects two users of the provider.
//
// Each connection on the way has to hold now, or at the time of the upload. So one that holds is there for all time, and
// since and until are the time that those that have ended have in common. They do not have to hold at the same time as the
// others, or changing one of them would be a way around the rule.
//
// Nothing else decides who is connected: not for the rights of a user, not for what an admin sees, and not for Away.
const connections = `(
	SELECT local_user AS one, user_id AS id, false AS local, since, until FROM ` + connection + ` c
	UNION ALL SELECT user_id, local_user, true, since, until FROM ` + connection + ` c
	UNION ALL SELECT a.local_user, b.local_user, true, greatest(a.since, b.since), least(a.until, b.until)
		FROM ` + connection + ` a JOIN ` + connection + ` b ON b.user_id = a.user_id AND b.local_user <> a.local_user)`

const connection = `(SELECT local_user, user_id, CASE WHEN until IS NULL THEN '0001-01-01 00:00Z' ELSE since END AS since, coalesce(until, '9999-01-01 00:00Z') AS until FROM same_persons)`

// The same in Go, which has no infinity.
var always, never = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// connected returns the accounts that are connected now with each of these users.
func connected(ctx context.Context, db querier, users []string) (map[string][]Person, error) {
	rows, err := db.Query(ctx, `
		SELECT o.one, `+PersonColumns("u")+` FROM `+connections+` o JOIN users u ON u.id = o.id
		WHERE o.one = ANY ($1) AND o.until > clock_timestamp() ORDER BY u.created_at, u.id`, users)
	if err != nil {
		return nil, fmt.Errorf("read connected accounts: %w", err)
	}
	all := map[string][]Person{}
	var one string
	var p Person
	if _, err := pgx.ForEachRow(rows, []any{&one, &p.ID, &p.Name, &p.Source, &p.Username}, func() error {
		all[one] = append(all[one], p)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read connected accounts: %w", err)
	}
	return all, nil
}

// otherAccounts returns the accounts that count as the same person: those that are or were connected with a user, those with
// the same email address, and those connected with them. An address never leads to another address, or a stranger could
// make two others one person. The first one is that of the newest connection of a local user with a provider, if there is
// one.
func otherAccounts(ctx context.Context, db querier, user string) ([]account, error) {
	rows, err := db.Query(ctx, `
		WITH near AS (
			SELECT $1::text AS id, false AS local, $2::timestamptz AS since, $3::timestamptz AS until
			UNION ALL SELECT id, local, since, until FROM `+connections+` o WHERE one = $1
		), addressed AS (
			SELECT DISTINCT b.user_id AS id, n.since, n.until
			FROM near n JOIN user_addresses a ON a.user_id = n.id JOIN user_addresses b ON b.address = a.address AND b.user_id <> n.id
		), other AS (
			SELECT id, local, since, until, false AS same_address FROM near
			UNION ALL (
				SELECT id, false, since, until, true FROM addressed
				UNION SELECT o.id, false, greatest(n.since, o.since), least(n.until, o.until), true FROM addressed n JOIN `+connections+` o ON o.one = n.id)
		)
		SELECT w.id, ARRAY(SELECT unnest(w.token_groups) UNION SELECT group_name FROM group_members m WHERE m.user_id = w.id OR m.member_group = ANY (w.token_groups)) ||
				CASE WHEN n.sources IS NOT NULL THEN `+missingGroups+` END,
			n.sources, o.since, o.until, NOT `+UserInUse+`, o.same_address, `+originColumns+`
		FROM other o JOIN users w ON w.id = o.id
			CROSS JOIN LATERAL (SELECT CASE WHEN w.token_groups IS NULL AND w.issuer NOT IN ('local', 'service') THEN `+UnknownSources+` END AS sources) n
		WHERE o.id <> $1
		ORDER BY o.same_address, o.local, o.until < $3, o.since DESC`, user, always, never)
	if err != nil {
		return nil, fmt.Errorf("read other accounts: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[account])
	if err != nil {
		return nil, fmt.Errorf("read other accounts: %w", err)
	}
	return all, nil
}

// ownName is for names that Packstation gives. Without upper case and other alphabets, no two of them look the same.
var ownName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
