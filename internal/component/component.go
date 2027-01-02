// Package component has the workers and Substations that are registered with Central Packstation.
package component

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
	"github.com/packstation/packstation/internal/pki"
)

// Worker scans files. It is the only kind that can be registered today.
const Worker = "worker"

const (
	// MaxScanners is how many scanners a worker can serve.
	MaxScanners = 20
	// TokenPrefix starts every join token.
	TokenPrefix = "pkj_"
	// TokenTime is how long a join token can be used.
	TokenTime = time.Hour
)

var (
	// ErrNone means that no component with this ID is registered.
	ErrNone = errors.New("there is no such component")
	// ErrExists means that a registered component has the name.
	ErrExists = errors.New("a component with this name is registered")
)

var name = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidName reports whether a component or a scanner can have this name.
func ValidName(s string) bool { return name.MatchString(s) }

// Component is a registered worker or Substation.
type Component struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Scanners  []string  `json:"scanners"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	// TokenEnd is nil if there is no join token that can be used.
	TokenEnd       *time.Time `json:"join_token_expires_at"`
	JoinedAt       *time.Time `json:"joined_at"`
	CertificateEnd *time.Time `json:"certificate_expires_at"`
	UsedAt         *time.Time `json:"last_used_at"`
	UsedFrom       *string    `json:"last_used_from"`

	Said map[string]Said `json:"-"` // by scanner. One that is missing has not been asked about yet.
	// Shown is for the policy in force, which decides what is too old: the package policy fills it in.
	Shown     []Scanner `json:"scanner_states" db:"-"`
	InContact bool      `json:"in_contact" db:"-"` // filled in with Shown, because it needs the time of the database

	// CountScans fills these in.
	RunningScans int `json:"running_scans" db:"-"`
	FailedScans  int `json:"failed_scans" db:"-"` // attempts that started in the last 24 hours and failed or were lost
}

// Said is what a worker has said about one of its scanners.
type Said struct {
	Works      bool       `json:"works"`
	Signatures *time.Time `json:"signature_time"`
	Malware    *bool      `json:"finds_malware"` // whether it found the EICAR test file. Nil: not known yet.
}

// Scanner is a scanner of a worker as it is shown.
type Scanner struct {
	Name       string     `json:"scanner"`
	State      string     `json:"state"`
	Signatures *time.Time `json:"signature_time"`
}

// silence is after how much time without a request a worker counts as gone. It sends one at least once a minute,
// and usedStep adds up to another minute.
const silence = 3 * time.Minute

// Heard reports whether a worker has a certificate and has used it lately.
func (c Component) Heard(now time.Time) bool {
	last := c.JoinedAt
	if c.UsedAt != nil {
		last = c.UsedAt
	}
	return c.State == "joined" && last != nil && now.Sub(*last) <= silence
}

// Token lets a component get its first certificate, once. The database has only a hash of it.
type Token struct {
	Value     string    `json:"value"`
	ExpiresAt time.Time `json:"expires_at"`
}

const selectComponents = `
	SELECT c.id, c.kind, c.name, c.scanners,
		CASE WHEN c.joined_at IS NULL THEN 'waiting' WHEN c.certificate_expires_at <= clock_timestamp() THEN 'expired' ELSE 'joined' END,
		c.created_at,
		(SELECT t.expires_at FROM join_tokens t WHERE t.component_id = c.id AND t.used_at IS NULL AND t.replaced_at IS NULL AND t.expires_at > clock_timestamp()),
		c.joined_at, c.certificate_expires_at, c.used_at, c.used_from, c.said
	FROM components c WHERE c.removed_at IS NULL`

// List returns the registered components, newest first. after is the last one of the page before.
func List(ctx context.Context, db *pgxpool.Pool, after *Component, limit int) ([]Component, error) {
	var at *time.Time
	last := ""
	if after != nil {
		at, last = &after.CreatedAt, after.ID
	}
	rows, err := db.Query(ctx, selectComponents+" AND ($1::timestamptz IS NULL OR (c.created_at, c.id) < ($1, $2)) ORDER BY c.created_at DESC, c.id DESC LIMIT $3", at, last, limit)
	if err != nil {
		return nil, fmt.Errorf("list components: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Component])
}

// CountScans fills in how many scans each worker has running, and how many of its attempts failed lately.
func CountScans(ctx context.Context, db *pgxpool.Pool, workers []Component) error {
	ids := make([]string, len(workers))
	for i, w := range workers {
		ids[i] = w.ID
	}
	rows, err := db.Query(ctx, `
		SELECT (SELECT count(*) FROM scan_attempts a WHERE a.worker = w.id AND a.ended_at IS NULL),
			(SELECT count(*) FROM scan_attempts a WHERE a.worker = w.id AND a.outcome IN ('failed', 'lost') AND a.started_at > clock_timestamp() - interval '24 hours')
		FROM unnest($1::text[]) WITH ORDINALITY w (id, n) ORDER BY n`, ids)
	if err != nil {
		return fmt.Errorf("count the scans of workers: %w", err)
	}
	for i := 0; rows.Next(); i++ {
		if err := rows.Scan(&workers[i].RunningScans, &workers[i].FailedScans); err != nil {
			rows.Close()
			return fmt.Errorf("count the scans of workers: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("count the scans of workers: %w", err)
	}
	return nil
}

// Reader is a database or a transaction.
type Reader interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// All returns every registered component.
func All(ctx context.Context, db Reader) ([]Component, error) {
	rows, err := db.Query(ctx, selectComponents)
	if err != nil {
		return nil, fmt.Errorf("read components: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Component])
}

// saying is what a worker says, with the last answer about malware for each scanner that it says nothing about now. After a start, it
// has not tested its scanner yet.
const saying = `(SELECT coalesce(jsonb_object_agg(name, coalesce(n.now, '{"works": false}') ||
	jsonb_build_object('finds_malware', coalesce(nullif(n.now->'finds_malware', 'null'), l.last->'finds_malware'))), '{}')
	FROM jsonb_each($2::jsonb) n (name, now) FULL JOIN jsonb_each(said) l (name, last) USING (name))`

// Say stores what a worker says about its scanners. It asks every few seconds, so only a change is written.
func Say(ctx context.Context, db *pgxpool.Pool, component string, said map[string]Said) error {
	if _, err := db.Exec(ctx, "UPDATE components SET said = "+saying+" WHERE id = $1 AND said <> "+saying, component, said); err != nil {
		return fmt.Errorf("store the scanners of a worker: %w", err)
	}
	return nil
}

// Read returns a registered component. For one that was removed, the error is ErrNone.
func Read(ctx context.Context, db Reader, component string) (Component, error) {
	rows, err := db.Query(ctx, selectComponents+" AND c.id = $1", component)
	if err != nil {
		return Component{}, fmt.Errorf("read component: %w", err)
	}
	c, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Component])
	if errors.Is(err, pgx.ErrNoRows) {
		return Component{}, ErrNone
	}
	if err != nil {
		return Component{}, fmt.Errorf("read component: %w", err)
	}
	return c, nil
}

// Any reports whether a component is registered.
func Any(ctx context.Context, tx pgx.Tx) (found bool, err error) {
	err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM components WHERE removed_at IS NULL)").Scan(&found)
	return found, err
}

// AddWorker registers a worker for these scanners and records it. ca is the fingerprint of the CA, for the join token.
func AddWorker(ctx context.Context, tx pgx.Tx, name string, scanners []string, ca [sha256.Size]byte, by audit.Source) (Component, Token, error) {
	component := id.New("cmp")
	tag, err := tx.Exec(ctx, `
		INSERT INTO components (id, kind, name, scanners, created_at) VALUES ($1, $2, $3, $4, clock_timestamp())
		ON CONFLICT (name) WHERE removed_at IS NULL DO NOTHING`, component, Worker, name, slices.Sorted(slices.Values(scanners)))
	if err != nil {
		return Component{}, Token{}, fmt.Errorf("add component: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Component{}, Token{}, ErrExists
	}
	token, err := addToken(ctx, tx, component, ca)
	if err != nil {
		return Component{}, Token{}, fmt.Errorf("add component: %w", err)
	}
	c, err := Read(ctx, tx, component)
	if err != nil {
		return Component{}, Token{}, err
	}
	return c, token, record(ctx, tx, "component.create", c, map[string]any{"scanners": c.Scanners, "expires_at": token.ExpiresAt}, by)
}

// NewToken creates another join token for a component and records it. The one before can no longer be used.
func NewToken(ctx context.Context, tx pgx.Tx, component string, ca [sha256.Size]byte, by audit.Source) (Token, error) {
	c, err := lock(ctx, tx, component)
	if err != nil {
		return Token{}, err
	}
	if _, err := tx.Exec(ctx, "UPDATE join_tokens SET replaced_at = clock_timestamp() WHERE component_id = $1 AND used_at IS NULL AND replaced_at IS NULL", component); err != nil {
		return Token{}, fmt.Errorf("add join token: %w", err)
	}
	token, err := addToken(ctx, tx, component, ca)
	if err != nil {
		return Token{}, fmt.Errorf("add join token: %w", err)
	}
	return token, record(ctx, tx, "component.token", c, map[string]any{"expires_at": token.ExpiresAt}, by)
}

// Remove ends a registration and records it. Removing a component again changes nothing. The record stays, because events
// and evidence name it.
func Remove(ctx context.Context, tx pgx.Tx, component string, by audit.Source) error {
	c, err := lock(ctx, tx, component)
	if errors.Is(err, ErrNone) {
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM components WHERE id = $1)", component).Scan(&known); err != nil {
			return fmt.Errorf("remove component: %w", err)
		}
		if known {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE components SET removed_at = clock_timestamp() WHERE id = $1", component); err != nil {
		return fmt.Errorf("remove component: %w", err)
	}
	return record(ctx, tx, "component.delete", c, nil, by)
}

// ReplaceCA ends all certificates and join tokens, because they are from the CA before, and records it. It returns the
// names of the components that have to join again.
func ReplaceCA(ctx context.Context, tx pgx.Tx, end time.Time, by audit.Source) ([]string, error) {
	// The last number stays: a number is never used twice for a registration.
	rows, err := tx.Query(ctx, `
		UPDATE components SET joined_at = NULL, certificate_expires_at = NULL, certificates = jsonb_build_object('last', coalesce(certificates->'last', '0'), 'ended', true)
		WHERE removed_at IS NULL RETURNING name`)
	if err != nil {
		return nil, fmt.Errorf("replace CA: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("replace CA: %w", err)
	}
	if _, err := endTokens(ctx, tx); err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, audit.Record(ctx, tx, audit.Event{Source: by, Action: "ca.replace", Result: audit.OK, Details: map[string]any{"components": len(names), "expires_at": end}})
}

// caLock is the advisory lock that lets one command at a time change the CA. The number has no meaning. The row in instance
// would not do: a server that starts would wait for it.
const caLock = 7225_8476

// LockCA waits until no other command changes the CA. Read ca.pem after it: the key from before could be a stolen one that
// the other command has just replaced.
func LockCA(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", caLock); err != nil {
		return fmt.Errorf("lock CA: %w", err)
	}
	return nil
}

// endTokens ends all join tokens, because they have the fingerprint of the certificate that the CA had until now. It returns
// how many could still be used.
func endTokens(ctx context.Context, tx pgx.Tx) (open int, err error) {
	if err := tx.QueryRow(ctx, `
		WITH ended AS (UPDATE join_tokens SET replaced_at = clock_timestamp() WHERE used_at IS NULL AND replaced_at IS NULL RETURNING expires_at)
		SELECT count(*) FROM ended WHERE expires_at > clock_timestamp()`).Scan(&open); err != nil {
		return 0, fmt.Errorf("end join tokens: %w", err)
	}
	return open, nil
}

// RenewCA records a new certificate for the CA with the same key. The certificates of the components stay valid, but the open
// join tokens end. It returns how many. action is ca.import or ca.renew.
func RenewCA(ctx context.Context, tx pgx.Tx, action string, end time.Time, by audit.Source) (tokens int, err error) {
	if tokens, err = endTokens(ctx, tx); err != nil {
		return 0, err
	}
	return tokens, audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{"join_tokens": tokens, "expires_at": end}})
}

// Names returns the names of all registered components.
func Names(ctx context.Context, db Reader) ([]string, error) {
	rows, err := db.Query(ctx, "SELECT name FROM components WHERE removed_at IS NULL ORDER BY name")
	if err != nil {
		return nil, fmt.Errorf("names of the components: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("names of the components: %w", err)
	}
	return names, nil
}

// OfAnotherCA returns the names of the components whose certificate is still valid, but from a CA with another key. They
// refuse Central Packstation, and it refuses them.
func OfAnotherCA(ctx context.Context, db Reader, ca *x509.Certificate) ([]string, error) {
	text, _ := Fingerprint(pki.Key(ca)).MarshalText() // it never fails
	rows, err := db.Query(ctx, `
		SELECT name FROM components
		WHERE removed_at IS NULL AND certificate_expires_at > clock_timestamp() AND certificates->>'ca' <> $1 ORDER BY name`, string(text))
	if err != nil {
		return nil, fmt.Errorf("components of another CA: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("components of another CA: %w", err)
	}
	return names, nil
}

// lock returns a registered component, which nobody else can change until the transaction ends.
func lock(ctx context.Context, tx pgx.Tx, component string) (Component, error) {
	if _, err := tx.Exec(ctx, "SELECT FROM components WHERE id = $1 FOR UPDATE", component); err != nil {
		return Component{}, fmt.Errorf("lock component: %w", err)
	}
	return Read(ctx, tx, component)
}

// addToken creates a join token. It has the fingerprint of the CA, so the component can tell the real Central Packstation from
// another one before it sends the token.
func addToken(ctx context.Context, tx pgx.Tx, component string, ca [sha256.Size]byte) (Token, error) {
	content := make([]byte, 2*sha256.Size)
	copy(content, ca[:])
	_, _ = rand.Read(content[sha256.Size:]) // it never fails
	t := Token{Value: TokenPrefix + base64.RawURLEncoding.EncodeToString(content)}
	hash := sha256.Sum256([]byte(t.Value))
	err := tx.QueryRow(ctx, `
		INSERT INTO join_tokens (hash, component_id, created_at, expires_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp() + make_interval(secs => $3))
		RETURNING expires_at`, hash[:], component, TokenTime.Seconds()).Scan(&t.ExpiresAt)
	return t, err
}

// TokenCA returns the fingerprint of the CA in a join token.
func TokenCA(token string) (ca [sha256.Size]byte, err error) {
	text, ok := strings.CutPrefix(token, TokenPrefix)
	content, err := base64.RawURLEncoding.DecodeString(text)
	if !ok || err != nil || len(content) != 2*sha256.Size {
		return ca, errors.New("this is not a join token") // without the text, which can be a part of one
	}
	return [sha256.Size]byte(content), nil
}

func record(ctx context.Context, tx pgx.Tx, action string, c Component, more map[string]any, by audit.Source) error {
	details := map[string]any{"component_id": c.ID, "kind": c.Kind, "name": c.Name}
	for k, v := range more {
		details[k] = v
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.OK, Details: details})
}
