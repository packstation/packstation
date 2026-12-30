package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
)

const (
	// Service is the source of a service account. An identity provider cannot have it, because its source is a URL.
	Service = "service"
	// ServicePrefix starts every token of a service account.
	ServicePrefix = "pks_"
	// Central is the destination of Central Packstation.
	Central = "central"
	// MaxTokens is how many valid tokens a service account can have.
	MaxTokens = 50
	// MaxResponsible is how many groups, and how many users, can be responsible for a service account.
	MaxResponsible = 50

	usedStep = time.Minute // how exactly the last use of a token is stored
)

var (
	// ErrNoService means that there is no service account with this ID.
	ErrNoService = errors.New("there is no such service account")
	// ErrServiceExists means that the name is or was used.
	ErrServiceExists = errors.New("a service account with this name exists")
	// ErrNobodyResponsible means that a service account names no group and no user.
	ErrNobodyResponsible = errors.New("a service account needs a group or user that is responsible for it")
	// ErrServiceResponsible means that a service account should be responsible for another one.
	ErrServiceResponsible = errors.New("a service account cannot be responsible")
	// ErrEveryoneResponsible means that nobody could release the uploads.
	ErrEveryoneResponsible = errors.New("the group local:everyone cannot be responsible")
	// ErrServiceRole means that a service account cannot have the role.
	ErrServiceRole = errors.New("a service account cannot have the role self_release or automatic_release")
	// ErrNoToken means that the service account has no token with this ID.
	ErrNoToken = errors.New("there is no such token")
	// ErrTooManyTokens means that the service account has MaxTokens valid tokens.
	ErrTooManyTokens = errors.New("the service account cannot have more tokens")
)

// ValidServiceName reports whether a service account can have this name.
func ValidServiceName(s string) bool { return ownName.MatchString(s) }

// ServiceAccount is a user for automation.
type ServiceAccount struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Source      string      `json:"source"`
	Description *string     `json:"description"`
	Responsible Responsible `json:"responsible"`
	Disabled    bool        `json:"disabled"`
	Blocked     bool        `json:"blocked"`
	CreatedAt   time.Time   `json:"created_at"`
	UsedAt      *time.Time  `json:"last_used_at"`
	NextExpiry  *time.Time  `json:"next_expiry"`
	Waiting     bool        `json:"waiting_for_confirmation"` // see Confirm

	reason *Reason
}

// Responsible is who looks after a service account.
type Responsible struct {
	Groups []Group           `json:"groups"`
	Users  []ResponsibleUser `json:"users"`
}

// ResponsibleUser is a user who can know a token of the account. Inactive says that this user is blocked, or was missing, disabled
// or expired in the LDAP directory at the last check. False only means that nothing of this is known.
type ResponsibleUser struct {
	Person
	Inactive bool `json:"inactive,omitempty"`
}

// selectResponsible reads the Responsible of a service account a.
const selectResponsible = `jsonb_build_object(
	'groups', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'display_name', display_name) ORDER BY name), '[]') FROM groups WHERE name = ANY (a.responsible_groups)),
	'users', (SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id', r.id, 'name', r.name, 'source', r.issuer, 'username', CASE WHEN r.issuer = 'local' THEN r.subject END,
			'inactive', r.blocked_at IS NOT NULL OR coalesce(d.state IN ('not_found', 'disabled', 'expired'), false))) ORDER BY r.name, r.id), '[]')
		FROM users r LEFT JOIN directory_users d ON d.user_id = r.id WHERE r.id = ANY (a.responsible_users)))`

var selectServices = `
	SELECT u.id, u.name, u.issuer, a.description, ` + selectResponsible + `, a.disabled_at IS NOT NULL, u.blocked_at IS NOT NULL, u.created_at,
		(SELECT max(used_at) FROM service_tokens t WHERE t.user_id = u.id),
		(SELECT min(expires_at) FROM service_tokens t WHERE t.user_id = u.id AND revoked_at IS NULL AND expires_at > clock_timestamp()),
		coalesce(a.confirmed_at = 'infinity', false), ` + afterMove("a.responsible_groups", notConfirmed) + `
	FROM service_accounts a JOIN users u ON u.id = a.user_id`

func scanService(row pgx.CollectableRow) (ServiceAccount, error) {
	var a ServiceAccount
	var replaced, moved bool
	err := row.Scan(&a.ID, &a.Name, &a.Source, &a.Description, &a.Responsible, &a.Disabled, &a.Blocked, &a.CreatedAt, &a.UsedAt, &a.NextExpiry, &replaced, &moved)
	if a.Waiting = replaced || moved; replaced {
		a.reason = new(ProviderReplaced)
	} else if moved {
		a.reason = new(ProviderMoved)
	}
	for i := range a.Responsible.Groups {
		a.Responsible.Groups[i].Kind = kind(a.Responsible.Groups[i].Name)
	}
	return a, err
}

// ReadService returns a service account.
func ReadService(ctx context.Context, db querier, user string) (ServiceAccount, error) {
	rows, err := db.Query(ctx, selectServices+" WHERE u.id = $1", user)
	if err != nil {
		return ServiceAccount{}, fmt.Errorf("read service account: %w", err)
	}
	a, err := pgx.CollectExactlyOneRow(rows, scanService)
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceAccount{}, ErrNoService
	}
	if err != nil {
		return ServiceAccount{}, fmt.Errorf("read service account: %w", err)
	}
	return a, nil
}

// ListServices returns service accounts, newest first. responsible is the ID of a user that they have to name, not only through a
// group, or empty for all. after is the last one of the page before.
func ListServices(ctx context.Context, db *pgxpool.Pool, responsible string, after *ServiceAccount, limit int) ([]ServiceAccount, error) {
	var at *time.Time
	last := ""
	if after != nil {
		at, last = &after.CreatedAt, after.ID
	}
	rows, err := db.Query(ctx, selectServices+`
		WHERE ($1::timestamptz IS NULL OR (u.created_at, u.id) < ($1, $2)) AND ($4 = '' OR $4 = ANY (a.responsible_users))
		ORDER BY u.created_at DESC, u.id DESC LIMIT $3`, at, last, limit, responsible)
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}
	return pgx.CollectRows(rows, scanService)
}

func (a ServiceAccount) event(action string, by audit.Source) audit.Event {
	groups, users := a.Responsible.names()
	return audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{
		"user_id": a.ID, "name": a.Name, "description": a.Description, "disabled": a.Disabled, "responsible_groups": groups, "responsible_user_ids": users,
	}}
}

func (r Responsible) names() (groups, users []string) {
	groups, users = []string{}, []string{}
	for _, g := range r.Groups {
		groups = append(groups, g.Name)
	}
	for _, p := range r.Users {
		users = append(users, p.ID)
	}
	return groups, users
}

// checkResponsible needs the lock for groups. It registers the groups that are new.
func checkResponsible(ctx context.Context, tx pgx.Tx, l Limit) error {
	if len(l.Groups)+len(l.Users) == 0 {
		return ErrNobodyResponsible
	}
	if i := slices.Index(l.Groups, Everyone); i >= 0 {
		return &LimitError{fmt.Sprintf("groups[%d]", i), ErrEveryoneResponsible}
	}
	for i, u := range l.Users {
		var service bool
		err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM service_accounts WHERE user_id = $1)", u).Scan(&service)
		if err != nil {
			return err
		}
		if service {
			return &LimitError{fmt.Sprintf("users[%d]", i), ErrServiceResponsible}
		}
	}
	return l.known(ctx, tx)
}

// AddService creates a service account and records it. description is empty for none.
func AddService(ctx context.Context, tx pgx.Tx, name, description string, responsible Limit, by audit.Source) (ServiceAccount, error) {
	if !ValidServiceName(name) {
		return ServiceAccount{}, errors.New("not a name for a service account")
	}
	if err := lockGroups(ctx, tx); err != nil {
		return ServiceAccount{}, fmt.Errorf("add service account: %w", err)
	}
	if err := checkResponsible(ctx, tx, responsible); err != nil {
		return ServiceAccount{}, fmt.Errorf("add service account: %w", err)
	}
	user := id.New("usr")
	tag, err := tx.Exec(ctx, "INSERT INTO users (id, issuer, subject, name) VALUES ($1, $2, $3, $3) ON CONFLICT (issuer, claim, subject) DO NOTHING", user, Service, name)
	if err != nil {
		return ServiceAccount{}, fmt.Errorf("add service account: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ServiceAccount{}, ErrServiceExists
	}
	groups, users := responsible.columns()
	_, err = tx.Exec(ctx, "INSERT INTO service_accounts (user_id, description, responsible_groups, responsible_users) VALUES ($1, nullif($2, ''), $3, $4)", user, description, groups, users)
	if err != nil {
		return ServiceAccount{}, fmt.Errorf("add service account: %w", err)
	}
	if err := waitForAccount(ctx, tx, user); err != nil {
		return ServiceAccount{}, fmt.Errorf("add service account: %w", err)
	}
	a, err := ReadService(ctx, tx, user)
	if err != nil {
		return ServiceAccount{}, err
	}
	return a, audit.Record(ctx, tx, a.event("service_account.create", by))
}

// ServiceChange is what to change about a service account. What is nil stays.
type ServiceChange struct {
	Description *string // empty to remove it
	Responsible *Limit
	Disabled    *bool
	// RevokeTokens ends all tokens that are valid.
	RevokeTokens bool
}

// ChangeService changes a service account and records it, unless nothing is different afterwards.
func ChangeService(ctx context.Context, tx pgx.Tx, user string, c ServiceChange, by audit.Source) (ServiceAccount, error) {
	if err := lockGroups(ctx, tx); err != nil { // also for two changes of one account at the same time
		return ServiceAccount{}, fmt.Errorf("change service account: %w", err)
	}
	before, err := ReadService(ctx, tx, user)
	if err != nil {
		return ServiceAccount{}, err
	}
	if c.Description != nil {
		_, err = tx.Exec(ctx, "UPDATE service_accounts SET description = nullif($2, '') WHERE user_id = $1", user, *c.Description)
	}
	if err == nil && c.Responsible != nil {
		if err = checkResponsible(ctx, tx, *c.Responsible); err == nil {
			groups, users := c.Responsible.columns()
			if err = rememberRemoved(ctx, tx, user, groups, users); err != nil {
				return ServiceAccount{}, fmt.Errorf("change service account: %w", err)
			}
			var tag pgconn.CommandTag // the same again changes nothing, so that a script does not end a confirmation
			tag, err = tx.Exec(ctx, "UPDATE service_accounts SET responsible_groups = $2, responsible_users = $3 WHERE user_id = $1 AND (responsible_groups, responsible_users) IS DISTINCT FROM ($2, $3)", user, groups, users)
			if err == nil && tag.RowsAffected() > 0 {
				err = waitForAccount(ctx, tx, user)
			}
		}
	}
	if err == nil && c.Disabled != nil {
		_, err = tx.Exec(ctx, "UPDATE service_accounts SET disabled_at = CASE WHEN $2 THEN coalesce(disabled_at, now()) END WHERE user_id = $1", user, *c.Disabled)
	}
	if err == nil && c.RevokeTokens {
		err = revokeTokens(ctx, tx, user, by)
	}
	if err != nil {
		return ServiceAccount{}, fmt.Errorf("change service account: %w", err)
	}
	after, err := ReadService(ctx, tx, user)
	if err != nil {
		return ServiceAccount{}, err
	}
	action := "service_account.update"
	if after.Disabled && !before.Disabled {
		action = "service_account.disable"
	}
	e := after.event(action, by)
	if reflect.DeepEqual(e.Details, before.event(action, by).Details) {
		return after, nil
	}
	return after, audit.Record(ctx, tx, e)
}

// ServiceToken is a token of a service account, without its value.
type ServiceToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	State       string     `json:"state"`
	Destination string     `json:"destination"`
	Networks    []string   `json:"networks"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	UsedAt      *time.Time `json:"last_used_at"`
	UsedFrom    *string    `json:"last_used_from"`
}

//nolint:gosec // a query, not a credential
const selectTokens = `
	SELECT t.id, t.name, CASE WHEN t.revoked_at IS NOT NULL THEN 'revoked' WHEN t.expires_at <= clock_timestamp() THEN 'expired' ELSE 'active' END,
		t.destination, t.networks, t.created_at, t.expires_at, t.revoked_at, t.used_at, t.used_from
	FROM service_tokens t`

// ListTokens returns the tokens of a service account, newest first. after is the last one of the page before.
func ListTokens(ctx context.Context, db *pgxpool.Pool, user string, after *ServiceToken, limit int) ([]ServiceToken, error) {
	if _, err := ReadService(ctx, db, user); err != nil {
		return nil, err
	}
	var at *time.Time
	last := ""
	if after != nil {
		at, last = &after.CreatedAt, after.ID
	}
	rows, err := db.Query(ctx, selectTokens+`
		WHERE t.user_id = $1 AND ($2::timestamptz IS NULL OR (t.created_at, t.id) < ($2, $3)) ORDER BY t.created_at DESC, t.id DESC LIMIT $4`, user, at, last, limit)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ServiceToken])
}

func readToken(ctx context.Context, tx pgx.Tx, user, token string) (ServiceToken, error) {
	rows, err := tx.Query(ctx, selectTokens+" WHERE t.user_id = $1 AND t.id = $2", user, token)
	if err != nil {
		return ServiceToken{}, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[ServiceToken])
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceToken{}, ErrNoToken
	}
	return t, err
}

// NewToken is a token to create.
type NewToken struct {
	Name        string
	ExpiresAt   time.Time
	Destination string
	Networks    []netip.Prefix // none: from everywhere
}

// AddToken creates a token and records it. value is the token itself, which is not stored.
func AddToken(ctx context.Context, tx pgx.Tx, user string, n NewToken, by audit.Source) (t ServiceToken, value string, err error) {
	// One at a time for an account, so that MaxTokens holds.
	tag, err := tx.Exec(ctx, "SELECT FROM service_accounts WHERE user_id = $1 FOR UPDATE", user)
	if err != nil {
		return ServiceToken{}, "", fmt.Errorf("add token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ServiceToken{}, "", ErrNoService
	}
	var valid int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM service_tokens WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp()", user).Scan(&valid); err != nil {
		return ServiceToken{}, "", fmt.Errorf("add token: %w", err)
	}
	if valid >= MaxTokens {
		return ServiceToken{}, "", ErrTooManyTokens
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // it never fails
	value = ServicePrefix + base64.RawURLEncoding.EncodeToString(secret)
	networks := []string{}
	for _, p := range n.Networks {
		networks = append(networks, p.String())
	}
	token := id.New("tok")
	_, err = tx.Exec(ctx, `
		INSERT INTO service_tokens (id, user_id, name, hash, destination, networks, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, greatest(clock_timestamp(), (SELECT max(removed_at) FROM former_responsible WHERE account = $2) + interval '1 microsecond'))`, // also if the clock has stepped back
		token, user, n.Name, tokenHash(value), n.Destination, networks, n.ExpiresAt)
	if err != nil {
		return ServiceToken{}, "", fmt.Errorf("add token: %w", err)
	}
	if t, err = readToken(ctx, tx, user, token); err != nil {
		return ServiceToken{}, "", fmt.Errorf("add token: %w", err)
	}
	return t, value, audit.Record(ctx, tx, audit.Event{Source: by, Action: "token.create", Result: audit.OK, Details: map[string]any{
		"token_id": t.ID, "name": t.Name, "user_id": user, "expires_at": t.ExpiresAt, "destination": t.Destination, "networks": t.Networks,
	}})
}

// RevokeToken ends a token and records it, unless it was revoked before.
func RevokeToken(ctx context.Context, tx pgx.Tx, user, token string, by audit.Source) error {
	t, err := readToken(ctx, tx, user, token)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	tag, err := tx.Exec(ctx, "UPDATE service_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL", t.ID)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "token.revoke", Result: audit.OK, Details: map[string]any{"token_id": t.ID, "name": t.Name, "user_id": user}})
}

// revokeTokens ends all valid tokens of an account, at most MaxTokens, and records each.
func revokeTokens(ctx context.Context, tx pgx.Tx, user string, by audit.Source) error {
	// A statement of its own: the next one has to see a token that was being created.
	if _, err := tx.Exec(ctx, "SELECT FROM service_accounts WHERE user_id = $1 FOR UPDATE", user); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT id FROM service_tokens WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp() ORDER BY created_at, id", user)
	if err != nil {
		return err
	}
	tokens, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, token := range tokens {
		if err := RevokeToken(ctx, tx, user, token, by); err != nil {
			return err
		}
	}
	return nil
}

func tokenHash(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

// TokenError says why a token of a service account is refused. Only the log may tell.
type TokenError struct{ TokenID, Reason string } // no ID: the token is not known

func (e *TokenError) Error() string { return "token of a service account: " + e.Reason }

var tokenValue = regexp.MustCompile("^" + ServicePrefix + "[A-Za-z0-9_-]{43}$")

// IdentifyService returns the service account that a token belongs to, with the permissions it has right now, and the ID
// of the token. ip is the address of the client, empty if it is not known.
func IdentifyService(ctx context.Context, db *pgxpool.Pool, value, ip string) (User, string, error) {
	if !tokenValue.MatchString(value) {
		return User{}, "", &TokenError{Reason: "it does not look like one"}
	}
	u := User{Source: Service}
	var token, destination string
	var networks []string
	var revoked, expired, disabled, blocked, used bool
	err := db.QueryRow(ctx, `
		SELECT t.id, u.id, u.name, t.destination, t.networks, t.revoked_at IS NOT NULL, t.expires_at <= clock_timestamp(), a.disabled_at IS NOT NULL, u.blocked_at IS NOT NULL,
			coalesce(t.used_at > clock_timestamp() - make_interval(secs => $2), false)
		FROM service_tokens t JOIN service_accounts a ON a.user_id = t.user_id JOIN users u ON u.id = t.user_id WHERE t.hash = $1`, tokenHash(value), usedStep.Seconds()).
		Scan(&token, &u.ID, &u.Name, &destination, &networks, &revoked, &expired, &disabled, &blocked, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, "", &TokenError{Reason: "it is not known"}
	}
	if err != nil {
		return User{}, "", fmt.Errorf("identify service account: %w", err)
	}
	for _, no := range []struct {
		is     bool
		reason string
	}{
		{revoked, "it was revoked"},
		{expired, "it has expired"},
		{destination != Central, "it is for another destination"},
		{!inside(networks, ip), "it is not allowed from this address"},
		{disabled, "the service account is turned off"},
		{blocked, "the service account is blocked"},
	} {
		if no.is {
			return User{}, "", &TokenError{token, no.reason}
		}
	}
	if !used {
		if _, err := db.Exec(ctx, `
			WITH token AS (UPDATE service_tokens SET used_at = clock_timestamp(), used_from = nullif($2, '') WHERE id = $1 RETURNING user_id)
			UPDATE users SET used_at = clock_timestamp() FROM token WHERE id = token.user_id`, token, ip); err != nil {
			return User{}, "", fmt.Errorf("identify service account: %w", err)
		}
	}
	u.token = token
	return u, token, u.readRights(ctx, db)
}

// inside reports whether an address is in one of the networks, or whether there are none.
func inside(networks []string, ip string) bool {
	if len(networks) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	return err == nil && slices.ContainsFunc(networks, func(n string) bool {
		p, err := netip.ParsePrefix(n)
		return err == nil && p.Contains(addr)
	})
}

// IsServiceToken reports whether a token can only be one of a service account.
func IsServiceToken(value string) bool { return strings.HasPrefix(value, ServicePrefix) }
