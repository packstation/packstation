// Package session keeps browsers signed in.
package session

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/singleflight"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
)

const (
	seenStep       = time.Minute // how exactly the last request is stored
	refreshTimeout = 10 * time.Second
	storeTimeout   = 5 * time.Second
)

// ErrEnded means that there is no such session, or not any longer.
var ErrEnded = errors.New("the session has ended")

// Session is a signed-in browser.
type Session struct {
	UserID, UserName, Username string
	Token                      auth.Token // without name, username and email
	Created, Seen              time.Time
	Setups                     int       // of a local user, to notice a new setup code while a request is running
	PasswordChanged            time.Time // of a user of a directory, as it was at the sign-in. Zero if the directory did not say it.

	hash    []byte // of the ID
	refresh []byte // encrypted, nil if there is none
}

// Store keeps sessions. A session that does not exist is ErrEnded.
type Store interface {
	// Add stores a new session, removes the one with the hash old, if there is one, and records the sign-in. Sessions
	// that were created or seen last before the two times are removed.
	Add(ctx context.Context, s Session, old []byte, created, seen time.Time, claim Claim, by audit.Source) error
	Read(ctx context.Context, hash []byte) (Session, error)
	// Refresh stores the token and the refresh token of s.
	Refresh(ctx context.Context, s Session) error
	Seen(ctx context.Context, hash []byte, at time.Time) error
	// Remove removes a session. With by, it records that the person has signed out.
	Remove(ctx context.Context, hash []byte, by *audit.Source) error
}

// Refresher gets new tokens from the identity provider.
type Refresher interface {
	Refresh(ctx context.Context, refresh string) (auth.Grant, error)
	// Prefix is that of the names of its groups, see auth.Token. It is not stored with a session.
	Prefix() string
}

// Claim runs in the transaction that stores a new session. With an error, there is no session.
type Claim func(ctx context.Context, tx pgx.Tx) error

// Sessions decides how long a browser stays signed in.
type Sessions struct {
	Store     Store
	Idle, Max time.Duration
	Local     bool // whether local users can be signed in
	// Refreshers has the identity providers by issuer. A refresh token only goes to the one that it is from. Sessions of
	// all others have ended.
	Refreshers map[string]Refresher
	Directory  func(source string) bool // whether users of this LDAP directory can be signed in; nil: there is none
	Log        *slog.Logger
	Now        func() time.Time // for tests; nil: the clock

	refreshing singleflight.Group
}

func (m *Sessions) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Start signs a browser in and returns the ID for its cookie. old is the ID the browser had before.
func (m *Sessions) Start(ctx context.Context, userID string, g auth.Grant, old string, by audit.Source) (string, error) {
	id, now := rand.Text(), m.now()
	s := Session{UserID: userID, Token: g.Token, Created: now, Seen: now, hash: hash(id)}
	if s.Token.IssuedAt.IsZero() { // else every request would look like one with a newer token
		s.Token.IssuedAt = now
	}
	s.seal(id, g.Refresh)
	return id, m.Store.Add(ctx, s, hash(old), now.Add(-m.Max), now.Add(-m.Idle), nil, by)
}

// StartLocal signs a local user in. There is no token, so nothing has to be refreshed until the session ends.
func (m *Sessions) StartLocal(ctx context.Context, userID, old string, claim Claim, by audit.Source) (string, Session, error) {
	id, now := rand.Text(), m.now().UTC().Truncate(time.Microsecond) // as the database returns it
	s := Session{UserID: userID, Token: auth.Token{Issuer: access.Local, IssuedAt: now, Expires: now.Add(m.Max)}, Created: now, Seen: now, hash: hash(id)}
	return id, s, m.Store.Add(ctx, s, hash(old), now.Add(-m.Max), now.Add(-m.Idle), claim, by)
}

// StartDirectory signs a user of a directory in. As for a local user, there is no token. passwordChanged is from before the
// password was checked. So a change at the same time ends the session.
func (m *Sessions) StartDirectory(ctx context.Context, source, userID string, passwordChanged time.Time, old string, by audit.Source) (string, Session, error) {
	id, now := rand.Text(), m.now().UTC().Truncate(time.Microsecond) // as the database returns it
	s := Session{UserID: userID, Token: auth.Token{Issuer: source, IssuedAt: now, Expires: now.Add(m.Max)}, Created: now, Seen: now, PasswordChanged: passwordChanged, hash: hash(id)}
	return id, s, m.Store.Add(ctx, s, hash(old), now.Add(-m.Max), now.Add(-m.Idle), nil, by)
}

// Ends returns when the session ends without another request, and when it ends at the latest.
func (m *Sessions) Ends(s Session) (idle, latest time.Time) {
	idle, latest = s.Seen.Add(m.Idle), s.Created.Add(m.Max)
	if idle.After(latest) {
		idle = latest
	}
	return idle, latest
}

// Oldest returns when a session that is still open was created, and when it had its last request, at the earliest.
func (m *Sessions) Oldest() (created, seen time.Time) {
	now := m.now()
	return now.Add(-m.Max), now.Add(-m.Idle)
}

// Open returns the session with this ID and a token that is valid now. The error is auth.ErrUnavailable if that needs
// the provider and it does not answer. background marks a request that the person did not make.
func (m *Sessions) Open(ctx context.Context, id string, background bool) (Session, error) {
	s, err := m.read(ctx, id)
	if err != nil {
		return Session{}, err
	}
	if !m.now().Before(s.Token.Expires) {
		// Most providers accept a refresh token only once, so requests at the same time share one answer.
		// It has to be stored, also if the first of them hangs up.
		result, err, _ := m.refreshing.Do(string(s.hash), func() (any, error) {
			return m.renew(context.WithoutCancel(ctx), id)
		})
		if err != nil {
			return Session{}, err
		}
		s = result.(Session)
	}
	if now := m.now(); !background && now.Sub(s.Seen) >= seenStep {
		if err := m.Store.Seen(ctx, s.hash, now); err != nil {
			return Session{}, err
		}
		s.Seen = now
	}
	return s, nil
}

// End signs a browser out. It does not need the provider.
func (m *Sessions) End(ctx context.Context, id string, by audit.Source) (Session, error) {
	s, err := m.read(ctx, id)
	if err != nil {
		return Session{}, err
	}
	by.Actor = audit.Actor{Type: audit.User, ID: s.UserID, Name: s.UserName, Username: s.Username, Source: s.Token.Issuer}
	by.ClientID = s.Token.ClientID
	return s, m.Store.Remove(ctx, s.hash, &by)
}

func (m *Sessions) read(ctx context.Context, id string) (Session, error) {
	s, err := m.Store.Read(ctx, hash(id))
	if err != nil {
		return Session{}, err
	}
	if idle, _ := m.Ends(s); !m.now().Before(idle) || !m.accepts(s.Token.Issuer) {
		return Session{}, m.remove(ctx, s)
	}
	if provider := m.Refreshers[s.Token.Issuer]; provider != nil {
		s.Token.Prefix = provider.Prefix()
	}
	return s, nil
}

func (m *Sessions) accepts(source string) bool {
	if source == access.Local {
		return m.Local
	}
	return m.Refreshers[source] != nil || m.Directory != nil && m.Directory(source)
}

func (m *Sessions) remove(ctx context.Context, s Session) error {
	if err := m.Store.Remove(ctx, s.hash, nil); err != nil {
		return err
	}
	return ErrEnded
}

func (m *Sessions) renew(all context.Context, id string) (Session, error) {
	ctx, cancel := context.WithTimeout(all, refreshTimeout)
	defer cancel()
	s, err := m.read(ctx, id) // again: an earlier request may have stored a new token
	if err != nil || m.now().Before(s.Token.Expires) {
		return s, err
	}
	refresh := s.open(id)
	if refresh == "" {
		return Session{}, m.remove(ctx, s)
	}
	g, err := m.Refreshers[s.Token.Issuer].Refresh(ctx, refresh)
	// The old refresh token may be used up now. The new one has to be stored, also if the provider took all the time.
	ctx, cancel = context.WithTimeout(all, storeTimeout)
	defer cancel()
	if err == nil && (g.Token.Issuer != s.Token.Issuer || g.Token.Subject != s.Token.Subject) {
		err = fmt.Errorf("%w: the new token is for somebody else", auth.ErrRefused)
	}
	if errors.Is(err, auth.ErrRefused) {
		m.Log.Info("session ended by the identity provider", "user_id", s.UserID, "reason", err)
		return Session{}, m.remove(ctx, s)
	}
	if err != nil {
		if g.Refresh != "" { // the new access token cannot be checked now; the next request tries again
			s.seal(id, g.Refresh)
			if lost := m.Store.Refresh(ctx, s); lost != nil {
				return Session{}, lost
			}
		}
		return Session{}, err
	}
	s.Token = g.Token
	if s.Token.IssuedAt.IsZero() {
		s.Token.IssuedAt = m.now()
	}
	s.seal(id, g.Refresh)
	return s, m.Store.Refresh(ctx, s)
}

func hash(id string) []byte {
	if id == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(id))
	return sum[:]
}

// seal encrypts the refresh token. Only the browser has the ID, so a copy of the database is not enough to read it.
func (s *Session) seal(id, refresh string) {
	s.refresh = nil
	if refresh != "" {
		s.refresh = box(id).Seal(nil, nil, []byte(refresh), nil) //nolint:gosec // it makes the nonce itself
	}
}

func (s *Session) open(id string) string {
	refresh, err := box(id).Open(nil, nil, s.refresh, nil)
	if err != nil {
		return ""
	}
	return string(refresh)
}

func box(id string) cipher.AEAD {
	key, err := hkdf.Key(sha256.New, []byte(id), nil, "packstation refresh token", 32)
	if err != nil {
		panic(err) // only for a wrong length
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return aead
}
