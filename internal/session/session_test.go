package session

import (
	"context"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
)

// late answers the first question with what was true before another request stored a new token.
type late struct {
	Store
	answers []Session
}

func (l *late) Read(context.Context, []byte) (Session, error) {
	s := l.answers[0]
	l.answers = l.answers[1:]
	return s, nil
}

type noRefresher struct{ t *testing.T }

func (r noRefresher) Refresh(context.Context, string) (auth.Grant, error) {
	r.t.Error("the refresh token is used a second time")
	return auth.Grant{}, auth.ErrRefused
}

func (noRefresher) Prefix() string { return "" }

func (l *late) Remove(context.Context, []byte, *audit.Source) error { return nil }

func TestAnotherRequestHasRefreshed(t *testing.T) {
	now := time.Now()
	old := Session{Token: auth.Token{Expires: now.Add(-time.Second)}, Created: now, Seen: now}
	fresh := old
	fresh.Token.Expires = now.Add(time.Hour)
	old.seal("id", "refresh")
	fresh.seal("id", "refresh")
	m := &Sessions{Store: &late{answers: []Session{old, fresh}}, Idle: time.Hour, Max: time.Hour, Refreshers: map[string]Refresher{"": noRefresher{t}}}
	if got, err := m.Open(t.Context(), "id", false); err != nil || !got.Token.Expires.Equal(fresh.Token.Expires) {
		t.Errorf("got %+v, %v", got, err)
	}
}
