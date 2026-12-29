package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/session"
)

// ldap is a directory that a test can change.
type ldap struct {
	mu     sync.Mutex
	user   directory.User
	groups []string
	err    error
	silent bool // no answer before the end of the context
	asked  int
}

func (l *ldap) Read(ctx context.Context, _ string) (directory.User, []string, error) {
	l.mu.Lock()
	l.asked++
	silent := l.silent
	l.mu.Unlock()
	if silent {
		<-ctx.Done()
		return directory.User{}, nil, ctx.Err()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.user, l.groups, l.err
}

func (l *ldap) set(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
}

// withDirectory adds an LDAP directory to an instance and returns the ID of a user in it.
func withDirectory(t *testing.T, db *pgxpool.Pool, l *ldap, others ...access.Provider) (user string, all *lookup.Sources) {
	t.Helper()
	d := access.Provider{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Directory: true}
	if refused, err := access.UseProviders(t.Context(), db, nil, operator, append(others, d)...); err != nil || len(refused) > 0 {
		t.Fatal(refused, err)
	}
	u, err := access.Identify(t.Context(), db, auth.Token{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Subject: "ann", Name: "Ann"}, false)
	if err != nil {
		t.Fatal(err)
	}
	all = &lookup.Sources{}
	all.Add(lookup.New(lookup.Settings{DB: db, Directory: l, ID: "d1", Prefix: "ldap:", Name: "default", Errors: &metrics.Counter{}, Log: slog.New(slog.DiscardHandler)}))
	t.Cleanup(all.Close)
	return u.ID, all
}

func older(t *testing.T, db *pgxpool.Pool, by string) {
	t.Helper()
	if _, err := db.Exec(t.Context(), "UPDATE directory_users SET looked_at = clock_timestamp() - $1::interval", by); err != nil {
		t.Fatal(err)
	}
}

func TestSessionOfADirectoryUser(t *testing.T) {
	changed := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name   string
		change func(*ldap)
		older  string
		want   int
		left   int // sessions
	}{
		{"no change", func(*ldap) {}, "10 minutes", 200, 1},
		{"disabled", func(l *ldap) { l.user.Disabled = true }, "10 minutes", 401, 0},
		{"removed", func(l *ldap) { l.err = directory.ErrNotFound }, "10 minutes", 401, 0},
		{"disabled, but the last lookup is new", func(l *ldap) { l.user.Disabled = true }, "1 minute", 200, 1},
		{"a new password", func(l *ldap) { l.user.PasswordChanged = changed.Add(time.Second) }, "10 minutes", 401, 0},
		{"no answer", func(l *ldap) { l.err = directory.ErrNoAnswer }, "50 minutes", 200, 1},
		{"no answer for an hour", func(l *ldap) { l.err = directory.ErrNoAnswer }, "1 hour", 503, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newSite(t)
			l := &ldap{user: directory.User{Name: "Ann", PasswordChanged: changed}, groups: []string{"g1"}}
			user, all := withDirectory(t, s.db, l, access.Provider{Issuer: s.provider.URL, Claim: "sub"})
			s.options.Directories, s.sessions.Directory = all, all.Has
			s.Handler = checkContract(t, Handler(s.options))
			id, err := s.sessions.StartDirectory(t.Context(), "d1", user, changed, "", operator)
			if err != nil {
				t.Fatal(err)
			}
			j := jar{sessionCookie: id}
			me := func() answer { return j.call(t, s, "GET", "/api/v1/me") }
			if a := me(); a.Code != 200 || !strings.Contains(a.Body.String(), user) {
				t.Fatalf("before: %d %s", a.Code, a.Body)
			}
			// The next sign-in replaces the session. The answer about the user is stored by now.
			if j[sessionCookie], err = s.sessions.StartDirectory(t.Context(), "d1", user, changed, id, operator); err != nil {
				t.Fatal(err)
			}
			l.set(func() { tt.change(l) })
			older(t, s.db, tt.older)
			if a := me(); a.Code != tt.want {
				t.Errorf("status %d, want %d: %s", a.Code, tt.want, a.Body)
			}
			if tt.name == "a new password" && !strings.Contains(s.log.String(), access.ErrPasswordChanged.Error()) {
				t.Errorf("the log has no reason: %s", s.log)
			}
			if n := s.count(t); n != tt.left {
				t.Errorf("%d sessions, want %d", n, tt.left)
			}
		})
	}
}

// Without the directory in the configuration, its users have no session. Nothing may treat them as those of a provider.
func TestSessionWithoutTheDirectory(t *testing.T) {
	s := newSite(t)
	user, _ := withDirectory(t, s.db, &ldap{}, access.Provider{Issuer: s.provider.URL, Claim: "sub"})
	id, err := s.sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "me", jar{sessionCookie: id}.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
}

// The rights during a download come from the directory too, although the user sends no other request.
func TestDirectoryDuringADownload(t *testing.T) {
	for _, tt := range []struct {
		name, older, reason string
		change              func(*ldap)
	}{
		{"left the group", "10 minutes", "The user is no longer in the audience.", func(l *ldap) { l.groups = nil }},
		{"disabled", "10 minutes", "The user was blocked, or their sign-in is no longer valid.", func(l *ldap) { l.user.Disabled = true }},
		{"a new password", "10 minutes", "The password was changed.", func(l *ldap) { l.user.PasswordChanged = time.Now() }},
		{"has to change the password", "10 minutes", "The user was blocked, or their sign-in is no longer valid.", func(l *ldap) { l.user.MustChange = true }},
		{"no answer for an hour", "1 hour", "The directory did not answer.", func(l *ldap) { l.err = directory.ErrNoAnswer }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanning(t)
			s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
			l := &ldap{groups: []string{"g1"}}
			user, all := withDirectory(t, s.db, l, access.Provider{Issuer: "i"})
			sessions := &session.Sessions{Store: session.Database{Pool: s.db}, Idle: twoHours, Max: 12 * time.Hour, Directory: all.Has, Log: slog.New(slog.DiscardHandler)}
			id, err := sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
			if err != nil {
				t.Fatal(err)
			}
			if err := all.Of("d1").Current(t.Context(), user); err != nil { // the group is known after it
				t.Fatal(err)
			}
			file, _ := s.publish("a", strings.Repeat("x", bigFile), `{"groups":["ldap:g1"]}`, "")
			server := httptest.NewServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Browsers: &Browsers{PublicURL: publicURL, Sessions: sessions},
				Directories: all, Log: slog.New(slog.DiscardHandler), recheck: 50 * time.Millisecond}))
			t.Cleanup(server.Close)
			r, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+download(file), nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Cookie", sessionCookie+"="+id)
			a, err := slowClient(t, server.Client().Transport.(*http.Transport)).Do(r)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.Body.Close() })
			if a.StatusCode != 200 {
				t.Fatalf("status %d", a.StatusCode)
			}
			l.set(func() { tt.change(l) })
			older(t, s.db, tt.older)
			if got := s.ended(file); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, tt.reason) {
				t.Errorf("event: %s", got)
			}
		})
	}
}

// A request that has waited for others of the user is identified twice. The directory is asked once, and a silent one does
// not hold the request up a second time.
func TestDirectoryAfterAWait(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*ldap)
		most   time.Duration
		groups string
	}{
		{"an answer", func(l *ldap) { l.groups = []string{"g2"} }, 2 * time.Second, "ldap:g2"},
		{"an error", func(l *ldap) { l.err = directory.ErrNoAnswer }, 2 * time.Second, "ldap:g1"},
		{"silence", func(l *ldap) { l.silent = true }, 3 * time.Second, "ldap:g1"}, // the first requests wait for 2 seconds
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanning(t)
			l := &ldap{groups: []string{"g1"}}
			user, all := withDirectory(t, s.db, l, access.Provider{Issuer: "i"})
			sessions := &session.Sessions{Store: session.Database{Pool: s.db}, Idle: twoHours, Max: 12 * time.Hour, Directory: all.Has, Log: slog.New(slog.DiscardHandler)}
			id, err := sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
			if err != nil {
				t.Fatal(err)
			}
			if err := all.Of("d1").Current(t.Context(), user); err != nil {
				t.Fatal(err)
			}
			a := &api{Options{DB: s.db, Tokens: tokens{}, Browsers: &Browsers{PublicURL: publicURL, Sessions: sessions}, Directories: all, Log: slog.New(slog.DiscardHandler)}}
			running := newRunning()
			var others []*place
			for range maxUserRequests {
				p := &place{running: running}
				if _, err := p.take(t.Context(), user); err != nil {
					t.Fatal(err)
				}
				others = append(others, p)
			}
			l.set(func() { tt.change(l); l.asked = 0 })
			older(t, s.db, "10 minutes")

			var groups string
			h := withPlace(running, a.signedIn(route{handler: func(_ http.ResponseWriter, _ *http.Request, c caller) error {
				groups = strings.Join(c.Directory, " ")
				return nil
			}}))
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: id}) //nolint:gosec // it is sent to nobody
			w, done, begin := httptest.NewRecorder(), make(chan struct{}), time.Now()
			go func() { h.ServeHTTP(w, r); close(done) }()
			waits := func() bool {
				running.mu.Lock()
				defer running.mu.Unlock()
				return running.of[user].users > maxUserRequests
			}
			for !waits() && time.Since(begin) < 10*time.Second {
				time.Sleep(time.Millisecond)
			}
			for _, p := range others {
				p.free()
			}
			<-done
			if w.Code != 200 || groups != tt.groups {
				t.Errorf("status %d with the groups %q: %s", w.Code, groups, w.Body)
			}
			if d := time.Since(begin); d > tt.most {
				t.Errorf("it took %s", d)
			}
			asked := 0
			if l.set(func() { asked = l.asked }); asked != 1 {
				t.Errorf("the directory was asked %d times", asked)
			}
		})
	}
}
