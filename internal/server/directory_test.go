package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/signin"
)

// ldap is a directory that a test can change.
type ldap struct {
	mu     sync.Mutex
	user   directory.User
	groups []string
	err    error
	names  map[string]string // of groups that an admin can add, by ID
	silent bool              // no answer before the end of the context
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
			id, _, err := s.sessions.StartDirectory(t.Context(), "d1", user, changed, "", operator)
			if err != nil {
				t.Fatal(err)
			}
			j := jar{sessionCookie: id}
			me := func() answer { return j.call(t, s, "GET", "/api/v1/me") }
			if a := me(); a.Code != 200 || !strings.Contains(a.Body.String(), user) {
				t.Fatalf("before: %d %s", a.Code, a.Body)
			}
			// The next sign-in replaces the session. The answer about the user is stored by now.
			if j[sessionCookie], _, err = s.sessions.StartDirectory(t.Context(), "d1", user, changed, id, operator); err != nil {
				t.Fatal(err)
			}
			l.set(func() { tt.change(l) })
			older(t, s.db, tt.older)
			if a := me(); a.Code != tt.want {
				t.Errorf("status %d, want %d: %s", a.Code, tt.want, a.Body)
			} else if a.Code == 503 && (a.body["code"] != directoryUnavailable || a.Header().Get("Retry-After") == "") {
				t.Errorf("code or Retry-After: %v %s", a.Header(), a.Body)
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
	id, _, err := s.sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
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
			id, _, err := sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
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

// The password is changed after the request was identified, and before it changes something.
func TestNewPasswordDuringAChange(t *testing.T) {
	s := newSite(t)
	changed := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	user, _ := withDirectory(t, s.db, &ldap{}, access.Provider{Issuer: s.provider.URL, Claim: "sub"})
	if err := access.StoreLookup(t.Context(), s.db, "d1", user, access.Lookup{Start: time.Now().Add(-time.Minute), State: access.Active, PasswordChanged: changed}); err != nil {
		t.Fatal(err)
	}
	a := &api{s.options}
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/", nil)
	err := a.change(r, caller{User: access.User{ID: user, Source: "d1", PasswordChanged: changed.Add(-time.Second)}}, func(pgx.Tx) error {
		t.Error("the change was made")
		return nil
	})
	var no *problem
	if !errors.As(err, &no) || no.status != 401 || !strings.Contains(s.log.String(), access.ErrPasswordChanged.Error()) || strings.Contains(s.log.String(), "blocked") {
		t.Errorf("got %v, log: %s", err, s.log)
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
			id, _, err := sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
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

// passwords is a directory with one user.
type passwords struct{ *ldap }

func (p passwords) Place(context.Context) (func(), error) { return func() {}, nil }

func (p passwords) Find(_ context.Context, username string) (directory.User, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if username != "ann" && p.err == nil {
		return directory.User{}, directory.ErrNotFound
	}
	return p.user, p.err
}

func (p passwords) CheckPassword(_ context.Context, _, password string) (time.Time, error) {
	if password != "right" {
		return time.Time{}, directory.ErrPassword
	}
	return p.user.PasswordChanged, nil
}

func (p passwords) ReadForSignIn(ctx context.Context, id string) (directory.User, []string, error) {
	return p.Read(ctx, id)
}

func (p passwords) ReadGroup(_ context.Context, id string) (directory.Group, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if name, ok := p.names[id]; ok || p.err != nil {
		return directory.Group{ID: id, Name: name}, p.err
	}
	return directory.Group{}, directory.ErrNotFound
}

func (p passwords) AnyGroup(_ context.Context, ids []string, _ func([]string)) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range ids {
		if _, ok := p.names[id]; ok || p.err != nil {
			return id, p.err
		}
	}
	return "", nil
}

func (p passwords) ReadGroups(_ context.Context, ids []string) (found []directory.Group, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range ids {
		if name, ok := p.names[id]; ok {
			found = append(found, directory.Group{ID: id, Name: name, DN: "CN=" + name + ",OU=Lab,DC=example"})
		}
	}
	return found, p.err
}

func (p passwords) SearchGroups(_ context.Context, text string) (found []directory.Group, more bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, name := range p.names {
		if strings.Contains(name, text) {
			found = append(found, directory.Group{ID: id, Name: name, DN: "CN=" + name + ",OU=Lab,DC=example"})
		}
	}
	slices.SortFunc(found, func(a, b directory.Group) int { return strings.Compare(a.Name, b.Name) })
	return found, text == "many", p.err
}

func TestSignInWithADirectory(t *testing.T) {
	s := newSite(t)
	l := &ldap{user: directory.User{ID: "ann", Name: "Ann"}, groups: []string{"g1"}}
	user, all := withDirectory(t, s.db, l, access.Provider{Issuer: s.provider.URL, Claim: "sub"})
	post := func(j jar, body string) answer {
		t.Helper()
		return j.send(t, s, "POST", "/api/v1/session", body)
	}
	expect(t, "without a directory", post(jar{}, `{"source":"default","username":"ann","password":"right"}`), 404, "not_found")

	users := signin.New(signin.Settings{
		DB: s.db, Sessions: s.sessions, Directory: passwords{l}, Provider: access.Provider{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Directory: true}, Key: []byte("key"), Errors: &metrics.Counter{}, Log: s.options.Log,
		Domain: &attempts.Domain{Configured: attempts.Rules{Attempts: 3, Quiet: time.Hour}, Log: s.options.Log, Lockout: func(context.Context) (directory.Lockout, error) {
			return directory.Lockout{}, nil
		}},
	})
	var answered *signin.Users
	s.options.Directories, s.sessions.Directory, s.options.DirectoryUsers = all, all.Has, func() *signin.Users { return answered }
	s.options.DirectoryName = "Lab"
	s.Handler = checkContract(t, Handler(s.options))
	expect(t, "before the directory has answered", post(jar{}, `{"source":"default","username":"ann","password":"right"}`), 503, "unavailable")
	methods := func(want string) {
		t.Helper()
		if a := call(t, s, "", "GET", "/api/v1/sign-in-methods", ""); a.Code != 200 || !strings.Contains(a.Body.String(), `"directories":`+want) {
			t.Errorf("sign-in methods: %d %s, want %s", a.Code, a.Body, want)
		}
	}
	methods(`[{"id":"default","name":"Lab","available":false}]`)
	answered = users
	methods(`[{"id":"default","name":"Lab","available":true}]`)

	for body, code := range map[string]int{
		`{"username":"ann","password":"right","code":"123456"}`:                    404, // local users are turned off, and the password goes nowhere else
		`{"source":"local","username":"ann","password":"right","code":"123456"}`:   404,
		`{"source":"other","username":"ann","password":"right"}`:                   422,
		`{"source":"default","username":"ann","password":"right","code":"123456"}`: 422,
		`{"source":"default","username":"ann","password":""}`:                      422,
		`{"source":"default","username":"","password":"right"}`:                    422,
	} {
		if a := post(jar{}, body); a.Code != code {
			t.Errorf("%s: %d %s", body, a.Code, a.Body)
		}
	}

	j := jar{}
	wrong, unknown := post(j, `{"source":"default","username":"ann","password":"typed wrong"}`), post(j, `{"source":"default","username":"typed name","password":"right"}`)
	expect(t, "wrong", wrong, 400, "sign_in_failed")
	expect(t, "unknown", unknown, 400, "sign_in_failed")
	again := post(j, `{"source":"default","username":"ann","password":"typed wrong"}`)
	expect(t, "again", again, 429, "too_many_attempts")
	if got := again.Header().Get("Retry-After"); got != "3600" {
		t.Errorf("wait for %s seconds", got)
	}
	if len(j) != 0 {
		t.Errorf("cookies: %v", j)
	}
	if strings.Contains(s.log.String(), "typed") {
		t.Errorf("the log has what was typed: %s", s.log)
	}

	dbtest.AsOwner(t, s.db, "DELETE FROM directory_attempts")
	in := post(j, `{"source":"default","username":"ann","password":"right"}`)
	expect(t, "right", in, 201, "")
	if len(j) != 2 || j[sessionCookie] == "" || j[knownInDirectory] == "" || strings.Contains(in.Body.String(), j[sessionCookie]) {
		t.Errorf("cookies: %v, %s", j, in.Body)
	}
	if a := j.call(t, s, "GET", "/api/v1/me"); a.Code != 200 || a.body["id"] != user {
		t.Errorf("me: %s", a.Body)
	}
	for range 2 { // all that strangers have
		post(jar{}, `{"source":"default","username":"ann","password":"typed wrong"}`)
	}
	expect(t, "a stranger", post(jar{}, `{"source":"default","username":"ann","password":"right"}`), 429, "too_many_attempts")
	expect(t, "the known browser", post(jar{knownInDirectory: j[knownInDirectory]}, `{"source":"default","username":"ann","password":"right"}`), 201, "")
	l.set(func() { l.err = directory.ErrNoAnswer })
	expect(t, "down", post(jar{}, `{"source":"default","username":"ann","password":"right"}`), 503, "unavailable")
}

func TestAddGroupsOfADirectory(t *testing.T) {
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	o := Options{DB: db, Submissions: files(db), Tokens: tokens{}, Log: slog.New(slog.NewTextHandler(&log, nil))}
	const search = "/api/v1/directory-groups?source=default&q="
	h := checkContract(t, Handler(o))
	expect(t, "search without a directory", call(t, h, admin, "GET", search+"ab", ""), 404, "not_found")
	expect(t, "add without a directory", call(t, h, admin, "POST", "/api/v1/groups", `{"name":"ldap:g1"}`), 422, "invalid")

	l := &ldap{user: directory.User{ID: "ann", Name: "Ann"}, names: map[string]string{"g1": "Lab operators", "g2": "Lab operators", "g3": "Lab visitors", "g4": "local:lab", "g6": "Night\xff"}}
	withDirectory(t, db, l, access.Provider{Issuer: "i"})
	if _, err := access.Identify(t.Context(), db, auth.Token{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Subject: "ann", Name: "Ann", Groups: []string{"ldap:g3"}}, false); err != nil {
		t.Fatal(err)
	}
	var answered *signin.Users
	o.DirectoryUsers = func() *signin.Users { return answered }
	h = checkContract(t, Handler(o))
	expect(t, "search before the first answer", call(t, h, admin, "GET", search+"ab", ""), 503, "unavailable")
	expect(t, "add before the first answer", call(t, h, admin, "POST", "/api/v1/groups", `{"name":"ldap:g1"}`), 503, "unavailable")
	answered = signin.New(signin.Settings{DB: db, Directory: passwords{l}, Provider: access.Provider{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Directory: true}, Errors: &metrics.Counter{}, Log: o.Log})

	for _, path := range []string{"/api/v1/directory-groups?q=ab", "/api/v1/directory-groups?source=other&q=ab", "/api/v1/directory-groups?source=default", search + "a"} {
		expect(t, path, call(t, h, admin, "GET", path, ""), 400, "bad_request")
	}
	expect(t, "somebody else", call(t, h, "bob", "GET", search+"ab", ""), 403, "forbidden")
	expect(t, "somebody else adds", call(t, h, "bob", "POST", "/api/v1/groups", `{"name":"ldap:g1"}`), 403, "forbidden")

	add := func(what, body string, status int, code string, headers ...string) answer {
		t.Helper()
		a := call(t, h, admin, "POST", "/api/v1/groups", body, headers...)
		expect(t, what, a, status, code)
		return a
	}
	first := add("the name of the directory", `{"name":"ldap:g1"}`, 201, "", "Idempotency-Key", "one")
	if text(first, "display_name") != "Lab operators" || text(first, "name") != "ldap:g1" {
		t.Errorf("added: %s", first.Body)
	}
	if again := add("the same request", `{"name":"ldap:g1"}`, 201, "", "Idempotency-Key", "one"); again.Body.String() != first.Body.String() {
		t.Errorf("repeated: %s", again.Body)
	}
	add("again", `{"name":"ldap:g1"}`, 409, "already_exists")
	for _, tt := range []struct{ what, body, field string }{
		{"a name that is taken", `{"name":"ldap:g2"}`, "display_name"},
		{"a name that is not allowed", `{"name":"ldap:g4"}`, "display_name"},
		{"a name that cannot be stored", `{"name":"ldap:g6"}`, "display_name"},
		{"not in the directory", `{"name":"ldap:g9"}`, "name"},
	} {
		if a := add(tt.what, tt.body, 422, "invalid"); !strings.Contains(a.Body.String(), `"field":"`+tt.field+`"`) {
			t.Errorf("%s: %s", tt.what, a.Body)
		}
	}
	add("another display name", `{"name":"ldap:g2","display_name":"Night shift"}`, 201, "")

	want := `{"items":[{"name":"ldap:g1","display_name":"Lab operators","place":"OU=Lab,DC=example","added":true},{"name":"ldap:g3","display_name":"Lab visitors","place":"OU=Lab,DC=example","added":false}],"more":false}`
	l.set(func() { delete(l.names, "g2") })
	if a := call(t, h, admin, "GET", search+"Lab", ""); a.Code != 200 || strings.TrimSpace(a.Body.String()) != want {
		t.Errorf("search: %d %s", a.Code, a.Body)
	}
	if a := call(t, h, admin, "GET", search+"many", ""); a.Code != 200 || strings.TrimSpace(a.Body.String()) != `{"items":[],"more":true}` {
		t.Errorf("no groups: %d %s", a.Code, a.Body)
	}
	add("a group from a sign-in", `{"name":"ldap:g3"}`, 201, "")

	l.set(func() { l.err = directory.ErrNoAnswer })
	expect(t, "search without an answer", call(t, h, admin, "GET", search+"Lab", ""), 503, "unavailable")
	add("no answer", `{"name":"ldap:g5"}`, 503, "unavailable")
	add("a group of another provider", `{"name":"staff"}`, 201, "")
	l.set(func() { l.err, l.names["old"] = nil, "Old" })
	dbtest.AsOwner(t, db, "INSERT INTO sources (issuer, former_prefix, directory) VALUES ('d0', 'ldap:', true)")
	dbtest.AsOwner(t, db, "INSERT INTO groups (name, id, seen, directory, added) VALUES ('ldap:old', 'grp_old', true, 'd0', false)")
	add("of the previous directory", `{"name":"ldap:old"}`, 409, "previous_directory")
	if got := strings.Count(log.String(), "cannot be"); got != 4 {
		t.Errorf("%d errors in the log: %s", got, log.String())
	}
}

// A directory that replaces another one is in use as soon as one of its groups is added.
func TestAddAGroupOfANewDirectory(t *testing.T) {
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	l := &ldap{names: map[string]string{"g2": "New", "old": "Old"}}
	withDirectory(t, db, l, access.Provider{Issuer: "i"})
	dbtest.AsOwner(t, db, "INSERT INTO groups (name, id, seen, directory) VALUES ('ldap:old', 'grp_old', true, 'd1')")
	d2 := access.Provider{Issuer: "d2", Claim: "entryUUID", Prefix: "ldap:", Directory: true}
	if _, err := access.UseProviders(t.Context(), db, nil, operator, access.Provider{Issuer: "i"}, d2); err != nil {
		t.Fatal(err)
	}
	users := signin.New(signin.Settings{DB: db, Directory: passwords{l}, Provider: d2, Errors: &metrics.Counter{}, Log: slog.New(slog.DiscardHandler)})
	h := checkContract(t, Handler(Options{DB: db, Submissions: files(db), Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), DirectoryUsers: func() *signin.Users { return users }}))
	a := call(t, h, admin, "POST", "/api/v1/groups", `{"name":"ldap:g2"}`)
	expect(t, "a copy", a, 409, "previous_directory")
	if !strings.Contains(text(a, "message"), "packstation move-sign-in") {
		t.Errorf("message: %s", a.Body)
	}
	l.set(func() { delete(l.names, "old") })
	expect(t, "another directory", call(t, h, admin, "POST", "/api/v1/groups", `{"name":"ldap:g2"}`), 201, "")
}

// Only an admin decides which groups of the directory are shown. Files for the others arrive too.
func TestFilesForAGroupThatIsNotAdded(t *testing.T) {
	s := newScanning(t)
	if err := pgx.BeginFunc(t.Context(), s.db, func(tx pgx.Tx) error {
		_, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "auditor", UserID: s.user("bob:leads")}, operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	l := &ldap{groups: []string{"g1"}}
	user, all := withDirectory(t, s.db, l, access.Provider{Issuer: "i"})
	sessions := &session.Sessions{Store: session.Database{Pool: s.db}, Idle: twoHours, Max: 12 * time.Hour, Directory: all.Has, Log: slog.New(slog.DiscardHandler)}
	id, _, err := sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
	if err != nil {
		t.Fatal(err)
	}
	if err := all.Of("d1").Current(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	file, _ := s.publish("a", "data", `{"groups":["ldap:g1"]}`, "")
	h := checkContract(t, Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Browsers: &Browsers{PublicURL: publicURL, Sessions: sessions}, Directories: all, Log: slog.New(slog.DiscardHandler)}))
	cookie := []string{"Cookie", sessionCookie + "=" + id}
	for _, tt := range []struct {
		what   string
		added  string
		others float64
	}{{"not added", "false", 1}, {"added", "true", 0}} {
		dbtest.AsOwner(t, s.db, "UPDATE groups SET added = "+tt.added+" WHERE name = 'ldap:g1'")
		me := call(t, h, "", "GET", "/api/v1/me", "", cookie...)
		if me.Code != 200 || me.body["other_groups"] != tt.others || strings.Contains(me.Body.String(), "ldap:g1") != (tt.others == 0) {
			t.Errorf("%s: me: %s", tt.what, me.Body)
		}
		if a := call(t, h, "", "GET", releases, "", cookie...); len(a.items()) != 1 {
			t.Errorf("%s: releases: %s", tt.what, a.Body)
		}
		if a := call(t, h, "", "GET", download(file), "", cookie...); a.Code != 200 || a.Body.String() != "data" {
			t.Errorf("%s: download: %d %s", tt.what, a.Code, a.Body)
		}
		if a := call(t, h, "bob:leads", "GET", releases+"/"+file, ""); a.Code != 200 || !strings.Contains(a.Body.String(), "ldap:g1") {
			t.Errorf("%s: the audience is not complete: %s", tt.what, a.Body)
		}
		grant := call(t, h, admin, "POST", "/api/v1/grants", `{"role":"auditor","group":"ldap:g1"}`)
		if want := map[bool]int{true: 422, false: 201}[tt.others == 1]; grant.Code != want || want == 422 && !strings.Contains(grant.Body.String(), "Add this group of the directory first.") {
			t.Errorf("%s: grant: %d %s", tt.what, grant.Code, grant.Body)
		}
	}
}

func TestUnknownGroupsOfThePolicy(t *testing.T) {
	h, db := newAPI(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	read := func(what, want string) string {
		t.Helper()
		a := call(t, h, admin, "GET", "/api/v1/policy", "")
		if a.Code != 200 || !strings.Contains(a.Body.String(), `"unknown_groups":`+want) {
			t.Errorf("%s: %d %s", what, a.Code, a.Body)
		}
		return text(a, "version")
	}
	version := read("the first policy", "[]")
	const group = "ldap:0f8fad5b-d9cb-469f-a165-70867728950e"
	document := "scanners: {clamav: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: deny, unknown: deny}}\ndefault: review\nexpireAfter: 24h\nrules: [{name: no, from: {groups: ['" + group + "']}, action: deny}]\n"
	want := `[{"rule":"no","group":"` + group + `","member":null,"reason":"unknown"}]`
	if a := call(t, h, admin, "PUT", "/api/v1/policy?replaces="+version, document, "Content-Type", "application/yaml"); a.Code != 200 || !strings.Contains(a.Body.String(), `"unknown_groups":`+want) {
		t.Errorf("save: %d %s", a.Code, a.Body)
	}
	read("a rule with an unknown group", want)
}
