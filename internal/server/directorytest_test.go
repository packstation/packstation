package server

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/signin"
)

func TestDirectoryTest(t *testing.T) {
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	o := Options{DB: db, Submissions: files(db), Tokens: tokens{}, Log: slog.New(slog.NewTextHandler(&log, nil))}
	const path, reset = "/api/v1/directory-test", "/api/v1/directory-test/reset-failed-sign-ins"
	const ann, annsID = `{"source":"default","username":"ann"}`, `{"source":"default","id":"ann"}`
	h := checkContract(t, Handler(o))
	for p, body := range map[string]string{path: ann, reset: annsID} {
		expect(t, "without a directory", call(t, h, admin, "POST", p, body), 404, "not_found")
	}

	l := &ldap{user: directory.User{ID: "ann", DN: "CN=Ann,DC=example", Name: "Ann"}, groups: []string{"g1", "g2"}, names: map[string]string{"g1": "Lab", "g2": "VPN"}}
	user, _ := withDirectory(t, db, l, access.Provider{Issuer: "i"})
	var answered *signin.Users
	o.DirectoryUsers = func() *signin.Users { return answered }
	h = checkContract(t, Handler(o))
	for p, body := range map[string]string{path: ann, reset: annsID} {
		expect(t, "before the first answer", call(t, h, admin, "POST", p, body), 503, "unavailable")
	}
	answered = signin.New(signin.Settings{DB: db, Directory: passwords{l}, Provider: access.Provider{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Directory: true}, Errors: &metrics.Counter{}, Log: o.Log})
	expect(t, "add a group", call(t, h, admin, "POST", "/api/v1/groups", `{"name":"ldap:g1"}`), 201, "")
	expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"submitter","group":"ldap:g1"}`), 201, "")

	for p, bodies := range map[string][]string{
		path:  {`{"username":"ann"}`, `{"source":"local","username":"ann"}`, `{"source":"default"}`, `{"source":"default","username":"` + strings.Repeat("a", 256) + `"}`},
		reset: {`{"id":"ann"}`, `{"source":"local","id":"ann"}`, `{"source":"default"}`, `{"source":"default","id":"` + strings.Repeat("a", 256) + `"}`},
	} {
		for _, body := range bodies {
			expect(t, body, call(t, h, admin, "POST", p, body), 422, "invalid")
		}
		expect(t, "somebody else", call(t, h, "bob", "POST", p, bodies[0]), 403, "forbidden")
		expect(t, "a stranger", call(t, h, "", "POST", p, bodies[0]), 401, "unauthenticated")
	}

	wrong := func() {
		t.Helper()
		a, err := attempts.Entries{DB: db}.Begin(t.Context(), "d1", "ann", false, attempts.Rules{Attempts: 3, Quiet: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Wrong(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	wrong()
	wrong()
	a := call(t, h, admin, "POST", path, ann)
	expect(t, "ann", a, 200, "")
	groups, _ := a.body["groups"].([]any)
	if failed, _ := a.body["failed_sign_ins"].(map[string]any); a.body["user_id"] != user || a.body["entry"] != "CN=Ann,DC=example" || failed["sign_in"] != "known_browser" || len(groups) != 2 || !strings.Contains(a.Body.String(), `"display_name":"Lab"`) || !strings.Contains(a.Body.String(), `"roles":["submitter"]`) {
		t.Errorf("ann: %s", a.Body)
	}
	expect(t, "reset", call(t, h, admin, "POST", reset, annsID), 204, "")
	expect(t, "reset again", call(t, h, admin, "POST", reset, annsID), 204, "")
	expect(t, "reset of nobody", call(t, h, admin, "POST", reset, `{"source":"default","id":"typed"}`), 204, "")
	if a := call(t, h, admin, "POST", path, ann); a.body["failed_sign_ins"] != nil {
		t.Errorf("after the reset: %s", a.Body)
	}
	if _, err := (attempts.Entries{DB: db}).Begin(t.Context(), "d1", "ann", false, attempts.Rules{Attempts: 3, Quiet: time.Hour}); err != nil {
		t.Fatal(err)
	}
	expect(t, "while a password is checked", call(t, h, admin, "POST", reset, annsID), 409, "sign_in_running")

	nobody := call(t, h, admin, "POST", path, `{"source":"default","username":"typed secret"}`)
	expect(t, "nobody", nobody, 422, "invalid")
	for err, says := range map[error]string{
		directory.ErrAmbiguous:                            "Several entries",
		&directory.AttributeError{Name: "accountExpires"}: "accountExpires",
	} {
		l.set(func() { l.err = err })
		if a := call(t, h, admin, "POST", path, `{"source":"default","username":"typed secret"}`); a.Code != 422 || !strings.Contains(a.Body.String(), says) || !strings.Contains(a.Body.String(), `"field":"username"`) {
			t.Errorf("%v: %d %s", err, a.Code, a.Body)
		}
	}
	l.set(func() { l.err = directory.ErrNoAnswer })
	expect(t, "down", call(t, h, admin, "POST", path, `{"source":"default","username":"typed secret"}`), 503, "unavailable")

	events, err := audit.List(t.Context(), db, audit.Filter{}, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if (e.Action == "directory.test" || e.Action == "user.reset_failed_sign_ins") && e.Result != audit.Refused {
			got = append(got, fmt.Sprint(e.Action, " ", e.Result, " ", e.Details["entry"], " ", e.Details["user_id"], " ", e.Details["source"]))
		}
		if strings.Contains(fmt.Sprint(e), "typed") {
			t.Errorf("recorded: %+v", e)
		}
	}
	const nothing = "directory.test failed <nil> <nil> d1"
	test := "directory.test ok ann " + user + " d1"
	if want := []string{nothing, nothing, nothing, test, "user.reset_failed_sign_ins ok ann " + user + " d1", test}; fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
		t.Errorf("events\n%q, want\n%q", got, want)
	}
	if strings.Contains(log.String(), "typed") {
		t.Errorf("the log has what was typed: %s", log.String())
	}
}

// A directory that hangs holds up the admin who asked it, and nobody else.
func TestDirectoryTestsAtOnce(t *testing.T) {
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	l := &ldap{user: directory.User{ID: "ann", DN: "CN=Ann,DC=example"}}
	withDirectory(t, db, l, access.Provider{Issuer: "i"})
	hangs, goes := make(chan struct{}), make(chan struct{})
	users := signin.New(signin.Settings{DB: db, Directory: &slowDirectory{passwords{l}, hangs, goes}, Provider: access.Provider{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Directory: true}, Errors: &metrics.Counter{}, Log: slog.New(slog.DiscardHandler)})
	h := checkContract(t, Handler(Options{DB: db, Submissions: files(db), Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), DirectoryUsers: func() *signin.Users { return users }}))
	const path, ann = "/api/v1/directory-test", `{"source":"default","username":"ann"}`

	dbtest.AsOwner(t, db, "INSERT INTO groups (name, id, seen) VALUES ('ops', 'grp_ops', true)")
	dbtest.AsOwner(t, db, "INSERT INTO grants (id, role, group_name) VALUES ('grt_ops', 'admin', 'ops')")
	const kim = "kim:ops"
	first := make(chan answer, 1)
	go func() { first <- call(t, h, kim, "POST", path, `{"source":"default","username":"slow"}`) }()
	<-hangs
	second := call(t, h, kim, "POST", path, ann)
	expect(t, "a second one", second, 429, "limit_reached")
	if second.Header().Get("Retry-After") != "1" || !strings.Contains(second.Body.String(), `"running_directory_tests"`) {
		t.Errorf("a second one: %v %s", second.Header(), second.Body)
	}
	expect(t, "another admin", call(t, h, "eve:admins", "POST", path, ann), 200, "")
	dbtest.AsOwner(t, db, "DELETE FROM grants WHERE id = 'grt_ops'")
	close(goes)
	expect(t, "no admin any more", <-first, 403, "forbidden")

	for i := range maxTests {
		expect(t, fmt.Sprint("number ", i+1), call(t, h, admin, "POST", path, ann), 200, "")
	}
	many := call(t, h, admin, "POST", path, ann)
	expect(t, "too many", many, 429, "limit_reached")
	if wait := many.Header().Get("Retry-After"); wait == "" || wait == "0" || !strings.Contains(many.Body.String(), `"directory_tests"`) {
		t.Errorf("too many: %q %s", wait, many.Body)
	}
	expect(t, "another admin", call(t, h, "eve:admins", "POST", path, ann), 200, "")
}

// slowDirectory hangs for the username slow.
type slowDirectory struct {
	passwords
	hangs, goes chan struct{}
}

func (d *slowDirectory) Find(ctx context.Context, username string) (directory.User, error) {
	if username == "slow" {
		close(d.hangs)
		<-d.goes
	}
	return d.passwords.Find(ctx, username)
}

func TestLimitOfDirectoryTests(t *testing.T) {
	d := &directoryTests{of: map[string]*testsOf{}}
	now := time.Now()
	begin := func(after, wait time.Duration) {
		t.Helper()
		end, got, over := d.begin("ada", now.Add(after))
		if got != wait || (over != nil) != (wait > 0) {
			t.Errorf("after %s: %s, %+v; want %s", after, got, over, wait)
		}
		if end != nil {
			end()
		}
	}
	for i := range 30 {
		begin(time.Duration(i)*time.Second, 0)
	}
	begin(30*time.Second, 30*time.Second)
	begin(59*time.Second, time.Second)
	begin(60*time.Second, 0) // the first one does not count any more
	begin(60*time.Second, time.Second)
	begin(61*time.Second, 0)

	end, _, _ := d.begin("eve", now)
	_, _, _ = d.begin("bob", now.Add(time.Hour))
	if len(d.of) != 2 || d.of["eve"] == nil { // hers is still running
		t.Errorf("remembered: %v", d.of)
	}
	end()
	_, _, _ = d.begin("bob", now.Add(2*time.Hour))
	if len(d.of) != 1 {
		t.Errorf("remembered: %v", d.of)
	}
}
