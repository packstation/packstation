package signin

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
)

// test is Test. It needs no place, because it sends no password.
func (p *place) test(username string) (Tested, error) {
	p.Helper()
	p.dir.places <- struct{}{} // the fake directory asks for one
	defer func() { <-p.dir.places }()
	return p.Test(p.Context(), username)
}

func (p *place) tested(username string) Tested {
	p.Helper()
	got, err := p.test(username)
	if err != nil {
		p.Fatal(err)
	}
	return got
}

func (t Tested) shown() string {
	var all []string
	for _, g := range t.Groups {
		all = append(all, fmt.Sprintf("%s %q %q %v %v %v", g.Name, g.DisplayName, g.Place, g.Added, g.ID != nil, g.Roles))
	}
	return strings.Join(all, ", ")
}

func TestOfADirectory(t *testing.T) {
	p := newPlace(t)
	p.dir.groups, p.dir.names = []string{"g1", "g2", "g3"}, map[string]string{"g1": "VPN", "g2": "lab", "g3": "Ada's"}
	e := p.dir.users["jane"]
	e.DN, e.groups = "CN=Jane,DC=example", []string{"g1", "g2", "g3", "g4"}
	if _, _, err := p.add("ldap:g2", "Another name"); err != nil {
		t.Fatal(err)
	}
	dbtest.AsOwner(t, p.db, `INSERT INTO groups (name, id, seen, display_name) VALUES ('local:team', 'grp_team', true, 'Team')`)
	dbtest.AsOwner(t, p.db, `INSERT INTO group_members (id, group_name, member_group) VALUES ('mem_1', 'local:team', 'ldap:g2')`)
	dbtest.AsOwner(t, p.db, `INSERT INTO users (id, issuer, claim, subject, name) VALUES ('usr_admin', 'local', 'username', 'admin', 'Admin')`)
	dbtest.AsOwner(t, p.db, `INSERT INTO grants (id, role, group_name, expires_at) VALUES ('grt_1', 'submitter', 'ldap:g2', NULL), ('grt_2', 'releaser', 'local:team', now() + interval '1 hour'),
		('grt_3', 'submitter', 'local:team', NULL), ('grt_4', 'auditor', 'ldap:g2', now() - interval '1 hour')`)

	got := p.tested("jane")
	if got.Name != "Jane" || got.ID != jane || got.Entry != "CN=Jane,DC=example" || !slices.Equal(got.Emails, []string{"jane@example"}) || got.UserID != nil || got.BlockedBy != nil || got.Failed != nil || got.OwnPolicy || got.More || got.Problems == nil || len(got.Problems) != 0 {
		t.Errorf("got %+v", got)
	}
	const place = `"OU=Lab,DC=example"`
	if want := `ldap:g2 "lab" ` + place + ` true true [releaser submitter], ldap:g4 "" "" false false [], ldap:g3 "Ada's" ` + place + ` false false [], ldap:g1 "VPN" ` + place + ` false false []`; got.shown() != want {
		t.Errorf("got  %s\nwant %s", got.shown(), want)
	}
	if len(p.dir.sent) != 0 || p.used() != "" || p.text("SELECT count(*)::text FROM users") != "1" || p.text("SELECT count(*)::text FROM groups WHERE name = 'ldap:g1'") != "0" {
		t.Errorf("the test has changed something: %q, %s", p.dir.sent, p.used())
	}

	p.want("jane", "jane", right, "", "192.0.2.1", "ok")
	p.want("a mistake", "jane", "wrong", "", "192.0.2.1", wrongPassword)
	e.OwnPolicy = true
	if got := p.tested("jane"); got.UserID == nil || *got.UserID != p.text("SELECT id FROM users WHERE subject = $1", jane) || got.Failed == nil || got.Failed.Count != 1 || !got.OwnPolicy {
		t.Errorf("after a sign-in: %+v", got)
	}
	if got := p.tested("eve"); got.Emails == nil || got.Groups == nil || len(got.Groups) != 0 || got.Failed != nil {
		t.Errorf("without anything: %+v", got)
	}
}

// With more groups than the answer has, the ones that decide something are still there, and only those that are shown are read.
func TestOfAUserInManyGroups(t *testing.T) {
	p := newPlace(t)
	p.dir.names = map[string]string{}
	for i := range 201 {
		id := fmt.Sprintf("m%03d", i)
		p.dir.groups, p.dir.names[id] = append(p.dir.groups, id), "Group"
	}
	if _, _, err := p.add("ldap:m200", ""); err != nil {
		t.Fatal(err)
	}
	p.dir.users["jane"].groups = p.dir.groups
	if got := p.tested("jane"); !got.More || len(got.Groups) != 200 || got.Groups[0].Name != "ldap:m200" || got.Groups[199].Name != "ldap:m198" || p.dir.most != 200 {
		t.Errorf("%v, %d groups, %d were read", got.More, len(got.Groups), p.dir.most)
	}
	p.dir.users["jane"].groups = p.dir.groups[1:]
	if got := p.tested("jane"); got.More || len(got.Groups) != 200 {
		t.Errorf("%v, %d groups", got.More, len(got.Groups))
	}
}

// replaced is a start with another directory. The previous one had g1, with jane in it.
func (p *place) replaced(groups ...string) {
	p.use("d2")
	p.start("d2", nil)
	p.dir.groups, p.dir.names = groups, map[string]string{"g1": "Old", "g2": "New"}
	p.dir.users["jane"].groups = []string{"g2"}
}

// Test says what stops a sign-in exactly if the sign-in is refused.
func TestSaysWhatTheSignInDoes(t *testing.T) {
	const janes = "UPDATE users SET blocked_at = now() WHERE name = 'Jane'"
	for name, tt := range map[string]struct {
		change func(p *place, eve *entry)
		want   string
		by     string
	}{
		"nothing":  {func(*place, *entry) {}, "", ""},
		"disabled": {func(_ *place, e *entry) { e.Disabled = true }, "disabled", ""},
		"expired":  {func(_ *place, e *entry) { e.Expired = true }, "expired", ""},
		"all":      {func(_ *place, e *entry) { e.Disabled, e.Expired, e.MustChange = true, true, true }, "disabled expired password_change_required", ""},
		"address of a blocked person": {func(p *place, e *entry) {
			e.Emails = []string{"JANE@example"}
			dbtest.AsOwner(p.T, p.db, janes)
		}, "blocked", "Jane"},
		"address of somebody": {func(_ *place, e *entry) { e.Emails = []string{"jane@example"} }, "", ""},
		"another address": {func(p *place, e *entry) {
			e.Emails = []string{"eve@example"}
			dbtest.AsOwner(p.T, p.db, janes)
		}, "", ""},
		"blocked": {func(p *place, _ *entry) {
			p.want("eve", "eve", right, "", "192.0.2.3", "ok")
			dbtest.AsOwner(p.T, p.db, "UPDATE users SET blocked_at = now() WHERE name = 'Eve'")
		}, "blocked", ""},
		"a user without an address gets this one": {func(p *place, e *entry) {
			p.want("eve", "eve", right, "", "192.0.2.3", "ok")
			e.Emails = []string{"jane@example"}
			dbtest.AsOwner(p.T, p.db, janes)
		}, "blocked", "Jane"},
		"a user gets one more address": {func(p *place, e *entry) {
			e.Emails = []string{"eve@example"}
			p.want("eve", "eve", right, "", "192.0.2.3", "ok")
			e.Emails = []string{"eve@example", "jane@example"}
			dbtest.AsOwner(p.T, p.db, janes)
		}, "", ""},
		"another directory":                {func(p *place, _ *entry) { p.replaced("g2") }, "", ""},
		"a copy of the previous directory": {func(p *place, _ *entry) { p.replaced("g1", "g2") }, "directory_copy", ""},
		"a copy, and disabled": {func(p *place, e *entry) {
			p.replaced("g1", "g2")
			e.Disabled = true
		}, "disabled directory_copy", ""},
		"a group of the previous directory, before the first sign-in": {func(p *place, e *entry) {
			p.replaced("g2")
			e.groups = []string{"g1", "g2"}
		}, "previous_directory_group", ""},
		"a group of the previous directory": {func(p *place, e *entry) {
			p.replaced("g2")
			p.want("jane is the first", "jane", right, "", "192.0.2.3", "ok")
			e.groups = []string{"g1", "g2"}
		}, "previous_directory_group", ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPlace(t)
			p.want("jane", "jane", right, "", "192.0.2.1", "ok")
			tt.change(p, p.dir.users["eve"])
			users := p.text("SELECT string_agg(name || (blocked_at IS NULL), ' ' ORDER BY name) FROM users")
			holder := p.text("SELECT issuer FROM sources WHERE prefix = 'ldap:'")
			got, by := p.tested("eve"), ""
			if got.BlockedBy != nil {
				by = got.BlockedBy.Name
			}
			if s := strings.Join(got.Problems, " "); s != tt.want || by != tt.by {
				t.Errorf("got %q by %q, want %q by %q", s, by, tt.want, tt.by)
			}
			if previous := got.Previous != nil && *got.Previous == "ldap:g1"; previous != (tt.want == "previous_directory_group") {
				t.Errorf("the previous group is %v", got.Previous)
			}
			if after := p.text("SELECT issuer FROM sources WHERE prefix = 'ldap:'"); after != holder {
				t.Errorf("the test has replaced %s by %s", holder, after)
			}
			if after := p.text("SELECT string_agg(name || (blocked_at IS NULL), ' ' ORDER BY name) FROM users"); after != users {
				t.Errorf("the test has changed %s to %s", users, after)
			}
			if _, result := p.signIn("eve", right, "", "192.0.2.2"); (result == "ok") != (tt.want == "") {
				t.Errorf("the sign-in says %s", result)
			}
		})
	}
}

func TestWithoutAnAnswerAboutTheUser(t *testing.T) {
	p := newPlace(t)
	attribute := &directory.AttributeError{Name: "accountExpires"}
	want := func(what string, want, not error) {
		t.Helper()
		got, err := p.test("jane")
		if !errors.Is(err, want) || errors.Is(err, not) || got.ID != "" {
			t.Errorf("%s: %+v, %v", what, got, err)
		}
	}
	if _, err := p.test("nobody"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("nobody: %v", err)
	}
	for _, at := range []*error{&p.dir.find, &p.dir.read} {
		*at = directory.ErrAmbiguous
		want("two entries", directory.ErrAmbiguous, ErrUnavailable)
		*at = attribute
		want("an attribute", attribute, ErrUnavailable)
		*at = fmt.Errorf("%w: %w", directory.ErrNoAnswer, attribute)
		want("an attribute of the top entry", ErrUnavailable, nil)
		*at = directory.ErrSearchAccount
		want("the search account", ErrUnavailable, nil)
		*at = nil
	}
	p.dir.read = directory.ErrNotFound
	want("deleted in between", directory.ErrNotFound, ErrUnavailable)
	p.dir.read = nil
	p.dir.group = directory.ErrNoAnswer
	if _, err := p.test("jane"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no answer about the groups: %v", err)
	}
	p.dir.group = nil

	p.dir.users["jane"].NoGroupsVisible = true
	if _, err := p.test("jane"); err != nil {
		t.Errorf("a directory without groups: %v", err)
	}
	p.dir.users["jane"].NoGroupsVisible = false
	p.want("with a group", "jane", right, "", "192.0.2.1", "ok")
	p.dir.users["jane"].NoGroupsVisible = true
	want("a right of the search account is missing", lookup.ErrNoGroups, ErrUnavailable)
	p.want("the sign-in", "jane", right, "", "192.0.2.1", "unavailable")

	p.replaced("g2")
	p.dir.group = directory.ErrNoAnswer
	if got, err := p.test("eve"); !errors.Is(err, ErrUnavailable) { // eve is in no group, so only the search needs an answer
		t.Errorf("no answer about the groups of the previous directory: %+v, %v", got, err)
	}
}

// The page can show the waiting time from before the reset. If it did not, a stranger would see that somebody has reset it.
func TestAfterAReset(t *testing.T) {
	p := newPlace(t)
	const stranger = "192.0.2.9"
	try := func(username string) (long bool, err error) {
		t.Helper()
		_, err = p.SignIn(t.Context(), Attempt{Username: username, Password: "wrong"}, audit.Source{IP: stranger, CorrelationID: "corr"})
		no := (*RefusedError)(nil)
		return errors.As(err, &no) && no.Wait > 50*time.Minute, err
	}
	for range 2 {
		for _, username := range []string{"jane", "nobody"} {
			_, _ = try(username)
		}
	}
	p.want("before the reset", "jane", right, "", "192.0.2.1", "wait: "+attempts.ErrNoneLeft.Error())
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error { return attempts.ResetFailed(t.Context(), tx, "d1", jane, operator) }); err != nil {
		t.Fatal(err)
	}
	p.want("the correct password after it", "jane", right, "", "192.0.2.1", "ok")

	p.memory = attempts.NewMemory(nil) // as if the short limit of the stranger had ended
	for _, username := range []string{"jane", "nobody"} {
		if long, err := try(username); !long {
			t.Errorf("%s: %v without the long wait", username, err)
		}
	}
	if len(p.dir.sent) != 4 {
		t.Errorf("the password after the reset did not count: %q", p.dir.sent)
	}
}

// The guide says so: whoever has tried too often still has to wait there after the reset, but not anywhere else.
func TestWaitsAfterAReset(t *testing.T) {
	for _, from := range []string{"a new browser", "a known browser"} {
		t.Run(from, func(t *testing.T) {
			p := newPlace(t)
			now := time.Now()
			p.memory = attempts.NewMemory(func() time.Time { return now })
			const here, elsewhere = "192.0.2.1", "192.0.2.2"
			known, limits := "", attempts.Strangers("jane", here)
			if from == "a known browser" {
				known = p.want("before", "jane", right, "", here, "ok").Known
				browser, _ := p.browsers.Read(known)
				limits = browser.Limits()
			}
			for range 8 {
				p.signIn("jane", "wrong", known, here)
				now = now.Add(p.memory.Waiting(limits))
			}
			p.signIn("jane", "wrong", known, here)
			if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error { return attempts.ResetFailed(t.Context(), tx, "d1", jane, operator) }); err != nil {
				t.Fatal(err)
			}
			p.want("where there were too many", "jane", right, known, here, "limit")
			p.want("elsewhere", "jane", right, "", elsewhere, "ok")
			now = now.Add(15 * time.Minute)
			p.want("after the wait", "jane", right, known, here, "ok")
		})
	}
}
