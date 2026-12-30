package access_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func list(t *testing.T, db *pgxpool.Pool, f UserFilter, after *UserPosition, limit int) []ListedUser {
	t.Helper()
	all, err := ListUsers(t.Context(), db, f, after, limit)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func usernames(users []ListedUser) string {
	var all []string
	for _, u := range users {
		all = append(all, u.Name)
	}
	return strings.Join(all, " ")
}

func text(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// queries counts what is sent to the database.
type queries struct{ n int }

func (q *queries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	q.n++
	return ctx
}
func (*queries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The lists say the same as the overview of each user, whatever way a role takes.
func TestListsAndOverviewAgree(t *testing.T) {
	db := dbtest.New(t)
	ids := map[string]string{}
	for name, groups := range map[string][]string{"ada": {"finance", "leads"}, "bob": {"leads"}, "cem": {}, "dan": nil, "eve": {"other"}} {
		ids[name] = identify(t, db, auth.Token{Subject: name, Name: name, Email: name + "@x", Groups: groups}).ID
	}
	ids["jane"], ids["kim"] = localUser(t, db, "jane", "ada@x"), localUser(t, db, "kim", "")
	ids["robot"] = service(t, db, "robot", Limit{Users: []string{ids["ada"]}}).ID
	team, direct := create(t, db, "local:team"), create(t, db, "local:direct")
	create(t, db, "local:empty")
	for _, m := range [][3]string{{team.ID, "", "finance"}, {team.ID, ids["kim"], ""}, {direct.ID, ids["ada"], ""}, {direct.ID, ids["robot"], ""}, {direct.ID, "", "leads"}, {direct.ID, "", "finance"}} {
		if _, err := addMember(t, db, m[0], m[1], m[2]); err != nil {
			t.Fatal(err)
		}
	}
	past, soon := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, n := range []NewGrant{
		{Role: "releaser", Group: "leads", Limit: &Limit{Groups: []string{"lab"}}},
		{Role: "releaser", Group: "local:team", Limit: &Limit{Users: []string{ids["ada"]}}, ExpiresAt: &soon},
		{Role: "auditor", Group: "local:direct"}, {Role: "submitter", Group: Everyone}, {Role: "test:release-own", UserID: ids["ada"]}, {Role: Admin, UserID: ids["robot"]},
		{Role: "security_officer", Group: "leads", ExpiresAt: &past}, {Role: Admin, Group: "other"}, {Role: "auditor", UserID: ids["jane"]},
	} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Block(t.Context(), db, ids["eve"], true, operator); err != nil {
		t.Fatal(err)
	}

	in := map[string][]string{} // who is in a group
	grants, accounts := 0, 0
	for _, u := range list(t, db, UserFilter{}, nil, 100) {
		o := overview(t, db, u.ID)
		if text(t, u.Grants) != text(t, o.Grants) || text(t, u.Accounts) != text(t, o.Accounts) || u.Blocked != (o.BlockedAt != nil) ||
			text(t, []any{u.UsedAt, u.GroupsAt, u.Email}) != text(t, []any{o.UsedAt, o.GroupsAt, o.Email}) {
			t.Errorf("%s: the list has %s, the overview %+v", u.Name, text(t, u), o)
		}
		grants, accounts = grants+len(u.Grants), accounts+len(u.Accounts)
		for _, g := range o.Groups {
			in[g.Name] = append(in[g.Name], u.Name)
		}
	}
	if grants != 18 || accounts != 2 {
		t.Errorf("%d grants and %d accounts in the list, want 18 and 2", grants, accounts)
	}

	groups, err := SearchGroups(t.Context(), db, "", nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	described, err := DescribeGroups(t.Context(), db, groups)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range described {
		members := strings.Fields(usernames(list(t, db, UserFilter{Group: g.Name}, nil, 100)))
		slices.Sort(members)
		slices.Sort(in[g.Name])
		if !slices.Equal(members, in[g.Name]) {
			t.Errorf("%s: the filter finds %q, by their overviews %q are in it", g.Name, members, in[g.Name])
		}
		line := g.Name + " " + text(t, g.Members)
		for _, a := range g.Grants {
			line += " " + a.Role + "=" + a.Group.Name
		}
		got = append(got, line)
	}
	want := []string{
		"finance null auditor=local:direct releaser=local:team", "lab null", "leads null auditor=local:direct releaser=leads", "local:direct 4 auditor=local:direct", "local:empty 0",
		"local:everyone null submitter=local:everyone", "local:team 2 releaser=local:team", "other null admin=other",
	}
	if !slices.Equal(got, want) {
		t.Errorf("groups:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for source, want := range map[string]string{Local: "jane kim", Service: "robot", SourceProvider: "ada bob cem dan eve", SourcePeople: "ada bob cem dan eve jane kim"} {
		found := strings.Fields(usernames(list(t, db, UserFilter{Source: source}, nil, 100)))
		if slices.Sort(found); strings.Join(found, " ") != want {
			t.Errorf("source %s: %q, want %q", source, found, want)
		}
	}
	if got := usernames(list(t, db, UserFilter{Text: "a", Source: SourcePeople, Group: "local:direct"}, nil, 100)); got != "ada" {
		t.Errorf("all filters: %q", got)
	}

	// A longer page does not need more queries.
	cfg := db.Config()
	count := &queries{}
	cfg.ConnConfig.Tracer = count
	counted, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer counted.Close()
	for what, f := range map[string]func(n int){
		"users": func(n int) { list(t, counted, UserFilter{}, nil, n) },
		"groups": func(n int) {
			if _, err := DescribeGroups(t.Context(), counted, groups[:n]); err != nil {
				t.Error(err)
			}
		},
	} {
		f(1)
		count.n = 0
		f(1)
		one := count.n
		count.n = 0
		if f(8); count.n != one || one == 0 {
			t.Errorf("%s: %d queries for 8, %d for one", what, count.n, one)
		}
	}
}

// Accounts with the same address know each other, also with an earlier one. An address never leads to another address.
func TestAccountsWithTheSameAddress(t *testing.T) {
	db := dbtest.New(t)
	for _, name := range []string{"ada", "eve", "joe"} {
		identify(t, db, auth.Token{Subject: name, Name: name, Email: name + "@x"})
	}
	localUser(t, db, "jane", "ADA@x")
	kim := localUser(t, db, "kim", "ada@x")
	setEmail(t, db, kim, "eve@x")
	localUser(t, db, "none", "")
	want := map[string]string{"ada": "jane kim", "jane": "ada kim", "kim": "ada eve jane", "eve": "kim"}
	names := func(of SameAddress) string {
		var all []string
		for _, a := range of.Accounts {
			all = append(all, a.Name)
		}
		slices.Sort(all)
		return strings.Join(all, " ")
	}
	for _, u := range list(t, db, UserFilter{}, nil, 10) {
		if got := names(u.SameAddress); got != want[u.Name] || u.More || u.Accounts == nil {
			t.Errorf("%s: %q, %v, want %q", u.Name, got, u.More, want[u.Name])
		}
	}

	// Of a shared mailbox, only 20 others are shown.
	for i := range 21 {
		localUser(t, db, fmt.Sprintf("team%d", i), "joe@x")
		if i < 19 {
			continue
		}
		for _, u := range list(t, db, UserFilter{}, nil, 50) {
			if want := u.Name == "joe" || strings.HasPrefix(u.Name, "team"); (len(u.Accounts) == 20) != want || u.More != (want && i == 20) {
				t.Errorf("%s, %d in the team: %d accounts, more %v", u.Name, i+1, len(u.Accounts), u.More)
			}
			if o := overview(t, db, u.ID); text(t, u.SameAddress) != text(t, o.SameAddress) {
				t.Errorf("%s: the list has %s, the overview %s", u.Name, text(t, u.SameAddress), text(t, o.SameAddress))
			}
		}
	}

	// Two addresses, and 12 accounts have both: each is shown once and counts once.
	both := localUser(t, db, "both", "a@x")
	setEmail(t, db, both, "b@x")
	for i := range 21 {
		u := localUser(t, db, fmt.Sprintf("two%d", i), []string{"a@x", "b@x"}[i%2])
		if i < 12 {
			setEmail(t, db, u, []string{"b@x", "a@x"}[i%2])
		}
		if i < 19 {
			continue
		}
		o := overview(t, db, both)
		ids := map[string]bool{}
		for _, a := range o.Accounts {
			ids[a.ID] = true
		}
		if len(ids) != 20 || len(o.Accounts) != 20 || o.More != (i == 20) {
			t.Errorf("%d others with one of two addresses: %d accounts, %d different, more %v", i+1, len(o.Accounts), len(ids), o.More)
		}
	}
}

func TestLastUsedFirst(t *testing.T) {
	db := dbtest.New(t)
	for i, name := range []string{"old", "never1", "new", "same1", "same2", "never2"} {
		id := identify(t, db, auth.Token{Subject: name, Name: name}).ID
		if _, err := db.Exec(t.Context(), "UPDATE users SET used_at = CASE WHEN $2 LIKE 'never%' THEN NULL ELSE '2026-01-01 00:00:00.123456Z'::timestamptz + make_interval(days => $3) END WHERE id = $1", id, name, []int{1, 0, 9, 5, 5, 0}[i]); err != nil {
			t.Fatal(err)
		}
	}
	whole := usernames(list(t, db, UserFilter{}, nil, 10))
	if !strings.HasPrefix(whole, "new same") || !strings.Contains(whole, " old never") {
		t.Errorf("order: %s", whole)
	}
	for size := 1; size < 6; size++ {
		var got []string
		var after *UserPosition
		for {
			page := list(t, db, UserFilter{}, after, size)
			if len(page) == 0 {
				break
			}
			got = append(got, usernames(page))
			last := page[len(page)-1]
			after = &UserPosition{ID: last.ID, UsedAt: last.UsedAt}
		}
		if strings.Join(got, " ") != whole {
			t.Errorf("pages of %d: %s, want %s", size, got, whole)
		}
	}
}

// The last use is exact to a minute, so that not every request writes it.
func TestLastUse(t *testing.T) {
	db := dbtest.New(t)
	token := auth.Token{Issuer: "https://sso", Subject: "ada", Groups: []string{"leads"}}
	ada := identify(t, db, token).ID
	robot := service(t, db, "robot", Limit{Users: []string{ada}}).ID
	set := func(id string, age any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), "UPDATE users SET used_at = clock_timestamp() - $2::interval WHERE id = $1", id, age); err != nil {
			t.Fatal(err)
		}
	}
	const never = 1000 * time.Hour
	age := func(id string) time.Duration {
		at := overview(t, db, id).UsedAt
		if at == nil {
			return never
		}
		return time.Since(*at)
	}
	if got := age(ada); got < -5*time.Second || got > 30*time.Second {
		t.Errorf("a new user was here %v ago", got)
	}
	for _, tt := range []struct {
		before     any
		background bool
		written    bool
	}{{"2 minutes", false, true}, {"40 seconds", false, false}, {"2 minutes", true, false}, {nil, true, false}, {nil, false, true}} {
		set(ada, tt.before)
		was := overview(t, db, ada).UsedAt
		if _, err := Identify(t.Context(), db, token, tt.background); err != nil {
			t.Fatal(err)
		}
		if written := text(t, overview(t, db, ada).UsedAt) != text(t, was); written != tt.written {
			t.Errorf("last use %v ago, background %v: written %v", tt.before, tt.background, written)
		}
	}
	if got := age(robot); got != never {
		t.Errorf("the service account was here %v ago", got)
	}
	identifyService(t, db, robot)
	if got := age(robot); got < -5*time.Second || got > 30*time.Second {
		t.Errorf("the service account was here %v ago", got)
	}
	set(ada, "2 hours")
	if _, err := Block(t.Context(), db, ada, true, operator); err != nil {
		t.Fatal(err)
	}
	if _, err := Identify(t.Context(), db, token, false); err == nil || age(ada) < time.Hour {
		t.Errorf("a refused request counts: %v, %v ago", err, age(ada))
	}
}
