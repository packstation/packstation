package access_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func overview(t *testing.T, db *pgxpool.Pool, user string) Overview {
	t.Helper()
	o, err := ReadOverview(t.Context(), db, user)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestOverview(t *testing.T) {
	db := dbtest.New(t)
	token := auth.Token{Subject: "ada", Name: "Ada", Groups: []string{"finance", "leads"}}
	ada := identify(t, db, token).ID
	identify(t, db, auth.Token{Subject: "eve", Groups: []string{"other"}})
	if o := overview(t, db, ada); o.User != (Person{ID: ada, Name: "Ada", Source: "https://sso"}) || o.BlockedAt != nil || len(o.Grants) != 0 || len(o.Rights.Permissions) != 0 || strings.Join(names(o.Groups), " ") != "finance leads local:everyone" {
		t.Errorf("without a grant: %+v", o)
	}
	team, direct := create(t, db, "local:team"), create(t, db, "local:direct")
	if _, err := addMember(t, db, team.ID, "", "finance"); err != nil {
		t.Fatal(err)
	}
	member, err := addMember(t, db, direct.ID, ada, "")
	if err != nil {
		t.Fatal(err)
	}
	past, soon := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, n := range []NewGrant{
		{Role: "releaser", Group: "leads", Limit: &Limit{Groups: []string{"lab"}}},
		{Role: "releaser", Group: "local:team", Limit: &Limit{Users: []string{ada}}, ExpiresAt: &soon},
		{Role: "auditor", Group: "local:direct"},
		{Role: "submitter", Group: Everyone},
		{Role: "self_release", UserID: ada},
		{Role: "security_officer", Group: "leads", ExpiresAt: &past},
		{Role: Admin, Group: "other"},
	} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	o := overview(t, db, ada)
	var got []string
	for _, g := range o.Grants {
		if g.Group != nil {
			got = append(got, g.Role+" "+g.Group.Name)
		} else {
			got = append(got, g.Role+" "+g.User.Name)
		}
	}
	if want := "self_release Ada, submitter local:everyone, auditor local:direct, releaser local:team, releaser leads"; strings.Join(got, ", ") != want {
		t.Errorf("grants %q, want %q", got, want)
	}
	// It says what the user can really do.
	u := identify(t, db, token)
	if !slices.Equal(o.Rights.Permissions, u.Permissions) || !slices.Equal(names(o.Groups), u.Groups) || o.Rights.ID != u.ID ||
		!slices.Equal(o.Rights.Uploads.Groups, u.Uploads.Groups) || !slices.Equal(o.Rights.Uploads.Users, u.Uploads.Users) {
		t.Errorf("the overview has %+v, the user %+v", o.Rights, u)
	}
	if fmt.Sprint(names(o.Uploads.Groups)) != "[lab]" || !slices.Equal(o.Uploads.Users, []Person{{ID: ada, Name: "Ada", Source: "https://sso"}}) {
		t.Errorf("uploads from %+v", o.Uploads)
	}

	if err := removeMember(t, db, direct.ID, member.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Block(t.Context(), db, ada, true, operator); err != nil {
		t.Fatal(err)
	}
	if o := overview(t, db, ada); o.BlockedAt == nil || o.BlockedBy != nil || o.Rights.Can(AuditRead) || len(o.Grants) != 4 {
		t.Errorf("after a change: %+v", o)
	}
	if _, err := ReadOverview(t.Context(), db, "usr_X"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("no such user: %v", err)
	}
}

func TestNewestToken(t *testing.T) {
	db := dbtest.New(t)
	hour := time.Now().Add(-time.Hour).Truncate(time.Second)
	var id string
	send := func(at time.Time, groups ...string) {
		t.Helper()
		id = identify(t, db, auth.Token{Subject: "ada", Groups: groups, IssuedAt: at}).ID
	}
	want := func(what string, at time.Time, groups string) {
		t.Helper()
		o := overview(t, db, id)
		if got := strings.Join(o.Rights.Directory, " "); got != groups || o.GroupsAt == nil || !o.GroupsAt.Equal(at) {
			t.Errorf("%s: groups %q at %v, want %q at %v", what, got, o.GroupsAt, groups, at)
		}
	}
	version := func() (xmin string) {
		t.Helper()
		if err := db.QueryRow(t.Context(), "SELECT xmin::text FROM users WHERE id = $1", id).Scan(&xmin); err != nil {
			t.Fatal(err)
		}
		return xmin
	}
	send(hour, "a", "b")
	want("the first", hour, "a b")
	before := version()
	send(hour, "a", "b")
	if version() != before {
		t.Error("the same token again wrote to the database")
	}
	send(hour.Add(-time.Minute), "old")
	want("an older one", hour, "a b")
	if version() != before {
		t.Error("an older token wrote to the database")
	}
	send(hour, "a")
	want("another one of the same second", hour, "a")
	send(hour.Add(time.Minute), []string{}...)
	want("a newer one with an empty claim", hour.Add(time.Minute), "")
	send(hour.Add(2*time.Minute), "c")
	send(hour.Add(3 * time.Minute)) // nil
	want("a newer one without the claim", hour.Add(2*time.Minute), "c")

	if o := overview(t, db, identify(t, db, auth.Token{Subject: "never"}).ID); o.GroupsAt != nil || !o.Rights.GroupsUnknown() {
		t.Errorf("only a token without the claim: %+v", o)
	}

	// A clock that is ahead must not keep later tokens out.
	send(time.Now().Add(24*time.Hour), "ahead")
	if at := overview(t, db, id).GroupsAt; at.After(time.Now().Add(time.Second)) {
		t.Errorf("a time in the future: %v", at)
	}

	// Without a time in the token, it is about now.
	for _, groups := range [][]string{{"x"}, {"y"}} {
		u, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: "no-time", Groups: groups}, false)
		if err != nil {
			t.Fatal(err)
		}
		if o := overview(t, db, u.ID); !slices.Equal(o.Rights.Directory, groups) || time.Since(*o.GroupsAt) > 6*time.Minute {
			t.Errorf("without a time: %q at %v, want %q", o.Rights.Directory, o.GroupsAt, groups)
		}
	}
}
