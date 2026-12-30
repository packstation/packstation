package access_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// A provider that sends no username: something short from the email address is shown, and never all of it.
func TestUsernameFromTheEmailAddress(t *testing.T) {
	for email, want := range map[string]string{
		"ada@example.org": "ada, ada@e***.org", "ada@mail.b.co.uk": "ada, ada@m***.uk", "ada@b.com.": "ada, ada@b***.com", "ada@localhost": "ada, ada@l***",
		"\"a@b\"@c.de": "\"a@b\", \"a@b\"@c***.de", "ada@\u00e4rzte.de": "ada, ada@\u00e4***.de", "Ada.B+x@Example.org": "Ada.B+x, Ada.B+x@E***.org",
		"": "", "ada": "", "@example.org": "", "ada@": "", "ada@.": "",
	} {
		if got := strings.Join(UsernamesFrom(email), ", "); got != want {
			t.Errorf("%s: %q, want %q", email, got, want)
		}
	}
}

func TestStoreUsername(t *testing.T) {
	db := dbtest.New(t)
	for _, tt := range []struct {
		name  string
		token auth.Token
		want  string
	}{
		{"nothing to show", auth.Token{Subject: "1"}, ""},
		{"the first one", auth.Token{Subject: "a", Email: "ada@a.com"}, "ada"},
		{"another provider can have it too", auth.Token{Subject: "other", Issuer: "https://other", Email: "ada@a.com"}, "ada"},
		{"the second one", auth.Token{Subject: "b", Email: "ADA@b.com"}, "ADA@b***.com"},
		{"the third one", auth.Token{Subject: "c", Email: "ada@bb.com"}, ""},
		{"another address", auth.Token{Subject: "c", Email: "cleo@bb.com"}, "cleo"},
		{"it stays with the next address", auth.Token{Subject: "c", Email: "cleopatra@bb.com"}, "cleo"},
		{"an address for somebody without one", auth.Token{Subject: "1", Email: "one@a.com"}, "one"},
		{"a real one replaces it", auth.Token{Subject: "b", Username: "ada.b", Email: "ada@b.com"}, "ada.b"},
		{"a token without one says nothing", auth.Token{Subject: "b", Email: "bea@b.com"}, "ada.b"},
		{"it can change", auth.Token{Subject: "b", Username: "bea"}, "bea"},
		{"a real one that somebody else has", auth.Token{Subject: "new", Username: "bea", Email: "x@a.com"}, "bea"},
		{"a real one that is an address", auth.Token{Subject: "entra", Username: "eve@corp.com", Email: "eve@corp.com"}, "eve@corp.com"},
	} {
		if tt.token.Issuer == "" {
			tt.token.Issuer = "https://sso"
		} else if err := pgxExec(t.Context(), db, "INSERT INTO sources (issuer, prefix, claim) VALUES ($1, 'o:', '')", tt.token.Issuer); err != nil {
			t.Fatal(err)
		} else {
			tt.token.Prefix = "o:"
		}
		for range 2 { // the same request again changes nothing
			u, err := Identify(t.Context(), db, tt.token, false)
			if err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}
			if stored := one[string](t, db, "SELECT coalesce(username, '') FROM users WHERE id = $1", u.ID); u.Username != tt.want || stored != tt.want {
				t.Errorf("%s: %q, stored %q, want %q", tt.name, u.Username, stored, tt.want)
			}
		}
	}

	// Who has none is not looked at again with each request.
	c := identify(t, db, auth.Token{Subject: "waits", Email: "bea@b.com"})
	if _, err := db.Exec(t.Context(), "UPDATE users SET username = NULL WHERE id = $1", c.ID); err != nil {
		t.Fatal(err)
	}
	if again := identify(t, db, auth.Token{Subject: "waits", Email: "bea@b.com"}); again.Username != "" {
		t.Errorf("the same token again: %q", again.Username)
	}
}

func pgxExec(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, sql string, args ...any,
) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
}

// The directory is asked every few minutes. That brings a new username too.
func TestUsernameOfALookup(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	ann := directoryUser(t, db, d, "ann")
	now := one[time.Time](t, db, "SELECT clock_timestamp()")
	for i, tt := range []struct{ sent, want string }{{"ann", "ann"}, {"", "ann"}, {"ann.b", "ann.b"}} {
		if err := StoreLookup(t.Context(), db, "d1", ann, Lookup{Start: now.Add(time.Duration(i-5) * time.Minute), State: Active, Name: "Ann", Username: tt.sent}); err != nil {
			t.Fatal(err)
		}
		if u, err := IdentifyDirectory(t.Context(), db, ann, time.Time{}, true); err != nil || u.Username != tt.want {
			t.Errorf("%q: %q, %v, want %q", tt.sent, u.Username, err, tt.want)
		}
	}
}

// Rights, blocks, audiences and own uploads belong to the ID. Whoever takes over a name and a username gets nothing with it.
func TestNamesGiveNothing(t *testing.T) {
	db := dbtest.New(t)
	before := auth.Token{Issuer: "https://sso", Subject: "s-1", Name: "Ada", Username: "ada", Email: "ada@x.com"}
	after := auth.Token{Issuer: "https://sso", Subject: "s-1", Name: "Bea", Username: "bea", Email: "bea@x.com"}
	taker := auth.Token{Issuer: "https://sso", Subject: "s-2", Name: "Ada", Username: "ada", Email: "new@x.com"}
	ada := identify(t, db, before)
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: ada.ID}); err != nil {
		t.Fatal(err)
	}
	upload := File{Uploader: ada.ID}
	check := func(what string, token auth.Token, same bool) User {
		t.Helper()
		u := identify(t, db, token)
		if (u.ID == ada.ID) != same || u.Can(SubmissionsRelease) != same {
			t.Errorf("%s: the user %s, with the role: %v", what, u.ID, u.Can(SubmissionsRelease))
		}
		return u
	}
	check("before", before, true)
	if u := check("other names", after, true); !u.OwnUpload(upload) {
		t.Error("the own upload is not one any more")
	}
	other := check("somebody with the old names", taker, false)
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: other.ID}); err != nil {
		t.Fatal(err)
	}
	if u := identify(t, db, taker); u.OwnUpload(upload) {
		t.Error("the upload belongs to somebody with the old names")
	}

	block := func(who string, want ...string) {
		t.Helper()
		found, err := Block(t.Context(), db, who, true, operator)
		var ids []string
		for _, m := range found {
			ids = append(ids, m.ID)
		}
		slices.Sort(want)
		if err != nil || !slices.Equal(ids, want) {
			t.Errorf("block %s: %q, %v, want %q", who, ids, err, want)
		}
	}
	block("BEA", ada.ID)
	for _, token := range []auth.Token{before, after, before} { // also with the old names again
		if _, err := Identify(t.Context(), db, token, false); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s is not blocked: %v", token.Name, err)
		}
		if got := one[string](t, db, "SELECT name || ' ' || username || ' ' || email FROM users WHERE id = $1", ada.ID); got != "Bea bea bea@x.com" {
			t.Errorf("a blocked user is now %q", got)
		}
	}
	if u := identify(t, db, taker); u.ID != other.ID { // not blocked
		t.Errorf("the other one is now %s", u.ID)
	}
	if u, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: "s-3", Name: "Ada", Username: "ada"}, false); err != nil {
		t.Fatal(err)
	} else {
		block("ada", other.ID, u.ID)
		if got := one[int](t, db, "SELECT count(*) FROM users WHERE blocked_at IS NOT NULL"); got != 1 {
			t.Errorf("%d users are blocked", got)
		}
		block(u.ID, u.ID)
	}
}

// A match in the username is worth more than one in the name or the address, also from page to page.
func TestSearchByUsername(t *testing.T) {
	db := dbtest.New(t)
	for _, u := range [][3]string{ // name, username, email
		{"Zoe", "kim", "1@x"}, {"Kim B", "b", "2@x"}, {"Kim A", "a", "3@x"}, {"Yan", "kimmy", "4@x"}, {"Ada", "akim", "5@x"}, {"Aaa", "c", "kim@x"}, {"Kim", "", ""}, {"No", "no", "no@x"},
	} {
		identify(t, db, auth.Token{Subject: u[0] + u[1], Name: u[0], Username: u[1], Email: u[2]})
	}
	const want = "Zoe, Ada, Yan, Aaa, Kim, Kim A, Kim B"
	for limit := 1; limit <= 8; limit++ {
		var found, listed []string
		var after *UserPosition
		for range 10 {
			users, err := SearchUsers(t.Context(), db, UserFilter{Text: "KIM"}, after, limit)
			if err != nil {
				t.Fatal(err)
			}
			if len(users) == 0 {
				break
			}
			for _, u := range users {
				found = append(found, u.Name)
			}
			after = new(users[len(users)-1].Position())
		}
		all, err := ListUsers(t.Context(), db, UserFilter{Text: "KIM"}, nil, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range all {
			listed = append(listed, u.Name)
		}
		if got := strings.Join(found, ", "); got != want || !strings.HasPrefix(want, strings.Join(listed, ", ")) {
			t.Errorf("pages of %d: %s, and for an admin %s, want %s", limit, got, fmt.Sprint(listed), want)
		}
	}
}
