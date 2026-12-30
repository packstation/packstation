package access_test

import (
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

type formerTest struct {
	*testing.T
	db       *pgxpool.Pool
	eve, ben string
	name     string // of the case, the account and its files
	account  string
}

func (f *formerTest) responsible(l Limit) {
	f.Helper()
	change(f.T, f.db, func(tx pgx.Tx) error {
		_, err := ChangeService(f.Context(), tx, f.account, ServiceChange{Responsible: &l}, operator)
		return err
	})
}

func (f *formerTest) token() (id string) {
	f.Helper()
	change(f.T, f.db, func(tx pgx.Tx) error {
		t, _, err := AddToken(f.Context(), tx, f.account, NewToken{Name: "t", ExpiresAt: time.Now().Add(time.Hour), Destination: Central}, operator)
		id = t.ID
		return err
	})
	return id
}

func (f *formerTest) revoke(token string) {
	f.Helper()
	change(f.T, f.db, func(tx pgx.Tx) error { return RevokeToken(f.Context(), tx, f.account, token, operator) })
}

// upload adds a file that was created some minutes from now.
func (f *formerTest) upload(what string, minutes int) {
	f.Helper()
	if _, err := f.db.Exec(f.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at, responsible_groups, responsible_users)
		SELECT $1, user_id, '{}', 'f', '{central}', clock_timestamp() + make_interval(mins => $3), 'PENDING_RELEASE', now(), responsible_groups, responsible_users
		FROM service_accounts WHERE user_id = $2`, strings.ReplaceAll(f.name+": "+what, " ", "_"), f.account, minutes); err != nil {
		f.Fatal(err)
	}
}

// stored checks who is stored as no longer responsible for the account.
func (f *formerTest) stored(want ...string) {
	f.Helper()
	rows, _ := f.db.Query(f.Context(), "SELECT coalesce(user_id, group_name) FROM former_responsible WHERE account = $1", f.account)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	slices.Sort(got)
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		f.Errorf("%s: %q are stored, want %q, %v", f.name, got, want, err)
	}
}

// group makes a group of Packstation with one member, and returns how to remove the member and the group.
func (f *formerTest) group(user, member string) (name string, leave, remove func()) {
	f.Helper()
	name = "local:" + strings.ReplaceAll(f.name, " ", "-")
	var g Group
	var m Member
	change(f.T, f.db, func(tx pgx.Tx) (err error) {
		if g, err = RegisterGroup(f.Context(), tx, name, "", operator); err == nil {
			m, err = AddMember(f.Context(), tx, g.ID, user, member, operator)
		}
		return err
	})
	return name, func() {
			f.Helper()
			change(f.T, f.db, func(tx pgx.Tx) error { return RemoveMember(f.Context(), tx, g.ID, m.ID, operator) })
		}, func() {
			f.Helper()
			change(f.T, f.db, func(tx pgx.Tx) error { return DeleteGroup(f.Context(), tx, g.ID, nil, operator) })
		}
}

// Who was responsible for a service account can still know a token from that time. So what is uploaded while it is valid counts as
// their own upload, and as the one of nobody else. The check for one file and the condition for lists are written separately.
// Each upload with "own" in its name counts for Ben, who is in the group ops.
func TestOwnUploadOfFormerResponsible(t *testing.T) {
	db := dbtest.New(t)
	eve := identify(t, db, auth.Token{Subject: "eve", Email: "eve@x", Groups: []string{"staff"}}).ID
	ben := identify(t, db, auth.Token{Subject: "ben", Email: "ben@x", Groups: []string{"ops"}}).ID
	second, bob := localUser(t, db, "second", "ben@x"), localUser(t, db, "bob", "bob@x")
	for _, u := range []string{ben, second, bob} {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: u}); err != nil {
			t.Fatal(err)
		}
	}
	identify(t, db, auth.Token{Subject: "lab", Groups: []string{"lab"}}) // so that the group is known
	both, onlyEve := Limit{Users: []string{ben, eve}}, Limit{Users: []string{eve}}
	for _, tt := range []struct {
		name string
		do   func(f *formerTest)
	}{
		{"token", func(f *formerTest) {
			old := f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.stored(ben)
			f.upload("own", 0)
			f.revoke(old)
			f.upload("own, while a request can still run", 4)
			f.upload("later", 6)
		}},
		{"expiry", func(f *formerTest) {
			f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.upload("own", 59)
			f.upload("own, while a request can still run", 64)
			f.upload("later", 66)
		}},
		{"new token", func(f *formerTest) {
			old := f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.token()
			f.upload("own", 0)
			f.revoke(old)
			f.upload("later", 6)
		}},
		{"no token", func(f *formerTest) {
			f.responsible(both)
			f.responsible(onlyEve)
			f.token()
			f.upload("free", 0)
		}},
		{"new token after the clock went back", func(f *formerTest) {
			old := f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.revoke(old)
			dbtest.AsOwner(f.T, db, "UPDATE former_responsible SET removed_at = removed_at + interval '1 minute' WHERE account = $1", f.account)
			f.token()
			f.upload("free", 6)
		}},
		{"clock went back", func(f *formerTest) {
			dbtest.AsOwner(f.T, db, "UPDATE service_tokens SET created_at = clock_timestamp() + interval '1 minute' WHERE id = $1", f.token())
			f.responsible(both)
			f.responsible(onlyEve)
			f.upload("own", 0)
		}},
		{"removed twice", func(f *formerTest) {
			old := f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.revoke(old)
			f.upload("own", 6)
		}},
		{"another one is removed later", func(f *formerTest) {
			old := f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			f.revoke(old)
			f.token()
			f.responsible(Limit{Users: []string{eve}, Groups: []string{"lab"}})
			f.responsible(onlyEve)
			f.upload("later", 6)
		}},
		{"started before", func(f *formerTest) {
			f.token()
			f.upload("own", -1)
			f.responsible(both)
			f.responsible(onlyEve)
		}},
		{"turned off and on", func(f *formerTest) {
			f.token()
			f.responsible(both)
			f.responsible(onlyEve)
			for _, off := range []bool{true, false} {
				change(f.T, db, func(tx pgx.Tx) error {
					_, err := ChangeService(f.Context(), tx, f.account, ServiceChange{Disabled: &off}, operator)
					return err
				})
				f.upload("own, off "+map[bool]string{true: "yes", false: "no"}[off], 0)
			}
		}},
		{"group", func(f *formerTest) {
			f.token()
			f.responsible(Limit{Groups: []string{"ops"}})
			f.responsible(onlyEve)
			f.upload("own", 0)
		}},
		{"other group", func(f *formerTest) {
			f.token()
			f.responsible(Limit{Groups: []string{"lab"}})
			f.responsible(onlyEve)
			f.upload("free", 0)
		}},
		{"member", func(f *formerTest) {
			old := f.token()
			name, leave, _ := f.group(ben, "")
			f.responsible(Limit{Groups: []string{name}})
			f.upload("own, before", 0)
			dbtest.AsOwner(f.T, db, "INSERT INTO group_members (id, group_name, member_group) VALUES ('mbr_stays', $1, 'lab')", name)
			leave()
			f.stored(eve, ben) // and not the group lab, which is still a member
			f.upload("own, after", 0)
			f.revoke(old)
			f.upload("later", 6)
		}},
		{"member group", func(f *formerTest) {
			f.token()
			name, leave, _ := f.group("", "ops")
			f.responsible(Limit{Groups: []string{name}})
			leave()
			f.upload("own", 0)
		}},
		{"group of packstation", func(f *formerTest) {
			f.token()
			name, _, _ := f.group(ben, "")
			f.responsible(Limit{Groups: []string{name}})
			f.responsible(onlyEve)
			f.upload("own", 0)
		}},
		{"group and then member", func(f *formerTest) {
			old := f.token()
			name, leave, _ := f.group(ben, "")
			f.responsible(Limit{Groups: []string{name}})
			f.responsible(onlyEve)
			f.token()
			leave()
			f.upload("own", 0)
			f.revoke(old)
			f.upload("later", 6)
		}},
		{"deleted group", func(f *formerTest) {
			f.token()
			name, _, remove := f.group(ben, "")
			f.responsible(Limit{Groups: []string{name}})
			f.responsible(onlyEve)
			remove()
			f.upload("own", 0)
		}},
		{"never", func(f *formerTest) {
			f.token()
			f.upload("free", 0)
		}},
	} {
		f := &formerTest{T: t, db: db, eve: eve, ben: ben, name: tt.name}
		f.account = service(t, db, strings.ReplaceAll(tt.name, " ", "-"), onlyEve).ID
		tt.do(f)
	}

	rows, _ := db.Query(t.Context(), "SELECT id FROM submissions ORDER BY id")
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for who, u := range map[string]User{
		"ben": identify(t, db, auth.Token{Subject: "ben", Email: "ben@x", Groups: []string{"ops"}}), "ben, other account": identifyLocal(t, db, second), "bob": identifyLocal(t, db, bob),
	} {
		list := strings.Fields(releasable(t, db, u))
		for _, id := range all {
			f, err := ReadFile(t.Context(), db, id)
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Contains(id, ":_own") && who != "bob"
			if one, listed := u.OwnUpload(f), !slices.Contains(list, id); one != want || listed != want {
				t.Errorf("%s, %s: own upload %v, as a list %v, want %v", who, id, one, listed, want)
			}
		}
	}
}

// Without the groups claim, nobody knows whether the user was in a group that was responsible.
func TestFormerResponsibleWithUnknownGroups(t *testing.T) {
	db := dbtest.New(t)
	eve := identify(t, db, auth.Token{Subject: "eve", Email: "eve@x", Groups: []string{}}).ID
	me := auth.Token{Subject: "me", Email: "me@x"}
	bob := localUser(t, db, "bob", "bob@x")
	for _, u := range []string{identify(t, db, me).ID, bob} {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: u}); err != nil {
			t.Fatal(err)
		}
	}
	for name, direct := range map[string]bool{"group": true, "member": false} {
		f := &formerTest{T: t, db: db, name: name, account: service(t, db, name, Limit{Users: []string{eve}}).ID}
		f.token()
		if direct {
			f.responsible(Limit{Groups: []string{"ops"}})
			f.responsible(Limit{Users: []string{eve}})
		} else {
			local, leave, _ := f.group("", "ops")
			f.responsible(Limit{Groups: []string{local}})
			leave()
		}
		f.upload("file", 0)
	}
	f := &formerTest{T: t, db: db, name: "only a user", account: service(t, db, "only-a-user", Limit{Users: []string{eve}}).ID}
	f.token()
	local, _, _ := f.group(eve, "")
	f.responsible(Limit{Groups: []string{local}})
	f.responsible(Limit{Users: []string{eve}})
	f.upload("file", 0)
	for _, tt := range []struct {
		who  string
		u    User
		want string
	}{
		{"unknown", identify(t, db, me), "only_a_user:_file"},
		{"known", identify(t, db, auth.Token{Subject: "me", Email: "me@x", Groups: []string{"lab"}}), "group:_file member:_file only_a_user:_file"},
		{"in the group", identify(t, db, auth.Token{Subject: "me", Email: "me@x", Groups: []string{"ops"}}), "only_a_user:_file"},
		{"a local user", identifyLocal(t, db, bob), "group:_file member:_file only_a_user:_file"},
	} {
		var one []string
		for _, id := range []string{"group:_file", "member:_file", "only_a_user:_file"} {
			f, err := ReadFile(t.Context(), db, id)
			if err != nil {
				t.Fatal(err)
			}
			if tt.u.CanRelease(f) {
				one = append(one, id)
			}
		}
		if a, b := strings.Join(one, " "), releasable(t, db, tt.u); a != tt.want || b != tt.want {
			t.Errorf("%s: one by one %q, as a list %q, want %q", tt.who, a, b, tt.want)
		}
	}
}

// Somebody who left may never sign in again after a move of the provider, or has no email address. That must not keep the files of
// the account from everybody else, and not from a rule of the policy.
func TestFormerResponsibleRestrictsNobodyElse(t *testing.T) {
	db := dbtest.New(t)
	ben := identify(t, db, auth.Token{Subject: "ben", Groups: []string{"ops"}}).ID // without an email address
	bob, eve := localUser(t, db, "bob", "bob@x"), localUser(t, db, "eve", "eve@x")
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: bob}); err != nil {
		t.Fatal(err)
	}
	f := &formerTest{T: t, db: db, name: "file", account: service(t, db, "robot", Limit{Users: []string{eve}}).ID}
	f.token()
	f.responsible(Limit{Users: []string{ben}, Groups: []string{"ops"}})
	f.responsible(Limit{Users: []string{eve}})
	f.upload("after", 0)
	for _, sql := range []string{
		"UPDATE instance SET several_sources = true", "UPDATE users SET moved_at = clock_timestamp() WHERE subject = 'ben'", "UPDATE sources SET moved_at = clock_timestamp()", "UPDATE sources SET claim = NULL",
	} {
		dbtest.AsOwner(t, db, sql)
		file, err := ReadFile(t.Context(), db, "file:_after")
		if err != nil {
			t.Fatal(err)
		}
		u := identifyLocal(t, db, bob)
		var away bool
		if err := db.QueryRow(t.Context(), "SELECT "+Away+" FROM submissions s").Scan(&away); err != nil {
			t.Fatal(err)
		}
		if why, list := u.WhyOwn(file), releasable(t, db, u); why != "" || list != "file:_after" || away {
			t.Errorf("after %q: own upload %q, as a list %q, away %v", sql, why, list, away)
		}
	}
}

// A token that is being created at the moment of the removal is from before it.
func TestFormerResponsibleDuringANewToken(t *testing.T) {
	db := dbtest.New(t)
	eve, ben := identify(t, db, auth.Token{Subject: "eve"}).ID, identify(t, db, auth.Token{Subject: "ben"}).ID
	for name, member := range map[string]bool{"account": false, "member": true} {
		t.Run(name, func(t *testing.T) {
			f := &formerTest{T: t, db: db, name: name, account: service(t, db, name, Limit{Users: []string{eve, ben}}).ID}
			remove := func() { f.responsible(Limit{Users: []string{eve}}) }
			if member {
				group, leave, _ := f.group(ben, "")
				f.responsible(Limit{Groups: []string{group}})
				remove = leave
			}
			// With the clock an hour back, only a look at the token shows that it was there first.
			dbtest.AsOwner(t, db, `INSERT INTO former_responsible (account, user_id, removed_at) VALUES ($1, $2, clock_timestamp() + interval '1 hour')
				ON CONFLICT (account, user_id, group_name) DO UPDATE SET removed_at = excluded.removed_at`, f.account, eve)
			tx, err := db.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			token, _, err := AddToken(t.Context(), tx, f.account, NewToken{Name: "t", ExpiresAt: time.Now().Add(2 * time.Hour), Destination: Central}, operator)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); remove() }()
			select {
			case <-done:
				t.Error("the removal did not wait for the token")
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
			<-done
			var counts bool
			if err := db.QueryRow(t.Context(), "SELECT removed_at >= $2 FROM former_responsible WHERE account = $1 AND user_id = $3", f.account, token.CreatedAt, ben).Scan(&counts); err != nil || !counts {
				t.Errorf("the token is from before the removal: %v, %v", counts, err)
			}
		})
	}
}

// A token that is being created while all are revoked must not stay valid.
func TestRevokeAllDuringANewToken(t *testing.T) {
	db := dbtest.New(t)
	account := service(t, db, "robot", Limit{Users: []string{identify(t, db, auth.Token{Subject: "eve"}).ID}}).ID
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, _, err := AddToken(t.Context(), tx, account, NewToken{Name: "t", ExpiresAt: time.Now().Add(time.Hour), Destination: Central}, operator); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		change(t, db, func(tx pgx.Tx) error {
			_, err := ChangeService(t.Context(), tx, account, ServiceChange{RevokeTokens: true}, operator)
			return err
		})
	}()
	time.Sleep(300 * time.Millisecond)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-done
	if a, err := ReadService(t.Context(), db, account); err != nil || a.NextExpiry != nil {
		t.Errorf("a token is still valid until %v, %v", a.NextExpiry, err)
	}
}
