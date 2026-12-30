package access_test

import (
	"errors"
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

func localUser(t *testing.T, db *pgxpool.Pool, username, email string) string {
	t.Helper()
	var u LocalUser
	change(t, db, func(tx pgx.Tx) (err error) {
		u, _, err = AddLocalUser(t.Context(), tx, NewLocalUser{Username: username, Email: email}, operator)
		return err
	})
	if _, err := db.Exec(t.Context(), "UPDATE local_users SET password = 'x', secret = 'x', setup_hash = NULL, setup_expires_at = NULL WHERE user_id = $1", u.ID); err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func setEmail(t *testing.T, db *pgxpool.Pool, user, email string) {
	t.Helper()
	change(t, db, func(tx pgx.Tx) error {
		_, err := ChangeLocalUser(t.Context(), tx, user, LocalUserChange{Email: &email}, operator)
		return err
	})
}

func identifyLocal(t *testing.T, db *pgxpool.Pool, user string) User {
	t.Helper()
	u, err := IdentifyLocal(t.Context(), db, user, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A person with several accounts cannot release their own upload with another one that has or had the same email address. It
// does not matter when the address was entered. The check for one file and the condition for lists are written separately.
func TestOwnUploadOfAnotherAccount(t *testing.T) {
	db := dbtest.New(t)
	me := auth.Token{Subject: "me", Email: "me@x", Groups: []string{"team", "releasers"}}
	provider, other := identify(t, db, me).ID, identify(t, db, auth.Token{Subject: "other", Email: "other@x", Groups: []string{}}).ID
	one, two, was, late, never := localUser(t, db, "one", "me@x"), localUser(t, db, "two", "ME@x"), localUser(t, db, "was", "me@x"), localUser(t, db, "late", ""), localUser(t, db, "never", "other@x")
	change(t, db, func(tx pgx.Tx) error {
		g, err := RegisterGroup(t.Context(), tx, "local:desk", "", operator)
		if err == nil {
			_, err = AddMember(t.Context(), tx, g.ID, one, "", operator)
		}
		return err
	})
	for _, n := range []NewGrant{{Role: "releaser", Group: "releasers"}, {Role: "releaser", UserID: one}, {Role: "releaser", UserID: two}, {Role: "releaser", UserID: was}, {Role: "releaser", UserID: late}, {Role: "releaser", UserID: never}} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	services := map[string]string{
		"for-provider": service(t, db, "for-provider", Limit{Users: []string{provider}}).ID, "for-one": service(t, db, "for-one", Limit{Users: []string{one}}).ID,
		"for-team": service(t, db, "for-team", Limit{Groups: []string{"team"}}).ID, "for-desk": service(t, db, "for-desk", Limit{Groups: []string{"local:desk"}}).ID,
		"for-other": service(t, db, "for-other", Limit{Users: []string{other}, Groups: []string{"others"}}).ID,
	}
	uploads := map[string]string{"provider": provider, "one": one, "two": two, "was": was, "late": late, "never": never, "other": other}
	for name, id := range services {
		uploads[name] = id
	}
	insert := func(when string) {
		t.Helper()
		for name, uploader := range uploads {
			if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
				VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, when+name, uploader); err != nil {
				t.Fatal(err)
			}
		}
	}
	insert("then:")
	setEmail(t, db, was, "")
	setEmail(t, db, late, "me@x")
	insert("later:")

	const mine = "for-desk for-one for-provider for-team late one provider two was"
	for name, tt := range map[string]struct {
		user User
		own  string // what they cannot release
	}{
		"provider": {identify(t, db, me), mine},
		"one":      {identifyLocal(t, db, one), mine},
		"two":      {identifyLocal(t, db, two), mine},
		"was":      {identifyLocal(t, db, was), mine},
		"late":     {identifyLocal(t, db, late), mine},
		"never":    {identifyLocal(t, db, never), "for-other never other"},
	} {
		list := strings.Fields(releasable(t, db, tt.user))
		for _, when := range []string{"then:", "later:"} {
			for upload := range uploads {
				want := !slices.Contains(strings.Fields(tt.own), upload)
				f, err := ReadFile(t.Context(), db, when+upload)
				if err != nil {
					t.Fatal(err)
				}
				if a, b := tt.user.CanRelease(f), slices.Contains(list, when+upload); a != want || b != want {
					t.Errorf("%s and %s%s: alone %v, in the list %v, want %v", name, when, upload, a, b, want)
				}
			}
		}
	}
	// It gives no rights: not to see the upload, and no group or role.
	u := identifyLocal(t, db, two)
	if f, _ := ReadFile(t.Context(), db, "then:provider"); u.CanOn(f, SubmissionsCancelOwn, SubmissionsReadOwn) || slices.Contains(u.Groups, "team") || slices.Contains(u.Groups, "local:desk") {
		t.Errorf("rights of the other account: %+v", u)
	}
	if _, err := grant(t, db, NewGrant{Role: "test:release-own", UserID: two}); err != nil {
		t.Fatal(err)
	}
	if f, _ := ReadFile(t.Context(), db, "then:provider"); !identifyLocal(t, db, two).CanRelease(f) || !strings.Contains(releasable(t, db, identifyLocal(t, db, two)), "then:provider") {
		t.Error("with the permission, the upload of the other account cannot be released")
	} else if !identifyLocal(t, db, two).OwnUpload(f) {
		t.Error("with the permission, the upload of the other account does not count as an own one")
	}
}

func TestLocalUserIsSeparate(t *testing.T) {
	db := dbtest.New(t)
	theirs := identify(t, db, auth.Token{Subject: "jane", Name: "local:jane", Email: "jane@x", Groups: []string{"staff"}})
	mine := localUser(t, db, "jane", "")
	for _, n := range []NewGrant{{Role: "auditor", UserID: theirs.ID}, {Role: "submitter", UserID: mine}, {Role: Admin, Group: "staff"}} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	u := identifyLocal(t, db, mine)
	if u.ID == theirs.ID || u.Can(AuditRead, AccessManage) || !u.Can(SubmissionsCreate) || strings.Join(u.Groups, " ") != Everyone || u.Source != Local {
		t.Errorf("local user: %+v", u)
	}
	if u := identify(t, db, auth.Token{Subject: "jane"}); u.ID != theirs.ID || u.Can(SubmissionsCreate) && !u.Can(AuditRead) {
		t.Errorf("user of the provider: %+v", u)
	}
	if _, err := IdentifyLocal(t.Context(), db, mine, 1, false); !errors.Is(err, ErrBlocked) {
		t.Errorf("session from before the setup: %v", err)
	}
	// Both fit, so a command on the host changes neither.
	if found, err := Block(t.Context(), db, "jane", true, operator); err != nil || len(found) != 2 || found[0].Source == found[1].Source {
		t.Errorf("block jane: %+v, %v", found, err)
	}
	if _, err := Block(t.Context(), db, mine, true, operator); err != nil {
		t.Fatal(err)
	}
	if _, err := IdentifyLocal(t.Context(), db, mine, 0, false); !errors.Is(err, ErrBlocked) {
		t.Errorf("blocked: %v", err)
	}
	identify(t, db, auth.Token{Subject: "jane"})
}

func TestBlockOnTheHostCounts(t *testing.T) {
	db := dbtest.New(t)
	admin, jane := localUser(t, db, "admin", ""), localUser(t, db, "jane", "")
	by := operator
	by.Actor.Type, by.Actor.ID, by.Actor.Name, by.Actor.Source = "user", admin, "admin", Local
	block := func(on bool) (u LocalUser, err error) {
		err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			u, err = ChangeLocalUser(t.Context(), tx, jane, LocalUserChange{Blocked: &on}, by)
			return err
		})
		return u, err
	}
	first, err := block(true)
	if err != nil || first.BlockedBy == nil || first.BlockedBy.ID != admin || *first.BlockedBy.Username != "admin" {
		t.Fatalf("blocked: %+v, %v", first, err)
	}
	if u, err := block(false); err != nil || u.Blocked || u.BlockedAt != nil || u.BlockedBy != nil {
		t.Errorf("unblocked: %+v, %v", u, err)
	}
	if first, err = block(true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if _, err := Block(t.Context(), db, jane, true, operator); err != nil {
		t.Fatal(err)
	}
	if u, err := ReadLocalUser(t.Context(), db, jane); err != nil || !u.Blocked || u.BlockedBy != nil || !u.BlockedAt.After(*first.BlockedAt) {
		t.Errorf("also blocked on the host: %+v, %v", u, err)
	}
	if u, err := block(true); err != nil || u.BlockedBy != nil {
		t.Errorf("an admin took over the block: %+v, %v", u, err)
	}
	if _, err := block(false); !errors.Is(err, ErrHostBlock) {
		t.Errorf("an admin undid the block: %v", err)
	}
}

func TestFindLocalUser(t *testing.T) {
	db := dbtest.New(t)
	identify(t, db, auth.Token{Subject: "ada"})
	jane := localUser(t, db, "jane", "")
	for who, want := range map[string]string{"jane": jane, jane: jane, "ada": "", "JANE": ""} {
		if got, err := FindLocalUser(t.Context(), db, who); got != want || (want == "") != errors.Is(err, ErrNoLocalUser) {
			t.Errorf("%s: %q, %v", who, got, err)
		}
	}
	code := "K7QF-2M9X-pl4t W3HD-6RVB-NC5S-JYGA"
	if string(SetupHash(code)) != string(SetupHash("k7qf2m9xpl4tw3hd6rvbnc5sjyga")) || string(SetupHash(code)) == string(SetupHash("K7QF")) {
		t.Error("case, spaces and hyphens make a difference")
	}
}
