package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// signIn is a request with a token that has an email address.
func signIn(t *testing.T, db *pgxpool.Pool, name, email string) (blocked bool) {
	t.Helper()
	_, err := access.Identify(t.Context(), db, auth.Token{Issuer: "i", Subject: name, Name: name, Email: email}, false)
	if err != nil && !errors.Is(err, access.ErrBlocked) {
		t.Fatal(err)
	}
	return err != nil
}

func TestReleaseWithTheSameAddress(t *testing.T) {
	s := newScanning(t)
	s.grant("self_release", "self", "")
	id := s.waiting("CLEAN")
	signIn(t, s.db, "ada", "ada@example.org")
	signIn(t, s.db, "bob", "Ada@Example.org")

	if f := s.read("bob:leads", id); f["own_upload"] != true || f["own_upload_reason"] != "same_address" {
		t.Errorf("own upload: %v %v", f["own_upload"], f["own_upload_reason"])
	}
	a := s.release("bob:leads", id, toStaff, "")
	expect(t, "release", a, 403, "own_upload")
	if !strings.Contains(a.Body.String(), "has the same email address as one of your accounts") || strings.Contains(strings.ToLower(a.Body.String()), "example.org") {
		t.Errorf("release: %s", a.Body)
	}
	event := call(t, s, admin, "GET", "/api/v1/events?result=refused&submission_id="+id+"&limit=1", "").items()[0].(map[string]any)
	if fmt.Sprint(event["details"]) != "map[own_upload:true own_upload_reason:same_address]" {
		t.Errorf("event %v", event)
	}
	if f := s.read("eve:leads", id); f["own_upload"] != false {
		t.Errorf("somebody else: %v", f["own_upload"])
	}
	expect(t, "with the role", s.release("bob:leads,self", id, toStaff, `,"reason":"Checked"`), 202, "")
}

// Without an address, the uploader from another source can be the releaser. The answer does not say who has none.
func TestReleaseWithoutAnAddress(t *testing.T) {
	s := newScanning(t)
	s.grant("self_release", "self", "")
	first, second := s.waiting("CLEAN"), s.waiting("CLEAN")
	signIn(t, s.db, "ada", "ada@example.org")
	s.user("bob:leads")
	if f := s.read("bob:leads", first); f["own_upload"] != false {
		t.Errorf("one source: %v %v", f["own_upload"], f["own_upload_reason"])
	}
	s.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('https://other', 'other:', '')")
	dbtest.AsOwner(t, s.db, "UPDATE users SET issuer = 'https://other' WHERE id = $1", s.user("ada:staff"))

	const leads = "/api/v1/submissions?releasable=true&state=PENDING_RELEASE"
	if f := s.read("bob:leads", first); f["own_upload"] != true || f["own_upload_reason"] != "no_address" {
		t.Errorf("own upload: %v %v", f["own_upload"], f["own_upload_reason"])
	}
	if n := len(call(t, s, "bob:leads", "GET", leads, "").items()); n != 0 {
		t.Errorf("bob can release %d files", n)
	}
	a := s.release("bob:leads", first, toStaff, "")
	expect(t, "release", a, 403, "own_upload")
	if !strings.Contains(a.Body.String(), "One of your accounts, or an account of the uploader or of somebody responsible for the service account, has no email address") {
		t.Errorf("release: %s", a.Body)
	}
	expect(t, "with the role", s.release("bob:leads,self", first, toStaff, `,"reason":"Checked"`), 202, "")
	if got := s.value("SELECT details->>'own_upload_reason' FROM audit_events WHERE action = 'submission.release' AND result = 'ok'"); got != "no_address" {
		t.Errorf("event: %q", got)
	}

	signIn(t, s.db, "bob", "bob@example.org") // now both have one
	if f := s.read("bob:leads", second); f["own_upload"] != false {
		t.Errorf("both have an address: %v %v", f["own_upload"], f["own_upload_reason"])
	}
	expect(t, "both have an address", s.release("bob:leads", second, toStaff, ""), 202, "")
}

// A local user without an address can be the uploader too. They learn what is missing.
func TestReleaseByALocalUserWithoutAnAddress(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	s.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('https://other', 'other:', '')")
	var jane string
	if err := pgx.BeginFunc(t.Context(), s.db, func(tx pgx.Tx) error {
		u, _, err := access.AddLocalUser(t.Context(), tx, access.NewLocalUser{Username: "jane", Name: "Jane Doe"}, operator)
		jane = u.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.exec("UPDATE local_users SET password = 'x', secret = 'x', setup_hash = NULL, setup_expires_at = NULL")
	expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"releaser","user_id":%q}`, jane)), 201, "")
	f, err := access.ReadFile(t.Context(), s.db, id)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(email string) string {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), s.db, func(tx pgx.Tx) error {
			_, err := access.ChangeLocalUser(t.Context(), tx, jane, access.LocalUserChange{Email: &email}, operator)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		u, err := access.IdentifyLocal(t.Context(), s.db, jane, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		if u.CanRelease(f) {
			return ""
		}
		r := httptest.NewRequestWithContext(t.Context(), "POST", submissions+"/"+id+"/release", nil)
		var p *problem
		if err := (&api{Options{DB: s.db}}).refuseOwnUpload(r, caller{User: u, source: audit.Source{Actor: audit.Actor{Type: audit.User, ID: u.ID, Source: u.Source}, CorrelationID: "c"}, route: route{action: "test"}, upload: id}, f); !errors.As(err, &p) || p.status != http.StatusForbidden || p.code != "own_upload" {
			t.Fatalf("%q: %v", email, err)
		}
		return p.message
	}
	if got := refused(""); got != "Your user has no email address, so this could be your own upload. Ask an admin to add one, or somebody else to release the file." {
		t.Errorf("no address: %q", got)
	}
	if got := refused("jane@example.org"); !strings.Contains(got, "One of your accounts, or an account of the uploader") {
		t.Errorf("only the uploader has no address: %q", got)
	}
	signIn(t, s.db, "ada", "ada@example.org")
	if got := refused("ada@example.org"); !strings.Contains(got, "has the same email address as one of your accounts") {
		t.Errorf("same address: %q", got)
	}
	signIn(t, s.db, "ada", "new@example.org")
	if got := refused("other@example.org"); !strings.Contains(got, "has the same email address as one of your accounts") {
		t.Errorf("both had the address: %q", got)
	}
}

// A local user with the address of a blocked account is blocked, but an admin cannot do that to their own account.
func TestLocalUserWithTheAddressOfABlockedUser(t *testing.T) {
	s := newLocalSite(t)
	signIn(t, s.db, "ada", "ada@example.org")
	ada := text(call(t, s, "ada:staff", "GET", "/api/v1/me", ""), "id")
	root, rootJar := localAdmin(t, s, "root")
	jane, janeJar := localAdmin(t, s, "jane")
	expect(t, "block ada", call(t, s, admin, "PATCH", "/api/v1/users/"+ada, block), 200, "")
	of := func(a answer) any {
		who, _ := a.body["blocked_for"].(map[string]any)
		return who["id"]
	}
	const address = `{"email":"Ada@example.org","name":"New name"}`

	own := rootJar.send(t, s, "PATCH", localUsers+"/"+root, address, "Sec-Fetch-Site", "same-origin")
	expect(t, "the own account", own, 422, "invalid")
	if fieldsOf(own) != "email" || strings.Contains(own.Body.String(), ada) {
		t.Errorf("the own account: %s", own.Body)
	}
	expect(t, "still signed in", rootJar.call(t, s, "GET", "/api/v1/me"), 200, "")
	if u := call(t, s, admin, "GET", localUsers+"/"+root, ""); u.body["email"] != nil || u.body["name"] != "Jane Doe" || u.body["blocked"] != false {
		t.Errorf("something was written: %s", u.Body)
	}

	other := rootJar.send(t, s, "PATCH", localUsers+"/"+jane, address, "Sec-Fetch-Site", "same-origin")
	expect(t, "another account", other, 200, "")
	if other.body["blocked"] != true || other.body["blocked_by"] != nil || of(other) != ada {
		t.Errorf("another account: %s", other.Body)
	}
	expect(t, "the session of jane", janeJar.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
	if a := call(t, s, admin, "GET", "/api/v1/users/"+jane+"/access", ""); a.body["blocked"] != true || a.body["blocked_by"] != nil || of(a) != ada {
		t.Errorf("access: %s", a.Body)
	}

	expect(t, "a second address", call(t, s, admin, "PATCH", localUsers+"/"+jane, `{"email":"jane@example.org"}`), 200, "")
	if a := call(t, s, admin, "GET", "/api/v1/users/"+jane+"/access", ""); a.body["email"] != "jane@example.org" || fmt.Sprint(a.body["earlier_emails"]) != "[ada@example.org]" {
		t.Errorf("addresses: %s", a.Body)
	}

	created := call(t, s, admin, "POST", localUsers, `{"username":"new","name":"New","email":"ada@example.org"}`)
	expect(t, "create", created, 201, "")
	if who, _ := created.body["blocked_for"].(map[string]any); created.body["blocked"] != true || who["id"] != ada || who["email"] != "ada@example.org" {
		t.Errorf("create: %s", created.Body)
	}
	code := fmt.Sprintf(`{"setup_code":%q}`, text(created, "setup_code"))
	expect(t, "setup while blocked", call(t, s, "", "POST", setup, code), 400, "sign_in_failed")
	a := call(t, s, admin, "PATCH", localUsers+"/"+text(created, "id"), unblock)
	if a.Code != 200 || a.body["blocked"] != false || a.body["blocked_for"] != nil {
		t.Errorf("unblock: %s", a.Body)
	}
	expect(t, "setup after that", call(t, s, "", "POST", setup, code), 200, "")
	if a := call(t, s, admin, "PATCH", localUsers+"/"+text(created, "id"), `{"email":"ada@example.org"}`); a.body["blocked"] != false {
		t.Errorf("the same address again: %s", a.Body)
	}
}
