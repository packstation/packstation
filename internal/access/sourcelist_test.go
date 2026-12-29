package access_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func knownSources(t *testing.T, db *pgxpool.Pool) map[string]KnownSource {
	t.Helper()
	all, err := KnownSources(t.Context(), db, time.Now().Add(-12*time.Hour), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func nameOf(s KnownSource) string {
	if s.Name == nil {
		return "none"
	}
	return *s.Name
}

func TestKnownSources(t *testing.T) {
	db := dbtest.New(t)
	run := func(sql string, args ...any) {
		t.Helper()
		dbtest.AsOwner(t, db, sql, args...)
	}
	if all := knownSources(t, db); len(all) != 0 {
		t.Errorf("an empty database: %+v", all)
	}

	// A single provider has no row before the first sign-in.
	sso := Provider{Issuer: "https://sso", Claim: "sub", Name: "Company"}
	start(t, db, sso)
	if all := knownSources(t, db); len(all) != 0 {
		t.Errorf("before the first sign-in: %+v", all)
	}
	for _, name := range []string{"jane", "tom"} {
		if _, err := signIn(t, db, sso, name); err != nil {
			t.Fatal(err)
		}
	}
	service(t, db, "robot", Limit{Users: []string{identify(t, db, auth.Token{Claim: "sub", Subject: "jane"}).ID}})

	d1, partner := directory("d1"), Provider{Issuer: "https://partner", Claim: "sub", Prefix: "partner:", Name: "Partner"}
	d1.Name = "Lab"
	start(t, db, sso, partner, d1)
	ann, err := Identify(t.Context(), db, auth.Token{Issuer: "d1", Claim: d1.Claim, Prefix: d1.Prefix, Subject: "ann", Name: "Ann"}, false)
	if err != nil {
		t.Fatal(err)
	}
	all := knownSources(t, db)
	if s := all["https://sso"]; s.Users != 2 || !s.Addresses || s.Directory || nameOf(s) != "Company" || s.LastLookup != nil {
		t.Errorf("a provider: %+v", s)
	}
	if s := all["https://partner"]; s.Users != 0 || s.Addresses || nameOf(s) != "Partner" {
		t.Errorf("a provider without users: %+v", s)
	}
	if s := all["d1"]; s.Users != 1 || s.Addresses || !s.Directory || nameOf(s) != "Lab" || s.LastLookup != nil || s.Previous != nil {
		t.Errorf("a directory without sessions: %+v", s)
	}
	if len(all) != 3 {
		t.Errorf("service accounts are no source of people: %+v", all)
	}

	// Only an open session of an active user counts.
	looked := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
	run("INSERT INTO directory_users (user_id, looked_at, state) VALUES ($1, $2, 'active')", ann.ID, looked)
	if s := knownSources(t, db)["d1"]; s.LastLookup != nil {
		t.Errorf("a lookup without a session: %v", s.LastLookup)
	}
	run("INSERT INTO sessions (id_hash, user_id, client_id, token_at, token_expires_at, created_at, seen_at) SELECT 'a', $1::text, '', now(), now(), now(), now()", ann.ID)
	if s := knownSources(t, db)["d1"]; s.LastLookup == nil || !s.LastLookup.Equal(looked) {
		t.Errorf("an open session: %v, want %v", s.LastLookup, looked)
	}
	for _, ended := range []string{
		"UPDATE sessions SET seen_at = now() - interval '2 hours'",
		"UPDATE sessions SET seen_at = now(), created_at = now() - interval '13 hours'",
		"WITH s AS (UPDATE sessions SET created_at = now()) UPDATE directory_users SET state = 'disabled'",
	} {
		run(ended)
		if s := knownSources(t, db)["d1"]; s.LastLookup != nil {
			t.Errorf("%s: %v", ended, s.LastLookup)
		}
	}

	// The name is the last configured one, also of a source that is not in use any more.
	partner.Name = "Northwind"
	start(t, db, sso, partner, d1)
	if _, err := signIn(t, db, partner, "eva"); err != nil {
		t.Fatal(err)
	}
	start(t, db, sso)
	if s := knownSources(t, db)["https://partner"]; nameOf(s) != "Northwind" || s.Users != 1 {
		t.Errorf("not configured any more: %+v", s)
	}
	if _, err := UseProviders(t.Context(), db, nil, operator, sso, Provider{Issuer: "https://partner", Claim: "sub", Prefix: "other:", Name: "Wrong prefix"}); err != nil {
		t.Fatal(err)
	}
	if s := knownSources(t, db)["https://partner"]; nameOf(s) != "Wrong prefix" {
		t.Errorf("refused: %+v", s)
	}
}

func TestPreviousDirectory(t *testing.T) {
	db := dbtest.New(t)
	named := func(id, name string) Provider { d := directory(id); d.Name = name; return d }
	join := func(p Provider) {
		t.Helper()
		if _, err := Identify(t.Context(), db, auth.Token{Issuer: p.Issuer, Claim: p.Claim, Prefix: p.Prefix, Subject: "ann", Name: "Ann"}, false); err != nil {
			t.Fatal(err)
		}
	}
	previous := func(id string) string {
		t.Helper()
		if s := knownSources(t, db)[id]; s.Previous != nil {
			return *s.Previous
		}
		return ""
	}
	d1, d2 := named("d1", "Old"), named("d2", "New")
	start(t, db, d1)
	join(d1)
	startWith(t, db, d2)
	if s := knownSources(t, db)["d1"]; s.Successor == nil || *s.Successor != "d2" || previous("d2") != "" {
		t.Errorf("before the first sign-in: %+v", s)
	}
	if err := takeOver(t, db, d2); err != nil {
		t.Fatal(err)
	}
	if all := knownSources(t, db); previous("d2") != "d1" || previous("d1") != "" || nameOf(all["d2"]) != "New" || nameOf(all["d1"]) != "Old" || all["d1"].Successor != nil {
		t.Errorf("after it: %+v", all)
	}
	join(d2)

	// Back again, and then to a third one: the previous one is the last, not the first.
	startWith(t, db, d1)
	if err := takeOver(t, db, d1); err != nil {
		t.Fatal(err)
	}
	if got := previous("d1"); got != "d2" {
		t.Errorf("back again: %q", got)
	}
	d3 := named("d3", "Third")
	startWith(t, db, d3)
	if err := takeOver(t, db, d3); err != nil {
		t.Fatal(err)
	}
	if got := previous("d3"); got != "d1" {
		t.Errorf("the third one: %q", got)
	}
	if _, err := db.Exec(t.Context(), "UPDATE sources SET since = clock_timestamp() - interval '31 days' WHERE issuer = 'd3'"); err != nil {
		t.Fatal(err)
	}
	if got := previous("d3"); got != "" {
		t.Errorf("after 30 days: %q", got)
	}
}
