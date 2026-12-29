package attempts

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
)

func TestSearchAccounts(t *testing.T) {
	db := dbtest.New(t)
	s := SearchAccounts{DB: db, Quiet: time.Hour}
	const one, two, account = "ldaps://one", "ldaps://two", "cn=search"
	wait := func(what, server, account, password string, want time.Duration, wantStored bool) {
		t.Helper()
		got, stored, err := s.Wait(t.Context(), server, account, password)
		if err != nil || stored != wantStored || got > want || got < want-time.Minute {
			t.Errorf("%s: %s, %v, %v, want %s, %v", what, got, stored, err, want, wantStored)
		}
	}
	refused := func(password string, want time.Duration, servers ...string) {
		t.Helper()
		if got, err := s.Refused(t.Context(), servers, account, password); err != nil || got != want {
			t.Errorf("refused: %s, %v, want %s", got, err, want)
		}
	}
	text := func(sql string) (v string) {
		t.Helper()
		if err := db.QueryRow(t.Context(), sql).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	age := func(by string) {
		dbtest.AsOwner(t, db, "UPDATE search_accounts SET refused_at = refused_at - interval '"+by+"'")
	}

	if err := s.KeepQuiet(t.Context(), []string{one, two}, account, 0); err != nil { // it never locks an account
		t.Fatal(err)
	}
	wait("nothing is stored", one, account, "old", 0, false)
	refused("old", time.Hour, one)
	wait("the same password", one, account, "old", time.Hour, true)
	wait("another server", two, account, "old", 0, false)
	wait("another account", one, "cn=other", "old", 0, false)

	salt := text("SELECT salt::text FROM search_accounts WHERE server = 'ldaps://one'")
	age("59 minutes")
	wait("just before the end", one, account, "old", time.Minute, true)
	age("1 minute")
	wait("after the quiet time", one, account, "old", 0, true)
	refused("old", time.Hour, one, two)
	wait("refused again", one, account, "old", time.Hour, true)
	if got := text("SELECT string_agg(DISTINCT salt::text, ' ') FROM search_accounts"); got != salt {
		t.Error("the same password has another salt")
	}

	// One byte is the same for one password in 256, so a few are tried.
	other := ""
	for i := 0; other == "" && i < 100; i++ {
		if left, _, err := s.Wait(t.Context(), one, account, fmt.Sprint("new", i)); err != nil {
			t.Fatal(err)
		} else if left == 0 {
			other = fmt.Sprint("new", i)
		}
	}
	if other == "" {
		t.Fatal("every password counts as the refused one")
	}
	refused(other, time.Hour, one)
	if got := text("SELECT salt::text FROM search_accounts WHERE server = 'ldaps://one'"); got == salt {
		t.Error("another password has the same salt")
	}
	wait("the other server still knows the old one", two, account, "old", time.Hour, true)
	if got := text("SELECT string_agg(search_accounts::text, ' ') || max(length(hash_byte)) FROM search_accounts"); strings.Contains(got, "old") || strings.Contains(got, "new") || !strings.HasSuffix(got, "1") {
		t.Errorf("stored: %s", got)
	}

	if err := s.Accepted(t.Context(), one, account); err != nil {
		t.Fatal(err)
	}
	wait("accepted", one, account, other, 0, false)
	wait("by one server only", two, account, "old", time.Hour, true)

	closed, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := s.Wait(closed, one, account, "old"); err == nil {
		t.Error("no error without the database")
	}
	if _, err := s.Refused(closed, []string{one}, account, "old"); err == nil {
		t.Error("no error without the database")
	}
}

// The directory cannot say its lockout settings while it refuses the search account. So the last ones count.
func TestQuietTimeOfTheDirectory(t *testing.T) {
	db := dbtest.New(t)
	s := SearchAccounts{DB: db, Quiet: time.Hour}
	const server, account = "ldaps://one", "cn=search"
	for configured, want := range map[time.Duration]time.Duration{time.Hour: 24 * time.Hour, 48 * time.Hour: 48 * time.Hour} {
		s := SearchAccounts{DB: db, Quiet: configured}
		if got, err := s.Refused(t.Context(), []string{server}, account, "wrong"); err != nil || got != want {
			t.Errorf("not known, configured %s: %s, %v, want %s", configured, got, err, want)
		}
		if got, _, err := s.Wait(t.Context(), server, account, "wrong"); err != nil || got > want || got < want-time.Minute {
			t.Errorf("not known, configured %s: wait %s, %v, want %s", configured, got, err, want)
		}
	}
	for _, tt := range []struct{ known, want time.Duration }{{24 * time.Hour, 24 * time.Hour}, {30 * time.Minute, time.Hour}, {longestQuiet, longestQuiet}, {0, time.Hour}} {
		if err := s.KeepQuiet(t.Context(), []string{server, "ldaps://two"}, account, tt.known); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Refused(t.Context(), []string{server}, account, "wrong"); err != nil || got != tt.want {
			t.Errorf("known %s: %s, %v, want %s", tt.known, got, err, tt.want)
		}
		if got, _, err := s.Wait(t.Context(), server, account, "wrong"); err != nil || got > tt.want || got < tt.want-time.Minute {
			t.Errorf("known %s: wait %s, %v, want %s", tt.known, got, err, tt.want)
		}
	}
	if err := s.Accepted(t.Context(), server, account); err != nil {
		t.Fatal(err)
	}
}
