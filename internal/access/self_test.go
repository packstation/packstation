package access_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// At a release, the releaser is compared with the recipients. At a download, the recipient is compared with the releaser, whose
// permissions do not count any more. The two are written separately, so this compares each user with each other one.
func TestReleaserAndRecipient(t *testing.T) {
	db := dbtest.New(t)
	token := func(name, email string, groups []string) auth.Token {
		return auth.Token{Subject: name, Name: name, Email: email, Groups: groups}
	}
	people := map[string]auth.Token{
		"ann": token("ann", "a@x", []string{"ops"}), "bea": token("bea", "b@x", []string{"lab"}), "cat": token("cat", "", []string{}),
		"dan": token("dan", "d@x", nil), // the token does not name the groups
	}
	ids := map[string]string{"ann-local": localUser(t, db, "ann-local", "a@x"), "gil-local": localUser(t, db, "gil-local", "g@x")}
	for name, tk := range people {
		ids[name] = identify(t, db, tk).ID
	}
	// An earlier address of bea is the one of gil now.
	if _, err := db.Exec(t.Context(), "INSERT INTO user_addresses (address, user_id) VALUES ('g@x', $1)", ids["bea"]); err != nil {
		t.Fatal(err)
	}
	f := &formerTest{T: t, db: db}
	account := func(name string, l Limit) {
		ids[name] = service(t, db, name, l).ID
		f.name, f.account = name, ids[name]
	}
	cat := Limit{Users: []string{ids["cat"]}}
	account("of-ann", Limit{Users: []string{ids["ann"]}})
	account("of-ann-local", Limit{Users: []string{ids["ann-local"]}})
	account("of-ops", Limit{Groups: []string{"ops"}})
	inside, _, _ := f.group("", "ops")
	account("of-a-group-with-ops", Limit{Groups: []string{inside}})
	f.name = "with-ann"
	inside, _, _ = f.group(ids["ann"], "")
	account("of-a-group-with-ann", Limit{Groups: []string{inside}})
	account("of-ann-before", Limit{Users: []string{ids["ann"]}})
	f.token()
	f.responsible(cat)
	account("of-ops-before", Limit{Groups: []string{"ops"}})
	f.token()
	f.responsible(cat)
	account("of-ann-long-before", Limit{Users: []string{ids["ann"]}})
	f.token()
	f.responsible(cat)
	dbtest.AsOwner(t, db, "UPDATE service_tokens SET expires_at = clock_timestamp() - interval '6 minutes', created_at = created_at - interval '1 hour' WHERE user_id = $1", f.account)
	account("of-ann-without-a-token", Limit{Users: []string{ids["ann"]}})
	f.responsible(cat)

	const ofCat = " of-ann-before of-ann-long-before of-ann-without-a-token of-ops-before"
	const ofAnn = "ann ann-local of-a-group-with-ann of-a-group-with-ops of-ann of-ann-before of-ann-local of-ops of-ops-before"
	for releaser, want := range map[string]string{
		"ann": ofAnn, "ann-local": ofAnn, "bea": "bea gil-local", "gil-local": "bea gil-local", "cat": "cat" + ofCat,
		"dan": "dan of-a-group-with-ops of-ops of-ops-before",
	} {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: ids[releaser]}); err != nil {
			t.Fatal(err)
		}
		identified := func(name string) User {
			if tk, ok := people[name]; ok {
				return identify(t, db, tk)
			}
			return identifyLocal(t, db, ids[name])
		}
		same, err := identified(releaser).Among(t.Context(), db, slices.Collect(func(yield func(string) bool) {
			for _, id := range ids {
				if !yield(id) {
					return
				}
			}
		}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(t.Context(), "DELETE FROM grants"); err != nil {
			t.Fatal(err)
		}
		var atRelease, atDownload []string
		for name, id := range ids {
			if slices.Contains(same, id) {
				atRelease = append(atRelease, name)
			}
			recipient := User{ID: id, Source: Local}
			if strings.HasPrefix(name, "of-") {
				recipient.Source = Service
			}
			args := pgx.NamedArgs{"releaser": ids[releaser]}
			var other bool
			if err := db.QueryRow(t.Context(), "SELECT "+recipient.IsNot("@releaser", args), args).Scan(&other); err != nil {
				t.Fatal(err)
			}
			if !other {
				atDownload = append(atDownload, name)
			}
		}
		slices.Sort(atRelease)
		slices.Sort(atDownload)
		if a, b := strings.Join(atRelease, " "), strings.Join(atDownload, " "); a != want || b != want {
			t.Errorf("%s:\n at the release  %s\n at the download %s\n want            %s", releaser, a, b, want)
		}
	}
}
