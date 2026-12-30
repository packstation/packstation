package access_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

// WhereReleasable, WhereReleasableJoined and CanRelease are forms of one rule. This compares them and Away, and the queries that use
// them, for every way to be connected with a file, for every kind of releaser, and for each state of the providers. The
// other tests look at one of these in detail.
func TestListAndFileAgree(t *testing.T) {
	db := dbtest.New(t)
	a, b := provider("https://a", ""), provider("https://b", "b:")
	start(t, db, a, b)
	person := func(p Provider, name, email string, groups ...string) User {
		t.Helper()
		u, err := Identify(t.Context(), db, auth.Token{Issuer: p.Issuer, Claim: p.Claim, Prefix: p.Prefix, Subject: name, Email: email, Groups: groups}, false)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	me := person(a, "me", "me@x", "ops")
	twin := person(b, "me-too", "me@x")
	carol, dave := person(a, "carol", "carol@x", "finance"), person(b, "dave", "dave@x", "b:lab")
	silent := person(b, "silent", "")
	desk, mute := localUser(t, db, "desk", "Me@x"), localUser(t, db, "mute", "")
	early := localUser(t, db, "early", "me@x") // only an earlier address is the same
	setEmail(t, db, early, "early@x")
	for name, member := range map[string][2]string{"local:ops": {"", "ops"}, "local:me": {me.ID, ""}, "local:lab": {"", "b:lab"}, "local:mute": {mute, ""}} {
		if _, err := addMember(t, db, create(t, db, name).ID, member[0], member[1]); err != nil {
			t.Fatal(err)
		}
	}

	var files []string
	upload := func(id, uploader string, groups ...string) {
		t.Helper()
		files = append(files, id)
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, $3, 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, id, uploader, append([]string{}, groups...)); err != nil {
			t.Fatal(err)
		}
	}
	accounts := map[string]string{}
	for name, who := range map[string]Limit{
		"by-me": {Users: []string{me.ID}}, "by-ops": {Groups: []string{"ops"}}, "by-local-ops": {Groups: []string{"local:ops"}}, "by-local-me": {Groups: []string{"local:me"}},
		"by-carol": {Users: []string{carol.ID}}, "by-lab": {Groups: []string{"b:lab"}}, "by-local-lab": {Groups: []string{"local:lab"}},
		"by-mute": {Users: []string{mute}}, "by-local-mute": {Groups: []string{"local:mute"}},
		"off-me": {Users: []string{me.ID}}, "off-carol": {Users: []string{carol.ID}},
	} {
		accounts[name] = service(t, db, name, who).ID
	}
	round := func(when string) {
		for name, id := range accounts {
			upload(name+when, id, "robots")
		}
		upload("me"+when, me.ID, "ops")
		upload("twin"+when, twin.ID)
		upload("desk"+when, desk)
		upload("carol"+when, carol.ID, "finance")
		upload("dave"+when, dave.ID, "b:lab")
		upload("silent"+when, silent.ID)
		upload("mute"+when, mute)
		upload("early"+when, early)
	}
	round("")
	for _, name := range []string{"off-me", "off-carol"} { // the files of a disabled account stay
		change(t, db, func(tx pgx.Tx) error {
			_, err := ChangeService(t.Context(), tx, accounts[name], ServiceChange{Disabled: new(true)}, operator)
			return err
		})
	}

	rob, small := localUser(t, db, "rob", "rob@x"), localUser(t, db, "small", "small@x")
	for _, n := range []NewGrant{
		{Role: "releaser", UserID: me.ID}, {Role: "releaser", UserID: desk}, {Role: "releaser", UserID: rob}, {Role: "releaser", UserID: mute}, {Role: "releaser", UserID: early}, {Role: "releaser", UserID: silent.ID},
		{Role: "releaser", UserID: small, Limit: &Limit{Groups: []string{"finance", "b:lab"}, Users: []string{accounts["by-me"], accounts["by-lab"], me.ID}}},
		{Role: "releaser", UserID: carol.ID, Limit: &Limit{Groups: []string{"robots", "finance"}}},
		{Role: "releaser", UserID: dave.ID}, {Role: "self_release", UserID: dave.ID},
	} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	releasers := map[string]User{ // as they were before the providers change, so that nobody comes back by signing in
		"me": person(a, "me", "me@x", "ops"), "me without groups": person(a, "me", "me@x"), "desk": identifyLocal(t, db, desk), "rob": identifyLocal(t, db, rob), "small": identifyLocal(t, db, small),
		"mute": identifyLocal(t, db, mute), "early": identifyLocal(t, db, early),
		"carol": person(a, "carol", "carol@x", "finance"), "dave with self_release": person(b, "dave", "dave@x", "b:lab"), "silent": person(b, "silent", ""), "twin, no role": twin,
	}

	// The right for own uploads only for some of them.
	releasers["me with some own"] = releasers["me"].WithScope([]Limit{{Groups: []string{"robots"}}}, SubmissionsReleaseOwn)
	releasers["silent with some own"] = releasers["silent"].WithScope([]Limit{{Users: []string{carol.ID}}, {Groups: []string{"ops"}}}, SubmissionsReleaseOwn)
	releasers["small with other own"] = releasers["small"].WithScope([]Limit{{Users: []string{carol.ID, me.ID}}}, SubmissionsReleaseOwn)

	uploads := &submission.Submissions{DB: db}
	// want has some of the releasers, in case both forms make the same mistake.
	check := func(state string, want map[string]string) {
		t.Helper()
		for _, id := range files { // Away decides whether a rule can release the file
			f, err := ReadFile(t.Context(), db, id)
			if err != nil {
				t.Fatal(err)
			}
			var away bool
			if err := db.QueryRow(t.Context(), "SELECT "+Away+" FROM submissions s WHERE s.id = $1", id).Scan(&away); err != nil || away != (f.SourceAway || f.Unconfirmed) {
				t.Errorf("%s, %s: away %t, %v, but one by one %t or %t", state, id, away, err, f.SourceAway, f.Unconfirmed)
			}
		}
		for who, u := range releasers {
			list := strings.Fields(releasable(t, db, u))
			slices.Sort(files)
			var one []string
			for _, id := range files {
				f, err := ReadFile(t.Context(), db, id)
				if err != nil {
					t.Fatal(err)
				}
				if u.CanRelease(f) {
					one = append(one, id)
				}
			}
			if !slices.Equal(one, list) { // also if a file is there twice
				t.Errorf("%s, %s: one by one %q, as a list %q", state, who, one, list)
			}
			listed, err := uploads.List(t.Context(), u, submission.Filter{Releasable: true}, nil, 1000)
			if err != nil {
				t.Fatal(err)
			}
			counts, _, err := uploads.Count(t.Context(), u, nil, true, false, 0)
			if err != nil {
				t.Fatal(err)
			}
			if n := int(counts[workflow.PendingRelease]); len(listed) != len(one) || n != len(one) {
				t.Errorf("%s, %s: %d one by one, but %d in the list and %d in the counts", state, who, len(one), len(listed), n)
			}
			if w, ok := want[who]; ok && w != strings.Join(list, " ") {
				t.Errorf("%s, %s: %q, want %q", state, who, list, w)
			}
		}
	}
	const ofA, ofB, ofMute = "by-local-me by-local-ops by-me by-ops", "by-lab by-local-lab", "by-local-mute by-mute"
	sorted := func(names string) string {
		all := strings.Fields(names)
		slices.Sort(all)
		return strings.Join(all, " ")
	}
	const others = "by-carol " + ofB + " " + ofA + " " + ofMute + " carol dave desk early me mute off-carol off-me twin"
	inUse := map[string]string{
		"rob": sorted(others), // not silent, who can be anybody at the other provider
		// She has an account at each source, so nobody without an address can be her. The twin did not name its groups, so it can be in b:lab.
		"me":                     sorted("by-carol carol dave mute off-carol silent " + ofMute),
		"small":                  "by-lab by-me carol dave me",
		"carol":                  sorted(ofB + " " + ofA + " off-me"),
		"silent":                 "dave twin", // everybody from another source can be the same person
		"mute":                   "desk early",
		"early":                  sorted("by-carol carol dave mute off-carol " + ofMute), // not silent: only an earlier address leads to b
		"twin, no role":          "",
		"me with some own":       sorted("by-carol " + ofB + " " + ofA + " " + ofMute + " carol dave mute off-carol off-me silent"), // not me, twin, desk and early
		"dave with self_release": sorted(others + " silent"),
	}
	check("both in use", inUse)
	start(t, db, a)
	check("b not in use", map[string]string{ // one provider, so an address that is missing changes nothing
		"rob": sorted("by-carol " + ofA + " " + ofMute + " carol desk early me mute off-carol off-me"), "me": sorted("by-carol carol mute off-carol " + ofMute), "small": "by-me carol me",
		"carol": sorted(ofA + " " + ofMute + " off-me"), "mute": sorted("by-carol " + ofA + " carol desk early me off-carol off-me"),
	})
	start(t, db, a, b)
	check("b back", inUse)
	moved := provider("https://a2", "")
	change(t, db, func(tx pgx.Tx) error {
		_, err := Move(t.Context(), tx, a.Issuer, moved.Issuer, operator)
		return err
	})
	start(t, db, moved, b)
	check("a moved", map[string]string{"rob": sorted(ofB + " " + ofMute + " dave desk early mute twin"), "me": sorted("dave mute silent " + ofMute), "small": "by-lab dave", "carol": ofB, "mute": "desk early"})
	for _, name := range []string{"by-ops", "by-local-ops"} {
		if err := confirm(t, db, accounts[name], version(t, db, accounts[name])); err != nil {
			t.Fatal(err)
		}
	}
	round("-later")
	twice := func(names string) string {
		all := strings.Fields(names)
		for _, n := range all {
			all = append(all, n+"-later")
		}
		return strings.Join(all, " ")
	}
	check("a moved, confirmed", map[string]string{
		"rob":   sorted(twice(ofB+" "+ofMute+" dave desk early mute twin") + " by-local-ops-later by-ops-later"),
		"me":    sorted(twice("dave mute silent " + ofMute)),
		"small": sorted(twice("by-lab dave")),
		"carol": sorted(twice(ofB) + " by-local-ops-later by-ops-later"),
	})
}
