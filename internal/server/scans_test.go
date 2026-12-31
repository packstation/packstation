package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
)

const scans = "/api/v1/scans"

// filesOf are the IDs of the files in a list of scans.
func filesOf(a answer) (ids []string) {
	for _, item := range a.items() {
		ids = append(ids, item.(map[string]any)["submission"].(map[string]any)["id"].(string))
	}
	return ids
}

func (s scanning) worker(id, name string) {
	s.Helper()
	dbtest.AsOwner(s.T, s.db, "INSERT INTO components (id, kind, name, scanners, created_at) VALUES ($1, 'worker', $2, '{clamav}', now()) ON CONFLICT (id) DO UPDATE SET removed_at = NULL", id, name)
}

// lists checks the files that somebody finds, the newest scan first.
func (s scanning) lists(who, query string, want ...string) answer {
	s.Helper()
	a := call(s.T, s, who, "GET", scans+query, "")
	expect(s.T, who+" "+query, a, 200, "")
	if got := filesOf(a); !slices.Equal(got, want) {
		s.Errorf("%s %s: got %v, want %v", who, query, got, want)
	}
	return a
}

func TestListScans(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.worker("cmp_1", "scan-1")
	first := s.upload("ada:staff", "1", toStaff)
	s.lists("bob:leads", "") // it waits
	s.scan("CLEAN")
	second := s.upload("ada:staff", "2", toStaff)
	s.scan("MALICIOUS", inspection.Finding{Code: "Eicar", Type: "malware"})
	failed := s.upload("ada:staff", "3", toStaff)
	s.scan("")
	s.scan("")

	all := s.lists("bob:leads", "", second, first)
	item := all.items()[0].(map[string]any)
	file, evidence := item["submission"].(map[string]any), item["evidence"].(map[string]any)
	uploader := file["uploader"].(map[string]any)
	if file["filename"] != "a.zip" || uploader["id"] != s.user("ada:staff") || uploader["name"] != "ada" || item["scanner"] != "clamav" ||
		evidence["verdict"] != "MALICIOUS" || !strings.Contains(fmt.Sprint(evidence["findings"]), "code:Eicar") || fmt.Sprint(item["worker"]) != "map[name:scan-1 removed:false]" {
		t.Errorf("item: %v", item)
	}
	if id := call(t, s, "bob:leads", "GET", submissions+"/"+second+"/inspections", "").items()[0].(map[string]any)["id"]; item["id"] != id {
		t.Errorf("the ID of the scan is %v here and %v on the page of the file", item["id"], id)
	}

	s.lists("bob:leads", "?verdict=CLEAN", first)
	s.lists("bob:leads", "?verdict=UNKNOWN")
	s.lists("bob:leads", "?scanner=clamav&verdict=MALICIOUS", second)
	s.lists("bob:leads", "?scanner=clam")
	for _, query := range []string{"?verdict=clean", "?since=yesterday", "?until=1", "?until=0000-01-01T00:00:00Z", "?limit=0", "?cursor=x", "?uploader=me"} {
		if a := call(t, s.plain, "bob:leads", "GET", scans+query, ""); a.Code != 400 {
			t.Errorf("%s: %d %s", query, a.Code, a.Body)
		}
	}
	expect(t, "an uploader", call(t, s, "ada:staff", "GET", scans, ""), 403, "forbidden")

	// Scanned again: both results are there.
	expect(t, "retry", call(t, s, "bob:leads", "POST", submissions+"/"+failed+"/retry", ""), 200, "")
	s.scan("SUSPICIOUS")
	s.lists("bob:leads", "", failed, second, first)
}

// The answer names its period, so that an empty list does not look as if there never was a result.
func TestPeriodOfScans(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	old := s.upload("ada:staff", "1", toStaff)
	s.scan("CLEAN")
	dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = '2026-01-31T12:00:00Z'")
	recent := s.upload("ada:staff", "2", toStaff)
	s.scan("CLEAN")

	a := s.lists("bob:leads", "", recent)
	since, err := time.Parse(time.RFC3339, text(a, "since"))
	if age := time.Since(since); err != nil || age < 30*24*time.Hour || age > 30*24*time.Hour+time.Minute || a.body["until"] != nil {
		t.Errorf("since %v, %v, until %v", a.body["since"], err, a.body["until"])
	}
	s.lists("bob:leads", "?since=2026-01-31T12:00:00Z", recent, old)
	s.lists("bob:leads", "?since=2026-01-31T12:00:01Z", recent)
	a = s.lists("bob:leads", "?until=2026-02-10T00:00:00Z", old) // 30 days before that
	if a.body["since"] != "2026-01-11T00:00:00Z" || a.body["until"] != "2026-02-10T00:00:00Z" {
		t.Errorf("since %v, until %v", a.body["since"], a.body["until"])
	}
	a = s.lists("bob:leads", "?since=2026-01-01T00:00:00Z&until=2026-01-31T12:00:00Z")
	if a.body["since"] != "2026-01-01T00:00:00Z" || a.body["next_cursor"] != nil {
		t.Errorf("empty: %s", a.Body)
	}
}

// The names are for a filter, so they come from the policy and not from the results.
func TestScannersOfScans(t *testing.T) {
	s := newScanning(t)
	scanners := func() string {
		t.Helper()
		return fmt.Sprint(s.lists("bob:leads", "").body["scanners"])
	}
	const settings = ": {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: review}\n"
	s.policy("scanners:\n  second" + settings + "  clamav" + settings + "  acme" + settings + "default: review\nexpireAfter: 24h\n")
	if got := scanners(); got != "[acme clamav second]" {
		t.Errorf("got %s", got)
	}
	s.policy(byHand)
	if got := scanners(); got != "[clamav]" {
		t.Errorf("after a change of the policy: %s", got)
	}
	s.policy("damaged")
	if got := scanners(); got != "[]" {
		t.Errorf("with a damaged policy: %s", got)
	}
	expect(t, "an uploader", call(t, s, "ada:staff", "GET", scans, ""), 403, "forbidden")
}

// A releaser with a limit sees the scans and workers of files inside it. For their own upload outside it, they are only the
// uploader.
func TestScansInsideTheLimit(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.worker("cmp_1", "scan-1")
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	inside := s.upload("fay:finance,staff", "1", toStaff)
	s.scan("CLEAN")
	outside := s.upload("ada:staff", "2", toStaff)
	s.scan("SUSPICIOUS")
	own := s.upload("rob:finance-leads,staff", "3", toStaff)
	s.scan("UNKNOWN")

	const rob = "rob:finance-leads,staff"
	defer func(n int) { access.Few = n }(access.Few)
	for _, access.Few = range []int{5000, 0} { // from their files, and from the newest scan
		s.lists("bob:leads", "", own, outside, inside)
		s.lists(rob, "", inside)
		// The same answer for results of others as for none at all.
		s.lists(rob, "?verdict=SUSPICIOUS")
		s.lists(rob, "?verdict=MALICIOUS")
		s.lists(rob, "?scanner=clamav", inside)
		s.lists(rob, "?scanner=other")
	}
	worker := func(who, id string) string {
		t.Helper()
		a := call(t, s, who, "GET", submissions+"/"+id+"/inspections", "")
		expect(t, who, a, 200, "")
		w, there := a.items()[0].(map[string]any)["worker"]
		return fmt.Sprint(w, there)
	}
	const shown, hidden = "map[name:scan-1 removed:false] true", "<nil> false"
	for _, tt := range []struct{ who, file, want string }{
		{rob, inside, shown}, {rob, own, hidden}, {"fay:finance,staff", inside, hidden}, {"bob:leads", own, shown},
	} {
		if got := worker(tt.who, tt.file); got != tt.want {
			t.Errorf("%s: worker %s, want %s", tt.who, got, tt.want)
		}
	}
	expect(t, "outside", call(t, s, rob, "GET", submissions+"/"+outside+"/inspections", ""), 404, "not_found")
}

func TestWorkersOfScans(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.upload("ada:staff", "1", toStaff)
	s.scan("CLEAN")
	worker := func(who string) string {
		t.Helper()
		a := call(t, s, who, "GET", scans, "")
		expect(t, who, a, 200, "")
		return fmt.Sprint(a.items()[0].(map[string]any)["worker"])
	}
	dbtest.AsOwner(t, s.db, "UPDATE jobs SET holder = 'cmp_none'")
	if got := worker("bob:leads"); got != "<nil>" {
		t.Errorf("unknown: %s", got)
	}
	dbtest.AsOwner(t, s.db, "UPDATE jobs SET holder = 'cmp_1'")
	s.worker("cmp_2", "scan-1") // the same name
	if got := worker("bob:leads"); got != "map[name:scan-1 removed:true]" {
		t.Errorf("a releaser: %s", got)
	}
	if got := worker(admin); got != "map[id:cmp_1 name:scan-1 removed:true]" {
		t.Errorf("an admin: %s", got)
	}
}

func TestPagesOfScans(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	var want []string
	for i := range 12 {
		if i%4 == 0 {
			want = append(want, s.upload("fay:finance,staff", fmt.Sprint(i), toStaff))
		} else {
			s.upload("ada:staff", fmt.Sprint(i), toStaff)
		}
		s.scan("CLEAN")
	}
	slices.Reverse(want)
	const rob = "rob:finance-leads,staff"
	pages := func() (got []string) {
		t.Helper()
		for cursor := ""; ; {
			a := call(t, s, rob, "GET", scans+"?limit=1"+cursor, "")
			expect(t, "page", a, 200, "")
			if len(a.items()) != 1 {
				t.Fatalf("a page with %d scans: %s", len(a.items()), a.Body)
			}
			got = append(got, filesOf(a)...)
			next := text(a, "next_cursor")
			if next == "" {
				return got
			}
			cursor = "&cursor=" + next
		}
	}
	defer func(n int) { access.Few = n }(access.Few)
	for _, access.Few = range []int{5000, 0} {
		if got := pages(); !slices.Equal(got, want) {
			t.Errorf("pages: %v, want %v", got, want)
		}
	}
	dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = (SELECT max(finished_at) FROM evidence)")
	if got := pages(); len(got) != len(want) || len(slices.Compact(slices.Sorted(slices.Values(got)))) != len(want) {
		t.Errorf("all at the same time: %v, want %v in some order", got, want)
	}

	// The rights are read again for each page.
	first := call(t, s, rob, "GET", scans+"?limit=1", "")
	next := scans + "?limit=1&cursor=" + text(first, "next_cursor")
	grant := s.value("SELECT id FROM grants WHERE group_name = 'finance-leads'")
	expect(t, "end of the role", call(t, s, admin, "DELETE", "/api/v1/grants/"+grant, ""), 204, "")
	expect(t, "without the role", call(t, s, rob, "GET", next, ""), 403, "forbidden")
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["hr"]}`)
	if a := call(t, s, rob, "GET", next, ""); a.Code != 200 || len(a.items()) != 0 {
		t.Errorf("with another limit: %d %s", a.Code, a.Body)
	}
}
