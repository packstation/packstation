package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/workflow"
)

const releases = "/api/v1/releases"

// publish releases a file of ada and returns the IDs of the release and the submission.
func (s scanning) publish(name, data, audience, more string) (id, submission string) {
	s.Helper()
	call(s.T, s, "ada:staff", "GET", "/api/v1/me", "")
	a := call(s.T, s, "ada:staff", "POST", submissions, fmt.Sprintf(`{"filename":%q}`, name))
	expect(s.T, "create", a, 201, "")
	submission = text(a, "id")
	expect(s.T, "upload", call(s.T, s, "ada:staff", "PUT", contentOf(submission), data), 200, "")
	s.scan("CLEAN")
	expect(s.T, "release", s.release("bob:leads", submission, audience, more), 202, "")
	s.copied(submission, "RELEASED")
	return s.value("SELECT id FROM releases WHERE submission_id = $1", submission), submission
}

func (s scanning) user(who string) (id string) {
	s.Helper()
	return text(call(s.T, s, who, "GET", "/api/v1/me", ""), "id")
}

func download(id string) string { return releases + "/" + id + "/content" }

// events are the downloads in the audit trail, the oldest first.
func (s scanning) downloads(id string) string {
	s.Helper()
	return s.value("SELECT string_agg(concat_ws(' ', actor_name, result, details->>'step', details->>'bytes', reason), ', ' ORDER BY seq) FROM audit_events WHERE action = 'release.download' AND release_id = $1", id)
}

func TestDownload(t *testing.T) {
	s := newScanning(t)
	data := strings.Repeat("0123456789", 60000) // three parts
	kim := s.user("kim:other")
	id, submission := s.publish("report 1.pdf", data, fmt.Sprintf(`{"groups":["staff"],"users":[%q]}`, kim), `,"reason":"About Eve"`)
	sum := sha256.Sum256([]byte(data))
	digest := hex.EncodeToString(sum[:])

	for _, who := range []string{"eve:staff", "kim:other", "ada:staff,x"} {
		a := call(t, s, who, "GET", download(id), "", "Range", "bytes=0-9")
		if a.Code != 200 || a.Body.String() != data {
			t.Errorf("%s: %d with %d bytes", who, a.Code, a.Body.Len())
		}
		h := a.Header()
		if h.Get("X-Checksum-Sha256") != digest || h.Get("Content-Length") != "600000" || h.Get("Content-Type") != "application/octet-stream" ||
			h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Disposition") != `attachment; filename="report 1.pdf"` || h.Get("Cache-Control") != "no-store" {
			t.Errorf("header: %v", h)
		}
	}
	want := "eve ok start, eve ok end 600000, kim ok start, kim ok end 600000, ada ok start, ada ok end 600000"
	if got := s.downloads(id); got != want {
		t.Errorf("events: %s, log: %s", got, s.log)
	}

	// A look is not a download.
	a := call(t, s, "eve:staff", "HEAD", download(id), "")
	if a.Code != 200 || a.Body.Len() != 0 || a.Header().Get("Content-Length") != "600000" || a.Header().Get("X-Checksum-Sha256") != digest {
		t.Errorf("HEAD: %d, %v, %d bytes", a.Code, a.Header(), a.Body.Len())
	}
	if got := s.downloads(id); got != want {
		t.Errorf("events after HEAD: %s", got)
	}

	// Everybody else gets the same answer as for a release that does not exist, whatever their role is.
	twin := "ada2:leads2"
	for _, who := range []string{twin, "eve:STAFF", "eve:staf", "eve:staff-2", "ada:other", "eve:"} {
		for _, path := range []string{"", "/content"} {
			for _, method := range []string{"GET", "HEAD"} {
				if method == "HEAD" && path == "" {
					continue
				}
				there, missing := call(t, s, who, method, releases+"/"+id+path, ""), call(t, s, who, method, releases+"/rel_none"+path, "")
				clean := func(a answer) string {
					h := a.Header().Clone()
					h.Del("X-Correlation-Id")
					return strings.ReplaceAll(fmt.Sprint(a.Code, h, a.Body), a.Header().Get("X-Correlation-Id"), "")
				}
				if there.Code != 404 || clean(there) != clean(missing) {
					t.Errorf("%s %s%s: %s, but without a release %s", who, method, path, clean(there), clean(missing))
				}
			}
		}
	}
	for _, who := range []string{"bob:leads", admin} {
		expect(t, who, call(t, s, who, "GET", download(id), ""), 403, "forbidden")
		if a := call(t, s, who, "HEAD", download(id), ""); a.Code != 403 {
			t.Errorf("%s: HEAD %d", who, a.Code)
		}
	}
	if n := s.value("SELECT count(*) FROM audit_events WHERE action = 'release.download' AND result = 'refused' AND release_id = $1 AND submission_id = $2", id, submission); n != "16" {
		t.Errorf("%s refused downloads are recorded, want 16", n)
	}
	expect(t, "no token", call(t, s, "", "GET", download(id), ""), 401, "unauthenticated")

	// What the releaser wrote is only for people with releases:read.
	reader, member := call(t, s, "bob:leads", "GET", releases+"/"+id, ""), call(t, s, "ada:staff", "GET", releases+"/"+id, "")
	expect(t, "releaser", reader, 200, "")
	expect(t, "uploader", member, 200, "")
	for _, name := range []string{"audience", "evaluation_id", "policy_version", "released_by", "policy_rule", "self_release", "reason", "download_count"} {
		_, there := reader.body[name]
		if _, secret := member.body[name]; !there || secret {
			t.Errorf("%s: releaser %t, uploader %t", name, there, secret)
		}
	}
	if reader.body["downloadable"] != false || member.body["downloadable"] != true || reader.body["download_count"] != 3.0 || reader.body["reason"] != "About Eve" ||
		reader.body["self_release"] != false || reader.body["policy_rule"] != nil || reader.body["released_by"].(map[string]any)["name"] != "bob" || reader.body["submission_id"] != submission {
		t.Errorf("release: %s", reader.Body)
	}
	for _, path := range []string{releases + "/" + id, releases, submissions + "/" + submission, submissions + "/" + submission + "/history"} {
		if a := call(t, s, "ada:staff", "GET", path, ""); a.Code != 200 || strings.Contains(a.Body.String(), "About Eve") {
			t.Errorf("%s: %d %s", path, a.Code, a.Body)
		}
	}
	// By a user who is blocked.
	s.exec("UPDATE users SET blocked_at = now() WHERE id = $1", kim)
	expect(t, "blocked", call(t, s, "kim:other", "GET", download(id), ""), 401, "unauthenticated")
}

func TestDownloadForTheUploader(t *testing.T) {
	s := newScanning(t)
	id, _ := s.publish("a", "data", `{"uploader":true}`, "")
	expect(t, "somebody else", call(t, s, "eve:staff", "GET", download(id), ""), 404, "not_found")
	if a := call(t, s, "ada:other", "GET", download(id), ""); a.Code != 200 || a.Body.String() != "data" {
		t.Errorf("uploader: %d %s", a.Code, a.Body)
	}
}

// With a second provider, nobody of the first one gets what is for everyone, until an admin sets it.
func TestEveryoneAfterASecondProvider(t *testing.T) {
	s := newScanning(t)
	s.grant("submitter", "local:everyone", "")
	id, submission := s.publish("a", "data", `{"groups":["local:everyone"]}`, "")
	check := func(what string, in bool) {
		t.Helper()
		found, read, uploaded, listed := 404, 404, 403, 0
		if in {
			found, read, uploaded, listed = 200, 200, 201, 1
		}
		if a := call(t, s, "kim:other", "GET", download(id), ""); a.Code != found {
			t.Errorf("%s: download: %d %s", what, a.Code, a.Body)
		}
		if a := call(t, s, "kim:other", "GET", releases+"/"+id, ""); a.Code != read {
			t.Errorf("%s: release: %d %s", what, a.Code, a.Body)
		}
		if n := len(call(t, s, "kim:other", "GET", releases, "").items()); n != listed {
			t.Errorf("%s: %d releases in the list", what, n)
		}
		if a := call(t, s, "kim:other", "POST", submissions, `{"filename":"b"}`); a.Code != uploaded {
			t.Errorf("%s: upload: %d %s", what, a.Code, a.Body)
		}
		if a := call(t, s, "ada:staff", "GET", submissions+"/"+submission, ""); a.Code != 200 { // their own
			t.Errorf("%s: uploader: %d %s", what, a.Code, a.Body)
		}
	}
	several := func(yes bool) { dbtest.AsOwner(t, s.db, "UPDATE instance SET several_sources = $1", yes) }
	check("one provider", true)
	several(true)
	check("the second provider has no row", false)
	several(false)
	check("one provider again", true)
	s.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('second', 'second:', '')")
	check("two providers", false)
	s.exec("UPDATE sources SET claim = NULL WHERE issuer = 'second'")
	several(true)
	check("the second provider is turned off", false)
	dbtest.AsOwner(t, s.db, "UPDATE sources SET everyone = true WHERE issuer = 'i'")
	check("set", true)
	dbtest.AsOwner(t, s.db, "UPDATE sources SET everyone = false WHERE issuer = 'i'")
	check("turned off", false)
}

func TestDownloadOfAnInactiveRelease(t *testing.T) {
	s := newScanning(t)
	revoked, _ := s.publish("a", "data", toStaff, "")
	s.exec("UPDATE releases SET status = 'revoked', status_changed_at = now() WHERE id = $1", revoked)
	expired, _ := s.publish("b", "data", toStaff, "")
	// Its time has just ended, and no job has seen it yet.
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = now() WHERE id = (SELECT authorization_id FROM releases WHERE id = $1)", expired)
	for id, status := range map[string]string{revoked: "revoked", expired: "expired"} {
		for _, who := range []string{"eve:staff", "bob:leads"} {
			expect(t, status, call(t, s, who, "GET", download(id), ""), 410, "release_inactive")
			a := call(t, s, who, "GET", releases+"/"+id, "")
			if a.body["status"] != status || a.body["downloadable"] != false || a.body["destination"] != "central" {
				t.Errorf("%s for %s: %s", status, who, a.Body)
			}
		}
		if a := call(t, s, "eve:staff", "HEAD", download(id), ""); a.Code != 410 {
			t.Errorf("HEAD: %d", a.Code)
		}
		expect(t, "somebody else", call(t, s, "kim:other", "GET", download(id), ""), 404, "not_found")
	}
	if a := call(t, s, "eve:staff", "GET", releases, ""); len(a.items()) != 0 {
		t.Errorf("list: %s", a.Body)
	}
	if a := call(t, s, "eve:staff", "GET", releases+"?status=revoked&status=expired", ""); len(a.items()) != 0 {
		t.Errorf("list of inactive ones for the audience: %s", a.Body)
	}
	if a := call(t, s, "bob:leads", "GET", releases+"?status=expired", ""); names(a, "id") != expired {
		t.Errorf("list for the releaser: %s", a.Body)
	}
	if got := s.downloads(revoked); strings.Contains(got, "start") {
		t.Errorf("events: %s", got)
	}
}

func TestListReleases(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand + inGroupAllowed) // the releaser is in a group too
	first, ofFirst := s.publish("first", "1", toStaff, "")
	second, _ := s.publish("second", "2", `{"groups":["leads"]}`, "")
	third, _ := s.publish("third", "3", `{"groups":["staff","leads"]}`, "")
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	s.grant("releaser", "staff-leads", `,"uploads_from":{"groups":["staff"]}`)
	for _, tt := range []struct{ who, query, want string }{
		{"eve:staff", "", third + " " + first},
		{"eve:staff", "?status=active", third + " " + first},
		{"eve:other", "", ""},
		{"bob:leads", "", third + " " + second + " " + first},
		{"bob:leads", "?downloadable=true", third + " " + second},
		{admin, "?downloadable=true", ""},
		{admin, "?downloadable=false", third + " " + second + " " + first},
		{admin, "?status=revoked", ""},
		{"kim:finance-leads", "", ""},
		{"kim:finance-leads,staff", "", third + " " + first}, // what they can download, beyond the limit of the role
		{"kim:staff-leads", "", third + " " + second + " " + first},
		{admin, "?filename=IR", third + " " + first},
		{admin, "?filename=%25", ""},
		{admin, "?filename=ir&submission_id=" + ofFirst, first},
		{admin, "?filename=ir&downloadable=true", ""},
		{admin, "?filename=ir&status=revoked", ""},
		{"eve:staff", "?filename=ir", third + " " + first},
		{"eve:staff", "?filename=second", ""}, // it is not released to them
		{"eve:other", "?filename=ir", ""},
		{"bob:leads", "?filename=i&downloadable=true", third},
		{"kim:finance-leads", "?filename=ir", ""},
		{"bob:leads", "?received=true", third + " " + second}, // the role adds none
		{admin, "?received=true", ""},
		{admin, "?received=false&current=true", third + " " + second + " " + first},
		{admin, "?current=false", ""},
	} {
		a := call(t, s, tt.who, "GET", releases+tt.query, "")
		expect(t, tt.who, a, 200, "")
		if got := names(a, "id"); got != tt.want {
			t.Errorf("%s %s: %s, want %s", tt.who, tt.query, got, tt.want)
		}
	}
	// The limit of a role counts for one release too.
	if a := call(t, s, "kim:finance-leads,staff", "GET", releases+"/"+first, ""); a.Code != 200 || a.body["reason"] != nil || strings.Contains(a.Body.String(), "audience") {
		t.Errorf("without the right to read: %d %s", a.Code, a.Body)
	}
	expect(t, "outside the limit", call(t, s, "kim:finance-leads", "GET", releases+"/"+first, ""), 404, "not_found")

	var got []string
	for path := releases + "?limit=1"; ; {
		a := call(t, s, admin, "GET", path, "")
		got = append(got, names(a, "id"))
		next, more := a.body["next_cursor"].(string)
		if !more {
			break
		}
		path = releases + "?limit=1&cursor=" + next
	}
	if strings.Join(got, " ") != third+" "+second+" "+first {
		t.Errorf("pages: %v", got)
	}
	for _, query := range []string{"?status=gone", "?downloadable=1", "?releasable=1", "?limit=0", "?cursor=x", "?filename=", "?filename=a&filename=b", "?filename=" + strings.Repeat("a", 256), "?uploader=me", "?downloadable=true&downloadable=true", "?received=1", "?current=yes", "?current=true&current=false"} {
		expect(t, query, call(t, s, admin, "GET", releases+query, ""), 400, "bad_request")
	}
}

func TestReceivedReleases(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand + inGroupAllowed) // the releaser is in a group too
	kim := s.user("kim:other")
	set := func(id, release, authorization string) {
		t.Helper()
		dbtest.AsOwner(t, s.db, "UPDATE authorizations SET "+authorization+" WHERE id = (SELECT authorization_id FROM releases WHERE id = '"+id+"'); UPDATE releases SET "+release+" WHERE id = '"+id+"'")
	}
	const same, later = "status = status", "expires_at = now() + interval '1 year'"
	short := []string{}
	add := func(name, audience string) string {
		t.Helper()
		id, _ := s.publish(name, name, audience, `,"reason":"About Eve"`)
		short = append(short, id, name)
		return id
	}
	// Released in this order. The end of the old ones is just outside of the 30 days, the one of the others just inside.
	set(add("old-revoked", toStaff), "status = 'revoked', status_changed_at = now() - interval '30 days 1 minute'", later)
	set(add("old-expired", toStaff), "status = 'expired', status_changed_at = now()", "expires_at = now() - interval '30 days 1 minute'") // recorded late
	active := add("active", toStaff)
	set(active, same, later)
	paused := add("paused", toStaff)
	set(paused, "status = 'paused'", later)
	set(add("expired", toStaff), same, "expires_at = now() - interval '29 days 23 hours'") // nothing has recorded it
	revoked := add("revoked", fmt.Sprintf(`{"groups":["staff"],"users":[%q]}`, kim))
	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+revoked+"/revoke", `{"reason":"Use the next one"}`), 200, "")
	add("others", `{"groups":["leads"]}`)
	add("own", `{"uploader":true}`)
	last := add("last", toStaff)
	named := strings.NewReplacer(short...)

	const now, before = "last active paused revoked expired", "old-expired old-revoked"
	for _, tt := range []struct{ who, query, want string }{
		{"eve:staff", "", "last active"},
		{"eve:staff", "?current=true", "last active"},
		{"eve:staff", "?current=false", ""},
		{"eve:staff", "?received=true", now + " " + before},
		{"eve:staff", "?received=true&current=true", now},
		{"eve:staff", "?received=true&current=false", before},
		{"eve:staff", "?received=true&status=revoked", "revoked old-revoked"},
		{"eve:staff", "?received=true&status=expired&status=paused", "paused expired old-expired"},
		{"eve:staff", "?received=true&current=false&status=expired", "old-expired"},
		{"eve:staff", "?received=true&current=true&status=expired&status=active", "last active expired"},
		{"eve:staff", "?received=true&filename=OLD", before},
		{"eve:staff", "?received=true&downloadable=true", "last active"},
		{"eve:other", "?received=true", ""}, // left the group
		{"kim:other", "?received=true", "revoked"},
		{"ada:other", "?received=true", "own"},
		{"bob:leads", "?received=true", "others"},
		{"bob:leads,staff", "?received=true&current=true", "last others active paused revoked expired"},
		{"ada:leads", "?received=true", "own others"},
		{"ada:leads", "?received=true&releasable=true", ""}, // all of them are own uploads
		{"bob:leads,staff", "?received=true&releasable=true&status=active", "last others active"},
		{"eve:staff", "?received=true&submission_id=" + s.value("SELECT submission_id FROM releases WHERE id = $1", active), "active"},
		{"bob:leads", "?current=false", before},
		{"bob:leads", "?current=true", "last own others revoked expired paused active"},
	} {
		a := call(t, s, tt.who, "GET", releases+tt.query, "")
		if got := named.Replace(names(a, "id")); a.Code != 200 || got != tt.want {
			t.Errorf("%s %s: %d %s, want %s", tt.who, tt.query, a.Code, got, tt.want)
		}
		if strings.Contains(a.Body.String(), "Use the next one") || !strings.Contains(tt.who, "leads") && strings.Contains(a.Body.String(), "About Eve") {
			t.Errorf("%s %s: a reason is in the list: %s", tt.who, tt.query, a.Body)
		}
	}

	// The table for the list is never the reason to show a release. And one for another place is there, but not to download.
	dbtest.AsOwner(t, s.db, "INSERT INTO release_recipients SELECT 'group:other', released_at, release_id, destination, status, ends_at, filename FROM release_recipients WHERE release_id = '"+last+"'")
	if a := call(t, s, "eve:other", "GET", releases+"?received=true", ""); a.Code != 200 || len(a.items()) != 0 {
		t.Errorf("not in the audience: %s", a.Body)
	}
	const place = "UPDATE evaluations SET destinations = '{%[1]s}' WHERE audience->'users' ? '%[2]s'; UPDATE release_recipients SET destination = '%[1]s' WHERE recipient = 'user:%[2]s'"
	elsewhere := add("elsewhere", fmt.Sprintf(`{"users":[%q]}`, kim))
	dbtest.AsOwner(t, s.db, fmt.Sprintf(place, "lab", kim))
	for query, want := range map[string]string{"?received=true": "elsewhere revoked", "?downloadable=true": "", "": ""} {
		if a := call(t, s, "kim:other", "GET", releases+query, ""); strings.NewReplacer(short...).Replace(names(a, "id")) != want {
			t.Errorf("%s for another place than %s: %s, want %s", query, elsewhere, a.Body, want)
		}
	}
	dbtest.AsOwner(t, s.db, fmt.Sprintf(place, "central", kim))

	// One at a time. In between, one that is not on a page yet expires: it is still there, only later.
	var got []string
	for path := releases + "?received=true&limit=1"; ; {
		a := call(t, s, "eve:staff", "GET", path, "")
		got = append(got, names(a, "id"))
		next, more := a.body["next_cursor"].(string)
		if !more || len(got) > 9 {
			break
		}
		if len(got) == 1 {
			set(active, same, "expires_at = now()")
		}
		path = releases + "?received=true&limit=1&cursor=" + next
	}
	if got := named.Replace(strings.Join(got, " ")); got != "last paused revoked expired active "+before {
		t.Errorf("pages: %s", got)
	}

	// Everybody who can read the release can read why it was revoked, but not by whom.
	for _, who := range []string{"eve:staff", "kim:other", "bob:leads"} {
		a := call(t, s, who, "GET", releases+"/"+revoked, "")
		at, err := time.Parse(time.RFC3339, text(a, "revoked_at"))
		if a.body["revocation_reason"] != "Use the next one" || err != nil || time.Since(at).Abs() > time.Minute || a.body["downloadable"] != false {
			t.Errorf("%s: %s", who, a.Body)
		}
		if who != "bob:leads" && (strings.Contains(a.Body.String(), "bob") || strings.Contains(a.Body.String(), "About Eve") || strings.Contains(a.Body.String(), "audience")) {
			t.Errorf("%s: %s", who, a.Body)
		}
	}
	// The file of one that has expired was rejected later. That reason is not about the release.
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET state = 'REJECTED', state_reason = 'Not any more' WHERE id = (SELECT submission_id FROM releases WHERE id = '"+active+"')")
	for _, id := range []string{last, paused, active} {
		a := call(t, s, "eve:staff", "GET", releases+"/"+id, "")
		reason, there := a.body["revocation_reason"]
		at, also := a.body["revoked_at"]
		if !there || !also || reason != nil || at != nil {
			t.Errorf("not revoked: %s", a.Body)
		}
	}
	expect(t, "somebody else", call(t, s, "eve:other", "GET", releases+"/"+revoked, ""), 404, "not_found")
}

// Every page size gives the same list: all parts in their order, each release once, also with the same time and for two groups.
func TestPagesOfReceivedReleases(t *testing.T) {
	s := newScanning(t)
	kim := s.user("kim:staff,leads")
	want := map[string][]string{}
	for i, status := range []string{"active", "expired", "paused", "revoked", "late", "active", "paused", "expired", "revoked", "late while paused", "active", "paused"} {
		id, _ := s.publish("a", "data", []string{fmt.Sprintf(`{"groups":["staff","leads"],"users":[%q]}`, kim), `{"groups":["leads"]}`, toStaff}[i%3], "")
		end, stored, part := "1 year", status, status
		switch status {
		case "expired":
			end, part = "-1 day", "ended"
		case "late": // it has expired, and nothing has recorded it
			end, stored, part = "-1 day", "active", "ended"
		case "late while paused":
			end, stored, part = "-1 day", "paused", "ended"
		case "revoked":
			part = "ended"
		}
		// Three at the same time. The table for the list has the time in its key, so it gets new rows.
		dbtest.AsOwner(t, s.db, fmt.Sprintf(`UPDATE authorizations SET expires_at = now() + interval '%[2]s' WHERE id = (SELECT authorization_id FROM releases WHERE id = '%[1]s');
			DELETE FROM release_recipients WHERE release_id = '%[1]s';
			UPDATE releases SET status = '%[3]s', released_at = '2026-01-01'::timestamptz + interval '%[4]d hours' WHERE id = '%[1]s'`, id, end, stored, i/3))
		want[part] = append(want[part], fmt.Sprintf("%d %s", i/3, id))
	}
	all := []string{}
	for _, part := range []string{"active", "paused", "ended"} {
		slices.Sort(want[part])
		slices.Reverse(want[part])
		for _, r := range want[part] {
			all = append(all, r[2:])
		}
	}
	for _, query := range []string{"?received=true", "?received=true&current=true", "?received=true&filename=a", "?received=true&status=active&status=paused&status=revoked&status=expired"} {
		for _, limit := range []int{1, 2, 3, 5, 11, 12, 50} {
			var got []string
			for next, more := "", true; more && len(got) <= len(all); {
				a := call(t, s, "kim:staff,leads", "GET", fmt.Sprintf("%s%s&limit=%d%s", releases, query, limit, next), "")
				got = append(got, strings.Fields(names(a, "id"))...)
				next, more = a.body["next_cursor"].(string)
				next = "&cursor=" + next
			}
			if !slices.Equal(got, all) {
				t.Errorf("%s, %d at a time:\n%v, want\n%v", query, limit, got, all)
			}
		}
	}
}

// The list of a releaser has two queries. This compares its pages with the rules, for random releases and for every kind of limit.
func TestReleasesOfAReleaser(t *testing.T) { bothWays(t, testReleasesOfAReleaser) }

func testReleasesOfAReleaser(t *testing.T) {
	s := newScanning(t)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same in each run
	groups, uploaders := []string{"red", "green", "blue", "local:everyone"}, []string{s.user("una:x"), s.user("ugo:x"), s.user("uma:x")}
	people := []struct {
		who, id    string
		groups     []string
		all        bool     // can read every release
		fromGroups []string // or those of these uploaders
		fromUsers  []string
	}{
		{who: "bob:leads", groups: []string{"leads"}, all: true},
		{who: "pat:some", groups: []string{"some"}, fromGroups: []string{"red"}},
		{who: "pam:both", groups: []string{"both"}, fromGroups: []string{"green", "blue"}, fromUsers: uploaders[:1]},
		{who: "sam:some,both,red", groups: []string{"some", "both", "red"}, fromGroups: []string{"red", "green", "blue"}, fromUsers: uploaders[:1]},
		{who: "una:other", groups: []string{"other"}, fromUsers: uploaders[:2]}, // also for their own, which they cannot release
	}
	dbtest.AsOwner(t, s.db, fmt.Sprintf(`INSERT INTO grants (id, role, group_name, from_groups, from_users) VALUES
		('grt_some', 'releaser', 'some', '{red}', '{}'), ('grt_both', 'releaser', 'both', '{green,blue}', '{%s}'), ('grt_other', 'releaser', 'other', '{}', '{%s,%s}')`, uploaders[0], uploaders[0], uploaders[1]))
	for i := range people {
		people[i].id = s.user(people[i].who)
		people[i].groups = append(people[i].groups, "local:everyone")
	}
	some := func(of []string) (picked []string) {
		for _, one := range of {
			if r.IntN(3) == 0 {
				picked = append(picked, one)
			}
		}
		return picked
	}
	list := func(of []string) string { return "{" + strings.Join(of, ",") + "}" }
	type file struct {
		id, uploader, status   string
		from, toUsers, toGroup []string
		at                     int
		toUploader, ended      bool
	}
	var files []file
	var sql strings.Builder
	for i := range 200 {
		f := file{
			id: fmt.Sprintf("rel_%03d", i), uploader: uploaders[r.IntN(3)], status: release.Statuses[r.IntN(4)], from: some(groups[:3]), toGroup: some(append(groups[:3:3], "leads")),
			at: r.IntN(60), toUploader: r.IntN(4) == 0, ended: r.IntN(4) == 0,
		}
		if f.at >= 35 && r.IntN(4) > 0 { // most of the newest ones, many more than a page: una has to look at more
			f.uploader = uploaders[0]
		}
		f.toUsers = some([]string{people[1].id, people[4].id})
		if f.status == release.Expired {
			f.ended = true
		}
		audience, err := json.Marshal(workflow.Audience{Uploader: f.toUploader, Users: f.toUsers, Groups: f.toGroup})
		if err != nil {
			t.Fatal(err)
		}
		end := "1 day"
		if f.ended {
			end = "-1 day"
		}
		fmt.Fprintf(&sql, `
			INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('sub_%[1]d', '%[2]s', '%[3]s', 'f', '{central}', now(), 'RELEASED', now());
			INSERT INTO objects (id, submission_id, storage_key, digest, bytes) VALUES ('obj_%[1]d', 'sub_%[1]d', 'a%[1]d', repeat('a', 64), 1);
			INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, evaluated_at, expire_after)
				SELECT 'evl_r%[1]d', 'sub_%[1]d', false, max(version), repeat('a', 64), '{}', '{}', '%[4]s', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400 FROM policy_versions;
			INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('aut_r%[1]d', 'evl_r%[1]d', 'r', now() + interval '%[5]s');
			INSERT INTO releases (id, submission_id, authorization_id, storage_key, status, released_at, expires_at)
				SELECT '%[6]s', 'sub_%[1]d', id, 'b%[1]d', '%[7]s', '2026-01-01'::timestamptz + interval '%[8]d minutes', expires_at FROM authorizations WHERE id = 'aut_r%[1]d';`,
			i, f.uploader, list(f.from), audience, end, f.id, f.status, f.at)
		if f.ended && (f.status == release.Active || f.status == release.Paused) {
			f.status = release.Expired
		}
		files = append(files, f)
	}
	dbtest.AsOwner(t, s.db, sql.String())
	slices.SortFunc(files, func(a, b file) int { return cmp.Or(cmp.Compare(b.at, a.at), cmp.Compare(b.id, a.id)) })

	both := func(a, b []string) bool {
		return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
	}
	for _, p := range people {
		for _, status := range append([]string{"", "releasable"}, release.Statuses...) {
			var want, got []string
			for _, f := range files {
				received := f.toUploader && f.uploader == p.id || slices.Contains(f.toUsers, p.id) || both(f.toGroup, p.groups)
				limit := p.all || slices.Contains(p.fromUsers, f.uploader) || both(p.fromGroups, f.from)
				if status == "releasable" && limit && f.uploader != p.id || (limit || received && f.status == release.Active) && (status == "" || status == f.status) {
					want = append(want, f.id)
				}
			}
			query := "?limit=7"
			if status == "releasable" {
				query += "&releasable=true"
			} else if status != "" {
				query += "&status=" + status
			}
			for next, more := "", true; more && len(got) <= len(files); {
				a := call(t, s, p.who, "GET", releases+query+next, "")
				if a.Code != 200 {
					t.Fatalf("%s: %s", p.who, a.Body)
				}
				got = append(got, strings.Fields(names(a, "id"))...)
				next, more = a.body["next_cursor"].(string)
				next = "&cursor=" + next
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s, status %q: %d releases, want %d\n%v\n%v", p.who, status, len(got), len(want), got, want)
			}
			if status == release.Paused {
				if a := call(t, s, p.who, "GET", submissions+"/counts", ""); a.body["paused_releases"] != float64(len(want)) {
					t.Errorf("%s: %v paused ones in the counts, want %d", p.who, a.body["paused_releases"], len(want))
				}
			}
		}
	}
}

// The list of received files has a table of its own, and a download asks for the audience of the release. This compares the
// two for every way to be in an audience and for every status.
func TestListAndDownloadAgree(t *testing.T) {
	s := newScanning(t)
	sql := func(sql string) { t.Helper(); dbtest.AsOwner(t, s.db, sql) }
	kim, zoe := s.user("kim:other"), s.user("zoe:none")
	group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:board"}`), "id")
	for _, member := range []string{fmt.Sprintf(`{"user_id":%q}`, kim), `{"group":"staff"}`} {
		expect(t, "member", call(t, s, admin, "POST", "/api/v1/groups/"+group+"/members", member), 201, "")
	}
	name := map[string]string{}
	for _, audience := range []struct{ name, value string }{
		{"uploader", `{"uploader":true}`}, {"user", fmt.Sprintf(`{"users":[%q,%q]}`, kim, zoe)}, {"group", `{"groups":["staff"]}`}, {"board", `{"groups":["local:board"]}`},
		{"everyone", `{"groups":["local:everyone"]}`}, {"mixed", fmt.Sprintf(`{"uploader":true,"users":[%q],"groups":["staff","leads"]}`, zoe)},
	} {
		for _, status := range []string{"active", "paused", "revoked", "expired", "unrecorded"} {
			id, _ := s.publish(audience.name, "data", audience.value, "")
			name[id] = audience.name + " " + status
			if status == "expired" || status == "unrecorded" {
				sql("UPDATE authorizations SET expires_at = now() WHERE id = (SELECT authorization_id FROM releases WHERE id = '" + id + "')")
			}
			if status == "unrecorded" {
				status = "active"
			}
			sql("UPDATE releases SET status = '" + status + "' WHERE id = '" + id + "'")
		}
	}

	people := map[string]string{ // and how many audiences each one is in. Bob has released all of them.
		"ada:staff": "5", "ada:other": "3", "eve:staff": "4", "eve:": "1", "kim:other": "3", "kim:staff": "5", "zoe:none": "3", "bob:leads": "0", "bob:board": "0", "eve:STAFF": "1", admin: "1", "zed:user": "1", "zed:" + kim: "1",
	}
	check := func(what string, blocked bool) {
		t.Helper()
		for who, want := range people {
			listed, active := map[string]bool{}, map[string]bool{}
			for query, ids := range map[string]map[string]bool{"received": listed, "downloadable": active} {
				a := call(t, s, who, "GET", releases+"?limit=200&"+query+"=true", "")
				if blocked && a.Code != 401 || !blocked && a.Code != 200 {
					t.Errorf("%s, %s: list %d", what, who, a.Code)
				}
				for _, id := range strings.Fields(names(a, "id")) {
					ids[id] = true
				}
			}
			for id, name := range name {
				read, get := call(t, s, who, "GET", releases+"/"+id, "").Code, call(t, s, who, "HEAD", download(id), "").Code
				// Without releases:read, 404 is the answer to somebody who is not in the audience. With it, 403.
				if in := get == 200 || get == 409 || get == 410 && listed[id]; listed[id] != in || active[id] != (get == 200) || listed[id] && read != 200 {
					t.Errorf("%s, %s, %s: received %t, downloadable %t, but the release %d and its download %d", what, who, name, listed[id], active[id], read, get)
				}
				if get == 410 && !listed[id] && who != "bob:leads" && who != admin {
					t.Errorf("%s, %s, %s: ended, and not in the list", what, who, name)
				}
			}
			if got := fmt.Sprint(len(listed) / 5); !blocked && (got != want || len(listed)%5 != 0 || len(active)*5 != len(listed)) {
				t.Errorf("%s, %s: %d received and %d to download, want %s of each status", what, who, len(listed), len(active), want)
			}
		}
	}
	check("at first", false)
	s.exec("UPDATE users SET blocked_at = now()")
	check("blocked", true)
	s.exec("UPDATE users SET blocked_at = NULL")
	check("not blocked any more", false)

	// Who leaves a group of Packstation loses what it received, in both places.
	sql("DELETE FROM group_members")
	people = map[string]string{"kim:other": "2", "eve:staff": "3", "ada:other": "3"}
	check("without the members", false)
}

type opener func(data []byte) (io.Reader, error)

// damaged is a store whose files can be replaced when they are read.
type damaged struct {
	storage.Store
	open atomic.Pointer[opener]
}

func (s scanning) damaged() *damaged {
	d := &damaged{Store: s.releases.Store}
	s.releases.Store = d
	return d
}

func (d *damaged) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	f, err := d.Store.Open(ctx, key)
	open := d.open.Load()
	if err != nil || open == nil {
		return f, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	r, err := (*open)(data)
	return io.NopCloser(r), err
}

// Whatever is wrong with the stored file, the client never gets all of it, over HTTP/1.1 and HTTP/2.
func TestDamagedDownload(t *testing.T) {
	s := newScanning(t)
	store := s.damaged()
	server := httptest.NewUnstartedServer(s.plain)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	old := server.Client().Transport.(*http.Transport).Clone()
	old.ForceAttemptHTTP2, old.TLSClientConfig.NextProtos = false, []string{"http/1.1"}
	clients := map[string]*http.Client{"HTTP/1.1": {Transport: old}, "HTTP/2.0": server.Client()}
	defer old.CloseIdleConnections()

	changed := func(i int) opener {
		return func(data []byte) (io.Reader, error) {
			data = bytes.Clone(data)
			data[(i+len(data))%len(data)] ^= 1
			return bytes.NewReader(data), nil
		}
	}
	broken := errors.New("connection reset")
	for _, size := range []int{1, downloadPart, 2*downloadPart + 10} {
		random := letters(size)
		id, _ := s.publish("a", string(random), toStaff, "")
		get := func(t *testing.T, proto string) (status int, data []byte, err error) {
			t.Helper()
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+download(id), nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer eve:staff")
			a, err := clients[proto].Do(r)
			if err != nil {
				return 0, nil, err // the server cut the connection before the first part
			}
			defer a.Body.Close() //nolint:errcheck // it was only read
			if a.Proto != proto {
				t.Fatalf("protocol %s, want %s", a.Proto, proto)
			}
			data, err = io.ReadAll(a.Body)
			return a.StatusCode, data, err
		}
		for name, tt := range map[string]struct {
			open   opener
			reason string
		}{
			"first byte": {changed(0), "The stored file has changed."},
			"last byte":  {changed(-1), "The stored file has changed."},
			"shorter":    {func(d []byte) (io.Reader, error) { return bytes.NewReader(d[:size-1]), nil }, "The stored file has changed."},
			"longer":     {func(d []byte) (io.Reader, error) { return bytes.NewReader(append(d, 'x')), nil }, "The stored file has changed."},
			"breaks": {func(d []byte) (io.Reader, error) {
				return io.MultiReader(bytes.NewReader(d[:size-1]), failing{broken}), nil
			}, "The storage has failed."},
			"ends too early": {func(d []byte) (io.Reader, error) {
				return io.MultiReader(bytes.NewReader(d[:size-1]), failing{io.ErrUnexpectedEOF}), nil
			}, "The storage has failed."},
		} {
			for proto := range clients {
				t.Run(fmt.Sprintf("%d bytes, %s, %s", size, name, proto), func(t *testing.T) {
					store.open.Store(&tt.open)
					status, data, err := get(t, proto)
					store.open.Store(nil)
					if err == nil || len(data) > (size-1)/downloadPart*downloadPart {
						t.Errorf("%d with %d bytes, %v", status, len(data), err)
					}
					events := scanning{t, s.uploads, s.inspections}.ended(id)
					if !strings.HasPrefix(events, "failed ") || !strings.HasSuffix(events, tt.reason) {
						t.Errorf("event: %s", events)
					}
				})
			}
		}
		away := opener(func([]byte) (io.Reader, error) { return nil, broken })
		store.open.Store(&away)
		if status, _, _ := get(t, "HTTP/2.0"); status != 503 || !strings.HasPrefix(s.ended(id), "failed 0 ") {
			t.Errorf("no storage: %d, %s", status, s.ended(id))
		}
		store.open.Store(nil)
		for proto := range clients {
			if status, data, err := get(t, proto); err != nil || status != 200 || !bytes.Equal(data, random) {
				t.Errorf("%s: afterwards: %d with %d bytes, %v", proto, status, len(data), err)
			}
			s.ended(id) // the client has the last byte before the download is counted
		}
		if n := s.value("SELECT downloads || status FROM releases WHERE id = $1", id); n != "2active" {
			t.Errorf("downloads and status: %s", n)
		}
	}
}

// letters returns n letters without a pattern, the same ones each time.
func letters(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{}).Read(b)
	for i := range b {
		b[i] = 'a' + b[i]%26
	}
	return b
}

type failing struct{ error }

func (f failing) Read([]byte) (int, error) { return 0, f.error }

// ended waits for the end of the last download that has started, and returns the result, the bytes and the reason.
func (s scanning) ended(id string) string {
	s.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if v := s.value("SELECT CASE WHEN details->>'step' = 'end' THEN concat_ws(' ', result, details->>'bytes', reason) END FROM audit_events WHERE action = 'release.download' AND release_id = $1 ORDER BY seq DESC LIMIT 1", id); v != "" {
			return v
		}
	}
	s.Fatal("the end of the download was not recorded")
	return ""
}

// The file is read once more, and only if it is still wrong an error asks to look at the storage.
func TestDamagedFileIsReadAgain(t *testing.T) {
	s := newScanning(t)
	id, _ := s.publish("a", "data", toStaff, "")
	log := &lockedBuffer{}
	s.releases.Log = slog.New(slog.NewTextHandler(log, nil))
	store := s.damaged()
	for _, tt := range []struct {
		wrong int
		want  string
	}{{1, "level=WARN"}, {2, "level=ERROR"}} {
		var reads atomic.Int64
		done := make(chan struct{})
		open := opener(func(data []byte) (io.Reader, error) {
			n := reads.Add(1)
			if n == 2 {
				defer close(done)
			}
			if n <= int64(tt.wrong) {
				return strings.NewReader("evil"), nil
			}
			return bytes.NewReader(data), nil
		})
		store.open.Store(&open)
		func() {
			defer func() { _ = recover() }() // http.ErrAbortHandler
			call(t, s.plain, "eve:staff", "GET", download(id), "")
		}()
		<-done
		for end := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), tt.want) && time.Now().Before(end); time.Sleep(time.Millisecond) {
		}
		if got := log.String(); !strings.Contains(got, tt.want) || !strings.Contains(got, id) || strings.Count(got, "level=") != tt.wrong {
			t.Errorf("wrong %d times: %s", tt.wrong, got)
		}
	}
}

func TestClientLeavesDuringADownload(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = 32<<20, 64<<20 // more than any connection takes at once
	id, _ := s.publish("a", strings.Repeat("x", 32<<20), toStaff, "")
	for _, http2 := range []bool{false, true} {
		server := httptest.NewUnstartedServer(s.plain)
		server.EnableHTTP2 = http2
		server.StartTLS()
		ctx, leave := context.WithCancel(t.Context())
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+download(id), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer eve:staff")
		a, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(a.Body, make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		leave()
		_ = a.Body.Close()
		if got := s.ended(id); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, "The client did not read the whole file.") {
			t.Errorf("event: %s", got)
		}
		server.Close()
	}
	if n := s.value("SELECT downloads FROM releases"); n != "0" {
		t.Errorf("%s downloads", n)
	}
}

func TestSaveAs(t *testing.T) {
	for name, want := range map[string]string{ //nolint:gosec // names of files, no secrets
		"report 1.pdf": "report 1.pdf", "gr\u00f6\u00dfe.pdf": "gr\u00f6\u00dfe.pdf", "\u65e5\u672c.txt": "\u65e5\u672c.txt", "100%.txt": "100%.txt", "a;b='c'.txt": "a;b='c'.txt",
		`a.pdf"; filename="evil.exe`: "a.pdf_; filename=_evil.exe", "../../etc/passwd": "_._.._etc_passwd", `..\evil.exe`: "_._evil.exe", "a\r\nSet-Cookie: b": "a__Set-Cookie: b",
		"a\x00": "a_", "invoice\u202efdp.exe": "invoice_fdp.exe", "a\u200bb": "a_b", "a\u2028b": "a_b", "a\u00a0b": "a_b", "a\xffb": "a_b", "": "file", "..": "file", " . ": "file",
		".curlrc": "_curlrc", "a.b.": "a.b.",
	} {
		got := saveAs(name)
		_, params, err := mime.ParseMediaType(attachment(got))
		if got != want || err != nil || params["filename"] != want {
			t.Errorf("%q: %q, sent as %q, %v, want %q", name, got, params["filename"], err, want)
		}
	}
}

func TestAttachment(t *testing.T) {
	for name, want := range map[string]string{
		"report 1.pdf":          `attachment; filename="report 1.pdf"`,
		"gr\u00f6\u00dfe 1.pdf": `attachment; filename="gr__e 1.pdf"; filename*=utf-8''gr%C3%B6%C3%9Fe%201.pdf`,
	} {
		if got := attachment(name); got != want {
			t.Errorf("%q: %s, want %s", name, got, want)
		}
	}
}

// A client of HTTP/2 allows the server to send everything, and then reads nothing from the connection at all. The end of a
// single download cannot get through then, so the whole connection has to end.
func TestConnectionThatTakesNothing(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = 2*bigFile, 4*bigFile
	id, _ := s.publish("a", strings.Repeat("x", 2*bigFile), toStaff, "")
	server := httptest.NewUnstartedServer(nil)
	log := slog.New(slog.DiscardHandler)
	server.Config = newServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: log, stalled: time.Second}), log, time.Second)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	begin := time.Now()
	_ = openHTTP2(t, server, download(id), "eve:staff", 4*bigFile)
	if got := s.ended(id); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, "The client did not read the whole file.") || time.Since(begin) < time.Second {
		t.Errorf("after %s: %s", time.Since(begin), got)
	}
}

// openHTTP2 asks for a download, of which the client takes window bytes. It reads nothing.
func openHTTP2(t *testing.T, server *httptest.Server, path, who string, window uint32) *http2.Framer {
	t.Helper()
	dialer := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}} //nolint:gosec // the server of the test
	c, err := dialer.DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var headers bytes.Buffer
	encoder := hpack.NewEncoder(&headers)
	for _, h := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "x"}, {":path", path}, {"authorization", "Bearer " + who}} {
		_ = encoder.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
	}
	_, _ = io.WriteString(c, http2.ClientPreface)
	frames := http2.NewFramer(c, c)
	_ = frames.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
	if window > 65535 { // what a connection takes at first
		_ = frames.WriteWindowUpdate(0, window)
	}
	if err := frames.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: headers.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	return frames
}

// What allows a download ends while its request waits for a lock. The answer is the one that a new request gets.
func TestDownloadThatWaits(t *testing.T) {
	s := newScanning(t)
	eve := s.user("eve:")
	group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:board"}`), "id")
	const ofUser, ofRelease = "SELECT pg_advisory_xact_lock(hashtextextended('user ' || $1, 0)) WHERE $2 <> ''", "SELECT pg_advisory_xact_lock(hashtextextended('release ' || $2, 0)) WHERE $1 <> ''"
	const leaves, expires, revoked = "DELETE FROM group_members WHERE user_id = $1 AND $2 <> ''",
		"UPDATE authorizations SET expires_at = clock_timestamp() WHERE $1 <> '' AND id = (SELECT authorization_id FROM releases WHERE id = $2)",
		"UPDATE releases SET status = 'revoked' WHERE id = $2 AND $1 <> ''"
	for _, tt := range []struct {
		name, lock, change string // both get the user and the release
		status             int
	}{
		{"left the group, waits for the user", ofUser, leaves, 404},
		{"left the group, waits for the release", ofRelease, leaves, 404},
		{"expired, waits for the user", ofUser, expires, 410},
		{"expired, waits for the release", ofRelease, expires, 410},
		{"revoked, waits for the release", ofRelease, revoked, 410},
		{"blocked, waits for the user", ofUser, "UPDATE users SET blocked_at = now() WHERE id = $1 AND $2 <> ''", 401},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := s
			s.T = t
			call(t, s, admin, "POST", "/api/v1/groups/"+group+"/members", fmt.Sprintf(`{"user_id":%q}`, eve)) // again, if they have left
			id, _ := s.publish("a", "data", `{"groups":["local:board"]}`, "")
			expect(t, "before", call(t, s, "eve:", "GET", download(id), ""), 200, "")
			tx, err := s.db.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // only if the test has failed
			if _, err := tx.Exec(t.Context(), tt.lock, eve, id); err != nil {
				t.Fatal(err)
			}
			waited := make(chan answer, 1)
			go func() { waited <- call(t, s.plain, "eve:", "GET", download(id), "") }()
			for end := time.Now().Add(20 * time.Second); s.value("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'advisory'") == "0"; time.Sleep(5 * time.Millisecond) {
				if len(waited) > 0 || time.Now().After(end) {
					t.Fatal("the request does not wait")
				}
			}
			dbtest.AsOwner(t, s.db, tt.change, eve, id)
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
			if a := <-waited; a.Code != tt.status {
				t.Errorf("the request that waited: %d %s, want %d", a.Code, a.Body, tt.status)
			}
			if a := call(t, s, "eve:", "GET", download(id), ""); a.Code != tt.status {
				t.Errorf("a new request: %d %s, want %d", a.Code, a.Body, tt.status)
			}
		})
	}
}

// Somebody outside the audience hangs up before the refusal is recorded. It is recorded all the same.
func TestHangUpBeforeARefusal(t *testing.T) {
	s := newScanning(t)
	id, _ := s.publish("a", "data", toStaff, "")
	s.user("kim:other")
	server := httptest.NewServer(s.plain)
	defer server.Close()
	dbtest.AsOwner(t, s.db, "GRANT TRUNCATE ON audit_events TO PUBLIC") // so that the test can lock the table
	tx, err := s.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // only if the test has failed
	if _, err := tx.Exec(t.Context(), "LOCK TABLE audit_events IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+download(id), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer kim:other")
	left := make(chan struct{})
	go func() {
		defer close(left)
		if a, err := server.Client().Do(r); err == nil {
			_ = a.Body.Close()
			t.Error("there was an answer before the record")
		}
	}()
	for end := time.Now().Add(20 * time.Second); s.value("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'relation'") == "0"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the record does not wait")
		}
	}
	leave()
	<-left
	time.Sleep(100 * time.Millisecond) // for the server to notice it
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); s.downloads(id) == "" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	if got := s.downloads(id); got != "kim refused" {
		t.Errorf("events: %q", got)
	}
}

// A client that takes all but the last byte has the file. The audit trail must not say less than what they have.
func TestBytesOfACutDownload(t *testing.T) {
	const size = 60_000 // in two steps. A connection takes 65535 bytes at first.
	s := newScanning(t)
	s.releases.Downloaded = func(bytes int64) { t.Errorf("%d bytes count as complete", bytes) }
	id, _ := s.publish("a", strings.Repeat("x", size), toStaff, "")
	server := httptest.NewUnstartedServer(s.plain)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	frames := openHTTP2(t, server, download(id), "eve:staff", size-1)
	for got := 0; got < size-1; {
		f, err := frames.ReadFrame()
		if err != nil {
			t.Fatalf("after %d bytes: %v", got, err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = frames.WriteSettingsAck()
			}
		case *http2.DataFrame:
			got += len(f.Data())
		}
	}
	_ = frames.WriteRSTStream(1, http2.ErrCodeCancel)
	if got := s.ended(id); got != fmt.Sprintf("failed %d The client did not read the whole file.", size) {
		t.Errorf("event: %s", got)
	}
}

// The server stops during a slow download and cuts it. The end is recorded before the server is gone.
func TestStopDuringADownload(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
	id, _ := s.publish("a", strings.Repeat("x", bigFile), toStaff, "")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The record takes a while, so that a server that does not wait for it is gone before.
	dbtest.AsOwner(t, s.db, `CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$;
		CREATE TRIGGER slow BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.details->>'step' = 'end') EXECUTE FUNCTION slow()`)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	stopped := make(chan error, 1)
	go func() { stopped <- run(ctx, ln, nil, s.plain, slog.New(slog.DiscardHandler), 100*time.Millisecond) }()
	openDownload(t, slowClient(t, &http.Transport{}), "http://"+ln.Addr().String()+download(id), "eve:staff") //nolint:bodyclose // openDownload closes it at the end
	stop()
	if err := <-stopped; !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the server has stopped with %v", err)
	}
	if got := s.downloads(id); !strings.Contains(got, "failed end") {
		t.Errorf("events: %s", got)
	}
}

// Many at the same time: each one is complete, and all are counted.
func TestParallelDownloads(t *testing.T) {
	s := newScanning(t)
	data := strings.Repeat("0123456789abcdef", 1<<16)
	id, _ := s.publish("a", data, toStaff, "")
	server := httptest.NewServer(s.plain)
	defer server.Close()
	const n = 40
	results := make(chan error, n)
	for range n {
		go func() {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+download(id), nil)
			if err != nil {
				results <- err
				return
			}
			r.Header.Set("Authorization", "Bearer eve:staff")
			a, err := http.DefaultClient.Do(r)
			if err != nil {
				results <- err
				return
			}
			defer a.Body.Close() //nolint:errcheck // it was only read
			got, err := io.ReadAll(a.Body)
			if err == nil && string(got) != data {
				err = fmt.Errorf("%d with %d bytes", a.StatusCode, len(got))
			}
			results <- err
		}()
	}
	for range n {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	for end := time.Now().Add(10 * time.Second); s.value("SELECT downloads FROM releases") != fmt.Sprint(n); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s downloads are counted, want %d", s.value("SELECT downloads FROM releases"), n)
		}
	}
	if got := strings.Split(s.downloads(id), ", "); len(got) != 2*n || slices.ContainsFunc(got, func(e string) bool { return !strings.Contains(e, "ok") }) {
		t.Errorf("%d events", len(got))
	}
}

// slowClient takes little from a connection before somebody reads the answer.
func slowClient(t *testing.T, tr *http.Transport) *http.Client {
	t.Helper()
	tr = tr.Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err == nil {
			err = c.(*net.TCPConn).SetReadBuffer(256 << 10)
		}
		return c, err
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// openDownload starts a download and reads only the header.
func openDownload(t *testing.T, client *http.Client, url, who string) *http.Response {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+who)
	a, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Body.Close() })
	return a
}

const bigFile = 10 << 20 // more than a connection of slowClient takes

// Each place for a download is free again, however its download ends. All of them together need no connection to the
// database while they send.
func TestPlacesForDownloads(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
	data := strings.Repeat("x", bigFile)
	id, _ := s.publish("a", data, toStaff, "")
	store := s.damaged()
	server := httptest.NewServer(s.plain)
	t.Cleanup(server.Close) // after the bodies are closed
	client, url := slowClient(t, server.Client().Transport.(*http.Transport)), server.URL+download(id)
	starts := func() string {
		return s.value("SELECT count(*) FROM audit_events WHERE action = 'release.download' AND details->>'step' = 'start'")
	}
	refused := func(who string, status int, part string) {
		t.Helper()
		before := starts()
		a := openDownload(t, client, url, who) //nolint:bodyclose // openDownload closes it at the end
		body, _ := io.ReadAll(io.LimitReader(a.Body, 1000))
		if a.StatusCode != status || a.Header.Get("Retry-After") == "" || !strings.Contains(string(body), part) || starts() != before {
			t.Fatalf("one too many of %s: %d %.200s", who, a.StatusCode, body)
		}
	}
	ofUser := func() {
		t.Helper()
		refused("eve:staff", 429, `"limit":{"name":"running_downloads","max":100,"used":100}`)
	}
	// get repeats a download until it has a place.
	get := func(who string) io.ReadCloser {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			a := openDownload(t, client, url, who) //nolint:bodyclose // openDownload closes it at the end
			if a.StatusCode == 200 {
				return a.Body
			}
			if time.Now().After(end) {
				t.Fatalf("no place is free again: %d", a.StatusCode)
			}
		}
	}

	var running []io.ReadCloser
	for range maxUserDownloads {
		running = append(running, get("eve:staff"))
	}
	ofUser()
	if a := call(t, s.plain, "eve:staff", "HEAD", download(id), ""); a.Code != 200 {
		t.Errorf("HEAD: %d", a.Code)
	}
	for range maxDownloadsAll - maxUserDownloads {
		running = append(running, get("kim:staff"))
	}
	refused("ada:staff", 503, `"unavailable"`)
	ofUser()
	if stat := s.db.Stat(); stat.AcquiredConns() != 0 || int(stat.MaxConns()) >= maxDownloadsAll {
		t.Errorf("%d of %d connections to the database are in use", stat.AcquiredConns(), stat.MaxConns())
	}
	expect(t, "another request", call(t, s.plain, "ada:staff", "GET", releases, ""), 200, "")

	// The client leaves.
	_ = running[0].Close()
	running = append(running, get("eve:staff"))
	ofUser()

	// The storage fails before the first byte, later, or returns something else.
	_ = running[1].Close()
	for i, open := range []opener{
		func([]byte) (io.Reader, error) { return nil, errors.New("connection refused") },
		func(d []byte) (io.Reader, error) {
			return io.MultiReader(bytes.NewReader(d[:10]), failing{errors.New("connection reset")}), nil
		},
		func([]byte) (io.Reader, error) { return strings.NewReader("evil"), nil },
	} {
		store.open.Store(&open)
		for range 2 {
			s.fail(t, client, url, i)
		}
	}
	store.open.Store(nil)
	running = append(running, get("eve:staff"))
	ofUser()

	// A download that ends before the next check is complete, and its place is free.
	s.exec("UPDATE releases SET status = 'revoked' WHERE id = $1", id)
	if got, err := io.ReadAll(running[2]); err != nil || string(got) != data {
		t.Errorf("a running download after the revoke: %d bytes, %v", len(got), err)
	}
	s.exec("UPDATE releases SET status = 'active' WHERE id = $1", id)
	get("eve:staff")
	ofUser()
}

// fail sends downloads until one of them has a place, and expects that it fails.
func (s scanning) fail(t *testing.T, client *http.Client, url string, what int) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer eve:staff")
		a, err := client.Do(r)
		if err != nil {
			return // cut before the header
		}
		_, err = io.Copy(io.Discard, a.Body)
		_ = a.Body.Close()
		if a.StatusCode == 503 || err != nil {
			return
		}
		if a.StatusCode != 429 {
			t.Fatalf("failure %d: %d, %v", what, a.StatusCode, err)
		}
	}
	t.Fatalf("failure %d: no place is free again", what)
}

// The right to a download ends while the client takes nothing. The download is cut at the next check, and the audit trail
// says why. This frees its place.
func TestRunningDownloadEnds(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 20*bigFile
	eve := s.user("eve:")
	group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:board"}`), "id")
	servers := map[string]*httptest.Server{}
	for _, version := range []string{"HTTP/1.1", "HTTP/2.0"} {
		server := httptest.NewUnstartedServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), recheck: 50 * time.Millisecond}))
		server.EnableHTTP2 = version == "HTTP/2.0"
		server.StartTLS()
		t.Cleanup(server.Close)
		servers[version] = server
	}
	for _, tt := range []struct{ name, change, undo, reason string }{
		{"revoked", "UPDATE releases SET status = 'revoked' WHERE id = '$release'", "", "The release was revoked or has expired."},
		{"expired", "UPDATE authorizations SET expires_at = clock_timestamp() WHERE id = (SELECT authorization_id FROM releases WHERE id = '$release')", "", "The release was revoked or has expired."},
		{"left the group", "DELETE FROM group_members WHERE user_id = '$user'", "", "The user is no longer in the audience."},
		{"blocked", "UPDATE users SET blocked_at = now() WHERE id = '$user'", "UPDATE users SET blocked_at = NULL", "The user was blocked, or their sign-in is no longer valid."},
		{"restore mode", "UPDATE instance SET restored_at = now(), finished_at = NULL", "UPDATE instance SET finished_at = now()", "Restore mode was turned on."},
		{"no answer", "ALTER TABLE group_members RENAME TO away", "ALTER TABLE away RENAME TO group_members", "The database did not answer."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := s
			s.T = t
			call(t, s, admin, "POST", "/api/v1/groups/"+group+"/members", fmt.Sprintf(`{"user_id":%q}`, eve)) // again, if they have left
			id, _ := s.publish("a", strings.Repeat("x", bigFile), `{"groups":["local:board"]}`, "")
			running := map[string]io.Reader{}
			for version, server := range servers {
				a := openDownload(t, slowClient(t, server.Client().Transport.(*http.Transport)), server.URL+download(id), "eve:") //nolint:bodyclose // openDownload closes it at the end
				if a.StatusCode != 200 || a.Proto != version {
					t.Fatalf("%s: %s, %d", version, a.Proto, a.StatusCode)
				}
				running[version] = a.Body
			}
			time.Sleep(200 * time.Millisecond) // a few checks
			if got := s.downloads(id); got != "eve ok start, eve ok start" {
				t.Fatalf("before the change: %s", got)
			}
			dbtest.AsOwner(t, s.db, strings.NewReplacer("$user", eve, "$release", id).Replace(tt.change))
			if tt.undo != "" {
				defer dbtest.AsOwner(t, s.db, tt.undo)
			}
			ends := func() int { return strings.Count(s.downloads(id), " end ") }
			for end := time.Now().Add(20 * time.Second); ends() < 2 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			}
			if got := s.downloads(id); strings.Count(got, tt.reason) != 2 || strings.Count(got, "failed end") != 2 {
				t.Errorf("events: %s", got)
			}
			for version, body := range running {
				if n, err := io.Copy(io.Discard, body); err == nil || n == bigFile {
					t.Errorf("%s: the client got %d bytes, %v", version, n, err)
				}
			}
		})
	}
}

// The token of a service account expires during a download.
func TestTokenExpiresDuringADownload(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
	call(t, s, "ops:ops", "GET", "/api/v1/me", "")
	account := text(call(t, s, admin, "POST", services, `{"name":"fetch","responsible":{"groups":["ops"]}}`), "id")
	_, token := newToken(t, s, account, "")
	id, _ := s.publish("a", strings.Repeat("x", bigFile), fmt.Sprintf(`{"users":[%q]}`, account), "")
	server := httptest.NewServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), recheck: 50 * time.Millisecond}))
	t.Cleanup(server.Close)
	a := openDownload(t, slowClient(t, server.Client().Transport.(*http.Transport)), server.URL+download(id), token) //nolint:bodyclose // openDownload closes it at the end
	if a.StatusCode != 200 {
		t.Fatalf("status %d", a.StatusCode)
	}
	dbtest.AsOwner(t, s.db, "UPDATE service_tokens SET expires_at = clock_timestamp()")
	if got := s.ended(id); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, "their sign-in is no longer valid.") {
		t.Errorf("event: %s", got)
	}
}

// ending refuses all tokens once they have expired.
type ending struct {
	tokens
	expired atomic.Bool
}

func (e *ending) Verify(ctx context.Context, raw string) (auth.Token, error) {
	if e.expired.Load() {
		return auth.Token{}, errors.New("the token has expired")
	}
	return e.tokens.Verify(ctx, raw)
}

// The groups of the identity provider are those of the newest token that names any. That a token expires does not matter.
func TestSignInDuringADownload(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
	id, _ := s.publish("a", strings.Repeat("x", bigFile), toStaff, "")
	verifier := &ending{}
	server := httptest.NewServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: verifier, Log: slog.New(slog.DiscardHandler), recheck: 50 * time.Millisecond}))
	t.Cleanup(server.Close)
	client := slowClient(t, server.Client().Transport.(*http.Transport))

	a := openDownload(t, client, server.URL+download(id), "eve:staff") //nolint:bodyclose // openDownload closes it at the end
	s.user("eve:")                                                     // a token without the claim says nothing about the groups
	verifier.expired.Store(true)
	expect(t, "a new request", call(t, server.Config.Handler, "eve:staff", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	time.Sleep(500 * time.Millisecond) // some checks
	if n, err := io.Copy(io.Discard, a.Body); err != nil || n != bigFile {
		t.Errorf("after the end of the token: %d bytes, %v", n, err)
	}
	if got := s.ended(id); got != fmt.Sprintf("ok %d", bigFile) {
		t.Errorf("event: %s", got)
	}

	verifier.expired.Store(false)
	b := openDownload(t, client, server.URL+download(id), "eve:staff") //nolint:bodyclose // openDownload closes it at the end
	if b.StatusCode != 200 {
		t.Fatalf("status %d", b.StatusCode)
	}
	s.user("eve:other")
	if got := s.ended(id); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, "The user is no longer in the audience.") {
		t.Errorf("event: %s", got)
	}
}

func TestLongestDownload(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
	id, _ := s.publish("a", strings.Repeat("x", bigFile), toStaff, "")
	server := httptest.NewServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), longest: 300 * time.Millisecond}))
	t.Cleanup(server.Close)
	begin := time.Now()
	openDownload(t, slowClient(t, server.Client().Transport.(*http.Transport)), server.URL+download(id), "eve:staff") //nolint:bodyclose // openDownload closes it at the end
	if got := s.ended(id); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, "The download took longer than 12 hours.") || time.Since(begin) < 300*time.Millisecond {
		t.Errorf("after %s: %s", time.Since(begin), got)
	}
}

// deadlines keeps the last deadline of a connection.
type deadlines struct {
	http.ResponseWriter
	last time.Time
}

func (d *deadlines) SetWriteDeadline(at time.Time) error {
	d.last = at
	return nil
}

// A cut can come just before the next part begins. That must not get a new minute.
func TestNoMoreTimeAfterACut(t *testing.T) {
	d := &deadlines{ResponseWriter: httptest.NewRecorder()}
	s := &sending{connection: http.NewResponseController(d), stalled: time.Minute}
	if s.extend(); time.Until(d.last) < 50*time.Second {
		t.Errorf("the client has %s for the first part", time.Until(d.last))
	}
	s.extended = time.Time{}
	s.cut()
	if s.extend(); time.Until(d.last) > 0 {
		t.Errorf("the client has %s after the cut", time.Until(d.last))
	}
}

// A download that is still allowed is complete after many checks, also if the database fails now and then.
func TestRunningDownloadGoesOn(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
	eve := s.user("eve:")
	group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:board"}`), "id")
	expect(t, "member", call(t, s, admin, "POST", "/api/v1/groups/"+group+"/members", fmt.Sprintf(`{"user_id":%q}`, eve)), 201, "")
	data := string(bytes.Repeat([]byte("0123456789abcdef"), bigFile/16))
	id, _ := s.publish("a", data, `{"groups":["local:board"]}`, "")
	server := httptest.NewServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.NewTextHandler(t.Output(), nil)), recheck: 20 * time.Millisecond}))
	t.Cleanup(server.Close)
	a := openDownload(t, slowClient(t, server.Client().Transport.(*http.Transport)), server.URL+download(id), "eve:") //nolint:bodyclose // openDownload closes it at the end

	// Four checks fail, and the fifth does not.
	dbtest.AsOwner(t, s.db, `
		CREATE SEQUENCE checks;
		CREATE FUNCTION fails() RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
			IF current_setting('test.counted', true) IS DISTINCT FROM 'yes' THEN -- once in a transaction
				PERFORM set_config('test.counted', 'yes', true);
				IF nextval('checks') % 5 <> 0 THEN RAISE 'no'; END IF;
			END IF;
			RETURN true;
		END $$;
		ALTER TABLE group_members RENAME TO real_members;
		CREATE VIEW group_members AS SELECT * FROM real_members WHERE fails();
		GRANT SELECT ON group_members, checks TO PUBLIC`)
	for end := time.Now().Add(30 * time.Second); s.value("SELECT last_value > 30 FROM checks") != "true"; time.Sleep(5 * time.Millisecond) {
		if got := s.downloads(id); got != "eve ok start" || time.Now().After(end) {
			t.Fatalf("events: %s", got)
		}
	}
	if got, err := io.ReadAll(a.Body); err != nil || string(got) != data {
		t.Errorf("%d bytes, %v", len(got), err)
	}
	if got := s.ended(id); got != fmt.Sprintf("ok %d", bigFile) {
		t.Errorf("event: %s", got)
	}
}

// A client that reads nothing loses its place. One that reads slowly keeps it, also for longer than this time.
func TestStalledDownload(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP/2: %t", http2), func(t *testing.T) {
			t.Parallel()
			s := newScanning(t)
			s.files.MaxBytes, s.files.MaxUserBytes = bigFile, 4*bigFile
			id, _ := s.publish("a", strings.Repeat("x", bigFile), toStaff, "")
			const stalled = 2 * time.Second
			server := httptest.NewUnstartedServer(Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), stalled: stalled}))
			server.EnableHTTP2 = http2
			server.StartTLS()
			t.Cleanup(server.Close)
			client := slowClient(t, server.Client().Transport.(*http.Transport))

			begin := time.Now()
			a := openDownload(t, client, server.URL+download(id), "eve:staff") //nolint:bodyclose // openDownload closes it at the end
			got := s.ended(id)
			if took := time.Since(begin); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, "The client did not read the whole file.") || took < stalled {
				t.Errorf("after %s: %s", took, got)
			}
			if n, err := io.Copy(io.Discard, a.Body); err == nil || n == bigFile {
				t.Errorf("the client got %d bytes, %v", n, err)
			}

			begin = time.Now()
			a = openDownload(t, client, server.URL+download(id), "eve:staff") //nolint:bodyclose // openDownload closes it at the end
			n := 0
			for buf := make([]byte, 1<<20); n < bigFile; time.Sleep(stalled / 4) {
				m, err := io.ReadFull(a.Body, buf)
				if n += m; err != nil {
					t.Fatalf("after %s and %d bytes: %v", time.Since(begin), n, err)
				}
			}
			if took := time.Since(begin); took < 2*stalled || s.ended(id) != fmt.Sprintf("ok %d", bigFile) {
				t.Errorf("slow client: %d bytes in %s, %s", n, took, s.ended(id))
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	s := newScanning(t)
	id, submission := s.publish("a", "data", toStaff, "")
	path := releases + "/" + id + "/revoke"
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	for _, who := range []string{"kim:other", "kim:finance-leads"} {
		expect(t, who, call(t, s, who, "POST", path, `{"reason":"No"}`), 404, "not_found")
		expect(t, who+" without a release", call(t, s, who, "POST", releases+"/rel_none/revoke", `{"reason":"No"}`), 404, "not_found")
	}
	for _, who := range []string{"eve:staff", "eve:staff,finance-leads"} { // they can read it
		expect(t, who, call(t, s, who, "POST", path, `{"reason":"No"}`), 403, "forbidden")
	}
	if n := s.value("SELECT count(*) FROM audit_events WHERE action = 'release.revoke' AND result = 'refused'"); n != "5" { // one without a release has no permission at all
		t.Errorf("%s refused attempts are recorded, want 5", n)
	}
	for _, body := range []string{`{}`, `{"reason":" "}`, `{"reason":"` + strings.Repeat("a", 2001) + `"}`} {
		if a := call(t, s, "bob:leads", "POST", path, body); a.Code != 422 || fieldsOf(a) != "reason" {
			t.Errorf("%.40s: %d %s", body, a.Code, a.Body)
		}
	}
	expect(t, "ID of the submission", call(t, s, "bob:leads", "POST", releases+"/"+submission+"/revoke", `{"reason":"No"}`), 404, "not_found")
	expect(t, "before", call(t, s, "eve:staff", "GET", download(id), ""), 200, "")

	a := call(t, s, "bob:leads", "POST", path, `{"reason":"Wrong version"}`, "Idempotency-Key", "k")
	expect(t, "revoke", a, 200, "")
	if a.body["status"] != "revoked" || a.body["id"] != id || a.body["destination"] != "central" {
		t.Errorf("revoked: %s", a.Body)
	}
	if again := call(t, s, "bob:leads", "POST", path, `{"reason":"Wrong version"}`, "Idempotency-Key", "k"); again.Code != 200 || again.Body.String() != a.Body.String() {
		t.Errorf("repeated: %d %s", again.Code, again.Body)
	}
	expect(t, "again", call(t, s, "bob:leads", "POST", path, `{"reason":"No"}`), 409, "state_conflict")
	expect(t, "after", call(t, s, "eve:staff", "GET", download(id), ""), 410, "release_inactive")
	if got := s.read("ada:staff", submission); got["state"] != "REVOKED" || got["state_reason"] != "Wrong version" {
		t.Errorf("for the uploader: %v", got)
	}
	expect(t, "release", s.release("bob:leads", submission, toStaff, ""), 409, "state_conflict")
	expect(t, "retry", call(t, s, "bob:leads", "POST", submissions+"/"+submission+"/retry", ""), 409, "state_conflict")
}

// A release outside the audience looks like one that does not exist, whatever the request.
func TestHiddenRelease(t *testing.T) {
	s := newScanning(t)
	active, _ := s.publish("a", "data", toStaff, "")
	revoked, _ := s.publish("b", "data", toStaff, "")
	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+revoked+"/revoke", `{"reason":"No"}`), 200, "")
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	seen := func(a answer) string {
		header := a.Header().Clone()
		header.Del("X-Correlation-Id")
		return strings.ReplaceAll(fmt.Sprint(a.Code, header, a.Body), a.Header().Get("X-Correlation-Id"), "")
	}
	for _, who := range []string{"kim:other", "kim:finance-leads", "kim:"} {
		for _, request := range []struct{ method, path, body string }{
			{"GET", "", ""}, {"GET", "/content", ""}, {"HEAD", "/content", ""}, {"GET", "/content?x=1", ""},
			{"POST", "/revoke", `{"reason":"x"}`}, {"POST", "/revoke", "{}"}, {"POST", "/revoke", "nonsense"},
		} {
			missing := call(t, s.plain, who, request.method, releases+"/rel_none"+request.path, request.body)
			for _, id := range []string{active, revoked} {
				if a := call(t, s.plain, who, request.method, releases+"/"+id+request.path, request.body); seen(a) != seen(missing) || a.Code < 400 {
					t.Errorf("%s, %v: %s, but if it is missing: %s", who, request, seen(a), seen(missing))
				}
			}
		}
	}
}

// waits waits until n transactions wait for a lock of this kind.
func (s scanning) waits(kind string, n int) {
	s.Helper()
	for end := time.Now().Add(20 * time.Second); s.value("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = $1", kind) != fmt.Sprint(n); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			s.Fatalf("there are not %d transactions that wait", n)
		}
	}
}

// A revoke waits for the downloads that are just starting, and those that come after it wait for the revoke. So the
// audit trail has every start before the revoke, and many downloads cannot keep it waiting.
func TestRevokeWhileDownloadsStart(t *testing.T) {
	s := newScanning(t)
	id, _ := s.publish("a", "data", toStaff, "")
	s.user("eve:staff")
	tx, err := s.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context()))                                                                             //nolint:errcheck // only if the test has failed
	if _, err := tx.Exec(t.Context(), "SELECT pg_advisory_xact_lock_shared(hashtextextended('release ' || $1, 0))", id); err != nil { // as a download does
		t.Fatal(err)
	}
	revoked, later := make(chan answer, 1), make(chan answer, 1)
	go func() {
		revoked <- call(t, s.plain, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`)
	}()
	s.waits("advisory", 1)
	go func() { later <- call(t, s.plain, "eve:staff", "GET", download(id), "") }()
	s.waits("advisory", 2)
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "root"}, CorrelationID: "c"}
	if err := audit.Record(t.Context(), tx, audit.Event{Source: by, Action: "release.download", Result: audit.OK, ReleaseID: id}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect(t, "revoke", <-revoked, 200, "")
	expect(t, "the later download", <-later, 410, "release_inactive")
	if got := s.value("SELECT string_agg(action, ', ' ORDER BY seq) FROM audit_events WHERE release_id = $1 AND action IN ('release.download', 'release.revoke')", id); got != "release.download, release.revoke" {
		t.Errorf("events: %s", got)
	}
}

// The right to revoke ends while the revoke waits.
func TestRevokeWithoutTheRight(t *testing.T) {
	s := newScanning(t)
	id, submission := s.publish("a", "data", toStaff, "")
	tx, err := s.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // only if the test has failed
	if _, err := tx.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", submission); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan answer, 1)
	go func() {
		revoked <- call(t, s.plain, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`)
	}()
	s.waits("transactionid", 1)
	s.exec("DELETE FROM grants WHERE group_name = 'leads'")
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a, status := <-revoked, s.value("SELECT status FROM releases WHERE id = $1", id); a.Code < 400 || status != "active" {
		t.Errorf("%d %s, the release is %s", a.Code, a.Body, status)
	}
}

// A download that runs when the release is revoked goes on until its next check, also if the file is deleted meanwhile.
func TestRevokeDuringADownload(t *testing.T) {
	s := newScanning(t)
	s.files.MaxBytes, s.files.MaxUserBytes = 32<<20, 64<<20 // more than any connection takes at once
	random := letters(32 << 20)
	id, _ := s.publish("a", string(random), toStaff, "")
	server := httptest.NewServer(s.plain)
	defer server.Close()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+download(id), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer eve:staff")
	a, err := server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Body.Close() //nolint:errcheck // it was only read
	got := make([]byte, 100)
	if _, err := io.ReadFull(a.Body, got); err != nil {
		t.Fatal(err)
	}

	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"Wrong version"}`), 200, "")
	s.releases.KeepEnded = 0
	if err := s.releases.Clean(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.releases.Store.Open(t.Context(), s.value("SELECT storage_key FROM releases WHERE removed_at IS NOT NULL")); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("the file is still there: %v", err)
	}
	if n := s.value("SELECT downloads FROM releases"); n != "0" {
		t.Fatal("the download was over before the file was deleted")
	}
	expect(t, "a new one", call(t, s, "eve:staff", "GET", download(id), ""), 410, "release_inactive")

	rest, err := io.ReadAll(a.Body)
	if got = append(got, rest...); err != nil || !bytes.Equal(got, random) {
		t.Errorf("%d of %d bytes, right: %t, %v", len(got), len(random), bytes.HasPrefix(random, got), err)
	}
	for end := time.Now().Add(10 * time.Second); s.value("SELECT downloads FROM releases") != "1" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	if n := s.value("SELECT downloads FROM releases"); n != "1" {
		t.Errorf("%s downloads, events: %s", n, s.downloads(id))
	}
}

// A release is for the ID of a user. Whoever gets their username and email address later cannot download it.
func TestReleaseIsNotForAUsername(t *testing.T) {
	s := newScanning(t)
	kim, lee := s.user("kim:other"), s.user("lee:other")
	s.exec("UPDATE users SET username = 'kim', email = 'kim@example.org' WHERE id = $1", kim)
	id, _ := s.publish("a", "data", fmt.Sprintf(`{"users":[%q]}`, kim), "")
	s.exec("UPDATE users SET username = 'kim.new', email = 'new@example.org' WHERE id = $1", kim)
	s.exec("UPDATE users SET username = 'kim', email = 'kim@example.org' WHERE id = $1", lee)
	expect(t, "the same user", call(t, s, "kim:other", "GET", download(id), ""), 200, "")
	expect(t, "the new owner of the username", call(t, s, "lee:other", "GET", download(id), ""), 404, "not_found")
}
