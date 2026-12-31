package ui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// many are n entries, made from a text with two %[1]d for the number.
func many(n int, entry string) string {
	all := make([]string, n)
	for i := range all {
		all[i] = fmt.Sprintf(entry, i+1)
	}
	return grants(all...)
}

// The lists that are read completely have the same search and the same pages.
func TestLists(t *testing.T) {
	const member = `{"id":"mbr_%[1]d","user":{"id":"u-%[1]d","name":"n-%03[1]d","email":"m%03[1]d@example.org","source":"https://sso"},"group":null}`
	worker := wrk("cmp_%[1]d", "n-%03[1]d", "clamav", "")
	for path, tt := range map[string]struct{ me, api, entry, what string }{
		"/access/groups":       {anAdmin, listGroups, `{"id":"grp_%[1]d","name":"n-%03[1]d","kind":"directory","seen":true}`, "groups"},
		"/access/groups/grp_1": {anAdmin, "GET /api/v1/groups/grp_1/members", member, "members"},
		"/access/accounts":     {anAdmin, listAccounts, acc("usr_%[1]d", "n-%03[1]d", ""), "service accounts"},
		"/workers":             {anOperator, listWorkers, worker, "workers"},
	} {
		page := func(n int, query string) string {
			h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": tt.me, "GET /api/v1/groups/grp_1": "200 " + teamGroup + `,"used_by":[]}`, listGrants: noGrants, tt.api: many(n, tt.entry)})
			w := ask(h, "GET", path+query)
			if w.Code != http.StatusOK {
				t.Errorf("%s%s: %d", path, query, w.Code)
			}
			return w.Body.String()
		}
		shows := func(in, first, last string, rows int) {
			t.Helper()
			has(t, path, in, ">"+first+"<", ">"+last+"<")
			if got := strings.Count(in, "<tr") - 1; got != rows {
				t.Errorf("%s: %d rows, not %d", path, got, rows)
			}
		}
		first, more, search := "First "+tt.what, "More "+tt.what, `role="search"`

		in := page(shortList, "")
		shows(in, "n-001", "n-010", 10)
		hasNot(t, path+", short", in, search, first, more)

		in = page(shortList+1, "")
		has(t, path+", longer", in, search, `action="`+path+`"`)
		hasNot(t, path+", longer", in, first, more, "Clear")

		in = page(120, "")
		shows(in, "n-001", "n-050", 50)
		has(t, path+", first page", in, `href="`+path+`?page=2">`+more)
		hasNot(t, path+", first page", in, first)

		in = page(120, "?page=2")
		shows(in, "n-051", "n-100", 50)
		has(t, path+", second page", in, `href="`+path+`">`+first, `href="`+path+`?page=3">`+more)

		for _, last := range []string{"3", "4", "999999999999999999", "99999999999999999999999"} { // it has fewer pages by now
			in = page(120, "?page="+last)
			shows(in, "n-101", "n-120", 20)
			has(t, path+", last page", in, first)
			hasNot(t, path+", last page", in, more)
		}
		for _, wrong := range []string{"0", "-1", "x"} {
			shows(page(120, "?page="+wrong), "n-001", "n-050", 50)
		}

		in = page(120, "?q=+N-0+")
		shows(in, "n-001", "n-050", 50)
		has(t, path+", search", in, `value="N-0"`, `<a class="btn" href="`+path+`">Clear</a>`, `href="`+path+`?page=2&amp;q=N-0">`+more)
		has(t, path+", second page of a search", page(120, "?q=N-0&page=2"), `href="`+path+`?q=N-0">`+first)
		in = page(3, "?q=zz") // a short list, but the search has to go away again
		has(t, path+", nothing", in, "Nothing found", "Clear")
		hasNot(t, path+", nothing", in, "<table", "No service accounts yet", "without a worker")
	}
}

// A question on a page of a list goes back to this page.
func TestQuestionsKeepThePage(t *testing.T) {
	const at = "page=2&amp;q=n"
	workers := map[string]string{"GET /api/v1/me": anOperator, listWorkers: many(120, wrk("cmp_%[1]d", "n-%03[1]d", "clamav", pending)), "DELETE /api/v1/components/cmp_60": "204"}
	h, _, _ := newUI(t, workers)
	has(t, "workers", ask(h, "GET", "/workers?q=n&page=2").Body.String(), `href="/workers?page=2&amp;q=n&amp;remove=cmp_60"`, `href="/workers?page=2&amp;q=n&amp;token=cmp_60"`)
	in := ask(h, "GET", "/workers?q=n&page=2&remove=cmp_60").Body.String()
	has(t, "remove a worker", in, "Remove n-060?", `action="/workers/cmp_60/remove?`+at+`"`, `href="/workers?`+at+`" data-close`)
	has(t, "a worker of another page", ask(h, "GET", "/workers?remove=cmp_60").Body.String(), "Remove n-060?")
	has(t, "new token", ask(h, "GET", "/workers?q=n&page=2&token=cmp_60").Body.String(), `action="/workers/cmp_60/token?`+at+`"`)
	if to := send(h, "/workers/cmp_60/remove?page=2&q=n", nil).Header().Get("Location"); to != "/workers?page=2&q=n" {
		t.Errorf("after removing a worker: %s", to)
	}

	const one = "GET /api/v1/groups/grp_1"
	h, _, _ = newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGroups: noGrants, one: "200 " + teamGroup + `,"used_by":[]}`, listGrants: noGrants, "DELETE /api/v1/groups/grp_1/members/mbr_60": "204",
		one + "/members": many(120, `{"id":"mbr_%[1]d","user":{"id":"u-%[1]d","name":"n-%03[1]d"},"group":null}`), "POST /api/v1/groups/grp_1/members": `201 {"id":"mbr_60"}`,
	})
	in = ask(h, "GET", "/access/groups/grp_1?q=n&page=2&remove=mbr_60").Body.String()
	has(t, "remove a member", in, `action="/access/groups/grp_1/members/mbr_60/remove?`+at+`"`, `href="/access/groups/grp_1?`+at+`#mbr_60" data-close`)
	if to := send(h, "/access/groups/grp_1/members/mbr_60/remove?page=2&q=n", nil).Header().Get("Location"); to != "/access/groups/grp_1?page=2&q=n#who" {
		t.Errorf("after removing a member: %s", to)
	}
	if to := send(h, "/access/groups/grp_1/members", values(t, "who_chosen="+adaEntry)).Header().Get("Location"); to != "/access/groups/grp_1?added=u-1#who" {
		t.Errorf("after adding a member: %s", to)
	}
	in = ask(h, "GET", "/access/groups/grp_1?added=u-60&added=u-61&had=u-3&more=2").Body.String()
	has(t, "the page with the new member", in, `id="mbr_60" class="new"`, `href="/access/groups/grp_1?page=2&amp;remove=mbr_60"`, `id="mbr_61" class="new"`, "Added: n-060, n-061 and 2 more", "Already there, not changed: n-003")
	hasNot(t, "a member that is gone", ask(h, "GET", "/access/groups/grp_1?added=u-999&more=5&had=u-998").Body.String(), "Added:", `class="new"`)
	has(t, "add a group", ask(h, "GET", "/access/groups?add").Body.String(), `href="/access/groups" data-close`)
}

// Groups come first, because one can stand for many people.
func TestOrderOfMembers(t *testing.T) {
	const one = "GET /api/v1/groups/grp_1"
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, one: "200 " + teamGroup + `,"used_by":[]}`, listGrants: noGrants, one + "/members": grants(
		`{"id":"m-1","user":{"id":"u-1","name":"bo"},"group":null}`, `{"id":"m-2","user":null,"group":`+opsGroup+`}`, `{"id":"m-3","user":{"id":"u-3","name":"Al"},"group":null}`, `{"id":"m-4","user":null,"group":`+labGroup+`}`)})
	in, last := ask(h, "GET", "/access/groups/grp_1").Body.String(), 0
	for _, id := range []string{"m-4", "m-2", "m-3", "m-1"} {
		at := strings.Index(in, `<tr id="`+id+`"`)
		if at < last {
			t.Errorf("%s is too early", id)
		}
		last = at
	}
}

// The API searches the own uploads, the received files and the members of a directory group.
func TestListsOfTheAPI(t *testing.T) {
	file := sub("sub_%[1]d", "RELEASED", "f-%03[1]d.bin", "")
	next := func(list, cursor string) string {
		return strings.Replace(list, `"next_cursor":null`, `"next_cursor":"`+cursor+`"`, 1)
	}
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": aSubmitter, myFiles: next(many(3, file), "n"), "GET /api/v1/submissions?filename=f&limit=50&uploader=me": next(many(2, file), "m"),
		"GET /api/v1/submissions?cursor=m&filename=f&limit=50&uploader=me": many(1, file), "GET /api/v1/submissions?filename=zz&limit=50&uploader=me": noGrants,
	})
	has(t, "own uploads", ask(h, "GET", "/files").Body.String(), `<label for="q">Filename</label>`, `href="/files?cursor=n">Older files`)
	has(t, "search", ask(h, "GET", "/files?q=f").Body.String(), "f-002.bin", `href="/files?cursor=m&amp;q=f">Older files`)
	has(t, "older", ask(h, "GET", "/files?q=f&cursor=m").Body.String(), "f-001.bin", `href="/files?q=f">Newest files`)
	in := ask(h, "GET", "/files?q=zz").Body.String()
	has(t, "nothing", in, "Nothing found", "Clear")
	hasNot(t, "nothing", in, "No files yet")
	hasNot(t, "one letter is enough", ask(h, "GET", "/files?q=f").Body.String(), "Enter at least", "minlength")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, myFiles: many(shortList, file)})
	hasNot(t, "short", ask(h, "GET", "/files").Body.String(), `role="search"`)

	one := rel("active", `,"id":"rel_%[1]d","filename":"r-%03[1]d.bin"`)
	const received = "GET /api/v1/releases?filename="
	h, _, _ = newUI(t, map[string]string{
		"GET /api/v1/me": anAuditor, myDownloads: next(many(3, one), "n"), received + "r&limit=50&received=true": next(many(2, one), "m"),
		"GET /api/v1/releases?cursor=m&filename=r&limit=50&received=true": many(1, one), received + "zz&limit=50&received=true": noGrants,
	})
	has(t, "received", ask(h, "GET", "/downloads").Body.String(), `<label for="q">Filename</label>`, `href="/downloads?cursor=n">Older files`)
	has(t, "search", ask(h, "GET", "/downloads?q=r").Body.String(), "r-002.bin", `href="/downloads?cursor=m&amp;q=r">Older files`)
	has(t, "older", ask(h, "GET", "/downloads?q=r&cursor=m").Body.String(), "r-001.bin", `href="/downloads?q=r">Newest files`)
	in = ask(h, "GET", "/downloads?q=zz").Body.String()
	has(t, "nothing", in, "Nothing found", "Clear")
	hasNot(t, "nothing", in, "Nothing released to you", "not in any group")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, myDownloads: many(shortList, one)})
	hasNot(t, "short", ask(h, "GET", "/downloads").Body.String(), `role="search"`)

	h, _, _ = newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, "GET /api/v1/groups/grp_2": "200 " + opsGroup, listGrants: noGrants,
		inOps: next(many(2, `{"id":"u-%[1]d","name":"n-%[1]d"}`), "n"), findUsers + "?group=grp_2&limit=50&q=zz": noGrants,
	})
	has(t, "members", ask(h, "GET", "/access/groups/grp_2").Body.String(), `href="/access/groups/grp_2?cursor=n">More members`, `<label for="q">Name, username or email</label>`)
	in = ask(h, "GET", "/access/groups/grp_2?q=zz").Body.String()
	has(t, "no member", in, "Nothing found")
	hasNot(t, "no member", in, "Nobody yet")
	for path, short := range map[string]bool{"?q=n": true, "?q=+%C3%A9+": true, "?q=zz": false, "?q=+": false, "": false} {
		in = ask(h, "GET", "/access/groups/grp_2"+path).Body.String()
		if has(t, path, in, `minlength="2"`); short {
			has(t, path, in, "Enter at least 2 characters", `aria-describedby="q-error"`, ">n-1<", "Clear")
		} else {
			hasNot(t, path, in, "Enter at least", "aria-invalid")
		}
	}
}

// Files that ended long ago are behind the current ones. A search or a state looks at all of them.
func TestOlderFiles(t *testing.T) {
	next := func(list string) string { return strings.Replace(list, `"next_cursor":null`, `"next_cursor":"n"`, 1) }
	for path, tt := range map[string]struct{ api, only, state, status, entry, none string }{
		"/files":     {"/api/v1/submissions?", "uploader=me", "EXPIRED", "limit=50&state=EXPIRED&uploader=me", sub("sub_%[1]d", "EXPIRED", "f-%03[1]d.bin", ""), "No files yet"},
		"/downloads": {"/api/v1/releases?", "received=true", "expired", "limit=50&received=true&status=expired", rel("expired", `,"id":"rel_%[1]d","filename":"f-%03[1]d.bin"`), "Nothing released to you"},
	} {
		current, old := "GET "+tt.api+"current=true&limit=50&"+tt.only, "GET "+tt.api+"current=false&limit=50&"+tt.only
		page := func(query, now string, older int) string {
			h, _, _ := newUI(t, map[string]string{
				"GET /api/v1/me": aSubmitter, current: now, "GET " + tt.api + "current=false&limit=1&" + tt.only: many(older, tt.entry),
				old: next(many(3, tt.entry)), strings.Replace(old, "&limit", "&cursor=n&limit", 1): many(2, tt.entry), "GET " + tt.api + tt.status: many(1, tt.entry),
			})
			w := ask(h, "GET", path+query)
			if w.Code != http.StatusOK {
				t.Errorf("%s%s: %d", path, query, w.Code)
			}
			return w.Body.String()
		}
		const search = `role="search"`
		toOlder := `href="` + path + `?older=1">Older files`

		in := page("", many(2, tt.entry), 0)
		hasNot(t, path+", none are older", in, "Older files", search)
		in = page("", many(2, tt.entry), 1)
		has(t, path+", some are older", in, "f-002.bin", toOlder, search, `<option value="">Any</option>`)
		in = page("", next(many(50, tt.entry)), 1)
		has(t, path+", many current ones", in, `href="`+path+`?cursor=n">Older files`)
		hasNot(t, path+", many current ones", in, "older=1")
		in = page("", noGrants, 1)
		has(t, path+", only older ones", in, "No current files", toOlder)
		hasNot(t, path+", only older ones", in, tt.none, "not in any group")
		has(t, path+", nothing at all", page("", noGrants, 0), tt.none)

		in = page("?older=1", "", 0)
		has(t, path+", older", in, "f-003.bin", `href="`+path+`">Newest files`, `href="`+path+`?cursor=n&amp;older=1">Older files`, search)
		in = page("?older=1&cursor=n", "", 0)
		has(t, path+", the last ones", in, "f-002.bin", `href="`+path+`">Newest files`)
		hasNot(t, path+", the last ones", in, "Older files")

		in = page("?q=&state="+tt.state+"&older=1", "", 1)
		has(t, path+", one state", in, "f-001.bin", `<option value="`+tt.state+`" selected>Expired</option>`, `<a class="btn" href="`+path+`">Clear</a>`)
		hasNot(t, path+", one state", in, "Older files")
		has(t, path+", unknown state", page("?state=x", many(1, tt.entry), 1), toOlder)
	}
}

func TestFilterWaitingUploads(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, "GET /api/v1/submissions?limit=50&state=PENDING_RELEASE&uploader=me": grants(sub("sub_1", "PENDING_RELEASE", "a.bin", ""))})
	has(t, "waiting", ask(h, "GET", "/files?state=PENDING_RELEASE").Body.String(), "a.bin", `<option value="PENDING_RELEASE" selected>Waiting for release</option>`)
}
