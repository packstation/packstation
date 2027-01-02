package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const events = "GET /api/v1/events"

// ev is an event at a time in UTC. More fields of the API follow in rest.
func ev(id, at, action, result, rest string) string {
	return `{"id":"` + id + `","time":"` + at + `","action":"` + action + `","result":"` + result + `","correlation_id":"req-9"` + rest + `}`
}

func TestAudit(t *testing.T) {
	list := grants(
		ev("e-1", "2026-12-27T23:30:05Z", "submission.release", "refused", `,"actor":{"type":"user","id":"u-1","name":"Ada\u202e","source":"https://sso"},"filename":"<b>gnp.\u202eexe","submission_id":"s-1","reason":"\u202eNo <i>permission</i>"`),
		ev("e-2", "2026-12-27T22:59:59Z", "submission.store", "failed", `,"actor":{"type":"user","id":"u-2","name":"CI","source":"service"},"submission_id":"s-1","old_state":"RECEIVING","new_state":"QUARANTINED","digest":{"algorithm":"sha256","value":"ab12"},"compliance":{"form_version":"form-4","answers":[{"label":"Personal data","value":false},{"label":"Ticket","value":null}]}`),
		ev("e-3", "2026-12-27T10:00:00Z", "grant.create", "ok", `,"actor":{"type":"operator","id":null,"name":"root","source":null},"details":{"role":"auditor","group":"ops","expires_at":null,"grant_id":"g-1"}`),
		ev("e-4", "2026-12-27T09:00:00Z", "grant.create", "ok", `,"actor":{"type":"system","id":null,"name":null,"source":null},"details":{"role":"submitter","group":"local:everyone","expires_at":"2026-12-31T23:00:00Z"}`),
		ev("e-5", "2026-12-27T08:00:00Z", "group.list", "refused", `,"actor":{"type":"user","id":"u-1","name":"Ada","source":"https://sso"}`),
	)
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: list})
	w := ask(h, "GET", "/audit")
	has(t, "rows", text(w), "28 Dec 2026 Times in Europe/Berlin 00:30:05 Ada[U&#43;202E] Release, refused &lt;b&gt;gnp.[U&#43;202E]exe [U&#43;202E]No &lt;i&gt;permission&lt;/i&gt;",
		"27 Dec 2026 23:59:59 CI Service account Upload, failed", "root Packstation CLI Role granted Auditor to ops", "Packstation Role granted Submitter to Everyone", "Groups opened, refused", "More filters Action")
	hasNot(t, "rows", text(w), "Request", "Older events", "Newest events", "Clear")
	hasNot(t, "rows", w.Body.String(), "\u202e", "<i>permission")

	got := text(ask(h, "GET", "/audit?event=e-2&result=failed"))
	has(t, "file", got, "State Uploading, then Waiting for scan", "Personal data No", "Form form-4", "SHA-256 ab12", "Submission s-1", "Event e-2 Request req-9", "All events of this upload", "Clear")
	hasNot(t, "file", got, "Ticket")
	has(t, "role without end", text(ask(h, "GET", "/audit?event=e-3")), "Expires No end", "Grant ID g-1")
	has(t, "role with an end", text(ask(h, "GET", "/audit?event=e-4")), "Expires 31 Dec 2026")

	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: list})
	got = text(ask(h, "GET", "/audit?submission=s-1&event=e-1"))
	has(t, "one file", got, "[U&#43;202E]exe All events")
	hasNot(t, "one file", got, "All events of this upload", "File or setting")
	if q := f.got[len(f.got)-1].URL.Query(); q.Get("submission_id") != "s-1" {
		t.Errorf("asked for %v", q)
	}
	has(t, "hash", ask(h, "GET", "/audit?event=e-2").Body.String(), `href="/audit?file=ab12">All events of this hash`, `id="sha-e-2">ab12</span>`, `data-copies="sha-e-2"`)
	hasNot(t, "already by hash", text(ask(h, "GET", "/audit?event=e-2&file=ab12")), "All events of this hash")
	hasNot(t, "no hash", text(ask(h, "GET", "/audit?event=e-3")), "All events of this")
}

func TestAuditOpensFile(t *testing.T) {
	list := grants(
		ev("e-1", "2026-12-27T10:00:00Z", "submission.store", "ok", `,"filename":"a.bin","submission_id":"sub_1"`),
		ev("e-2", "2026-12-27T09:00:00Z", "group.create", "ok", `,"details":{"group":"local:team"}`),
	)
	reads := strings.Replace(anAdmin, `"audit:read"`, `"audit:read","submissions:read"`, 1)
	limited := strings.Replace(aLimited, `"submissions:read"`, `"submissions:read","audit:read"`, 1)
	file := "200 " + sub("sub_1", "RELEASED", "a.bin", "")
	for name, c := range map[string]struct {
		me, page, events, file string
		link                   bool
		asks                   int // for the file
	}{
		"event of a file":     {reads, "event=e-1", list, "", true, 0},
		"one file":            {reads, "submission=sub_1", list, "", true, 0},
		"event of a group":    {reads, "event=e-2", list, file, false, 0},
		"closed event":        {reads, "", list, file, false, 0},
		"file without events": {reads, "submission=sub_1", noGrants, file, false, 0},
		"auditor":             {anAuditor, "event=e-1", list, file, false, 0},
		"auditor, one file":   {anAuditor, "submission=sub_1", list, file, false, 0},
		"limited, event":      {limited, "event=e-1", list, file, true, 1},
		"limited, closed":     {limited, "", list, file, false, 0},
		"limited, one file":   {limited, "submission=sub_1&event=e-1", list, file, true, 1},
		"limited, not theirs": {limited, "event=e-1", list, "404 " + refused, false, 1},
		"limited, one of all": {limited, "submission=sub_1", list, "404 " + refused, false, 1},
		"limited, no answer":  {limited, "submission=sub_1", list, `500 {"code":"internal","message":"x"}`, false, 1},
		"own files":           {strings.Replace(limited, `"submissions:read",`, "", 1), "submission=sub_1", list, file, true, 1},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, events: c.events, oneFile: c.file})
		w := ask(h, "GET", "/audit?"+c.page)
		if asks := len(slices.DeleteFunc(f.got, func(r *http.Request) bool { return r.URL.Path != "/api/v1/submissions/sub_1" })); asks != c.asks {
			t.Errorf("%s: asked %d times for the file, want %d", name, asks, c.asks)
		}
		if got := strings.Count(w.Body.String(), `href="/files/sub_1">Show file</a>`); w.Code != http.StatusOK || (got == 1) != c.link || got > 1 {
			t.Errorf("%s: %d, %d links", name, w.Code, got)
		}
	}
}

// The name of a file leads to its page for those who can open every file. The other filters are open while one is set.
func TestAuditRow(t *testing.T) {
	list := grants(ev("e-1", "2026-12-27T10:00:00Z", "submission.reject", "ok", `,"filename":"a.bin","submission_id":"sub_1","reason":"Wrong file"`))
	for who, link := range map[string]bool{strings.Replace(anAdmin, `"audit:read"`, `"audit:read","submissions:read"`, 1): true, anAuditor: false} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": who, events: list})
		w := ask(h, "GET", "/audit?result=ok&since=2026-12-01")
		has(t, "row", text(w), "More filters (2)", "Reject a.bin Wrong file")
		has(t, "row", w.Body.String(), `<details class="more" open>`)
		if got := strings.Contains(w.Body.String(), `<a class="fn above" href="/files/sub_1">`); got != link {
			t.Errorf("link to the file: %t, want %t", got, link)
		}
		hasNot(t, "without a filter", ask(h, "GET", "/audit?file=a").Body.String(), `class="more" open`)
		has(t, "one file", text(ask(h, "GET", "/audit?submission=sub_1")), "Reject Wrong file")
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAuditor, events: noGrants})
	has(t, "a lookup", ask(h, "GET", "/audit?action=component.list").Body.String(), `<option value="component.list" selected>Workers opened</option>`)
}

func TestAuditResult(t *testing.T) {
	for _, tt := range [][3]string{
		{"submission.fail_inspection", "failed", "Scan failed"}, {"submission.fail_inspection", "ok", "Scan failed"}, {"submission.fail_inspection", "refused", "Scan failed, refused"},
		{"submission.store", "failed", "Upload, failed"}, {"submission.store", "ok", "Upload"},
		{"release.download", "failed", "Download, failed"}, {"release.download", "refused", "Download, refused"},
	} {
		if got := (event{Action: tt[0], Result: tt[1]}).What(); got != tt[2] {
			t.Errorf("%s %s: %q", tt[0], tt[1], got)
		}
	}
}

// The guide sends people from "Worker removed" to all that the worker did.
func TestAuditWorker(t *testing.T) {
	const all = `href="/audit?actor=scan-1&amp;actor_id=cmp_1&amp;actor_name=scan-1">All events of this worker</a>`
	page := func(action, rest string) string {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAuditor, events: grants(ev("e-1", "2026-12-28T10:00:00Z", action, "ok", rest))})
		return ask(h, "GET", "/audit?event=e-1").Body.String()
	}
	has(t, "removed", page("component.delete", `,"actor":{"type":"user","id":"u-1","name":"Ada"},"details":{"component_id":"cmp_1","kind":"worker","name":"scan-1"}`), all, "Worker removed")
	has(t, "by the worker", page("submission.scan", `,"actor":{"type":"worker","id":"cmp_1","name":"scan-1"},"submission_id":"sub_1"`), all, "All events of this upload")
	hasNot(t, "by a user", page("submission.reject", `,"actor":{"type":"user","id":"u-1","name":"Ada"},"submission_id":"sub_1"`), "of this worker")
	has(t, "start", page("release.download", `,"details":{"step":"start"}`), "Download started</span>")
	has(t, "end", page("release.download", `,"details":{"step":"end","bytes":5}`), "Download finished</span>", `<option value="release.download">Download</option>`)
}

func TestAuditSearch(t *testing.T) {
	digest := strings.Repeat("AB12 ", 16)
	for name, tt := range map[string]struct{ page, api string }{
		"nothing":           {"", ""},
		"fields":            {"file=+a%26b+&action=grant.create&result=ok&cursor=c%3D", "action=grant.create&cursor=c%3D&filename=a%26b&result=ok"},
		"digest in groups":  {"file=" + url.QueryEscape(digest), "digest=" + strings.Repeat("ab12", 16)},
		"whole days":        {"since=2026-12-01&until=2026-12-31", "since=2026-12-01T00%3A00%3A00%2B01%3A00&until=2027-01-01T00%3A00%3A00%2B01%3A00"},
		"summer time":       {"until=2026-10-24", "until=2026-10-25T00%3A00%3A00%2B02%3A00"},
		"no date":           {"since=soon", "since=soon"},
		"one person":        {"actor=ada", "actor_id=u-1"},
		"chosen person":     {"actor=Eve&actor_id=u-7&actor_name=Eve", "actor_id=u-7"},
		"name changed then": {"actor=ada&actor_id=u-7&actor_name=Eve", "actor_id=u-1"},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: noGrants, "GET /api/v1/users?limit=20&q=ada": `200 {"items":[{"id":"u-1","name":"Ada"}],"next_cursor":null}`})
		w := ask(h, "GET", "/audit?"+tt.page)
		want, err := url.ParseQuery(tt.api)
		if err != nil {
			t.Fatal(err)
		}
		want.Set("limit", "50")
		if got := f.got[len(f.got)-1].URL; w.Code != http.StatusOK || got.Path != "/api/v1/events" || got.RawQuery != want.Encode() {
			t.Errorf("%s: %d, asked for %s", name, w.Code, got)
		}
		has(t, name, text(w), "Nothing found")
	}
}

func TestAuditPerson(t *testing.T) {
	const search = "GET /api/v1/users?limit=20&q=ada"
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, search: `200 {"items":[{"id":"u-1","name":"Ada","email":"ada@example.org\u200b","source":"https://sso"},{"id":"u-2","name":"Adam & Co","email":null,"source":"service"}],"next_cursor":"x"}`})
	w := ask(h, "GET", "/audit?actor=ada&result=ok&cursor=c&event=e-1")
	has(t, "several", text(w), "Several people match Ada ada@example.org[U&#43;200B] Adam &amp; Co Service account There are more")
	has(t, "several", w.Body.String(), `href="/audit?actor=Adam&#43;%26&#43;Co&amp;actor_id=u-2&amp;actor_name=Adam&#43;%26&#43;Co&amp;result=ok"`)
	if f.got[len(f.got)-1].URL.Path == "/api/v1/events" {
		t.Error("shows events before it is known whose")
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, search: noGrants})
	has(t, "nobody", text(ask(h, "GET", "/audit?actor=ada")), "Nothing found")

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: noGrants})
	has(t, "the choice stays", ask(h, "GET", "/audit?actor=Eve&actor_id=u-7&actor_name=Eve").Body.String(), `name="actor_id" value="u-7"`, `name="actor_name" value="Eve"`)
}

func TestAuditPages(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: `200 {"items":[` + ev("e-1", "2026-12-27T10:00:00Z", "future.thing", "ok", `,"actor":{"type":"user","name":"Ada"}`) + `],"next_cursor":"n+1"}`})
	page := ask(h, "GET", "/audit?result=ok&cursor=c&event=e-1").Body.String()
	has(t, "links", page, `href="/audit?cursor=n%2B1&amp;result=ok">Older events`, `href="/audit?result=ok">Newest events`, `href="/audit?cursor=c&amp;result=ok#e-1" aria-expanded="true"`)
	page = ask(h, "GET", "/audit?action=future.thing").Body.String()
	has(t, "unknown action", page, `<option value="future.thing" selected>future.thing</option>`)

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: `400 {"code":"bad_request","message":"since must be a time."}`})
	w := ask(h, "GET", "/audit?since=soon")
	if w.Code != http.StatusBadRequest {
		t.Errorf("wrong date: %d", w.Code)
	}
	has(t, "wrong date", text(w), "This page does not work with these values since must be a time. Start again")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, events: "403 " + refused})
	if w := ask(h, "GET", "/audit"); w.Code != http.StatusForbidden {
		t.Errorf("no rights: %d", w.Code)
	}
}

func TestAuditRoles(t *testing.T) {
	const role = `"role":"rol_1","role_name":"Night","description":"Rejects",`
	list := grants(
		ev("e-1", "2026-12-27T10:00:00Z", "role.update", "ok", `,"details":{`+role+`"permissions":["future:thing","releases:revoke","submissions:read"],"permissions_before":["releases:read","submissions:read"],"role_name_before":"Late","description_before":"Rejects","role_version":2}`),
		ev("e-2", "2026-12-27T09:00:00Z", "role.create", "ok", `,"details":{`+role+`"permissions":["submissions:read"],"role_version":1}`),
		ev("e-3", "2026-12-27T08:00:00Z", "grant.update", "ok", `,"details":{`+role+`"group":"ops"}`),
		ev("e-4", "2026-12-27T07:00:00Z", "grant.delete", "ok", `,"details":{`+role+`"group":"ops"}`),
	)
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: list})
	page := text(ask(h, "GET", "/audit"))
	has(t, "rows", page, "Role changed Night ", "Role added Night ", "Assignment changed Night to ops", "Role revoked Night from ops")
	hasNot(t, "rows", page, "Role changed Night to", "Role added Night to")
	has(t, "filter", ask(h, "GET", "/audit").Body.String(), `<option value="role.update">Role changed</option>`, `<option value="role.delete">Role deleted</option>`)
	page = text(ask(h, "GET", "/audit?event=e-1"))
	has(t, "change", page, "Permissions See all files Revoke releases future:thing Permissions added Revoke releases future:thing Permissions removed See all releases", "Role name Night Role name before Late")
	hasNot(t, "change", page, "Description before", "Permissions before")
}

func TestAuditNames(t *testing.T) {
	const jane, id = `,"about":{"id":"usr_1","name":"Jane\u202e","source":"local","username":"jane"}`, `"user_id":"usr_1"`
	list := grants(
		ev("e-1", "2026-12-27T10:00:00Z", "grant.create", "ok", `,"details":{"role":"auditor",`+id+`}`+jane),
		ev("e-2", "2026-12-27T09:00:00Z", "group.add_member", "ok", `,"details":{"group":"local:team","member_user_id":"usr_1"}`+jane),
		ev("e-3", "2026-12-27T08:00:00Z", "user.block", "ok", `,"details":{`+id+`},"about":{"id":"usr_1","name":"Ada","source":"https://sso"}`),
		ev("e-4", "2026-12-27T07:00:00Z", "user.block", "ok", `,"details":{"user_id":"usr_2"},"about":null`),
		ev("e-5", "2026-12-27T06:00:00Z", "local_user.update", "ok", `,"details":{`+id+`,"username":"jane","name":"Jane D."}`+jane),
		ev("e-6", "2026-12-27T05:00:00Z", "group.remove_member", "ok", `,"details":{"group":"local:team","member_group":"research"}`),
		ev("e-7", "2026-12-27T04:00:00Z", "group.create", "ok", `,"details":{"group":"local:team","display_name":"Team"}`),
	)
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: list})
	has(t, "rows", text(ask(h, "GET", "/audit")), "Role granted Auditor to Jane[U&#43;202E] (jane, Local)", "Member added Jane[U&#43;202E] (jane, Local) to local:team", "Member removed research from local:team", "User blocked Ada", "User blocked usr_2", "Local user changed Jane D. (jane)", "Group added Team")
	for event, want := range map[string]string{"e-2": "User Jane[U&#43;202E] (jane, Local) Group local:team Member user ID usr_1", "e-3": "User Ada User ID usr_1", "e-4": "User ID usr_2", "e-5": "Name Jane D. User ID usr_1 Username jane"} {
		got := text(ask(h, "GET", "/audit?event="+event))
		has(t, event, got, want)
		if event == "e-5" {
			hasNot(t, event, got, "User Jane")
		}
	}
}

// The details name users with IDs. The page shows their names, but only where a user ID belongs.
func TestAuditNamesUsersInDetails(t *testing.T) {
	const users = `,"users":[{"id":"usr_1","name":"Jane\u202e","source":"local","username":"jane"},{"id":"usr_2","name":"Rob","source":"https://sso"},{"id":"usr_3","name":"CI","source":"service"}]`
	var ids, named []string
	for i := range 5000 {
		ids = append(ids, fmt.Sprintf(`"m-%d"`, i))
		named = append(named, fmt.Sprintf(`{"id":"m-%d","name":"member %04d","source":"https://sso"}`, i, i))
	}
	backwards := slices.Clone(ids)
	slices.Reverse(backwards)
	for name, c := range map[string]struct {
		details, users string
		want, not      []string
	}{
		"released to all kinds": {`"audience":{"uploader":true,"groups":["research","local:everyone"],"users":["usr_1","usr_2","usr_9"]},"destination":"central"`, users,
			[]string{"For Everyone Uploader research Jane[U&#43;202E] (jane, Local) usr_1 Rob usr_2 usr_9 Destination central"}, []string{"more"}},
		"not to the uploader":     {`"audience":{"uploader":false,"groups":["usr_2"],"users":[]}`, users, []string{"For usr_2 "}, []string{"Uploader", "Rob"}},
		"for nobody":              {`"audience":{"uploader":false,"groups":[],"users":[]}`, users, nil, []string{"For "}},
		"limit of a releaser":     {`"uploads_from":{"groups":["ops"],"users":["usr_2"]}`, users, []string{"Uploads from ops Rob usr_2"}, nil},
		"responsible":             {`"responsible_user_ids":["usr_9","usr_2","usr_0","usr_1"]`, users, []string{"Responsible Jane[U&#43;202E] (jane, Local) usr_1 Rob usr_2 usr_0 usr_9"}, nil},
		"blocked users":           {`"blocked_user_ids":["usr_3"]`, users, []string{"Blocked users CI (Service account) usr_3"}, nil},
		"same address, no name":   {`"same_address_as":"usr_9"`, users, []string{"Same address as usr_9"}, nil},
		"a name that looks so":    {`"display_name":"usr_2","member_groups":["usr_1"]`, users, []string{"Display name usr_2 Member groups usr_1"}, []string{"Rob", "Jane"}},
		"an older server":         {`"member_user_ids":["usr_1"]`, "", []string{"Members usr_1"}, nil},
		"a group of 11":           {`"member_user_ids":[` + strings.Join(ids[:11], ",") + `]`, `,"users":[` + strings.Join(named[:11], ",") + `]`, []string{"member 0009 m-9 member 0010 m-10"}, []string{"more"}},
		"a group with many users": {`"member_user_ids":[` + strings.Join(backwards, ",") + `]`, `,"users":[` + strings.Join(named, ",") + `]`, []string{"Members member 0000 m-0 member 0001 m-1 ", "member 0009 m-9 4990 more member 0010 m-10 member 0011", "member 4999 m-4999"}, nil},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAuditor, events: grants(ev("e-1", "2026-12-28T10:00:00Z", "future.thing", "ok", `,"details":{`+c.details+`}`+c.users))})
		w := ask(h, "GET", "/audit?event=e-1")
		_, got, _ := strings.Cut(text(w), "future.thing")
		has(t, name, got, c.want...)
		hasNot(t, name, got, c.not...)
		hasNot(t, name, w.Body.String(), "\u202e")
	}
}
