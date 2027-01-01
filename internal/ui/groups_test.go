package ui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	listGroups = "GET /api/v1/groups"
	inOps      = "GET /api/v1/users?group=grp_2&limit=50"
	teamGroup  = `{"id":"grp_1","name":"local:team","display_name":"Team <b>","kind":"packstation","seen":true`
	opsGroup   = `{"id":"grp_2","name":"ops","display_name":null,"kind":"directory","seen":false}`
	allGroup   = `{"id":"grp_0","name":"local:everyone","display_name":null,"kind":"packstation","seen":true}`
	labGroup   = `{"id":"grp_3","name":"0f-ee","display_name":"\u202eLab","kind":"directory","seen":true}`
	invalid    = `422 {"code":"invalid","message":"no","fields":[{"field":"%s","message":"%s"}]}`
)

func TestShowGroups(t *testing.T) {
	through := strings.TrimSuffix(opsGroup, "}") + `,"member_count":null,"grants":[` + g("g-1", "releaser", "local:team", `,"uploads_from":{"groups":[{"name":"research"}],"users":[]}`) + `,` + g("g-2", "submitter", "ops", "") + `]}`
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, listGroups + "?limit=200": grants(labGroup, through, teamGroup+`,"member_count":0,"grants":[]}`, allGroup),
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/access/groups")
	page := w.Body.String()
	has(t, "list", text(w), "Name Role Members Everyone None Team &lt;b&gt; local:team None 0 [U&#43;202E]Lab 0f-ee None From single sign-on",
		"ops Never seen in a sign-in Releaser (built-in) Through local:team, uploads from research Submitter (built-in) From single sign-on")
	has(t, "list", page, `href="/access/groups/grp_1"`, `href="/access/groups/grp_2"`, `href="/access/groups/grp_3"`, `<a href="/access/groups" aria-current="page">Groups</a>`)
	hasNot(t, "list", page, "/access/groups/grp_0", "<dialog", "More groups")
	in := text(ask(h, "GET", "/access/groups?q=TEAM"))
	has(t, "search", in, "local:team")
	hasNot(t, "search", in, "0f-ee", "Never seen")
	has(t, "by its value", ask(h, "GET", "/access/groups?q=0f").Body.String(), "0f-ee")
	has(t, "add", ask(h, "GET", "/access/groups?add").Body.String(), "Add a group", `value="local" checked`, "Single sign-on group")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, listGroups: "403 " + refused})
	if w := ask(h, "GET", "/access/groups"); w.Code != http.StatusForbidden {
		t.Errorf("without rights: %d", w.Code)
	}
}

func TestAddGroup(t *testing.T) {
	for name, tt := range map[string]struct{ form, answer, sent, to, says string }{
		"local":             {"name= team &display_name= Team ", "201 " + teamGroup + "}", `{"display_name":"Team","name":"local:team"}`, "/access/groups/grp_1", ""},
		"with its prefix":   {"name=local:team", "201 " + teamGroup + "}", `{"name":"local:team"}`, "/access/groups/grp_1", ""},
		"directory":         {"kind=directory&name=ops", "201 " + opsGroup, `{"name":"ops"}`, "/access/groups/grp_2", ""},
		"local: from there": {"kind=directory&name=Local:x", "", "", "", "Only names of Packstation groups start with local:"},
		"empty":             {"name=local:", "", "", "", "Enter the name"},
		"exists":            {"kind=directory&name=ops", `409 {"code":"already_exists"}`, `{"name":"ops"}`, "", "This group exists already"},
		"bad name":          {"name=A b", fmt.Sprintf(invalid, "name", "Use a-z."), `{"name":"local:A b"}`, "", "Use a-z."},
		"bad display name":  {"name=a&display_name=ops", fmt.Sprintf(invalid, "display_name", "Taken."), `{"display_name":"ops","name":"local:a"}`, "", "Taken."},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGroups: noGrants, "POST /api/v1/groups": tt.answer})
		w := send(h, "/access/groups", values(t, tt.form))
		if w.Header().Get("Location") != tt.to || (tt.to == "") != (w.Code == http.StatusUnprocessableEntity) {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if got := f.changes(); got != "" && got != "POST /api/v1/groups"+tt.sent || got == "" && tt.sent != "" {
			t.Errorf("%s: sent %s", name, got)
		}
		if tt.says != "" {
			has(t, name, w.Body.String(), tt.says, "<dialog open")
		}
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "POST /api/v1/groups": "403 " + refused})
	if w := send(h, "/access/groups", url.Values{"name": {"a"}}); w.Code != http.StatusForbidden {
		t.Errorf("without rights: %d", w.Code)
	}
}

func TestNameGroup(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, listGroups: grants(opsGroup, teamGroup+"}"), "GET /api/v1/groups/grp_1": "200 " + teamGroup + `,"used_by":[]}`, "GET /api/v1/groups/grp_2": "200 " + opsGroup,
		"GET /api/v1/groups/grp_1/members": noGrants, inOps: noGrants, listGrants: noGrants, "PATCH /api/v1/groups/grp_1": "200 {}", "PATCH /api/v1/groups/grp_2": "200 {}",
	}
	for _, tt := range [][4]string{
		{"grp_1", "display_name= Red ", `PATCH /api/v1/groups/grp_1{"display_name":"Red"}`, "/access/groups/grp_1"},
		{"grp_1", "display_name= ", `PATCH /api/v1/groups/grp_1{"display_name":null}`, "/access/groups/grp_1"},
		{"grp_2", "display_name=Ops", `PATCH /api/v1/groups/grp_2{"display_name":"Ops"}`, "/access/groups/grp_2"},
	} {
		h, f, _ := newUI(t, answers)
		if w := send(h, "/access/groups/"+tt[0]+"/name", values(t, tt[1])); w.Header().Get("Location") != tt[3] || f.changes() != tt[2] {
			t.Errorf("%v: %d %v, sent %s", tt, w.Code, w.Header(), f.changes())
		}
	}
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/groups/grp_0": `200 {"id":"grp_0","name":"local:everyone"}`})
	if w := post(h, "/access/groups/grp_0/name", "display_name", "All"); w.Header().Get("Location") != "/access/groups" || f.changes() != "" {
		t.Errorf("everyone: %d %v, sent %s", w.Code, w.Header(), f.changes())
	}
	for _, id := range []string{"grp_1", "grp_2"} {
		answers["PATCH /api/v1/groups/"+id] = fmt.Sprintf(invalid, "display_name", "Another group has this name.")
		h, _, _ := newUI(t, answers)
		w := send(h, "/access/groups/"+id+"/name", url.Values{"display_name": {"Lab"}})
		has(t, id, w.Body.String(), "Another group has this name.", `value="Lab"`, "<dialog open")
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", id, w.Code)
		}
	}
}

func TestShowGroup(t *testing.T) {
	const one = "GET /api/v1/groups/grp_1"
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, one: "200 " + teamGroup + `,"used_by":["grant","policy","release","service_account"]}`, "GET /api/v1/groups/grp_2": "200 " + opsGroup, "GET /api/v1/groups/grp_0": "200 " + allGroup,
		one + "/members": grants(`{"id":"mbr_1","user":{"id":"u-9","name":"Uma","source":"local"},"group":null}`, `{"id":"mbr_2","user":null,"group":`+labGroup+`}`),
		listGrants: grants(g("g-1", "releaser", "local:team", `,"uploads_from":{"groups":[{"name":"ops"}],"users":[]}`), g("g-2", "releaser", "ops", `,"uploads_from":{"groups":[{"name":"local:team"}],"users":[]}`),
			g("g-3", "auditor", "local:team", `,"expires_at":"2026-12-01T00:00:00Z"`), g("g-4", "admin", "ops", "")),
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/access/groups/grp_1")
	has(t, "group", w.Body.String(), "Team &lt;b&gt;", `<span class="tag">Local</span>`, "[U&#43;202E]Lab", "<small>From single sign-on</small>", "Add users or groups", `href="/access/groups/grp_1?remove=mbr_2" aria-label="Remove [U&#43;202E]Lab"`, `href="/access/users/u-9"`,
		`<a class="name" href="/access/roles/releaser?entry=g-1#g-1">Releaser (built-in), uploads from ops</a>`, `<a class="name" href="/access/roles/releaser?entry=g-2#g-2">Releaser (built-in) of ops, for uploads from this group</a>`, "Policy", "Active releases", "Service accounts, as responsible")
	hasNot(t, "group", w.Body.String(), "#g-3", "#g-4", "<dialog")
	in := ask(h, "GET", "/access/groups/grp_1?delete").Body.String()
	has(t, "in use", in, "This group is still in use")
	hasNot(t, "in use", in, "/delete\"")
	if w := ask(h, "GET", "/access/groups/grp_0"); w.Header().Get("Location") != "/access/groups" {
		t.Errorf("everyone: %d %v", w.Code, w.Header())
	}

	answers[one], answers["DELETE /api/v1/groups/grp_1"] = "200 "+teamGroup+`,"used_by":[]}`, "204"
	h, _, _ = newUI(t, answers)
	has(t, "delete", ask(h, "GET", "/access/groups/grp_1?delete").Body.String(), `action="/access/groups/grp_1/delete"`, "local:team", "cannot be used again")
	if w := send(h, "/access/groups/grp_1/delete", nil); w.Header().Get("Location") != "/access/groups" {
		t.Errorf("deleted: %d %v", w.Code, w.Header())
	}
	// It came into use after the page was drawn.
	answers["DELETE /api/v1/groups/grp_1"] = `409 {"code":"in_use","message":"This group is still used by a grant."}`
	h, _, _ = newUI(t, answers)
	if w := send(h, "/access/groups/grp_1/delete", nil); w.Code != http.StatusConflict {
		t.Errorf("in use: %d", w.Code)
	} else {
		has(t, "in use by now", w.Body.String(), "This group is still used by a grant.")
	}
}

// Nobody chooses the members of a directory group here. The page shows those who were in it when they last signed in.
func TestShowDirectoryGroup(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-2", "submitter", "ops", "")),
		"GET /api/v1/groups/grp_2": "200 " + strings.TrimSuffix(opsGroup, "}") + `,"grants":[{"id":"g-1","role":"releaser","group":{"id":"grp_1","name":"local:team","display_name":"Team"},"uploads_from":{"groups":[{"name":"research"}],"users":[]}},` + g("g-2", "submitter", "ops", "") + `]}`,
		inOps:                      `200 {"items":[{"id":"u-3","name":"Jade <b>","source":"https://sso","email":"jade@example.org","last_used_at":"2026-12-28T10:05:00Z"}],"next_cursor":"n"}`,
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/access/groups/grp_2?delete")
	has(t, "page", text(w), "ops Assign Role Rename Never seen in a sign-in Check the name for a typing error Members Members are managed in single sign-on, not here. This list is as of the last sign-in of each person.",
		"Times in Europe/Berlin Members", "Jade &lt;b&gt; jade@example.org 28 Dec 2026, 11:05 More members", "Used in Submitter (built-in) Releaser (built-in), through Team, uploads from research")
	has(t, "page", w.Body.String(), `href="/access/new?group=grp_2"`, `href="/access/users/u-3"`, `<a class="name" href="/access/groups/grp_1">Releaser (built-in), through`)
	hasNot(t, "page", w.Body.String(), "Delete", "Add a user", "<dialog")
	has(t, "rename", ask(h, "GET", "/access/groups/grp_2?rename").Body.String(), "Name this group", `action="/access/groups/grp_2/name"`)
	has(t, "assign", ask(h, "GET", "/access/new?group=grp_2").Body.String(), `<li data-title="ops" data-full="ops">`)

	answers[inOps] = noGrants
	h, _, _ = newUI(t, answers)
	has(t, "nobody", text(ask(h, "GET", "/access/groups/grp_2")), "Nobody yet")
}

func TestMembers(t *testing.T) {
	const one, add = "GET /api/v1/groups/grp_1", "POST /api/v1/groups/grp_1/members"
	for name, tt := range map[string]struct {
		form, answer, sent string
		status             int
		says               string
	}{
		"user":        {"who_chosen=" + adaEntry, "201 {}", `{"user_id":"u-1"}`, 303, "added=u-1"},
		"group":       {"who_chosen=" + opsEntry, "201 {}", `{"group":"ops"}`, 303, "added=ops"},
		"by username": {"who=ada", "201 {}", `{"user_id":"u-1"}`, 303, "added=u-1"},
		"both":        {"who_chosen=" + adaEntry + "&who_chosen=" + opsEntry, "201 {}", `{"user_id":"u-1"}` + "\n" + add + `{"group":"ops"}`, 303, "added=u-1&added=ops"},
		"nothing":     {"", "", "", 422, "Choose a user or a group"},
		"unknown":     {"who=nobody", "", "", 422, "Not found"},
		"one of two":  {"who_chosen=" + adaEntry + "&who=nobody", "", "", 422, `data-title="Ada"`},
		"typed too":   {"who_chosen=" + adaEntry + "&who=nobody", "", "", 422, "Not found: &#34;nobody&#34;"},
		"not local":   {"who=local:red", "", "", 422, "Not found"},
		"twice":       {"who_chosen=" + adaEntry, `409 {"code":"already_exists"}`, `{"user_id":"u-1"}`, 409, "Ada is a member already"},
		"too many":    {"who_chosen=" + adaEntry, `409 {"code":"limit_reached","message":"A group can have 1000 members."}`, `{"user_id":"u-1"}`, 409, "1000 members"},
		"not allowed": {"who_chosen=" + opsEntry, fmt.Sprintf(invalid, "group", "Not this one."), `{"group":"ops"}`, 422, "Not this one."},
		"gone":        {"who_chosen=" + adaEntry, `404 {"code":"not_found"}`, `{"user_id":"u-1"}`, 404, "There is nothing here"},
	} {
		h, f, _ := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, one: "200 " + teamGroup + `,"used_by":[]}`, one + "/members": noGrants, listGrants: noGrants, add: tt.answer,
			listGroups: grants(`{"name":"local:red","seen":true}`), findUsers + "?limit=200&q=ada": `200 {"items":[{"id":"u-1","name":"Ada L.","username":"ada"}]}`, findUsers: noGrants,
		})
		w := send(h, "/access/groups/grp_1/members", values(t, tt.form))
		if w.Code != tt.status || tt.status == 303 && w.Header().Get("Location") != "/access/groups/grp_1?"+tt.says+"#who" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if got := strings.TrimPrefix(f.changes(), add); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		if tt.status != 303 {
			has(t, name, w.Body.String(), tt.says)
		}
	}
	const ada, ops = add + `{"user_id":"u-1"}`, add + `{"group":"ops"}`
	const there = `409 {"code":"already_exists"}`
	for name, tt := range map[string]struct {
		each   map[string]string
		status int
		says   string // the address or the page
		chosen string // stays in the form
	}{
		"one is there":     {map[string]string{ada: there, ops: "201 {}"}, 303, "/access/groups/grp_1?added=ops&had=u-1#who", ""},
		"both are there":   {map[string]string{ada: there, ops: there}, 409, "Ada and Ops are members already", ""},
		"the second fails": {map[string]string{ada: "201 {}", ops: fmt.Sprintf(invalid, "group", "Not this one.")}, 422, "Only a part is saved Saved Ada Not saved Ops Not this one.", "Ops"},
		"it breaks":        {map[string]string{ada: "201 {}", ops: `503 {"code":"unavailable","message":"The database does not answer."}`}, 503, "Only a part is saved Saved Ada Not saved Ops The database does not answer.", "Ops"},
		"the first fails":  {map[string]string{ada: `409 {"code":"limit_reached","message":"1000 members."}`}, 409, "Team &lt;b&gt; is full. 1000 members.", "Ada Ops"},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, one: "200 " + teamGroup + `,"used_by":[]}`, one + "/members": noGrants, listGrants: noGrants})
		f.each = tt.each
		w := send(h, "/access/groups/grp_1/members", values(t, "who_chosen="+adaEntry+"&who_chosen="+opsEntry))
		if w.Code != tt.status || tt.status == 303 && w.Header().Get("Location") != tt.says {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if tt.status == 303 {
			continue
		}
		has(t, name, text(w), tt.says)
		for _, who := range []string{"Ada", "Ops"} {
			if got := strings.Contains(w.Body.String(), `<li data-title="`+who+`"`); got != strings.Contains(tt.chosen, who) {
				t.Errorf("%s: %s stays: %t", name, who, got)
			}
		}
	}
	// Two people with the same name, and only one of them is a member already.
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, one: "200 " + teamGroup + `,"used_by":[]}`, one + "/members": noGrants, listGrants: noGrants})
	f.each = map[string]string{ada: there, add + `{"user_id":"u-9"}`: "201 {}"}
	w := send(h, "/access/groups/grp_1/members", values(t, "who_chosen="+adaEntry+"&who_chosen="+strings.Replace(adaEntry, "u-1", "u-9", 1)))
	if to := w.Header().Get("Location"); to != "/access/groups/grp_1?added=u-9&had=u-1#who" {
		t.Errorf("the same name twice: %d to %s", w.Code, to)
	}
	for _, answer := range []string{"204", `404 {"code":"not_found"}`} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "DELETE /api/v1/groups/grp_1/members/mbr_1": answer})
		if w := send(h, "/access/groups/grp_1/members/mbr_1/remove", nil); w.Header().Get("Location") != "/access/groups/grp_1#who" {
			t.Errorf("remove, %s: %d", answer, w.Code)
		}
	}
}

func TestRemoveYourself(t *testing.T) {
	const (
		path  = "/access/groups/grp_1"
		me    = `{"id":"mbr_1","user":{"id":"u-1","name":"Ada Example","source":"https://sso"},"group":null}`
		mine  = `{"id":"mbr_2","user":null,"group":{"id":"grp_4","name":"research/admins","display_name":null,"kind":"directory","seen":true}}`
		other = `{"id":"mbr_3","user":{"id":"u-9","name":"Uma","source":"https://sso"},"group":null}`
	)
	ada := strings.Replace(anAdmin, `"groups":[`, `"groups":[{"name":"local:team"},`, 1)
	here := g("g-1", "admin", "local:team", "")
	for name, tt := range map[string]struct {
		members, grants string
		asks            string // about this member
	}{
		"as a user":            {grants(other, me), grants(here), "mbr_1"},
		"through a group":      {grants(other, mine), grants(here), "mbr_2"},
		"both, one stays":      {grants(me, mine), grants(here), ""},
		"no role":              {grants(me), noGrants, ""},
		"another role":         {grants(me), grants(g("g-1", "auditor", "local:team", "")), ""},
		"expired":              {grants(me), grants(g("g-1", "admin", "local:team", `,"expires_at":"2026-12-01T00:00:00Z"`)), ""},
		"admin somewhere else": {grants(me), grants(here, g("g-2", "admin", "research/admins", "")), ""},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": ada, "GET /api/v1" + strings.TrimPrefix(path, "/access"): "200 " + teamGroup + `,"used_by":["grant"]}`, "GET /api/v1/groups/grp_1/members": tt.members, listGrants: tt.grants})
		for _, id := range []string{"mbr_1", "mbr_2", "mbr_3"} {
			page := ask(h, "GET", path+"?remove="+id).Body.String()
			if asked := strings.Contains(page, "You lose the role Admin"); asked != (id == tt.asks) {
				t.Errorf("%s: asked about %s: %t", name, id, asked)
			}
		}
		page := ask(h, "GET", path).Body.String()
		hasNot(t, name, page, "/remove", "<dialog") // nothing goes without a question
		if strings.Contains(tt.members, "mbr_3") {
			has(t, name, ask(h, "GET", path+"?remove=mbr_3").Body.String(), "Remove Uma?", `action="`+path+`/members/mbr_3/remove"`)
		}
	}
}

// deadlines is an answer on a connection with a time limit.
type deadlines struct {
	*httptest.ResponseRecorder
	last  *time.Time
	write time.Time
}

func (d *deadlines) SetReadDeadline(t time.Time) error  { d.last = &t; return nil }
func (d *deadlines) SetWriteDeadline(t time.Time) error { d.write = t; return nil }

// The time limit is for sending the form. If it ended later, it would hit the next requests on the connection.
func TestFormEndsTheTimeLimit(t *testing.T) {
	w := &deadlines{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader("a=b"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	f, err := (&visit{w: w, r: r}).form()
	if err != nil || f.Get("a") != "b" || w.last == nil || !w.last.IsZero() {
		t.Errorf("%v, %v, the limit is %v", f, err, w.last)
	}
}

func TestPageHasToBeTaken(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin})
	for _, path := range []string{"/access", "/no-such-page"} {
		w := &deadlines{ResponseRecorder: httptest.NewRecorder()}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.Header.Set("Accept", "text/html")
		h.ServeHTTP(w, r)
		if left := time.Until(w.write); left < 50*time.Second || left > time.Minute {
			t.Errorf("%s: %d, %s to take the page", path, w.Code, left)
		}
	}
}
