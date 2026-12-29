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
	teamGroup  = `{"id":"grp_1","name":"local:team","display_name":"Team <b>","kind":"packstation","seen":true`
	opsGroup   = `{"id":"grp_2","name":"ops","display_name":null,"kind":"directory","seen":false}`
	allGroup   = `{"id":"grp_0","name":"local:everyone","display_name":null,"kind":"packstation","seen":true}`
	labGroup   = `{"id":"grp_3","name":"0f-ee","display_name":"\u202eLab","kind":"directory","seen":true}`
	invalid    = `422 {"code":"invalid","message":"no","fields":[{"field":"%s","message":"%s"}]}`
)

func TestShowGroups(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, listGroups + "?limit=200": grants(labGroup, opsGroup, teamGroup+"}", allGroup),
		listGroups + "?limit=200&q=no": noGrants, listGroups + "?q=op&limit=200": grants(opsGroup), listGroups + "?q=no&limit=200": noGrants,
	}
	h, f, _ := newUI(t, answers)
	page := ask(h, "GET", "/access/groups").Body.String()
	has(t, "list", page, "Team &lt;b&gt;", `href="/access/groups/grp_1" aria-label="Open Team &lt;b&gt;"`, `href="/access/groups?name=grp_2" aria-label="Name ops"`,
		`aria-label="Rename [U&#43;202E]Lab"`, "Never seen in a sign-in", `<a href="/access/groups" aria-current="page">Groups</a>`)
	hasNot(t, "list", page, "/access/groups/grp_0", "name=grp_0", "<dialog", "There are more")
	order := []string{"Packstation groups", "Everyone who signs in", "Team", "Directory groups", "Lab", ">ops<"}
	for i := 1; i < len(order); i++ {
		if strings.Index(page, order[i-1]) > strings.Index(page, order[i]) {
			t.Errorf("%q comes after %q", order[i-1], order[i])
		}
	}
	page = ask(h, "GET", "/access/groups?q=op&name=grp_2").Body.String()
	has(t, "naming in a search", page, "<dialog open", "Name this group", `<input type="hidden" name="q" value="op">`, `href="/access/groups?q=op#grp_2" data-close`)
	hasNot(t, "naming in a search", page, "Team")
	has(t, "nothing", ask(h, "GET", "/access/groups?q=no").Body.String(), "Nothing found")
	has(t, "add", ask(h, "GET", "/access/groups?add").Body.String(), "Add a group", `value="local" checked`)
	hasNot(t, "everyone keeps its name", ask(h, "GET", "/access/groups?name=grp_0").Body.String(), "<dialog")
	ask(h, "GET", "/access/groups?q=x")
	if last := f.got[len(f.got)-1].URL; last.Query().Has("q") {
		t.Errorf("sends one character, which the API refuses: %s", last)
	}

	var many []string
	for i := range mostGroups + 1 {
		many = append(many, fmt.Sprintf(`{"id":"grp_%d","name":"g%d","kind":"directory","seen":true}`, i, i))
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGroups: grants(many...)})
	page = ask(h, "GET", "/access/groups").Body.String()
	if has(t, "many", page, "There are more"); strings.Count(page, "<tr id=") != mostGroups {
		t.Errorf("%d rows", strings.Count(page, "<tr id="))
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, listGroups: "403 " + refused})
	if w := ask(h, "GET", "/access/groups"); w.Code != http.StatusForbidden {
		t.Errorf("without rights: %d", w.Code)
	}
}

func TestAddGroup(t *testing.T) {
	for name, tt := range map[string]struct{ form, answer, sent, to, says string }{
		"local":             {"name= team &display_name= Team ", "201 " + teamGroup + "}", `{"display_name":"Team","name":"local:team"}`, "/access/groups/grp_1", ""},
		"with its prefix":   {"name=local:team", "201 " + teamGroup + "}", `{"name":"local:team"}`, "/access/groups/grp_1", ""},
		"directory":         {"kind=directory&name=ops", "201 " + opsGroup, `{"name":"ops"}`, "/access/groups#grp_2", ""},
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
		"GET /api/v1/groups/grp_1/members": noGrants, listGrants: noGrants, "PATCH /api/v1/groups/grp_1": "200 {}", "PATCH /api/v1/groups/grp_2": "200 {}",
	}
	for _, tt := range [][4]string{
		{"grp_1", "display_name= Red ", `PATCH /api/v1/groups/grp_1{"display_name":"Red"}`, "/access/groups/grp_1"},
		{"grp_1", "display_name= ", `PATCH /api/v1/groups/grp_1{"display_name":null}`, "/access/groups/grp_1"},
		{"grp_2", "display_name=Ops&q=o p", `PATCH /api/v1/groups/grp_2{"display_name":"Ops"}`, "/access/groups?q=o+p#grp_2"},
	} {
		h, f, _ := newUI(t, answers)
		if w := send(h, "/access/groups/"+tt[0]+"/name", values(t, tt[1])); w.Header().Get("Location") != tt[3] || f.changes() != tt[2] {
			t.Errorf("%v: %d %v, sent %s", tt, w.Code, w.Header(), f.changes())
		}
	}
	for _, id := range []string{"grp_1", "grp_2"} { // each on the page it came from
		answers["PATCH /api/v1/groups/"+id] = fmt.Sprintf(invalid, "display_name", "Another group has this name.")
		h, _, _ := newUI(t, answers)
		w := send(h, "/access/groups/"+id+"/name", url.Values{"display_name": {"Lab"}})
		has(t, id, w.Body.String(), "Another group has this name.", `value="Lab"`, "<dialog open")
		if got := strings.Contains(w.Body.String(), "Used in"); w.Code != http.StatusUnprocessableEntity || got != (id == "grp_1") {
			t.Errorf("%s: %d, on the page of the group: %v", id, w.Code, got)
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
	has(t, "group", w.Body.String(), "Team &lt;b&gt;", `<span class="tag">Local</span>`, "[U&#43;202E]Lab", "0f-ee", `href="/access/groups/grp_1?remove=mbr_2" aria-label="Remove [U&#43;202E]Lab"`, `href="/access/users/u-9"`,
		`<a href="/access#g-1">Releaser, uploads from ops</a>`, `<a href="/access#g-2">Releaser of ops, for uploads from this group</a>`, "Policy", "Active releases", "Service accounts, as responsible")
	hasNot(t, "group", w.Body.String(), "#g-3", "#g-4", "<dialog")
	in := ask(h, "GET", "/access/groups/grp_1?delete").Body.String()
	has(t, "in use", in, "This group is still in use")
	hasNot(t, "in use", in, "/delete\"")
	for _, id := range []string{"grp_0", "grp_2"} { // nobody chooses their members here
		if w := ask(h, "GET", "/access/groups/"+id); w.Header().Get("Location") != "/access/groups#"+id {
			t.Errorf("%s: %d %v", id, w.Code, w.Header())
		}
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

func TestMembers(t *testing.T) {
	const one, add = "GET /api/v1/groups/grp_1", "POST /api/v1/groups/grp_1/members"
	for name, tt := range map[string]struct {
		form, answer, sent string
		status             int
		says               string
	}{
		"user":        {"who_chosen=" + adaEntry, "201 {}", `{"user_id":"u-1"}`, 303, ""},
		"group":       {"who_chosen=" + opsEntry, "201 {}", `{"group":"ops"}`, 303, ""},
		"by name":     {"who=ada", "201 {}", `{"user_id":"u-1"}`, 303, ""},
		"nothing":     {"", "", "", 422, "Choose a user or a group"},
		"unknown":     {"who=nobody", "", "", 422, "Not found"},
		"not local":   {"who=local:red", "", "", 422, "Not found"},
		"twice":       {"who_chosen=" + adaEntry, `409 {"code":"already_exists"}`, `{"user_id":"u-1"}`, 409, "Ada is a member already"},
		"too many":    {"who_chosen=" + adaEntry, `409 {"code":"limit_reached","message":"A group can have 1000 members."}`, `{"user_id":"u-1"}`, 409, "1000 members"},
		"not allowed": {"who_chosen=" + opsEntry, fmt.Sprintf(invalid, "group", "Not this one."), `{"group":"ops"}`, 422, "Not this one."},
		"gone":        {"who_chosen=" + adaEntry, `404 {"code":"not_found"}`, `{"user_id":"u-1"}`, 404, "There is nothing here"},
	} {
		h, f, _ := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, one: "200 " + teamGroup + `,"used_by":[]}`, one + "/members": noGrants, listGrants: noGrants, add: tt.answer,
			listGroups: grants(`{"name":"local:red","seen":true}`), findUsers + "?limit=200&q=ada": `200 {"items":[{"id":"u-1","name":"Ada"}]}`, findUsers: noGrants,
		})
		w := send(h, "/access/groups/grp_1/members", values(t, tt.form))
		if w.Code != tt.status || tt.status == 303 && w.Header().Get("Location") != "/access/groups/grp_1#who" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if got := strings.TrimPrefix(f.changes(), add); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, w.Body.String(), tt.says)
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
	last *time.Time
}

func (d *deadlines) SetReadDeadline(t time.Time) error { d.last = &t; return nil }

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
