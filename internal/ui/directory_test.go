package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	withDirectory = `200 {"providers":[{"id":"default","name":"Example"}],"local":false,"directories":[{"id":"default","name":"Lab <b>","available":true}]}`
	findLab       = "GET /api/v1/directory-groups?q=lab&source=default"
	addOne        = "POST /api/v1/groups"
	guests        = `{"name":"ldap:1","display_name":"Lab guests","place":"OU=Lab,DC=example","added":false}`
	operators     = `{"name":"ldap:2","display_name":"Lab operators","place":"OU=Site B,DC=example","added":false}`
	addedLab      = `{"name":"ldap:3","display_name":"Lab \u202eops","place":"OU=Lab,DC=example","added":true}`
	directoryPath = "/access/groups/directory"
)

func foundGroups(more bool, items ...string) string {
	return fmt.Sprintf(`200 {"items":[%s],"more":%t}`, strings.Join(items, ","), more)
}

func TestSearchDirectory(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": anAdmin, signInWays: withDirectory, findLab: foundGroups(true, guests, operators, addedLab)}
	h, f, _ := newUI(t, answers)
	first := ask(h, "GET", directoryPath)
	has(t, "first", first.Body.String(), "Add groups from Lab &lt;b&gt;", `role="search"`, `href="/access/groups" aria-current="page"`)
	hasNot(t, "first", first.Body.String(), "Nothing found", "<table", "Clear")
	has(t, "short", text(ask(h, "GET", directoryPath+"?q=l")), "Enter at least 2 characters")
	for _, r := range f.got {
		if r.URL.Path == "/api/v1/directory-groups" {
			t.Error("a search without enough characters")
		}
	}
	page := ask(h, "GET", directoryPath+"?q=+lab+")
	has(t, "found", text(page), "Only the first 3 groups are shown Enter more letters", "Lab guests OU=Lab,DC=example Lab operators OU=Site B,DC=example Lab [U&#43;202E]ops Added OU=Lab,DC=example Add")
	has(t, "found", page.Body.String(), `name="group" value="ldap:1"`, `name="group" value="ldap:2"`, `name="q" value="lab"`)
	hasNot(t, "found", page.Body.String(), `value="ldap:3"`)

	for name, tt := range map[string]struct {
		answer string
		status int
		says   string
	}{
		"nothing":       {foundGroups(false), 200, "Nothing found"},
		"no answer":     {unready, 503, "Connection to Lab &lt;b&gt; failed Try again later"},
		"without right": {"403 " + refused, 403, ""},
	} {
		answers[findLab] = tt.answer
		h, _, _ := newUI(t, answers)
		w := ask(h, "GET", directoryPath+"?q=lab")
		if w.Code != tt.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, text(w), tt.says)
		if name == "no answer" {
			hasNot(t, name, text(w), "Nothing found")
		}
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin})
	if w := ask(h, "GET", directoryPath); w.Code != http.StatusNotFound {
		t.Errorf("without a directory: %d", w.Code)
	}
}

func TestAddFromDirectory(t *testing.T) {
	const taken, both = "Another group has this name or display name.", "q=lab&group=ldap:1&group=ldap:2"
	refuses := func(field, message string) string { return fmt.Sprintf(invalid, field, message) }
	known := grants(`{"id":"grp_5","name":"local:x","display_name":"lab operators","kind":"packstation"}`, `{"id":"grp_6","name":"Lab operators (Site B)","display_name":null,"kind":"directory"}`)
	guest, operator := addOne+`{"name":"ldap:1"}`, addOne+`{"name":"ldap:2"}`
	named := addOne + `{"display_name":"Lab operators (Site B)","name":"ldap:2"}`
	for name, tt := range map[string]struct {
		form    string
		answers map[string]string // for each request
		status  int
		to      string
		says    []string
		not     []string
	}{
		"added":       {both, map[string]string{guest: "201 {}", operator: "201 {}"}, 303, "/access/groups?added=ldap%3A1&added=ldap%3A2", nil, nil},
		"added since": {"q=lab&group=ldap:1", map[string]string{guest: `409 {"code":"already_exists"}`}, 303, "/access/groups?added=ldap%3A1", nil, nil},
		"none":        {"q=lab", nil, 422, "", []string{"Choose at least one group", `name="group" value="ldap:1"`}, nil},
		"taken": {both, map[string]string{guest: "201 {}", operator: refuses("display_name", taken)}, 422, "", []string{
			"<p>Added: Lab guests</p>", `name="added" value="ldap:1"`, `value="Lab operators (Site B)"`, "Lab operators is taken", "OU=Site B,DC=example", `href="/access/groups?added=ldap%3A1"`, " autofocus",
		}, []string{taken, `aria-invalid="true"`, `role="search"`, `type="checkbox"`}},
		"taken again": {"q=lab&added=ldap:1&group=ldap:2&display_name=Lab operators (Site B)", map[string]string{named: refuses("display_name", taken)}, 422, "",
			[]string{"This name is taken", `aria-invalid="true"`, "<p>Added: Lab guests</p>"}, []string{"operators is taken", taken}},
		"other name":      {"q=lab&added=ldap:1&group=ldap:2&display_name= Lab operators (Site B) ", map[string]string{named: "201 {}"}, 303, "/access/groups?added=ldap%3A1&added=ldap%3A2", nil, nil},
		"no name":         {"q=lab&group=ldap:2&display_name= ", nil, 422, "", []string{"Enter the name", "OU=Site B"}, nil},
		"unusable":        {"q=lab&group=ldap:1", map[string]string{guest: refuses("display_name", "Choose a display name.")}, 422, "", []string{"Choose a display name.", `value="Lab guests"`, `aria-invalid="true"`}, []string{"is taken"}},
		"other directory": {both, map[string]string{guest: `409 {"code":"previous_directory","message":"Run <this>."}`, operator: `409 {"code":"previous_directory","message":"Run <this>."}`}, 422, "", []string{"Not added: Lab guests, Lab operators", "Run &lt;this&gt;."}, nil},
		"one is gone":     {both, map[string]string{guest: refuses("name", "No such group."), operator: "201 {}"}, 422, "", []string{"Not added: Lab guests", "The directory no longer has this group", "<p>Added: Lab operators</p>"}, []string{`value="ldap:2"`}},
		"not found":       {"q=lab&group=ldap:9", nil, 422, "", []string{"Not added: ldap:9", "The directory no longer has this group"}, nil},
		"no answer":       {both, map[string]string{guest: "201 {}", operator: unready}, 503, "", []string{"Connection to Lab &lt;b&gt; failed", "<p>Added: Lab guests</p>", `value="ldap:2"`}, []string{`value="ldap:1"`}},
		"without rights":  {"q=lab&group=ldap:1", map[string]string{guest: "403 " + refused}, 403, "", nil, nil},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, signInWays: withDirectory, findLab: foundGroups(false, guests, operators), listGroups: known})
		f.each = tt.answers
		w := send(h, directoryPath, values(t, tt.form))
		if w.Code != tt.status || w.Header().Get("Location") != tt.to {
			t.Errorf("%s: %d %q", name, w.Code, w.Header().Get("Location"))
		}
		has(t, name, w.Body.String(), tt.says...)
		hasNot(t, name, w.Body.String(), tt.not...)
		if got := strings.Count(f.changes(), "POST"); got != len(tt.answers) {
			t.Errorf("%s: sent %s", name, f.changes())
		}
	}
}

func TestDirectoryGroups(t *testing.T) {
	const lab = `{"id":"grp_7","name":"ldap:2","display_name":"Lab operators","kind":"directory","seen":false}`
	answers := map[string]string{"GET /api/v1/me": anAdmin, signInWays: withDirectory, listGroups: grants(lab, opsGroup), "GET /api/v1/groups/grp_7": "200 " + lab, "GET /api/v1/users": noGrants, listGrants: noGrants,
		"GET /api/v1/groups/grp_1": "200 " + teamGroup + `,"used_by":[]}`, "GET /api/v1/groups/grp_1/members": grants(`{"id":"mbr_1","user":null,"group":` + lab + `}`)}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/access/groups?added=ldap:2&added=x&more=3")
	has(t, "list", text(w), "Add from Lab &lt;b&gt; Add a group", "Added: Lab operators and 3 more", "Lab operators ldap:2 None From Lab &lt;b&gt;", "ops Never seen in a sign-in None From single sign-on")
	hasNot(t, "list", text(w), "ldap:2 Never seen")
	page := text(ask(h, "GET", "/access/groups/grp_7"))
	has(t, "group", page, "Members are managed in Lab &lt;b&gt;, not here. Changes appear within 5 minutes while the person uses Packstation.")
	hasNot(t, "group", page, "Never seen", "typing error")

	has(t, "member", ask(h, "GET", "/access/groups/grp_1").Body.String(), "<small>From Lab &lt;b&gt;</small>")

	delete(answers, signInWays) // turned off
	h, _, _ = newUI(t, answers)
	has(t, "off", text(ask(h, "GET", "/access/groups")), "ldap:2 None From the directory")
	has(t, "off", text(ask(h, "GET", "/access/groups/grp_7")), "Members are managed in the directory, not here.")
	hasNot(t, "off", ask(h, "GET", "/access/groups").Body.String(), directoryPath)
}

func TestManyFromDirectory(t *testing.T) {
	var items []string
	form := url.Values{"q": {"lab"}}
	for i := range 200 {
		name := fmt.Sprintf("ldap:6f1c2b9e-0d54-4a7b-9b0e-5a4c1f7e2%03d", i)
		items = append(items, fmt.Sprintf(`{"name":%q,"display_name":"Lab %d","place":"DC=example"}`, name, i))
		form.Add("group", name)
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, signInWays: withDirectory, findLab: foundGroups(false, items...), addOne: "201 {}"})
	to := send(h, directoryPath, form).Header().Get("Location")
	if !strings.HasSuffix(to, "&more=180") || len(to) > 2000 {
		t.Errorf("%d characters: %s", len(to), to)
	}
}
