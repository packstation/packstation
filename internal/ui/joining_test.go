package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const itsGroups = "/access/users/u-3/groups"

// joiningAnswers are three groups of Packstation, Team with a role and with the user in it already, and groups that nobody can be added to here.
func joiningAnswers(more ...string) map[string]string {
	local := func(id, name string, given ...string) string {
		return fmt.Sprintf(`{"id":%q,"name":"local:%s","display_name":%q,"kind":"packstation","seen":true,"grants":[%s]}`, id, strings.ToLower(name), name, strings.Join(given, ","))
	}
	return map[string]string{
		"GET /api/v1/me": anAdmin, listAccounts: noGrants,
		"GET /api/v1/users/u-3/access": `200 {"user":{"id":"u-3","name":"Jade <b>","source":"https://sso"},"email":"jade@example.org","groups":[{"name":"local:everyone"},{"id":"grp_t","name":"local:team","display_name":"Team"},{"id":"grp_2","name":"ops"}],"grants":[]}`,
		listGroups: grants(append([]string{
			opsGroup, allGroup, local("grp_t", "Team"), local("grp_n", "Night", g("g-1", "releaser", "local:night", `,"uploads_from":{"groups":[{"name":"ops"}],"users":[]}`), g("g-2", "auditor", "local:night", `,"expires_at":"2026-12-31T23:00:00Z"`)), local("grp_d", "Day"),
			`{"id":"grp_7","name":"ldap:2","display_name":"Lab operators","kind":"directory","seen":false}`,
		}, more...)...),
	}
}

func TestShowJoining(t *testing.T) {
	answers := joiningAnswers()
	h, _, _ := newUI(t, answers)
	has(t, "button", ask(h, "GET", "/access/users/u-3").Body.String(), `href="`+itsGroups+`">Add to Group</a>`)
	w := ask(h, "GET", itsGroups)
	has(t, "form", text(w), "Jade &lt;b&gt; Add to Group User Jade &lt;b&gt; jade@example.org Packstation groups", "Day No role Night Releaser, uploads from ops Auditor, until 31 Dec 2026 Team Member No role", "New members can also download files already released to the group Members of all other groups are managed in single sign-on or the directory Add Back")
	has(t, "form", w.Body.String(), `name="group" value="grp_t" checked disabled>`, `name="group" value="grp_n">`)
	hasNot(t, "form", w.Body.String(), "Everyone", "Lab operators", "grp_2", `name="q"`, "all-saved")

	// What the group gives beyond the role is the most important thing to see before the click.
	extra, _, _ := newUI(t, joiningAnswers(`{"id":"grp_o","name":"local:own","display_name":"Own","kind":"packstation","seen":true,"grants":[`+
		g("g-7", "releaser", "local:own", "")+","+g("g-8", "self_release", "local:own", "")+","+g("g-9", "automatic_release", "local:own", "")+`]}`))
	has(t, "extra rights", text(ask(extra, "GET", itsGroups)), "Own Own uploads Automatic releases Releaser")

	answers["GET /api/v1/users/u-3/access"] = `200 {"user":{"id":"u-3","name":"Jade","source":"https://sso"},"groups":[{"name":"local:day"},{"name":"local:night"},{"name":"local:team"}],"grants":[]}`
	w = ask(h, "GET", itsGroups)
	has(t, "in all", text(w), "Day Member", "Member of every Packstation group", "Members of all other groups are managed in single sign-on or the directory Back")
	hasNot(t, "in all", w.Body.String(), `type="submit">Add<`, "New members")

	// The email address tells two people with similar names apart, so nothing in it may be hidden.
	hidden := joiningAnswers()
	hidden["GET /api/v1/users/u-3/access"] = `200 {"user":{"id":"u-3","name":"Jade","source":"https://sso"},"email":"jade\u202e@example.org","groups":[],"grants":[]}`
	h3, _, _ := newUI(t, hidden)
	page := text(ask(h3, "GET", itsGroups))
	has(t, "hidden character", page, "User Jade jade[U&#43;202E]@example.org")
	hasNot(t, "hidden character", page, "\u202e")

	only := joiningAnswers()
	only[listGroups] = grants(allGroup, `{"id":"grp_d","name":"local:day","display_name":"Day","kind":"packstation","seen":true,"grants":[]}`)
	h2, _, _ := newUI(t, only)
	hasNot(t, "no other groups", text(ask(h2, "GET", itsGroups)), "all other groups")

	answers[listGroups] = grants(opsGroup, allGroup)
	w = ask(h, "GET", itsGroups)
	has(t, "no group", text(w), "No Packstation groups")
	has(t, "no group", w.Body.String(), `<a class="btn" href="/access/groups">Groups</a>`)
	hasNot(t, "no group", w.Body.String(), "ops", `type="submit">Add<`)

	answers["GET /api/v1/users/u-3/access"] = `200 {"user":{"id":"u-3","name":"ci","source":"service"},"groups":[],"grants":[]}`
	if w := ask(h, "GET", itsGroups); w.Header().Get("Location") != "/access/accounts/u-3" {
		t.Errorf("service account: %d %v", w.Code, w.Header())
	}
}

func TestJoin(t *testing.T) {
	const night, day, body = "POST /api/v1/groups/grp_n/members", "POST /api/v1/groups/grp_d/members", `{"user_id":"u-3"}`
	const full, there = `409 {"code":"limit_reached","message":"A group can have 1000 members."}`, `409 {"code":"already_exists","message":"x"}`
	for name, tt := range map[string]struct {
		form, night, day, sent string
		status                 int
		says                   []string
		ticked                 string
	}{
		"one":              {"group=grp_n", "201 {}", "", night + body, 303, []string{"added=grp_n"}, ""},
		"two":              {"group=grp_n&group=grp_d", "201 {}", "201 {}", night + body + "\n" + day + body, 303, []string{"added=grp_n&added=grp_d"}, ""},
		"one is there":     {"group=grp_n&group=grp_d", there, "201 {}", night + body + "\n" + day + body, 303, []string{"added=grp_d&had=grp_n"}, ""},
		"none":             {"", "", "", "", 422, []string{"Not saved Choose a group"}, ""},
		"not from here":    {"group=grp_2&group=grp_7&group=grp_0&group=x", "", "", "", 422, []string{"Not saved One of these groups was deleted"}, ""},
		"one is gone":      {"group=grp_n&group=x", "201 {}", "", "", 422, []string{"Not saved One of these groups was deleted"}, "grp_n"},
		"full":             {"group=grp_n", full, "", night + body, 409, []string{"Not saved Night is full. A group can have 1000 members."}, "grp_n"},
		"the second fails": {"group=grp_n&group=grp_d", "201 {}", full, night + body + "\n" + day + body, 409, []string{"Only a part is saved Saved Night Not saved Day Day is full. A group can have 1000 members."}, "grp_d"},
		"the first fails":  {"group=grp_n&group=grp_d", full, "201 {}", night + body, 409, []string{"Not saved Night is full."}, "grp_n grp_d"},
	} {
		answers := joiningAnswers()
		answers[night], answers[day] = tt.night, tt.day
		h, f, _ := newUI(t, answers)
		w := send(h, itsGroups, values(t, tt.form))
		if w.Code != tt.status || f.changes() != tt.sent {
			t.Errorf("%s: %d, sent %s", name, w.Code, f.changes())
		}
		if tt.status == http.StatusSeeOther {
			if to := w.Header().Get("Location"); to != "/access/users/u-3?"+tt.says[0] {
				t.Errorf("%s: to %s", name, to)
			}
			continue
		}
		has(t, name, text(w), tt.says...)
		for _, id := range []string{"grp_n", "grp_d"} {
			if got := strings.Contains(w.Body.String(), `value="`+id+`" checked>`); got != strings.Contains(tt.ticked, id) {
				t.Errorf("%s: %s is ticked: %t", name, id, got)
			}
		}
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aUser, listGroups: "403 " + refused})
	if w := send(h, itsGroups, values(t, "group=grp_n")); w.Code != http.StatusForbidden {
		t.Errorf("without the right: %d", w.Code)
	}
}

// The notice names only groups that the user is in, whatever a link says.
func TestJoined(t *testing.T) {
	h, _, _ := newUI(t, joiningAnswers())
	has(t, "added", text(ask(h, "GET", "/access/users/u-3?added=grp_t&had=grp_2")), "Added to: Team Already there, not changed: ops")
	hasNot(t, "another group", text(ask(h, "GET", "/access/users/u-3?added=grp_n&had=grp_0")), "Added", "Already")
}

// With many groups there is a search. What is ticked stays, also if it does not match.
func TestJoiningWithManyGroups(t *testing.T) {
	var many []string
	for i := range 70 {
		many = append(many, fmt.Sprintf(`{"id":"grp_%[1]d","name":"local:lab-%02[1]d","display_name":null,"kind":"packstation","seen":true,"grants":[]}`, i+100))
	}
	h, f, _ := newUI(t, joiningAnswers(many...))
	w := ask(h, "GET", itsGroups)
	has(t, "all", w.Body.String(), `name="q"`, "23 more, search for the name")
	if n := strings.Count(w.Body.String(), `name="group"`); n != onPage {
		t.Errorf("%d groups on the page", n)
	}
	w = send(h, itsGroups, url.Values{"group": {"grp_n"}, "q": {" LAB-16 "}, "search": {"yes"}})
	if w.Code != http.StatusOK || f.changes() != "" {
		t.Errorf("search: %d, sent %s", w.Code, f.changes())
	}
	has(t, "search", w.Body.String(), `value="LAB-16"`, `value="grp_n" checked>`, `value="grp_160">`, `value="grp_169">`)
	hasNot(t, "search", w.Body.String(), `value="grp_d"`, `value="grp_150"`, " more, ")
	// The last one in the list is ticked. It stays when the search is cleared, and after a mistake.
	last := url.Values{"group": {"grp_169"}, "q": {""}, "search": {"yes"}}
	has(t, "cleared", send(h, itsGroups, last).Body.String(), `value="grp_169" checked>`, "23 more, search for the name")
	has(t, "after a mistake", send(h, itsGroups, url.Values{"group": {"grp_169", "x"}}).Body.String(), `value="grp_169" checked>`, "was deleted")
	has(t, "nothing", text(send(h, itsGroups, url.Values{"q": {"zzz"}, "search": {"yes"}})), "Nothing found")
	has(t, "nothing but what is ticked", text(send(h, itsGroups, url.Values{"group": {"grp_n"}, "q": {"zzz"}, "search": {"yes"}})), "Nothing found", "Night")
	hasNot(t, "a ticked one matches", text(send(h, itsGroups, url.Values{"group": {"grp_n"}, "q": {"night"}, "search": {"yes"}})), "Nothing found")
}
