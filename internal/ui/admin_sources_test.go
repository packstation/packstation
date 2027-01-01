package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	testIt    = "POST /api/v1/directory-test"
	resetIt   = "POST /api/v1/directory-test/reset-failed-sign-ins"
	labPath   = "/sources/directory/default"
	allNull   = `"reason":null,"previous_prefix":null,"since":null,"next_try_at":null,"sessions_end_at":null,"previous_source":null`
	labConfig = `"settings":{"addresses":["ldaps://dc1.lab.example","ldaps://dc2.lab.example"],"group_prefix":"ldap:","everyone":false,"search_account":"packstation@lab.example","base_dn":"OU=People","group_base_dn":"OU=Groups","username_attribute":"sAMAccountName","email_attribute":"mail","failed_sign_ins":{"max":3,"reset_after_seconds":2100},"lockout":{"threshold":5,"window_seconds":1800}}`
	northwind = `"settings":{"issuer":"https://nw","group_prefix":"nw:","everyone":null,"client_id":null,"user_id_claim":"sub","groups_claim":"groups"}`
)

// lab is the directory. More fields replace those in allNull, because the last one counts.
func lab(state, rest string) string {
	return `{"id":"default","kind":"directory","name":"Lab <b>","source":"S-1-5-21-1","users":96,` + allNull + `,"without_email":false,` + labConfig + `,"state":"` + state + `"` + rest + `}`
}

func partner(state, rest string) string {
	return `{"id":"p","kind":"provider","name":"Northwind","source":"https://nw","users":38,` + allNull + `,"without_email":false,` + northwind + `,"state":"` + state + `"` + rest + `}`
}

func TestSources(t *testing.T) {
	const (
		local   = `{"id":"local","kind":"local","name":null,"source":"local","users":3,"state":"in_use",` + allNull + `,"without_email":false,"settings":null}`
		removed = `{"id":null,"kind":"provider","name":"Old partner","source":"https://old","users":12,` + allNull + `,"state":"not_in_use","reason":"not_configured","without_email":false,"settings":null}`
	)
	unknown := strings.Replace(partner("in_use", ""), `"name":"Northwind"`, `"name":"single sign-on"`, 1)
	h, _, log := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(lab("unreachable", `,"reason":"no_answer","since":"2026-12-28T10:21:00Z"`), partner("in_use", `,"without_email":true`), unknown, local, removed)})
	w := ask(h, "GET", "/sources")
	has(t, "list", text(w), "Lab &lt;b&gt; LDAP directory Unavailable Since 28 Dec 2026, 11:21 CET 96", "Northwind Single sign-on In use No email addresses 38",
		"Single sign-on https://nw In use 38", "Local users Password and authenticator app In use 3", "Old partner Single sign-on Not in use Not in the configuration file 12")
	has(t, "list", w.Body.String(), `href="/sources/directory/default"`, `href="/sources/provider/p"`, `<a href="/sources" aria-current="page">Sign-in</a>`)
	if n := strings.Count(w.Body.String(), `class="name" href=`); n != 3 {
		t.Errorf("%d links, only sources with settings have a page", n)
	}
	for _, path := range []string{"/sources/local/local", "/sources/provider/default", "/sources/directory/p"} {
		if w := ask(h, "GET", path); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if log.Len() > 0 {
		t.Error(log)
	}

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": strings.Replace(anAdmin, `"id"`, `"sign_in_problem":true,"id"`, 1), sources: grants()})
	has(t, "mark", tags.ReplaceAllString(ask(h, "GET", "/sources").Body.String(), ""), "Sign-in, problem")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAuditor, sources: "403 " + refused})
	if w := ask(h, "GET", "/sources"); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), `"/sources"`) {
		t.Errorf("auditor: %d", w.Code)
	}
}

func TestStateOfASource(t *testing.T) {
	const since = `,"since":"2026-12-28T10:21:00Z"`
	for name, tt := range map[string]struct {
		source    string
		says, not []string
	}{
		"in use": {lab("in_use", ""), []string{
			"Lab &lt;b&gt; LDAP directory Test Username Look up", "Address ldaps://dc1.lab.example ldaps://dc2.lab.example Group prefix ldap: In Everyone No Search account packstation@lab.example",
			"Failed sign-ins allowed 3, reset 35 minutes after the last one Fewer from a browser that the user has not used before Lockout policy of the directory: 5 in 30 minutes. Packstation stays below it.",
		}, []string{"Unavailable", "Not in use", "readable", "replaced"}},
		"never locks":     {strings.Replace(lab("in_use", ""), `"threshold":5`, `"threshold":0`, 1), []string{"The directory never locks an account"}, nil},
		"no answer":       {lab("unreachable", `,"reason":"no_answer","sessions_end_at":"2026-12-28T13:21:00Z"`+since), []string{"Unavailable since 28 Dec 2026, 11:21 CET Sign-in with Lab &lt;b&gt; is unavailable. Active sessions end on 28 Dec 2026, 14:21 CET at the latest. Test"}, []string{"password"}},
		"all ended":       {lab("unreachable", `,"reason":"no_answer","sessions_end_at":"2026-12-28T11:21:00Z"`+since), []string{"All sessions have ended."}, []string{"at the latest"}},
		"search account":  {lab("unreachable", `,"reason":"search_account","next_try_at":"2026-12-28T12:21:00Z"`+since), []string{"Unavailable since 28 Dec 2026, 11:21 CET: Search account rejected Next attempt: 28 Dec 2026, 13:21 CET. If the password is wrong, correct it in the file of searchPasswordFile", "packstation retry-search-account"}, nil},
		"mixed":           {lab("not_in_use", `,"reason":"mixed_directories"`+since), []string{"Not in use: Addresses of different directories Keep only"}, []string{"Look up"}},
		"copy":            {lab("not_in_use", `,"reason":"copy","previous_source":"S-1-5-21-9"`+since), []string{"Not in use: Copy of the previous directory", "packstation move-sign-in S-1-5-21-9 S-1-5-21-1 Copy Settings"}, []string{"Look up", "Directory replaced"}},
		"replaced":        {lab("in_use", `,"previous_source":"S-1-5-21-9"`), []string{"Directory replaced All users are new."}, []string{"move-sign-in"}},
		"provider":        {partner("in_use", ""), []string{"Northwind Single sign-on Settings Address https://nw Group prefix nw: In Everyone Yes Client None, only for the API Claim for the user ID sub Claim for groups groups"}, []string{"Look up", "readable"}},
		"no email":        {partner("in_use", `,"without_email":true`), []string{"No email addresses Without email addresses, users of Northwind", "withoutEmail: separate"}, nil},
		"prefix":          {partner("not_in_use", `,"reason":"prefix_changed","previous_prefix":"old:"`), []string{"Not in use: Group prefix changed Previous prefix: old: , configured prefix: nw: . Restore the previous prefix"}, []string{"server log"}},
		"prefix was none": {partner("not_in_use", `,"reason":"prefix_changed","previous_prefix":""`), []string{"Previous prefix: none, configured prefix: nw: . Only the provider in auth.oidc can have no prefix. Check the server log for the steps."}, []string{"Restore"}},
		"main had none":   {partner("not_in_use", `,"id":"default","reason":"prefix_changed","previous_prefix":""`), []string{"Previous prefix: none, configured prefix: nw: . Restore the previous prefix"}, []string{"server log"}},
		"other prefix":    {partner("not_in_use", `,"reason":"prefix_of_other_source"`), []string{"Not in use: Group prefix of another source Choose another"}, nil},
	} {
		path := "/sources/provider/p"
		if strings.Contains(tt.source, `"directory"`) {
			path = labPath
		} else if strings.Contains(tt.source, `"id":"default"`) {
			path = "/sources/provider/default"
		}
		h, _, log := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(tt.source)})
		got := text(ask(h, "GET", path))
		has(t, name, got, tt.says...)
		hasNot(t, name, got, tt.not...)
		if log.Len() > 0 {
			t.Error(name, log)
		}
	}
	unreadable := strings.Replace(lab("in_use", ""), `{"threshold":5,"window_seconds":1800}`, "null", 1)
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(unreadable)})
	has(t, "lockout", text(ask(h, "GET", labPath)), "Lockout policy of the directory is not readable")
}

// anEntry is the answer to a test. More fields replace the ones here.
func anEntry(rest string) string {
	return `200 {"name":"Tom <b>","id":"e-1","entry":"CN=Tom,OU=People","emails":["tom@example.org"],"problems":[],"blocked_by":null,"previous_group":null,"user_id":null,"own_policy":false,"failed_sign_ins":null,"groups":[],"more_groups":false` + rest + `}`
}

func TestTestADirectory(t *testing.T) {
	const added = `{"name":"ldap:1","display_name":"Lab ops","place":"OU=Lab","added":true,"id":"grp_1","roles":["submitter","admin","later"]}`
	for name, tt := range map[string]struct {
		answer    string
		status    int
		says, not []string
	}{
		"works": {anEntry(""), 200, []string{"Tom &lt;b&gt; (tom) State Active Email tom@example.org User Has never signed in Entry CN=Tom,OU=People ID e-1 No groups"}, []string{"Reset", "policy applies"}},
		"groups": {anEntry(`,"user_id":"u-7","more_groups":true,"groups":[` + added + `,{"name":"ldap:2","display_name":"Staff","place":"OU=Lab","added":true,"id":"grp_2","roles":[]},{"name":"ldap:3","display_name":"","place":"","added":false,"id":null,"roles":[]}]`), 200,
			[]string{"User Show user", "Lab ops OU=Lab Admin (built-in), Submitter (built-in), later Staff OU=Lab None ldap:3 Group not added Only the first 3 groups are shown"}, []string{"No groups"}},
		"every problem": {anEntry(`,"name":"","emails":[],"own_policy":true,"previous_group":"Old <i>","problems":["disabled","expired","password_change_required","blocked","directory_copy","previous_directory_group","later"],"blocked_by":{"id":"u-9","name":"Tim","source":"local"}`), 200, []string{
			"Look up Looking up tom This user has", "State Disabled in the directory Expired in the directory Password change required Not possible in Packstation Blocked in Packstation Same email address as the blocked user Tim Local Nobody can sign in: copy of the previous directory",
			"packstation move-sign-in", "Cannot sign in: in a group of the previous directory Old &lt;i&gt; Exclude it with", "later Email None", "This user has a separate password policy",
		}, []string{"Active"}},
		"locked out":       {anEntry(`,"failed_sign_ins":{"count":2,"until":"2026-12-28T14:40:00Z","sign_in":"impossible"}`), 200, []string{"Too many failed sign-ins Sign-in is possible again on 28 Dec 2026, 15:40 CET Reset Reset the failed sign-ins of Tom &lt;b&gt; (tom)?"}, []string{"Active", "Not reset"}},
		"new browser":      {anEntry(`,"failed_sign_ins":{"count":2,"until":"2026-12-28T14:40:00Z","sign_in":"known_browser"}`), 200, []string{"Too many failed sign-ins Sign-in is possible again on 28 Dec 2026, 15:40 CET"}, []string{"used before Reset"}},
		"known browser":    {anEntry(`,"user_id":"u-7","failed_sign_ins":{"count":2,"until":"2026-12-28T14:40:00Z","sign_in":"known_browser"}`), 200, []string{"2 failed sign-ins Until 28 Dec 2026, 15:40 CET, sign-in is only possible in a browser that this user has used before"}, nil},
		"still possible":   {anEntry(`,"failed_sign_ins":{"count":1,"until":"2026-12-28T14:40:00Z","sign_in":"possible"}`), 200, []string{"State Active"}, []string{"Reset"}},
		"nobody":           {fmt.Sprintf(invalid, "username", "No user found."), 422, []string{"Look up Looking up No user found."}, []string{"State"}},
		"limit":            {`429 {"code":"limit_reached","message":"You can run 30 tests in a minute."}`, 429, []string{"You can run 30 tests in a minute."}, []string{"State"}},
		"no answer":        {unready, 503, []string{"Connection to Lab &lt;b&gt; failed Try again later"}, []string{"State"}},
		"no right anymore": {"403 " + refused, 403, nil, []string{"Look up"}},
	} {
		h, f, log := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(lab("in_use", "")), testIt: tt.answer})
		w := send(h, labPath, url.Values{"username": {" tom "}})
		if w.Code != tt.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, text(w), tt.says...)
		hasNot(t, name, text(w), tt.not...)
		if got := sent(t, f, testIt); got["username"] != "tom" || got["source"] != "default" {
			t.Errorf("%s: sent %v", name, got)
		}
		if tt.status != 403 {
			has(t, name, w.Body.String(), `name="username" type="text" autocomplete="off"`, `value="tom"`)
		}
		if log.Len() > 0 {
			t.Error(name, log)
		}
	}

	const previous = `,"previous_source":"S-1-5-21-9"`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(lab("in_use", previous)), testIt: anEntry(`,"problems":["directory_copy"]`)})
	got := text(send(h, labPath, url.Values{"username": {"tom"}}))
	has(t, "copy", got, "packstation move-sign-in S-1-5-21-9 S-1-5-21-1 Copy")
	hasNot(t, "copy", got, "Directory replaced", "add the groups again")

	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(lab("in_use", ""), partner("in_use", ""))})
	if w := send(h, labPath, url.Values{"username": {" "}}); w.Code != 422 || !strings.Contains(text(w), "Enter a username") || f.changes() != "" {
		t.Errorf("empty: %d, sent %q", w.Code, f.changes())
	}
	for _, path := range []string{"/sources/provider/p", "/sources/provider/p/reset"} {
		if w := send(h, path, url.Values{"username": {"tom"}, "id": {"e-1"}}); w.Code != http.StatusNotFound || f.changes() != "" {
			t.Errorf("%s: %d, sent %q", path, w.Code, f.changes())
		}
	}
}

func TestResetInDirectory(t *testing.T) {
	const failed = `,"failed_sign_ins":{"count":2,"until":"2026-12-28T14:40:00Z","sign_in":"impossible"}`
	in := url.Values{"username": {"tom"}, "id": {"e-1"}}
	answers := map[string]string{"GET /api/v1/me": anAdmin, sources: grants(lab("in_use", "")), testIt: anEntry(failed)}
	h, f, _ := newUI(t, answers)
	w := send(h, labPath, url.Values{"username": {"tom"}, "ask": {"reset"}}) // without scripts
	has(t, "asked", w.Body.String(), `<dialog open id="question"`, `name="id" value="e-1"`)
	if strings.Contains(f.changes(), "reset") {
		t.Error("reset without a yes")
	}

	answers[resetIt], answers[testIt] = "204 ", anEntry("")
	h, f, _ = newUI(t, answers)
	w = send(h, labPath+"/reset", in)
	has(t, "reset", text(w), "Failed sign-ins reset After another wrong password, the sign-in page can still show the old waiting time Tom &lt;b&gt; (tom) State Active")
	if got := sent(t, f, resetIt); w.Code != 200 || got["id"] != "e-1" || got["source"] != "default" {
		t.Errorf("%d, sent %v", w.Code, got)
	}

	answers[resetIt], answers[testIt] = `409 {"code":"sign_in_running","message":"x"}`, anEntry(failed)
	h, _, _ = newUI(t, answers)
	w = send(h, labPath+"/reset", in)
	has(t, "running", text(w), "Not reset, this user is signing in right now. Try again.")
	has(t, "running", w.Body.String(), `<dialog open id="question"`)
	hasNot(t, "running", text(w), "Failed sign-ins reset")
	if w.Code != http.StatusConflict {
		t.Errorf("running: %d", w.Code)
	}
}
