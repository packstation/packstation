package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	aGrouped  = `200 {"id":"usr_9","name":"Rob","username":"rob.k","source":"https://sso","groups":[{"id":"grp_1","name":"research","display_name":"Research"}],"permissions":["submissions:read","submissions:release"],"limits":[]}`
	forRob    = `,"requested_audience":{"uploader":true,"users":[{"id":"usr_9","name":"Rob","username":"rob.k","source":"https://sso"},{"id":"usr_3","name":"Bo","source":"https://sso"}],"groups":[{"id":"grp_1","name":"research","display_name":"Research"},{"id":"grp_2","name":"ops"}]}`
	itself    = "You are also a requested recipient. To get the file, let another releaser release it"
	exceptYou = "You can&#39;t choose yourself. New users can be missing until their first sign-in"
	notByMine = "You can't download it through this group"
)

// allowing is a file for the releaser and others. The policy says whether they can name themselves, and whether a group with them counts for them.
func allowing(toSelf, byGroup string) map[string]string {
	answers := releaseAnswers()
	answers["GET /api/v1/me"] = aGrouped
	answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", evaluated("evl_1", "default", "policy-17")+forRob+notOwn+`,"release_to_self":`+toSelf+`,"releaser_in_group_can_download":`+byGroup)
	return answers
}

func TestReleaseToSelf(t *testing.T) {
	for name, c := range map[string]struct {
		toSelf, byGroup string
		want, not       []string
	}{
		"neither":    {"false", "false", []string{itself, exceptYou, `data-in="others"`, "data-not-by-group"}, []string{`data-title="Rob"`}},
		"only named": {"true", "false", []string{`data-title="Rob"`, `data-in="readers"`, "data-not-by-group"}, []string{itself, exceptYou}},
		"only group": {"false", "true", []string{itself, exceptYou, `data-in="others"`}, []string{`data-title="Rob"`, "data-not-by-group"}},
		"both":       {"true", "true", []string{`data-title="Rob"`, `data-in="readers"`}, []string{itself, exceptYou, "data-not-by-group"}},
	} {
		h, _, _ := newUI(t, allowing(c.toSelf, c.byGroup))
		page := ask(h, "GET", "/files/sub_1?release").Body.String()
		has(t, name, page, append(c.want, `data-title="Bo"`, `data-title="Research"`, `data-title="ops"`)...)
		hasNot(t, name, page, c.not...)
		if n := strings.Count(page, notByMine); n != 1 { // the styles hide it where the group counts
			t.Errorf("%s: %d groups with this person, not 1", name, n)
		}
	}

	// It was not requested for them.
	answers := allowing("false", "false")
	answers[oneFile] = strings.Replace(answers[oneFile], `{"id":"usr_9","name":"Rob","username":"rob.k","source":"https://sso"},`, "", 1)
	h, _, _ := newUI(t, answers)
	page := ask(h, "GET", "/files/sub_1?release").Body.String()
	has(t, "not requested", page, exceptYou)
	hasNot(t, "not requested", page, itself)
}

// What was typed stays, also the note, and the text field does not take this person either.
func TestReleaseToSelfWithoutScripts(t *testing.T) {
	answers := allowing("false", "false")
	answers[findGroups], answers[findUsers] = noGrants, grants(`{"id":"usr_9","name":"Rob","username":"rob.k","source":"https://sso"}`)
	h, f, _ := newUI(t, answers)
	w := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience": "rob", "until": "2026-12-30"}))
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
		t.Errorf("status %d", w.Code)
	}
	has(t, "page", w.Body.String(), "You cannot release a file to yourself", itself, `value="2026-12-30"`, `value="rob"`)

	// Their own name is never somebody else of that name.
	answers = allowing("false", "false")
	answers[findGroups], answers[findUsers] = noGrants, grants(`{"id":"usr_9","name":"Rob","username":"rob.k","email":"rob@example.org","source":"https://sso"}`, `{"id":"usr_7","name":"Rob","username":"rob.b","email":"Rob@example.org","source":"https://sso"}`)
	for _, typed := range []string{"Rob", "rob@example.org"} {
		h, f, _ = newUI(t, answers)
		w := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience": typed}))
		if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
			t.Errorf("%s: status %d", typed, w.Code)
		}
		has(t, typed, w.Body.String(), "Choose one from the list")
		hasNot(t, typed, w.Body.String(), `data-title="Rob"`)
	}

	answers = allowing("true", "true")
	answers[findGroups], answers[findUsers] = noGrants, grants(`{"id":"usr_9","name":"Rob","username":"rob.k","source":"https://sso"}`)
	h, f, _ = newUI(t, answers)
	if w := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience": "rob"})); w.Code != http.StatusSeeOther {
		t.Errorf("allowed: status %d", w.Code)
	}
	if got := sent(t, f, releaseIt)["audience"].(map[string]any)["users"].([]any); len(got) != 1 || got[0] != "usr_9" {
		t.Errorf("allowed: sent %v", got)
	}
}

// Names stay as they are, and only the ID says who somebody is.
func TestCountsAsTheReleaser(t *testing.T) {
	const include = "so only another releaser can release it to them"
	refused := func(places ...string) string {
		var fields []string
		for _, p := range places {
			fields = append(fields, `{"field":"audience.`+p+`","message":"x"}`)
		}
		return `422 {"code":"release_to_self","message":"x","fields":[` + strings.Join(fields, ",") + `]}`
	}
	for name, c := range map[string]struct {
		chosen []string
		answer string
		want   string
	}{
		"themselves":              {[]string{`{"id":"usr_9","title":"Rob"}`}, refused("users[0]"), "You cannot release a file to yourself"},
		"umlaut":                  {[]string{`{"id":"usr_4","title":"Ümit Kaya","username":"ümit"}`}, refused("users[0]"), "The account of Ümit Kaya (ümit) belongs to you, " + include},
		"small letter":            {[]string{`{"id":"usr_4","title":"van Berg"}`}, refused("users[0]"), "The account of van Berg belongs to you, " + include},
		"called like them":        {[]string{`{"id":"usr_4","title":"Rob","username":"rob.k","source":"https://sso"}`}, refused("users[0]"), "Rob (rob.k) has your email address, " + include},
		"a service account":       {[]string{`{"id":"usr_4","title":"build","source":"service"}`}, refused("users[0]"), "You are responsible for build (Service account), " + include},
		"called like the text":    {[]string{`{"id":"usr_4","title":"the uploader"}`}, refused("users[0]"), "The account of the uploader belongs to you, " + include},
		"themselves and another":  {[]string{`{"id":"usr_9","title":"Rob"}`, `{"id":"usr_4","title":"van Berg"}`}, refused("users[0]", "users[1]"), "The accounts of Rob and van Berg belong to you, " + include},
		"the uploader":            {[]string{theUploader}, refused("uploader"), "The account of the uploader belongs to you, " + include},
		"the uploader and others": {[]string{theUploader, `{"id":"usr_4","title":"van Berg"}`}, refused("users[0]", "uploader"), "The accounts of van Berg and the uploader belong to you, " + include},
		"nobody named":            {[]string{theUploader}, refused(), "You cannot release a file to yourself"},
	} {
		answers := allowing("false", "false")
		answers[releaseIt] = c.answer
		h, _, _ := newUI(t, answers)
		in := aRelease(nil)
		in["audience_chosen"] = c.chosen
		w := send(h, "/files/sub_1/release", in)
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d", name, w.Code)
		}
		has(t, name, text(w), c.want)
	}
}

func TestFindOthers(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": aGrouped,
		findGroups:       `200 {"items":[{"name":"local:everyone","seen":true},{"name":"research","display_name":"Research","seen":true},{"name":"robots","seen":true}]}`,
		findUsers:        grants(`{"id":"usr_9","name":"Rob","username":"rob.k","source":"https://sso"}`, `{"id":"usr_7","name":"Rob","username":"rob.b","source":"https://sso"}`),
	})
	others, readers := ask(h, "GET", "/access/find?in=others&q=ro").Body.String(), ask(h, "GET", "/access/find?in=readers&q=ro").Body.String()
	has(t, "others", others, `data-full="Rob (rob.b)"`, `data-title="robots"`)
	hasNot(t, "others", others, `data-full="Rob (rob.k)"`)
	has(t, "readers", readers, `data-full="Rob (rob.b)"`, `data-full="Rob (rob.k)"`)
	for name, list := range map[string]string{"others": others, "readers": readers} {
		if n := strings.Count(list, notByMine); n != 2 { // Everyone and Research
			t.Errorf("%s: %d groups with this person, not 2", name, n)
		}
	}
}

// After a restore, a release to the releaser waits for another one.
func TestConfirmToSelf(t *testing.T) {
	const others, account = "Another releaser has to confirm a release to you", "The account of a recipient belongs to you, so another releaser has to confirm it"
	for name, c := range map[string]struct {
		users, toSelf, confirmable string
		want                       string
		button                     bool
	}{
		"for them":          {`{"id":"usr_9","name":"Rob"}`, "false", "false", others, false},
		"for them, offered": {`{"id":"usr_9","name":"Rob"}`, "false", "true", others, false},
		"for them, allowed": {`{"id":"usr_9","name":"Rob"}`, "true", "true", "", true},
		"for others":        {`{"id":"usr_3","name":"Bo"}`, "false", "true", "", true},
		"to their account":  {`{"id":"usr_3","name":"Bo"}`, "false", "false", account, false},
	} {
		answers := pausedAnswers(aRevoker, c.confirmable)
		answers[oneFile] = strings.TrimSuffix(answers[oneFile], "}") + `,"own_upload":false,"release_to_self":` + c.toSelf + "}"
		answers[oneRelease] = strings.Replace(answers[oneRelease], `"users":[]`, `"users":[`+c.users+`]`, 1)
		h, _, _ := newUI(t, answers)
		page := text(ask(h, "GET", "/files/sub_1"))
		for _, text := range []string{others, account} {
			if strings.Contains(page, text) != (text == c.want) {
				t.Errorf("%s: %q: %s", name, text, page)
			}
		}
		if strings.Contains(page, "Confirm Release") != c.button {
			t.Errorf("%s: button: %s", name, page)
		}
	}
	// Other reasons why they cannot confirm it.
	for name, c := range map[string]struct{ me, fields string }{
		"outside the limit":     {strings.Replace(aLimited, `"submissions:release",`, `"submissions:release","releases:read","releases:revoke",`, 1), `,"own_upload":false,"release_to_self":false`},
		"allowed by the policy": {aRevoker, `,"own_upload":false,"release_to_self":true`},
		"not said":              {aRevoker, ""},
	} {
		answers := pausedAnswers(c.me, "false")
		answers[oneFile] = strings.TrimSuffix(answers[oneFile], "}") + c.fields + "}"
		h, _, _ := newUI(t, answers)
		w := ask(h, "GET", "/files/sub_1")
		has(t, name, text(w), "Paused after a restore")
		hasNot(t, name, text(w), others, account, "Confirm Release")
	}
	answers := pausedAnswers(aRevoker, "true")
	answers[confirmIt] = `422 {"code":"release_to_self","message":"x"}`
	h, _, _ := newUI(t, answers)
	if w := send(h, "/files/sub_1/confirm", url.Values{"release": {"rel_1"}}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("refused: status %d", w.Code)
	}
}

// Why somebody cannot confirm a paused release: with the permission Release own uploads it is the recipient, without it the upload.
func TestPausedToSelfAndOwnUpload(t *testing.T) {
	const recipient, permission, address = "Another releaser has to confirm a release to you", "Only someone with the permission Release own uploads can confirm", "email address is missing"
	for _, reason := range []string{"source_not_in_use", "service_account_not_confirmed", "no_address"} {
		for _, own := range []bool{true, false} {
			permissions, want := `"submissions:release"`, permission
			if reason == "no_address" {
				want = address
			}
			if own {
				permissions, want = permissions+`,"submissions:release-own"`, recipient
			}
			answers := pausedAnswers(`200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read",`+permissions+`,"releases:read","releases:revoke"],"limits":[]}`, "false")
			answers[oneFile] = strings.TrimSuffix(answers[oneFile], "}") + `,"own_upload":true,"own_upload_reason":"` + reason + `","release_to_self":false,"releaser_in_group_can_download":false}`
			answers[oneRelease] = strings.Replace(answers[oneRelease], `"users":[]`, `"users":[{"id":"usr_9","name":"Rob"}]`, 1)
			h, _, _ := newUI(t, answers)
			page := text(ask(h, "GET", "/files/sub_1"))
			has(t, reason, page, want)
			for _, other := range []string{recipient, permission, address} {
				if other != want {
					hasNot(t, reason, page, other)
				}
			}
			hasNot(t, reason, page, "Confirm Release")
		}
	}
}
