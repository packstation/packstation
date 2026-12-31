package ui

import (
	"encoding/json"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// Many providers let people change their display name. If it was only typed, the form comes back once and shows whose name it is, in
// every search box. The next press sends the form.
func TestTypedDisplayName(t *testing.T) {
	const (
		members = "/api/v1/groups/grp_1/members"
		service = "POST /api/v1/service-accounts"
		check   = "Check the username, then continue: \"Kim\""
	)
	found := grants(`{"id":"usr_3","name":"Kim","username":"k.long","email":"kim@example.org","source":"https://sso"}`)
	for name, c := range map[string]struct{ path, box, form, sent string }{
		"release":         {"/files/sub_1/release", "audience", aRelease(map[string]string{"audience_chosen": ""}).Encode(), releaseIt},
		"upload":          {"/files/new", "for", file1, newFile},
		"role":            {"/access/new", "user", "kind=user&role=auditor", give},
		"limit of a role": {"/access/new", "from", "kind=group&group_chosen=" + opsEntry + "&role=releaser&limit=some", give},
		"member":          {"/access/groups/grp_1/members", "who", "", "POST " + members},
		"service account": {"/access/accounts/new", "responsible", "name=ci", service},
	} {
		t.Run(name, func(t *testing.T) {
			answers := releaseAnswers()
			for k, v := range map[string]string{
				theForm: nothing1, newFile: "201 " + toUpload(""), listGrants: noGrants, give: `201 {"id":"g-9"}`, listAccounts: noGrants, service: "201 " + acc("usr_9", "ci", ""),
				"GET /api/v1/groups/grp_1": "200 " + teamGroup + `,"used_by":[]}`, "GET " + members: noGrants, "POST " + members: "201 {}",
				findGroups: noGrants, findUsers: found,
			} {
				answers[k] = v
			}
			switch name {
			case "release":
			case "upload":
				answers["GET /api/v1/me"] = aSubmitter
			default:
				answers["GET /api/v1/me"] = anAdmin
			}
			for _, sure := range []string{"K.Long", "KIM@example.org", "usr_3"} {
				if name == "upload" && sure != "K.Long" { // uploaders get no email address, and the API does not search for an ID
					continue
				}
				h, f, _ := newUI(t, answers)
				in := values(t, c.form)
				in.Set(c.box, sure)
				if w := send(h, c.path, in); w.Code != http.StatusSeeOther || !strings.Contains(f.changes(), "usr_3") {
					t.Errorf("%s: %d, sent %q: %s", sure, w.Code, f.changes(), text(w))
				}
			}

			h, f, _ := newUI(t, answers)
			in := values(t, c.form)
			in.Set(c.box, "kim")
			w := send(h, c.path, in)
			if w.Code != http.StatusUnprocessableEntity || f.changes() != "" {
				t.Fatalf("status %d, sent %q", w.Code, f.changes())
			}
			has(t, "page", html.UnescapeString(text(w)), check, "k.long")
			value := regexp.MustCompile(`name="`+c.box+`_chosen" value="([^"]*)" checked`).FindAllStringSubmatch(w.Body.String(), -1)
			if len(value) != 1 {
				t.Fatalf("%d entries are chosen", len(value))
			}
			hasNot(t, "page", w.Body.String(), `value="kim"`)
			in.Set(c.box, "")
			in.Set(c.box+"_chosen", html.UnescapeString(value[0][1]))
			if w := send(h, c.path, in); w.Code != http.StatusSeeOther || !strings.Contains(f.changes(), "usr_3") {
				t.Errorf("the second time: %d, sent %q: %s", w.Code, f.changes(), text(w))
			}
		})
	}
}

// The uploader is only a proposal too: they can have taken the name of somebody else. Without a username, the address is there.
func TestTypedNameOfTheUploader(t *testing.T) {
	for username, want := range map[string]string{"": `Check the person, then continue: "Ada"`, "ada.l": `Check the username, then continue: "Ada"`} {
		answers := releaseAnswers()
		answers[oneFile] = judged("evl_1", "default", "policy-17", `,"uploader":{"id":"usr_1","name":"Ada","username":"`+username+`","email":"ada@example.org","source":"https://sso"}`)
		answers[findGroups], answers[findUsers] = noGrants, noGrants
		h, f, _ := newUI(t, answers)
		in := aRelease(map[string]string{"audience": "ada", "audience_chosen": ""})
		w := send(h, "/files/sub_1/release", in)
		if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
			t.Errorf("%q: status %d", username, w.Code)
		}
		has(t, username, html.UnescapeString(text(w)), want, "Ada Uploader "+map[string]string{"": "ada@example.org"}[username]+username)
		in["audience"], in["audience_chosen"] = nil, []string{theUploader}
		if w = send(h, "/files/sub_1/release", in); w.Code != http.StatusSeeOther {
			t.Errorf("%q: the second time: status %d", username, w.Code)
		}
		if got, _ := json.Marshal(sent(t, f, releaseIt)["audience"]); string(got) != `{"groups":[],"uploader":true,"users":[]}` {
			t.Errorf("%q: sent %s", username, got)
		}
	}
}
