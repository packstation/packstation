package ui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Who gets the file, with the uploader as one of the entries. The browser only sends the entries that are still ticked or in the list.
func TestReleaseForWhom(t *testing.T) {
	const bo = `{"id":"usr_3","title":"Bo"}`
	found := grants(`{"id":"usr_1","name":"Ada","source":"https://sso"}`)
	for name, c := range map[string]struct {
		chosen []string
		typed  string
		users  string // what the search of the API finds
		want   string // empty: nothing is sent
	}{
		"kept":                      {[]string{theUploader, bo}, "", noGrants, `{"groups":[],"uploader":true,"users":["usr_3"]}`},
		"removed":                   {[]string{bo, pickedGroup("research")}, "", noGrants, `{"groups":["research"],"uploader":false,"users":["usr_3"]}`},
		"removed, found again":      {[]string{bo, `{"id":"usr_1","title":"Ada","kind":"Uploader","uploader":true}`}, "", noGrants, `{"groups":[],"uploader":true,"users":["usr_3"]}`},
		"removed, typed again":      {[]string{bo}, "ada", found, `{"groups":[],"uploader":true,"users":["usr_3"]}`},
		"typed, not in the search":  {nil, "Ada", noGrants, `{"groups":[],"uploader":true,"users":[]}`},
		"typed, the address":        {nil, "Ada@Example.org", noGrants, `{"groups":[],"uploader":true,"users":[]}`},
		"typed, the ID":             {nil, "usr_1", noGrants, `{"groups":[],"uploader":true,"users":[]}`},
		"kept and typed":            {[]string{theUploader}, "Ada", found, `{"groups":[],"uploader":true,"users":[]}`},
		"only the uploader":         {[]string{theUploader}, "", noGrants, `{"groups":[],"uploader":true,"users":[]}`},
		"twice":                     {[]string{theUploader, `{"id":"usr_1","title":"Ada"}`}, "", noGrants, `{"groups":[],"uploader":true,"users":[]}`},
		"not marked":                {[]string{`{"id":"usr_1","title":"Ada"}`}, "", noGrants, `{"groups":[],"uploader":true,"users":[]}`},
		"somebody else is marked":   {[]string{`{"id":"usr_3","title":"Bo","uploader":true}`}, "", noGrants, `{"groups":[],"uploader":false,"users":["usr_3"]}`},
		"a group is marked":         {[]string{`{"group":true,"id":"usr_1","title":"x","uploader":true}`}, "", noGrants, `{"groups":["usr_1"],"uploader":false,"users":[]}`},
		"nobody":                    {nil, "", noGrants, ""},
		"typed, two with this name": {nil, "Ada", grants(`{"id":"usr_1","name":"Ada","source":"https://sso"}`, `{"id":"usr_7","name":"Ada","source":"https://b"}`), ""},
		"typed, another of the name, the uploader not in the search": {nil, "Ada", grants(`{"id":"usr_7","name":"Ada","source":"https://b"}`), ""},
	} {
		answers := releaseAnswers()
		answers[oneFile] = judged("evl_1", "default", "policy-17", `,"uploader":{"id":"usr_1","name":"Ada","email":"ada@example.org","source":"https://sso"}`)
		answers[findGroups], answers[findUsers] = noGrants, c.users
		h, f, _ := newUI(t, answers)
		in := aRelease(map[string]string{"audience": c.typed})
		in["audience_chosen"] = c.chosen
		w := send(h, "/files/sub_1/release", in)
		if c.want == "" {
			if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
				t.Errorf("%s: status %d", name, w.Code)
			}
			continue
		}
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s: %d: %s", name, w.Code, text(w))
			continue
		}
		if got, err := json.Marshal(sent(t, f, releaseIt)["audience"]); err != nil || string(got) != c.want {
			t.Errorf("%s: sent %s, want %s (%v)", name, got, c.want, err)
		}
	}
}

// What the form starts with: the uploader once, also if they asked for themselves by name, and only if they asked.
func TestReleaseFormStartsWith(t *testing.T) {
	const ada, bo = `{"id":"usr_1","name":"Ada","source":"https://sso"}`, `{"id":"usr_3","name":"Bo","source":"https://sso"}`
	for name, c := range map[string]struct {
		asked    string
		uploader int
		bo       int
	}{
		"asked":         {`{"uploader":true,"users":[` + bo + `],"groups":[]}`, 1, 1},
		"asked by name": {`{"uploader":false,"users":[` + ada + `],"groups":[]}`, 1, 0},
		"asked twice":   {`{"uploader":true,"users":[` + ada + `,` + bo + `],"groups":[]}`, 1, 1},
		"not asked":     {`{"uploader":false,"users":[` + bo + `],"groups":[]}`, 0, 1},
		"nobody":        {`null`, 0, 0},
	} {
		answers := releaseAnswers()
		answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", evaluated("evl_1", "default", "policy-17")+notOwn+`,"requested_audience":`+c.asked)
		h, _, _ := newUI(t, answers)
		page := ask(h, "GET", "/files/sub_1?release").Body.String()
		has(t, name, page, `data-file="sub_1"`, "data-offers")
		hasNot(t, name, page, `name="uploader"`)
		if a, b, all := strings.Count(page, " data-uploader>"), strings.Count(page, `<li data-title="Bo"`), strings.Count(page, `name="audience_chosen"`); a != c.uploader || b != c.bo || all != a+b {
			t.Errorf("%s: the uploader %d times, Bo %d times, %d in all", name, a, b, all)
		}
	}
}

// The search box offers the uploader first, and finds them even if the API does not.
func TestFindUploader(t *testing.T) {
	const service = `,"uploader":{"id":"usr_1","name":"nightly build","source":"service"}`
	ada, others := grants(`{"id":"usr_1","name":"Ada","source":"https://sso"}`), grants(`{"id":"usr_7","name":"Adam","source":"https://sso"}`)
	for name, c := range map[string]struct {
		me, file, query, users string
		first                  string // empty: nobody is the uploader
		more                   bool
	}{
		"nothing typed":           {aReleaser, "", "in=readers&file=sub_1&q=", noGrants, `data-title="Ada"`, true},
		"nothing typed, others":   {aReleaser, "", "in=others&file=sub_1&q=", noGrants, `data-title="Ada"`, true},
		"nothing typed, an admin": {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","access:manage"`, 1), "", "in=readers&file=sub_1&q=", ada, `data-title="Ada"`, false},
		"found by the API":        {aReleaser, "", "in=readers&file=sub_1&q=ada", ada, `data-title="Ada"`, false},
		"only others found":       {aReleaser, "", "in=readers&file=sub_1&q=ad", others, `data-title="Ada"`, false},
		"another name":            {aReleaser, "", "in=readers&file=sub_1&q=adam", others, "", false},
		"a service account":       {aReleaser, service, "in=readers&file=sub_1&q=nightly", noGrants, `data-title="nightly build"`, false},
		"without a file":          {aReleaser, "", "in=readers&q=ada", ada, "", false},
		"in another search box":   {aReleaser, "", "in=groups&file=sub_1&q=ada", ada, "", false},
	} {
		answers := releaseAnswers()
		answers["GET /api/v1/me"], answers[findGroups], answers[findUsers] = c.me, noGrants, c.users
		if c.file != "" {
			answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", evaluated("evl_1", "default", "policy-17")+notOwn+c.file)
		}
		h, _, _ := newUI(t, answers)
		w := ask(h, "GET", "/access/find?"+c.query)
		list := w.Body.String()
		if n := strings.Count(list, " data-uploader>"); w.Code != http.StatusOK || n != map[bool]int{true: 1}[c.first != ""] {
			t.Errorf("%s: status %d, the uploader %d times", name, w.Code, n)
		}
		if first, _, _ := strings.Cut(list, "</li>"); c.first != "" && (!strings.Contains(first, c.first) || !strings.Contains(first, "<small>Uploader</small>")) {
			t.Errorf("%s: comes first: %s", name, first)
		}
		if got := strings.Contains(list, "data-more"); got != c.more {
			t.Errorf("%s: says that there are more: %v", name, got)
		}
	}

	answers := releaseAnswers()
	answers[oneFile] = `404 {"code":"not_found","message":"x"}`
	h, _, _ := newUI(t, answers)
	if w := ask(h, "GET", "/access/find?in=readers&file=sub_1&q="); w.Code != http.StatusNotFound {
		t.Errorf("a file that this person must not see: status %d", w.Code)
	}
	for id, want := range map[string]string{"sub_1?x=1": "/api/v1/submissions/sub_1%3Fx=1", "../users/usr_1": "/api/v1/submissions/..%2Fusers%2Fusr_1"} {
		h, f, _ := newUI(t, releaseAnswers())
		ask(h, "GET", "/access/find?"+url.Values{"in": {"readers"}, "file": {id}, "q": {""}}.Encode())
		if !slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.URL.RequestURI() == want }) {
			t.Errorf("%s: the API was not asked for %s", id, want)
		}
	}
}

// Whoever may release their own upload is called as on Upload.
func TestReleaseForMe(t *testing.T) {
	answers := releaseAnswers()
	answers["GET /api/v1/me"] = `200 {"id":"usr_1","name":"Ada","username":"ada.l","source":"https://sso","groups":[],"permissions":["submissions:read","submissions:release","submissions:release-own"],"limits":[]}`
	answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", evaluated("evl_1", "default", "policy-17")+askedFor+`,"uploader":{"id":"usr_1","name":"Ada","username":"ada.l","email":"ada@example.org","source":"https://sso"},"own_upload":true,"own_upload_reason":"account","release_to_self":true`)
	answers[findGroups], answers[findUsers] = noGrants, noGrants
	h, _, _ := newUI(t, answers)
	has(t, "form", ask(h, "GET", "/files/sub_1?release").Body.String(), `<li data-title="Me" data-full="Me" data-uploader><div>Me<small>Uploader</small></div>`)
	has(t, "list", ask(h, "GET", "/access/find?in=readers&file=sub_1&q=ada").Body.String(), `data-called="Ada" data-signs="ada.l"`, `data-title="Me" data-full="Me" data-uploader>`)
	for _, typed := range []string{"Ada", "ada.l", "me", "usr_1", "ADA@example.org"} {
		h, f, _ := newUI(t, answers)
		w := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience": typed, "audience_chosen": "", "reason": "x"}))
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s: %d: %s", typed, w.Code, text(w))
			continue
		}
		if got, _ := json.Marshal(sent(t, f, releaseIt)["audience"]); string(got) != `{"groups":[],"uploader":true,"users":[]}` {
			t.Errorf("%s: sent %s", typed, got)
		}
	}
}
