package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	newFile  = "POST /api/v1/submissions"
	aGroup   = `{"id":"grp_1","name":"research","display_name":"Research","seen":true}`
	research = `{"group":true,"id":"research","title":"Research"}`
	meChosen = `{"id":"usr_1","title":"Me"}`
	myself   = `name="for_chosen" value="{&#34;group&#34;:false,&#34;id&#34;:&#34;usr_1&#34;,&#34;title&#34;:&#34;Me&#34;}"`

	theForm  = "GET /api/v1/compliance-form"
	nothing1 = `200 {"version":"form-1","fields":[]}`
	asked4   = `200 {"version":"form-4","fields":[
		{"id":"class","label":"Class <b>","help":"See the \u202e handbook","type":"choice","choices":["Public","Top \"x\""],"required":true},
		{"id":"personal","label":"Personal data?","help":null,"type":"yes_no","choices":null,"required":true},
		{"id":"ticket","label":"Ticket","help":null,"type":"text","choices":null,"required":false},
		{"id":"until","label":"Delete on","help":null,"type":"date","choices":null,"required":false}]}`
)

func toUpload(rest string) string {
	return sub("sub_1", "RECEIVING", "data.zip", `,"object":null,"upload":{"path":"/api/v1/submissions/sub_1/content","max_bytes":2000000000,"expires_at":"2026-12-28T13:00:00Z"}`+rest)
}

func TestUploadForm(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, myFiles: noGrants, theForm: nothing1})
	has(t, "list", ask(h, "GET", "/files").Body.String(), `href="/files/new">Upload a file`)
	w := ask(h, "GET", "/files/new")
	has(t, "form", text(w), "Uploads need JavaScript", "Choose a file Up to 2 GB", "For Me")
	has(t, "form", w.Body.String(), myself, ` data-offers`, `placeholder="Search for a person or group"`, `data-in="audience"`, `type="submit" hidden>Upload<`, `name="file_modified_at" autocomplete="off"`, "/upload.js")
	hasNot(t, "form", w.Body.String(), `aria-invalid`, "Not uploaded</strong><ul>", "Parcel Form")

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": strings.Replace(aSubmitter, `"submissions:create",`, "", 1), myFiles: noGrants})
	hasNot(t, "without the permission", ask(h, "GET", "/files").Body.String(), "/files/new")
	if w := ask(h, "GET", "/files/new"); w.Code != http.StatusForbidden {
		t.Errorf("form without the permission: %d", w.Code)
	}
}

func TestUploadNewVersion(t *testing.T) {
	const toGroup = `,"file_modified_at":"2026-12-20T13:30:00Z","requested_audience":{"uploader":false,"users":[],"groups":[{"id":"grp_1","name":"research","display_name":"Research"}]}`
	const button = `href="/files/new?from=sub_1">Upload a new version`
	rejected := sub("sub_1", "REJECTED", "data.zip", toGroup)
	for name, c := range map[string]struct {
		me, file string
		button   bool
	}{
		"rejected":               {aSubmitter, rejected, true},
		"no audience":            {aSubmitter, sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":null`), true},
		"audience with a user":   {aSubmitter, sub("sub_1", "REJECTED", "data.zip", ""), true},
		"waiting":                {aSubmitter, sub("sub_1", "PENDING_RELEASE", "data.zip", toGroup), false},
		"of somebody":            {aReleaser, rejected, false},
		"without the permission": {strings.Replace(aSubmitter, `"submissions:create",`, "", 1), rejected, false},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneFile: "200 " + c.file, itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants})
		w := ask(h, "GET", "/files/sub_1")
		if got := strings.Contains(w.Body.String(), button); w.Code != http.StatusOK || got != c.button {
			t.Errorf("%s: %d, button %v", name, w.Code, got)
		}
	}

	answers := map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + rejected, theForm: nothing1}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/new?from=sub_1")
	has(t, "form", w.Body.String(), `name="for_chosen"`, `data-title="Research"`, `name="filename" autocomplete="off">`, `name="file_modified_at" autocomplete="off">`)
	hasNot(t, "form", w.Body.String(), "data.zip", "2026-12-20", myself)
	answers[oneFile] = "200 " + sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":null`)
	w = ask(h, "GET", "/files/new?from=sub_1")
	has(t, "no audience", w.Body.String(), myself)
	hasNot(t, "no audience", w.Body.String(), "&#34;group&#34;:true")
	answers[oneFile] = `404 {"code":"not_found","message":"x"}`
	if w := ask(h, "GET", "/files/new?from=sub_1"); w.Code != http.StatusNotFound {
		t.Errorf("unknown file: %d", w.Code)
	}
}

func TestCreateFile(t *testing.T) {
	const file = "filename=data.zip&size=1000&form_version=form-1"
	for name, c := range map[string]struct {
		form, answer string
		status       int
		want         string // in the request if it worked, else on the page
	}{
		"for the uploader":    {file + "&for_chosen=" + meChosen, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true,"users":[]},"requested_expires_at":null}`},
		"for a group":         {file + "&for_chosen=" + research, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":false,"users":[]},"requested_expires_at":null}`},
		"both, one twice":     {file + "&for_chosen=" + research + "&for_chosen=" + meChosen + "&for_chosen=" + research, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":true,"users":[]},"requested_expires_at":null}`},
		"typed me":            {file + "&for=me", "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true,"users":[]},"requested_expires_at":null}`},
		"typed own name":      {file + "&for=Ada", "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true,"users":[]},"requested_expires_at":null}`},
		"another user":        {file + `&for_chosen={"id":"usr_9","title":"Me"}`, "", 422, `Not uploaded Not found: &#34;Me&#34;`},
		"typed group":         {file + "&for=Research", "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":false,"users":[]},"requested_expires_at":null}`},
		"nothing":             {"form_version=form-1", "", 422, "Not uploaded Choose a file Choose a person or a group"},
		"too large":           {"form_version=form-1&filename=data.zip&size=3400000000&for_chosen=" + meChosen, "", 422, "3.40 GB is too large"},
		"unknown group":       {file + "&for=nope", "", 422, `Not found: &#34;nope&#34;`},
		"filename":            {file + "&for_chosen=" + meChosen, `422 {"code":"invalid","fields":[{"field":"filename","message":"No <b>."}]}`, 422, "Rename the file. No &lt;b&gt;."},
		"group is gone":       {file + "&for_chosen=" + research, `422 {"code":"invalid","fields":[{"field":"requested_audience.groups[0]","message":"There is no such group."}]}`, 422, "There is no such group."},
		"too many open files": {file + "&for_chosen=" + meChosen, `409 {"code":"limit_reached","limit":{"name":"open_submissions","max":20,"used":20}}`, 409, "Not uploaded, 20 of your 20 places are taken"},
		"last day":            {file + "&until=2026-12-31&for_chosen=" + meChosen, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true,"users":[]},"requested_expires_at":"2027-01-01T00:00:00+01:00"}`},
		"file date":           {file + "&file_modified_at=2026-12-20T13:30:00Z&for_chosen=" + meChosen, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"file_modified_at":"2026-12-20T13:30:00Z","filename":"data.zip","requested_audience":{"groups":[],"uploader":true,"users":[]},"requested_expires_at":null}`},
		"last day is over":    {file + "&until=2026-12-27&for_chosen=" + meChosen, "", 422, "Not uploaded This day has passed"},
		"no day":              {file + "&until=soon&for_chosen=" + meChosen, "", 422, "Not uploaded Enter a day such as 2026-12-31"},
		"above the limit":     {file + "&until=2027-12-31&for_chosen=" + meChosen, `422 {"code":"invalid","fields":[{"field":"requested_expires_at","message":"The policy allows at most 30 days."}]}`, 422, "Not uploaded The policy allows at most 30 days. Choose an earlier day"},
		"no permission":       {file + "&for_chosen=" + meChosen, "403 " + refused, 403, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, newFile: c.answer, theForm: nothing1, "GET /api/v1/groups?limit=200&q=Research": grants(aGroup), "GET /api/v1/groups?limit=200&q=nope": noGrants, "GET /api/v1/groups?limit=200&q=me": noGrants, "GET /api/v1/groups?limit=200&q=Ada": noGrants,
				people("Research"): noGrants, people("nope"): noGrants, people("me"): noGrants, people("Me"): noGrants, people("Ada"): noGrants})
			w := send(h, "/files/new", values(t, c.form))
			if w.Code != c.status {
				t.Fatalf("status %d, want %d: %s", w.Code, c.status, text(w))
			}
			if c.status != http.StatusSeeOther {
				has(t, "page", text(w), c.want)
				return
			}
			if to := w.Header().Get("Location"); to != "/files/sub_1/upload" {
				t.Errorf("sent to %q", to)
			}
			if got := f.bodies[len(f.bodies)-1]; got != c.want {
				t.Errorf("request %s, want %s", got, c.want)
			}
		})
	}
}

func TestQuestions(t *testing.T) {
	const all = "form_version=form-4&filename=data.zip&size=1000&for_chosen=" + meChosen
	answers := map[string]string{"GET /api/v1/me": aSubmitter, theForm: asked4, newFile: "201 " + toUpload("")}
	h, f, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/new")
	has(t, "questions", text(w), "Parcel Form Cannot be changed later Class &lt;b&gt; Choose one Public Top &#34;x&#34; See the [U&#43;202E] handbook", "Personal data? Choose one Yes No", "Ticket, optional", "Delete on, optional")
	has(t, "questions", w.Body.String(), `name="form_version" value="form-4"`, `<select class="input" id="answer.class" name="answer.class" aria-required="true" aria-describedby="answer.class-help">`, `name="answer.ticket" type="text" maxlength="2000"`, `name="answer.until" type="date"`, `action="/files/new" autocomplete="off"`)
	hasNot(t, "questions", w.Body.String(), `aria-invalid`)

	for name, c := range map[string]struct {
		form string
		want string // answers in the request if it worked, else on the page
	}{
		"all":              {`&answer.class=Top "x"&answer.personal=no&answer.ticket= CHG-1 &answer.until=2026-12-31`, `{"class":"Top \"x\"","personal":false,"ticket":"CHG-1","until":"2026-12-31"}`},
		"only what is due": {"&answer.class=Public&answer.personal=yes&answer.ticket= ", `{"class":"Public","personal":true}`},
		"none":             {"", "Not uploaded Class &lt;b&gt;: Choose an answer Personal data? Choose yes or no"},
		"no such choice":   {"&answer.class=Secret&answer.personal=true", "Not uploaded Class &lt;b&gt;: Choose an answer Personal data? Choose yes or no"},
		"not a day":        {"&answer.class=Public&answer.personal=no&answer.until=31.12.2026", "Not uploaded Delete on: Enter a day such as 2026-01-31"},
	} {
		w := send(h, "/files/new", values(t, all+c.form))
		if strings.HasPrefix(c.want, "{") {
			if got := f.bodies[len(f.bodies)-1]; w.Code != http.StatusSeeOther || !strings.Contains(got, `"answers":`+c.want+`,"form_version":"form-4"`) {
				t.Errorf("%s: %d, sent %s", name, w.Code, got)
			}
		} else if has(t, name, text(w), c.want); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, w.Code)
		}
	}

	good := values(t, all+"&answer.class=Public&answer.personal=yes&answer.ticket=CHG-1")
	answers[newFile] = `422 {"code":"invalid","fields":[{"field":"compliance.answers.ticket","message":"No control characters."}]}`
	w = send(h, "/files/new", good)
	has(t, "refused by the API", text(w), "Not uploaded Ticket: No control characters.")
	has(t, "refused by the API", w.Body.String(), `<option value="Public" selected>`, `<option value="yes" selected>`, `value="CHG-1"`, `id="answer.ticket-error"`)

	answers[newFile] = `422 {"code":"invalid","fields":[{"field":"compliance.answers","message":"Too much text."}]}`
	long := send(h, "/files/new", good)
	has(t, "too much text", text(long), "Not uploaded Too much text. Not uploaded, Packstation", "Parcel Form Too much text. Cannot be changed later Class")
	has(t, "too much text", long.Body.String(), `href="#compliance"`, `id="compliance" tabindex="-1" aria-describedby="compliance-error"`, `value="CHG-1"`)

	// Another form is in force. Only the answers to the same questions stay, and nothing is sent.
	for _, p := range regexp.MustCompile(`name="(print\.\w+)" value="(\w+)"`).FindAllStringSubmatch(w.Body.String(), -1) {
		good.Set(p[1], p[2])
	}
	before := len(f.changes())
	for what, c := range map[string]struct{ old, now, want string }{
		"other questions": {`"fields":[`, `"fields":[{"id":"more","label":"More","type":"text","required":false},`, "More: This question is new"},
		"text":            {"Personal data?", "Free of personal data?", "Free of personal data? This question has changed"},
		"help":            {`"Personal data?","help":null`, `"Personal data?","help":"Answer no if there is any"`, "Personal data? This question has changed"},
		"type":            {`"help":null,"type":"yes_no"`, `"help":null,"type":"text"`, "Personal data? This question has changed"},
		"choices":         {`["Public",`, `["Public","Internal",`, "Class &lt;b&gt;: This question has changed"},
		"optional":        {`"Ticket"`, `"Ticket of the customer"`, "Ticket of the customer: This question has changed"},
		"required or not": {`"choices":null,"required":true`, `"choices":null,"required":false`, ""},
		"ID":              {`"id":"class"`, `"id":"kind"`, "Class &lt;b&gt;: This question is new"},
	} {
		answers[theForm] = strings.Replace(strings.Replace(asked4, c.old, c.now, 1), "form-4", "form-5", 1)
		w = send(h, "/files/new", good)
		page := w.Body.String()
		has(t, what, text(w), strings.TrimSpace("Not uploaded, the questions have changed "+c.want))
		has(t, what, page, `name="form_version" value="form-5"`)
		for name, answer := range map[string]string{"Class": `<option value="Public" selected>`, "Personal": `<option value="yes" selected>`, "Ticket": `value="CHG-1"`} {
			if strings.Contains(strings.ToLower(c.want), strings.ToLower(name)) {
				hasNot(t, what, page, answer)
			} else {
				has(t, what, page, answer)
			}
		}
		if w.Code != http.StatusConflict || len(f.changes()) != before {
			t.Errorf("%s: %d, sent %s", what, w.Code, f.changes())
		}
	}
	answers[theForm] = asked4

	// It changes between the question for the form and the upload.
	good.Set("form_version", "form-4")
	good.Set("answer.class", "Public")
	answers[newFile] = `409 {"code":"form_outdated","message":"x"}`
	if w = send(h, "/files/new", good); w.Code != http.StatusConflict {
		t.Errorf("changed just now: %d", w.Code)
	}
	has(t, "changed just now", text(w), "Not uploaded, the questions have changed")
}

func TestShowUpload(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + toUpload(""), itsHistory: grants(started)}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/sub_1/upload")
	has(t, "page", text(w), "Uploads need JavaScript", "data.zip", "Choose the same file again before 28 Dec 2026, 14:00", "Cancel upload")
	has(t, "page", w.Body.String(), `data-to="/api/v1/submissions/sub_1/content"`, `data-file="/files/sub_1"`, `action="/files/sub_1/withdraw"`)
	for _, code := range []string{"too_large", "state_conflict", "upload_in_progress", "quarantine_bytes", "running_uploads", "storage_full", "busy", "signed_out", "failed"} {
		has(t, "answers", w.Body.String(), `<template data-answer="`+code+`">`)
	}
	has(t, "file", ask(h, "GET", "/files/sub_1").Body.String(), `href="/files/sub_1/upload">Choose the file`)

	for name, answer := range map[string]string{
		"complete":    sub("sub_1", "QUARANTINED", "data.zip", `,"upload":null`),
		"of somebody": toUpload(`,"uploader":{"id":"usr_9","name":"Cy","source":"local"}`),
	} {
		answers[oneFile] = "200 " + answer
		if w := ask(h, "GET", "/files/sub_1/upload"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/files/sub_1" {
			t.Errorf("%s: %d to %q", name, w.Code, w.Header().Get("Location"))
		}
	}
	hasNot(t, "file of somebody", ask(h, "GET", "/files/sub_1").Body.String(), "/upload")
}

// inGroups is Ada with groups of her own.
func inGroups(names ...string) string {
	groups := []string{`{"name":"local:everyone","display_name":null}`}
	for _, n := range names {
		groups = append(groups, `{"name":"`+n+`","display_name":null}`)
	}
	return strings.Replace(aSubmitter, `"permissions"`, `"groups":[`+strings.Join(groups, ",")+`],"permissions"`, 1)
}

// people is the search of an uploader for users.
func people(q string) string {
	return "GET /api/v1/users?limit=200&q=" + url.QueryEscape(q) + "&source=people"
}

// aPerson is a user in the answer to an uploader. The API sends them no email address. The one here would show if a page used it.
func aPerson(id, name, source, rest string) string {
	return `{"id":"` + id + `","name":"` + name + `","source":"` + source + `","email":"secret@example.org"` + rest + `}`
}

const file1 = "filename=data.zip&size=1000&form_version=form-1"

func TestUploadForPeople(t *testing.T) {
	const kim, jo = `{"id":"usr_3","title":"Kim"}`, `{"id":"usr_4","title":"Jo"}`
	answers := map[string]string{"GET /api/v1/me": aSubmitter, theForm: nothing1, newFile: "201 " + toUpload("")}
	for q, found := range map[string][]string{
		"kim":  {aPerson("usr_3", "Kim", "https://sso", ""), aPerson("usr_13", "Found by address", "https://sso", "")},
		"jo":   {aPerson("usr_4", "Jo", "local", `,"username":"jo.b"`), aPerson("usr_5", "Jo", "local", `,"username":"jo.c"`), aPerson("usr_6", "Jo", "https://sso", "")},
		"jo.b": {aPerson("usr_4", "Jo", "local", `,"username":"jo.b"`)},
		"sam":  {aPerson("usr_7", "Sam", "https://sso", ""), aPerson("usr_8", "sam", "https://sso", "")},
		"max":  {aPerson("usr_9", "Max", "https://sso", `,"same_name":true`)}, // the other one is not in the answer
		"ada":  {aPerson("usr_1", "Ada", "https://sso", ""), aPerson("usr_10", "Ada", "local", `,"username":"ada.l"`)},
		// With usernames, people from single sign-on can be told apart too. Without one, nobody knows which of the two it is.
		"lin":  {aPerson("usr_14", "Lin", "https://sso", `,"username":"lin1"`), aPerson("usr_15", "Lin", "https://sso", `,"username":"lin2"`)},
		"pat":  {aPerson("usr_16", "Pat", "https://sso", `,"username":"pat1"`), aPerson("usr_17", "Pat", "https://sso", "")},
		"eve":  {aPerson("usr_18", "eve", "https://sso", `,"username":"eve"`)},
		"lin2": {aPerson("usr_15", "Lin", "https://sso", `,"username":"lin2"`)},
		// Some have the username of somebody else as their name.
		"max2": {aPerson("usr_19", "max2", "https://sso", ""), aPerson("usr_20", "Max", "https://sso", `,"username":"max2"`)},
		"kit":  {aPerson("usr_21", "Kit", "https://sso", `,"username":"kit"`), aPerson("usr_22", "Kit", "local", `,"username":"kit"`), aPerson("usr_23", "Kit", "https://sso", `,"username":"kit3"`)},
		"ada1": {aPerson("usr_24", "ada1", "https://sso", ""), aPerson("usr_1", "Ada", "https://sso", `,"username":"ada1"`)},
		"ivy":  {aPerson("usr_25", "Ivy", "https://sso", `,"username":"ivy1","same_name":true`)}, // and the username, which nobody guarantees to be unique
		"nob":  {},
	} {
		for _, q := range []string{q, strings.ToUpper(q[:1]) + q[1:]} {
			answers["GET /api/v1/groups?limit=200&q="+q], answers[people(q)] = noGrants, grants(found...)
		}
	}
	h, f, _ := newUI(t, answers)

	for q, want := range map[string]string{
		"kim":  "Kim",
		"jo":   "Jo Local jo.b Jo Local jo.c Jo",
		"sam":  "Sam Several people have this name",
		"max":  "Max Several people have this name",
		"ada":  "Me Ada Local ada.l",
		"lin":  "Lin lin1 Lin lin2",
		"pat":  "Pat pat1 Pat Several people have this name",
		"eve":  "eve",
		"ivy":  "Ivy ivy1 Several people have this name",
		"kit":  "Kit Kit Local Kit kit3",
		"ada1": "Me ada1",
	} {
		w := ask(h, "GET", "/access/find?in=audience&q="+q)
		if got := options(w); got != want {
			t.Errorf("%s finds %q, want %q", q, got, want)
		}
		if got, want := strings.Count(w.Body.String(), "aria-disabled"), strings.Count(want, "Several"); got != want {
			t.Errorf("%s: %d entries cannot be chosen, want %d", q, got, want)
		}
		hasNot(t, q, w.Body.String(), "secret")
	}

	for name, c := range map[string]struct{ form, users, page string }{
		"chosen":              {"&for_chosen=" + kim, `["usr_3"]`, ""},
		"twice":               {"&for_chosen=" + kim + "&for=kim", `["usr_3"]`, ""},
		"typed username":      {"&for=jo.b", `["usr_4"]`, ""},
		"typed, of two":       {"&for=lin2", `["usr_15"]`, ""},
		"chosen of two":       {`&for_chosen={"id":"usr_14","title":"Lin"}`, `["usr_14"]`, ""},
		"typed, also a name":  {"&for=max2", "", "Choose one from the list: &#34;max2&#34;"},
		"typed, two sources":  {"&for=kit", "", "Choose one from the list: &#34;kit&#34;"},
		"typed, mine":         {"&for=ada1", "", "Choose one from the list: &#34;ada1&#34;"},
		"typed, three of it":  {"&for=jo", "", "Choose one from the list: &#34;jo&#34;"},
		"typed, no telling":   {"&for=sam", "", "Several people have the name &#34;sam&#34;"},
		"typed, one unseen":   {"&for=max", "", "Several people have the name &#34;max&#34;"},
		"same username":       {"&for=ivy", "", "Several people have the name &#34;ivy&#34;"},
		"chosen, same one":    {`&for_chosen={"id":"usr_25","title":"Ivy"}`, "", "Several people have the name &#34;Ivy&#34;"},
		"my name, of two":     {"&for=ada", "", "Choose one from the list: &#34;ada&#34;"},
		"chosen, no telling":  {`&for_chosen={"id":"usr_7","title":"Sam"}`, "", "Several people have the name &#34;Sam&#34;"},
		"one letter":          {"&for=q", "", "Enter at least 2 characters: &#34;q&#34;"},
		"gone":                {`&for_chosen={"id":"usr_11","title":"Nob"}&for_chosen=` + kim, "", "Not found: &#34;Nob&#34;"},
		"forged name":         {`&for_chosen={"id":"usr_9","title":"Kim"}`, "", "Not found: &#34;Kim&#34;"},
		"forged, called Me":   {`&for_chosen={"id":"usr_3","title":"Me"}`, "", "Not found: &#34;Me&#34;"},
		"forged email":        {`&for_chosen={"id":"usr_3","title":"Kim","email":"secret@example.org"}`, `["usr_3"]`, ""},
		"two gone, both said": {`&for_chosen={"id":"usr_11","title":"Nob"}&for=nob`, "", "Not found: &#34;Nob&#34;. Not found: &#34;nob&#34;"},
	} {
		t.Run(name, func(t *testing.T) {
			answers[people("Me")] = grants(aPerson("usr_12", "James", "https://sso", ""))
			before := len(f.got)
			w := send(h, "/files/new", values(t, file1+c.form))
			if c.page != "" {
				if w.Code != http.StatusUnprocessableEntity || slices.ContainsFunc(f.got[before:], func(r *http.Request) bool { return r.Method == http.MethodPost }) {
					t.Errorf("status %d, or the file was created", w.Code)
				}
				has(t, "page", text(w), "Not uploaded "+c.page)
				hasNot(t, "page", w.Body.String(), "secret")
				return
			}
			if w.Code != http.StatusSeeOther {
				t.Fatalf("status %d: %s", w.Code, text(w))
			}
			has(t, "request", f.bodies[len(f.bodies)-1], `"users":`+c.users)
		})
	}

	// After a mistake elsewhere the person is still there, as the API calls them.
	page := send(h, "/files/new", values(t, `form_version=form-1&for_chosen={"id":"usr_3","title":"kim","email":"secret@example.org"}&for_chosen=`+jo))
	has(t, "mistake", text(page), "For Kim Jo Local jo.b")
	hasNot(t, "mistake", page.Body.String(), "secret")
	if n := strings.Count(page.Body.String(), "aria-invalid"); n != 1 {
		t.Errorf("%d fields are marked, want only the file", n)
	}

	answers[oneFile] = "200 " + sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":{"uploader":true,"users":[`+aPerson("usr_3", "Kim", "https://sso", "")+`],"groups":[{"name":"ops","display_name":null}]}`)
	page = ask(h, "GET", "/files/new?from=sub_1")
	has(t, "new version", text(page), "For Me ops Group Kim")
	hasNot(t, "new version", page.Body.String(), "secret")
}

// Whoever releases the file sees who exactly was asked for, if the API says it.
func TestRequestedPeople(t *testing.T) {
	const asked = `,"requested_audience":{"uploader":false,"groups":[],"users":[{"id":"usr_3","name":"Kim","source":"https://sso","email":"kim@example.org"},` +
		`{"id":"usr_4","name":"Jo","source":"local","username":"jo.b","email":null},{"id":"usr_6","name":"Jo","source":"https://sso"}]}`
	file := sub("sub_1", "PENDING_RELEASE", "data.zip", asked)
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aReleaser, oneFile: "200 " + file, itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants})
	has(t, "page", text(ask(h, "GET", "/files/sub_1")), "Requested For Kim (kim@example.org), Jo (jo.b, Local) and Jo ")
}

// The API returns ten users at most to somebody who can only upload.
func TestMorePeople(t *testing.T) {
	var ten []string
	for i := range 10 {
		ten = append(ten, aPerson("usr_2"+strconv.Itoa(i), "Lee "+strconv.Itoa(i), "https://sso", ""))
	}
	answers := map[string]string{"GET /api/v1/me": aSubmitter, "GET /api/v1/groups?limit=200&q=lee": noGrants, people("lee"): grants(ten...)}
	h, _, _ := newUI(t, answers)
	has(t, "ten", ask(h, "GET", "/access/find?in=audience&q=lee").Body.String(), " data-more")
	answers[people("lee")] = grants(ten[:9]...)
	hasNot(t, "nine", ask(h, "GET", "/access/find?in=audience&q=lee").Body.String(), " data-more")
}

// Whoever was found by username can be chosen, also if a search for the name does not return them.
func TestChosenByUsername(t *testing.T) {
	var ten []string
	for i := range 10 {
		ten = append(ten, aPerson("usr_2"+strconv.Itoa(i), "Anna", "https://sso", `,"username":"anna.`+strconv.Itoa(i)+`"`))
	}
	const anna, q, renamed = `{"id":"usr_99","title":"Anna","username":"anna.z"}`, `{"id":"usr_98","title":"Q","username":"quinn"}`, `{"id":"usr_97","title":"Rita","username":"rita.old"}`
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, theForm: nothing1, newFile: "201 " + toUpload(""),
		people("Anna"):     grants(ten...), // the API returns ten at most
		people("anna.z"):   grants(aPerson("usr_99", "Anna", "https://sso", `,"username":"anna.z"`)),
		people("quinn"):    grants(aPerson("usr_98", "Q", "https://sso", `,"username":"quinn"`)), // the name is too short for a search
		people("rita.old"): grants(aPerson("usr_96", "Somebody new", "https://sso", `,"username":"rita.old"`)),
		people("Rita"):     grants(aPerson("usr_97", "Rita", "https://sso", `,"username":"rita.new"`)),
		people("Ute"):      grants(aPerson("usr_94", "Ute", "https://sso", "")),
		people("sam.1"):    grants(aPerson("usr_95", "Sam", "https://sso", `,"username":"sam.1","same_name":true`)),
	})
	endless := `{"id":"usr_94","title":"Ute","username":"` + strings.Repeat("u", 256) + `"}` // too long for a search
	for chosen, id := range map[string]string{anna: "usr_99", q: "usr_98", renamed: "usr_97", endless: "usr_94"} {
		w := send(h, "/files/new", values(t, file1+"&for_chosen="+chosen))
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s: status %d: %s", id, w.Code, text(w))
			continue
		}
		has(t, id, f.bodies[len(f.bodies)-1], `"users":["`+id+`"]`)
	}
	w := send(h, "/files/new", values(t, file1+`&for_chosen={"id":"usr_95","title":"Sam","username":"sam.1"}`))
	has(t, "same username", text(w), "Not uploaded Several people have the name &#34;Sam&#34;")
}

// Each person that was chosen is a search, so a form cannot ask for any number of them.
func TestTooManyChosen(t *testing.T) {
	answers, form := map[string]string{"GET /api/v1/me": aSubmitter, theForm: nothing1}, file1
	for i := range mostPeople + 1 {
		id, name := "usr_9"+strconv.Itoa(i), "p."+strconv.Itoa(i)
		answers[people(name)] = grants(aPerson(id, "Lee", "https://sso", `,"username":"`+name+`"`))
		form += `&for_chosen={"id":"` + id + `","title":"Lee","username":"` + name + `"}`
	}
	h, f, _ := newUI(t, answers)
	has(t, "page", text(send(h, "/files/new", values(t, form))), "Not uploaded Choose at most 100 people")
	searches := 0
	for _, r := range f.got {
		if r.URL.Path == "/api/v1/users" {
			searches++
		}
		if r.Method == http.MethodPost {
			t.Error("the file was created")
		}
	}
	if searches != mostPeople {
		t.Errorf("%d searches, want %d", searches, mostPeople)
	}
}

// Back brings a form back after a search, but nothing else may stay in the browser. The script asks for no copy of the answer.
func TestCacheOfSearch(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aSubmitter, theForm: nothing1, "GET /api/v1/groups?limit=200&q=kim": noGrants, people("kim"): grants(aPerson("usr_3", "Kim", "https://sso", ""))}
	h, _, _ := newUI(t, answers)
	check := func(path string, status int, want string) {
		t.Helper()
		if w := ask(h, "GET", path); w.Code != status || w.Header().Get("Cache-Control") != want {
			t.Errorf("%s: status %d, Cache-Control %q, want %q", path, w.Code, w.Header().Get("Cache-Control"), want)
		}
	}
	check("/access/find?in=audience&q=kim", http.StatusOK, "private, no-cache")
	check("/files/new", http.StatusOK, "no-store")
	check("/no-such-page", http.StatusNotFound, "no-store")
	check("/access/find?in=users&q=kim", http.StatusNotFound, "no-store") // only for admins
	answers[people("kim")] = `500 {"code":"internal","message":"x"}`
	check("/access/find?in=audience&q=kim", http.StatusInternalServerError, "no-store")
	answers["GET /api/v1/me"] = `401 {"code":"unauthenticated","message":"x"}`
	check("/access/find?in=audience&q=kim", http.StatusSeeOther, "no-store")
	script, err := os.ReadFile("scripts/search.js")
	if err != nil || !strings.Contains(string(script), "fetch(`/access/find?${new URLSearchParams({ in: finds, ...(file && { file }), q })}`, { cache: 'no-store' })") {
		t.Errorf("the script lets the browser store names: %v", err)
	}
}

// options are the texts of the entries in a list that was searched, in their order.
func options(w *httptest.ResponseRecorder) string {
	return strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(w.Body.String(), " ")), " ")
}

func TestOwnGroups(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": inGroups("research", "Finance"), theForm: nothing1}
	h, _, _ := newUI(t, answers)
	offered := ask(h, "GET", "/access/find?in=audience&q=")
	has(t, "offered", options(offered), "Me Finance Your group research Your group")
	hasNot(t, "offered", offered.Body.String(), "everyone")
	option := func(page string) string { // of the own group, as the list sends it
		return regexp.MustCompile(`[^"]*&#34;id&#34;:&#34;research&#34;[^"]*`).FindString(page)
	}

	// What was chosen looks as in the list, or it would be offered again.
	const chosen = "size=1000&form_version=form-1&for_chosen=" + research + "&for_chosen=" + research
	page := send(h, "/files/new", values(t, chosen)).Body.String()
	has(t, "mistake", page, "Choose a file", `name="for_chosen" value="`+option(offered.Body.String())+`"`)
	if strings.Count(page, `name="for_chosen"`) != 1 {
		t.Errorf("a group that was sent twice is shown twice: %s", page)
	}
	hasNot(t, "mistake", page, myself, "Choose a person or a group")

	answers[oneFile] = "200 " + sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":{"uploader":true,"users":[],"groups":[{"name":"research"},{"name":"ops"}]}`)
	page = ask(h, "GET", "/files/new?from=sub_1").Body.String()
	has(t, "new version", page, myself, `name="for_chosen" value="`+option(offered.Body.String())+`"`, `data-title="ops"`)

	answers["GET /api/v1/groups?limit=200&q=re"] = grants(`{"name":"red","display_name":null,"seen":true}`, `{"name":"research","display_name":null,"seen":false}`)
	answers[people("re")] = noGrants
	found := ask(h, "GET", "/access/find?in=audience&q=re")
	has(t, "found", options(found), "research Your group red Group")
	if option(found.Body.String()) != option(offered.Body.String()) {
		t.Errorf("the own group is another one after a search: %s", found.Body)
	}
}

// Two groups can have the same display name, so the form shows the unique one too.
func TestOwnGroupsWithTheSameName(t *testing.T) {
	const local, partner = `{"id":"grp_1","name":"local:research","display_name":"Research"}`, `{"id":"grp_2","name":"partner:research","display_name":"Research"}`
	two := strings.Replace(inGroups("research"), `"groups":[`, `"groups":[`+local+","+partner+",", 1)
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": two, theForm: nothing1, newFile: "201 " + toUpload("")})
	has(t, "offered", options(ask(h, "GET", "/access/find?in=audience&q=")), "Research Your group local:research Research Your group partner:research research Your group")

	const chosen = `&for_chosen={"group":true,"id":"partner:research","title":"Research"}`
	page := text(send(h, "/files/new", values(t, "size=1000&form_version=form-1"+chosen)))
	has(t, "mistake", page, "Research Your group partner:research")
	hasNot(t, "mistake", page, "local:research")
	send(h, "/files/new", values(t, "filename=a.zip&size=1000&form_version=form-1"+chosen))
	has(t, "request", f.bodies[len(f.bodies)-1], `"groups":["partner:research"]`)
}

func TestFindAudience(t *testing.T) {
	all := strings.Replace(aGroup, "research", "local:everyone", 1)
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, "GET /api/v1/groups?limit=200&q=re": grants(aGroup, all), people("re"): noGrants})
	page := ask(h, "GET", "/access/find?in=audience&q=re").Body.String()
	has(t, "found", page, `data-title="Research"`, "local:everyone")
	hasNot(t, "found", page, `data-title="re"`) // a group that is not known cannot get a file
	for _, r := range f.got {
		if strings.HasSuffix(r.URL.Path, "/grants") {
			t.Errorf("asked for %s, which a submitter cannot read", r.URL.Path)
		}
	}
}
