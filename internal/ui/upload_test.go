package ui

import (
	"net/http"
	"net/http/httptest"
	"regexp"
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
	has(t, "form", w.Body.String(), myself, ` data-offers`, `placeholder="Search for a group"`, `data-in="audience"`, `type="submit" hidden>Upload<`, "/upload.js")
	hasNot(t, "form", w.Body.String(), `aria-invalid`, "Not uploaded</strong><ul>", "Parcel Form")

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": strings.Replace(aSubmitter, `"submissions:create",`, "", 1), myFiles: noGrants})
	hasNot(t, "without the permission", ask(h, "GET", "/files").Body.String(), "/files/new")
	if w := ask(h, "GET", "/files/new"); w.Code != http.StatusForbidden {
		t.Errorf("form without the permission: %d", w.Code)
	}
}

func TestUploadNewVersion(t *testing.T) {
	const toGroup = `,"requested_audience":{"uploader":false,"users":[],"groups":[{"id":"grp_1","name":"research","display_name":"Research"}]}`
	const button = `href="/files/new?from=sub_1">Upload a new version`
	rejected := sub("sub_1", "REJECTED", "data.zip", toGroup)
	for name, c := range map[string]struct {
		me, file string
		button   bool
	}{
		"rejected":               {aSubmitter, rejected, true},
		"no audience":            {aSubmitter, sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":null`), true},
		"audience with a user":   {aSubmitter, sub("sub_1", "REJECTED", "data.zip", ""), false},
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
	has(t, "form", w.Body.String(), `name="for_chosen"`, `data-title="Research"`, `name="filename" autocomplete="off">`)
	hasNot(t, "form", w.Body.String(), "data.zip", myself)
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
		"for the uploader":    {file + "&for_chosen=" + meChosen, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true}}`},
		"for a group":         {file + "&for_chosen=" + research, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":false}}`},
		"both, one twice":     {file + "&for_chosen=" + research + "&for_chosen=" + meChosen + "&for_chosen=" + research, "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":true}}`},
		"typed me":            {file + "&for=me", "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true}}`},
		"typed own name":      {file + "&for=Ada", "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":[],"uploader":true}}`},
		"another user":        {file + `&for_chosen={"id":"usr_9","title":"Me"}`, "", 422, "Not uploaded Choose yourself or a group"},
		"typed group":         {file + "&for=Research", "201 " + toUpload(""), 303, `{"compliance":{"answers":{},"form_version":"form-1"},"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":false}}`},
		"nothing":             {"form_version=form-1", "", 422, "Not uploaded Choose a file Choose yourself or a group"},
		"too large":           {"form_version=form-1&filename=data.zip&size=3400000000&for_chosen=" + meChosen, "", 422, "3.40 GB is too large"},
		"unknown group":       {file + "&for=nope", "", 422, `There is no group &#34;nope&#34;`},
		"filename":            {file + "&for_chosen=" + meChosen, `422 {"code":"invalid","fields":[{"field":"filename","message":"No <b>."}]}`, 422, "Rename the file. No &lt;b&gt;."},
		"group is gone":       {file + "&for_chosen=" + research, `422 {"code":"invalid","fields":[{"field":"requested_audience.groups[0]","message":"There is no such group."}]}`, 422, "There is no such group."},
		"too many open files": {file + "&for_chosen=" + meChosen, `429 {"code":"limit_reached","limit":{"name":"open_submissions","max":20,"used":20}}`, 429, "Not uploaded, 20 of your 20 places are taken"},
		"no permission":       {file + "&for_chosen=" + meChosen, "403 " + refused, 403, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, newFile: c.answer, theForm: nothing1, "GET /api/v1/groups?limit=200&q=Research": grants(aGroup), "GET /api/v1/groups?limit=200&q=nope": noGrants, "GET /api/v1/groups?limit=200&q=me": noGrants, "GET /api/v1/groups?limit=200&q=Ada": noGrants})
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
	hasNot(t, "mistake", page, myself, "Choose yourself or a group")

	answers[oneFile] = "200 " + sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":{"uploader":true,"users":[],"groups":[{"name":"research"},{"name":"ops"}]}`)
	page = ask(h, "GET", "/files/new?from=sub_1").Body.String()
	has(t, "new version", page, myself, `name="for_chosen" value="`+option(offered.Body.String())+`"`, `data-title="ops"`)

	answers["GET /api/v1/groups?limit=200&q=re"] = grants(`{"name":"red","display_name":null,"seen":true}`, `{"name":"research","display_name":null,"seen":false}`)
	found := ask(h, "GET", "/access/find?in=audience&q=re")
	has(t, "found", options(found), "research Your group red")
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
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, "GET /api/v1/groups?limit=200&q=re": grants(aGroup, all)})
	page := ask(h, "GET", "/access/find?in=audience&q=re").Body.String()
	has(t, "found", page, `data-title="Research"`, "local:everyone")
	hasNot(t, "found", page, `data-title="re"`) // a group that is not known cannot get a file
	for _, r := range f.got {
		if strings.HasSuffix(r.URL.Path, "/grants") || strings.HasSuffix(r.URL.Path, "/users") {
			t.Errorf("asked for %s, which a submitter cannot read", r.URL.Path)
		}
	}
}
