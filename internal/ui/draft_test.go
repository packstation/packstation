package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	anOfficer = `200 {"id":"usr_7","name":"Nadia","permissions":["forms:manage"],"limits":[]}`
	saveForm  = "PUT /api/v1/compliance-form"
	saved4    = `"saved_at":"2026-12-12T08:14:00Z","saved_by":{"id":"usr_7","name":"Nadia","source":"https://sso"}`
	ticketID  = `{"id":"ticket","label":"Ticket","help":null,"type":"text","choices":null,"required":false}`
	personal  = `{"id":"personal","label":"Personal data?","help":null,"type":"yes_no","choices":null,"required":true}`
	class     = `{"id":"class","label":"Classification","help":"See <b>","type":"choice","choices":["Public","Internal"],"required":true}`
)

func formInForce(version, saved string, fields ...string) string {
	return `200 {"version":"` + version + `",` + saved + `,"fields":[` + strings.Join(fields, ",") + `]}`
}

// aDraft is the draft of form-4 as the page sends it. change replaces values; an empty value takes one away.
func aDraft(do string, change map[string]string) url.Values {
	in := url.Values{
		"base": {"form-4"}, "do": {do}, "row": {"0", "1", "2"},
		"id.0": {"class"}, "label.0": {"Classification"}, "help.0": {"See <b>"}, "type.0": {"choice"}, "choices.0": {"Public\r\nInternal"}, "required.0": {"yes"},
		"id.1": {"personal"}, "label.1": {"Personal data?"}, "help.1": {""}, "type.1": {"yes_no"}, "choices.1": {""}, "required.1": {"yes"},
		"id.2": {"ticket"}, "label.2": {"Ticket"}, "help.2": {""}, "type.2": {"text"}, "choices.2": {""},
	}
	for k, v := range change {
		if in[k] = strings.Split(v, "|"); v == "" {
			in.Del(k)
		}
	}
	return in
}

func TestShowForm(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": anOfficer, theForm: formInForce("form-4", saved4, class, personal, ticketID)}
	h, _, _ := newUI(t, answers)
	if w := ask(h, "GET", "/"); w.Header().Get("Location") != "/compliance" {
		t.Errorf("start page: %q", w.Header().Get("Location"))
	}
	page := text(ask(h, "GET", "/compliance"))
	has(t, "in force", page, "Change the form", "form-4, saved by Nadia on 12 Dec 2026, 09:14", "Classification One of Public, Internal, required", "Personal data? Yes or no, required", "Ticket Text, optional", "Preview", "Ticket, optional", "The policy ignores the answers")

	page = ask(h, "GET", "/compliance/edit").Body.String()
	has(t, "draft", page, `name="base" value="form-4"`, "None yet", "Save as form-5", `value="up.0" aria-label="Move Classification up" disabled`, `value="down.2" aria-label="Move Ticket down" disabled`, `<textarea name="choices.0" hidden>Public`+"\nInternal</textarea>")
	hasNot(t, "draft", page, "data-unsaved", `aria-invalid`, "Scripts that use")

	answers[theForm] = `200 {"version":"form-1","saved_at":"2026-12-01T00:00:00Z","saved_by":null,"fields":[]}`
	page = text(ask(h, "GET", "/compliance"))
	has(t, "first form", page, "No questions yet Add a question")
	hasNot(t, "first form", page, "Preview", "saved by")
	has(t, "first question", ask(h, "GET", "/compliance/edit").Body.String(), `name="new.0"`, `id="label.0"`, `name="id.0"`, "Save as form-2")

	answers["GET /api/v1/me"] = aReleaser
	for _, w := range []int{ask(h, "GET", "/compliance").Code, ask(h, "GET", "/compliance/edit").Code, send(h, "/compliance/edit", aDraft("save", nil)).Code} {
		if w != http.StatusForbidden {
			t.Errorf("without the permission: %d", w)
		}
	}
}

// The form for releasers has the same editor, and asks for a reason by default.
func TestApprovalForm(t *testing.T) {
	const save = "PUT /api/v1/approval-form"
	inForce := func(reason string, fields ...string) string {
		return strings.Replace(formInForce("approval-4", saved4, fields...), "{", `{"reason_required":`+reason+`,`, 1)
	}
	answers := map[string]string{"GET /api/v1/me": anOfficer, theApproval: inForce("true"), save + "?replaces=approval-4": "200 {}"}
	h, f, _ := newUI(t, answers)
	page := ask(h, "GET", "/approval")
	has(t, "in force", text(page), "approval-4, saved by Nadia", "Reason Text, required", "Preview Reason", "Automatic releases skip this form")
	has(t, "in force", page.Body.String(), `<a href="/approval" aria-current="page">Approval Form</a>`, `href="/approval/edit"`)
	page = ask(h, "GET", "/approval/edit")
	has(t, "draft", page.Body.String(), `action="/approval/edit"`, `name="reason_required" value="yes" checked`, "Save as approval-5", "None yet", `href="/approval">Discard draft`)
	hasNot(t, "draft", page.Body.String(), `name="row"`)

	draft := url.Values{"base": {"approval-4"}, "do": {"show"}}
	page = send(h, "/approval/edit", draft)
	has(t, "optional", text(page), "The reason is optional", "Preview Reason, optional")
	hasNot(t, "optional", text(page), "Scripts that use")
	draft.Set("do", "save")
	if w := send(h, "/approval/edit", draft); w.Header().Get("Location") != "/approval" || f.changes() != save+`{"fields":[],"reason_required":false}` {
		t.Errorf("%d to %q, sent %s", w.Code, w.Header().Get("Location"), f.changes())
	}

	answers[theApproval] = inForce("false", ticketID)
	h, _, _ = newUI(t, answers)
	page = send(h, "/approval/edit", aDraft("show", map[string]string{"base": "approval-4", "row": "2", "reason_required": "yes"}))
	has(t, "required again", text(page), "Scripts that use this form have to change too The reason is required")
	has(t, "parcel form", text(ask(newForm(t), "GET", "/compliance/edit")), "Parcel Form")
}

func newForm(t *testing.T) http.Handler {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOfficer, theForm: formInForce("form-4", saved4, ticketID)})
	return h
}

func TestDraft(t *testing.T) {
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anOfficer, theForm: formInForce("form-4", saved4, class, personal, ticketID)})
	third := map[string]string{"row": "0|1|2|3", "new.3": "yes", "open.3": "yes", "type.3": "yes_no", "required.3": "yes"}
	with := func(change map[string]string) map[string]string {
		all := map[string]string{}
		for _, m := range []map[string]string{third, change} {
			for k, v := range m {
				all[k] = v
			}
		}
		return all
	}
	for name, c := range map[string]struct {
		do     string
		change map[string]string
		want   []string // in the text
		html   []string
	}{
		"up":           {"up.2", nil, []string{"Classification One of Public, Internal, required Edit Remove Public Internal Ticket Text, optional Edit Remove Personal data?", "Other order of the questions"}, []string{`value="up.1" aria-label="Move Ticket up" autofocus`, "data-unsaved"}},
		"up to first":  {"up.1", nil, []string{"Other order"}, []string{`<li tabindex="-1" autofocus><input type="hidden" name="row" value="0">`}},
		"down to last": {"down.1", nil, []string{"Other order"}, []string{`<li tabindex="-1" autofocus><input type="hidden" name="row" value="2">`}},
		"edit":         {"edit.0", map[string]string{"open.2": "yes"}, []string{"Question Help text, optional See &lt;b&gt; Answer"}, []string{`name="label.0" type="text" maxlength="200" autocomplete="off" value="Classification" aria-required="true" autofocus`, `<dd class="value">class</dd>`, `name="label.2" value="Ticket"`}},
		"remove":       {"remove.1", nil, []string{"Scripts that use this form have to change too Removed personal"}, []string{`<li tabindex="-1" autofocus><input type="hidden" name="row" value="1">`}},
		"remove last":  {"remove.2", nil, []string{"Removed ticket"}, []string{`<li tabindex="-1" autofocus><input type="hidden" name="row" value="1">`}},
		"remove only":  {"remove.0", map[string]string{"row": "0"}, []string{"Removed class"}, []string{`value="add" autofocus`}},
		"add":          {"add", nil, []string{"New question Remove Question", "None yet"}, []string{`name="new.3"`, `name="label.3" type="text" maxlength="200" autocomplete="off" value="" aria-required="true" autofocus`}},
		"nothing":      {"up.9", nil, []string{"None yet"}, nil},
		"no number":    {"remove.x", nil, []string{"None yet"}, nil},
		"another kind": {"show", map[string]string{"type.0": "text", "required.2": "yes"}, []string{"Scripts that use this form have to change too Another kind of answer to class Now required ticket"}, []string{`<textarea name="choices.0" hidden>Public`}},
		"choices":      {"show", map[string]string{"choices.0": "Public\n\n Restricted \nTop", "required.1": ""}, []string{`too Removed choice &#34;Internal&#34; in class New choice &#34;Restricted&#34; in class New choice &#34;Top&#34; in class Now optional personal`}, nil},
		"their order":  {"show", map[string]string{"choices.0": "Internal\nPublic", "help.2": "CHG-1"}, []string{"Changes Other order of the choices in class Other wording of ticket"}, nil},
		"an ID":        {"show", with(map[string]string{"label.3": "Über 18 % <Export>?"}), []string{"New required question ueber_18_export", "&lt;Export&gt;? Choose one"}, []string{`name="id.3" type="text" maxlength="63" autocomplete="off" autocapitalize="off" spellcheck="false" value="ueber_18_export"`}},
		"ID is taken":  {"show", with(map[string]string{"label.3": "Ticket", "required.3": ""}), []string{"Changes New question ticket_2"}, nil},
		"no letters":   {"show", with(map[string]string{"label.3": "2FA"}), []string{"question_2fa"}, nil},
	} {
		w := send(h, "/compliance/edit", aDraft(c.do, c.change))
		if has(t, name, text(w), c.want...); w.Code != http.StatusOK {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, w.Body.String(), c.html...)
	}
	if got := f.changes(); got != "" {
		t.Errorf("a draft is only on the page, but this was sent: %s", got)
	}
	rows := make([]string, mostQuestion)
	for i := range rows {
		rows[i] = strconv.Itoa(i)
	}
	page := text(send(h, "/compliance/edit", aDraft("add", map[string]string{"row": strings.Join(rows, "|")})))
	has(t, "full", page, "A form can have up to 50 questions")
	hasNot(t, "full", page, "Add a question")
}

// The API can save a help text with several lines. To open its question and save the form changes nothing in it.
func TestHelpWithSeveralLines(t *testing.T) {
	for name, saved := range map[string]string{"lines": `One\n<b>\n\nTwo`, "from Windows": `One\r\n<b>\r\n\r\nTwo\r\n`} {
		inForce := formInForce("form-4", saved4, strings.Replace(class, "See <b>", saved, 1), personal, ticketID)
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anOfficer, theForm: inForce, saveForm + "?replaces=form-4": inForce})
		page := send(h, "/compliance/edit", filled(t, ask(h, "GET", "/compliance/edit"), "edit.0"))
		has(t, name, page.Body.String(), `id="help.0"`, "None yet")
		page = send(h, "/compliance/edit", filled(t, page, "show"))
		has(t, name+", nothing is typed", text(page), "None yet")
		hasNot(t, name+", nothing is typed", page.Body.String(), "data-unsaved", "U+000")
		has(t, name+", in the preview", page.Body.String(), `-help">One<br>&lt;b&gt;<br><br>Two</span>`)

		send(h, "/compliance/edit", filled(t, page, "save", "label.2", "Change"))
		if got := f.changes(); !strings.Contains(got, `"help":"One\n\u003cb\u003e\n\nTwo"`) {
			t.Errorf("%s: saved %s", name, got)
		}
	}
}

// Save comes back once with what automation has to follow, if the page has not shown it yet.
func TestSaveFormShowsWhatIsBreaking(t *testing.T) {
	const at, warning = "/compliance/edit", "Changes Not saved yet, scripts that use this form have to change too "
	inForce := formInForce("form-4", saved4, class, personal, ticketID)
	answers := map[string]string{"GET /api/v1/me": anOfficer, theForm: inForce, saveForm + "?replaces=form-4": inForce, saveForm + "?replaces=form-5": inForce}
	h, f, _ := newUI(t, answers)
	comesBack := func(name string, w *httptest.ResponseRecorder, want string) *httptest.ResponseRecorder {
		t.Helper()
		has(t, name, text(w), want)
		has(t, name, w.Body.String(), `<div class="notice t-wait" role="alert" tabindex="-1" autofocus>`)
		if w.Code != http.StatusOK || strings.Count(w.Body.String(), "autofocus") != 1 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if got := f.changes(); got != "" {
			t.Errorf("%s: sent %s", name, got)
		}
		return w
	}
	saves := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusSeeOther || f.changes() == "" {
			t.Errorf("%s: %d, sent %q", name, w.Code, f.changes())
		}
		f.got, f.bodies = nil, nil
	}

	page := comesBack("first", send(h, at, filled(t, ask(h, "GET", at), "save", "id.2", "invoice")), warning+"Removed ticket New question invoice Save as form-5")
	page = comesBack("one more", send(h, at, filled(t, page, "save", "type.1", "text")), warning)
	saves("seen", send(h, at, filled(t, page, "save")))

	page = send(h, at, aDraft("remove.1", nil)) // the page shows it with the next button
	has(t, "shown before", text(page), "Changes Scripts that use this form have to change too Removed personal")
	saves("shown before", send(h, at, filled(t, page, "save")))
	page = send(h, at, aDraft("changes", map[string]string{"required.2": "yes"})) // or in the list, by the script
	if got, want := strings.TrimSpace(page.Body.String()), `<div class="notice t-wait">`; !strings.HasPrefix(got, want) || strings.Contains(got, "<form") {
		t.Errorf("the list: %s", got)
	}
	has(t, "the list", page.Body.String(), `<input type="hidden" form="draft" name="seen" value="Now required ticket">`)
	has(t, "nothing", send(h, at, aDraft("changes", nil)).Body.String(), "None yet")
	page = send(h, at, aDraft("changes", map[string]string{"label.2": "Number of the ticket"})) // and the preview follows too
	if list, preview, _ := strings.Cut(page.Body.String(), "data-preview"); !strings.Contains(list, "Other wording of") || !strings.Contains(preview, ">Number of the ticket") {
		t.Errorf("the preview: %s", page.Body)
	}

	for name, change := range map[string]map[string]string{"wording": {"help.2": "CHG-1"}, "optional": {"required.1": ""}, "nothing": nil} {
		saves(name, send(h, at, aDraft("save", change)))
	}

	// What was shown was about another form.
	page = comesBack("before", send(h, at, aDraft("save", map[string]string{"required.2": "yes"})), warning+"Now required ticket")
	answers[theForm] = formInForce("form-5", saved4, class, ticketID)
	page = send(h, at, filled(t, page, "save"))
	has(t, "another form", text(page), "Not saved, ", "Changes Scripts that use this form have to change too New required question personal Now required ticket")
	if page.Code != http.StatusConflict || f.changes() != "" {
		t.Errorf("another form: %d, sent %s", page.Code, f.changes())
	}
	saves("another form", send(h, at, filled(t, page, "save")))

	// A reason that releasers must give is breaking too.
	const approval, save = "/approval/edit", "PUT /api/v1/approval-form?replaces=approval-4"
	answers[theApproval], answers[save] = strings.Replace(formInForce("approval-4", saved4), "{", `{"reason_required":false,`, 1), "200 {}"
	page = comesBack("reason", send(h, approval, filled(t, ask(h, "GET", approval), "save", "reason_required", "yes")), warning+"The reason is required")
	saves("reason", send(h, approval, filled(t, page, "save")))
}

func TestSaveForm(t *testing.T) {
	inForce := formInForce("form-4", saved4, class, personal, ticketID)
	answers := map[string]string{"GET /api/v1/me": anOfficer, theForm: inForce, saveForm + "?replaces=form-4": inForce}
	h, f, _ := newUI(t, answers)
	w := send(h, "/compliance/edit", aDraft("save", map[string]string{"required.2": "yes", "seen": "Now required ticket"}))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/compliance" {
		t.Errorf("saved: %d %s", w.Code, text(w))
	}
	want := `{"fields":[{"choices":["Public","Internal"],"help":"See \u003cb\u003e","id":"class","label":"Classification","required":true,"type":"choice"},{"id":"personal","label":"Personal data?","required":true,"type":"yes_no"},{"id":"ticket","label":"Ticket","required":true,"type":"text"}]}`
	if got := f.bodies[len(f.bodies)-1]; got != want {
		t.Errorf("sent %s", got)
	}

	for name, c := range map[string]struct {
		change map[string]string
		answer string
		want   []string
	}{
		"mistakes":        {map[string]string{"label.0": " ", "choices.0": "A\nB\nA", "id.2": "personal"}, "", []string{"Not saved Question 1: Enter a question Question 1: &#34;A&#34; is in the list twice Ticket: Another question has this ID"}},
		"no choices":      {map[string]string{"choices.0": "\n"}, "", []string{"Classification: Enter at least one choice"}},
		"refused choice":  {nil, `422 {"code":"invalid","fields":[{"field":"fields[0].choices[1]","message":"No <b>."}]}`, []string{"Classification: No &lt;b&gt;."}},
		"refused label":   {nil, `422 {"code":"invalid","fields":[{"field":"fields[2].label","message":"One line."}]}`, []string{"Ticket: One line."}},
		"refused as such": {nil, `422 {"code":"invalid","fields":[{"field":"fields","message":"Too many."}]}`, []string{"Not saved Too many."}},
	} {
		answers[saveForm+"?replaces=form-4"] = c.answer
		w := send(h, "/compliance/edit", aDraft("save", c.change))
		if has(t, name, text(w), c.want...); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, w.Code)
		}
	}

	// Somebody else has saved form-5 without the ticket. What the page compares, and replaces next, is that one.
	theirs := formInForce("form-5", strings.NewReplacer("Nadia", "Sam", "usr_7", "usr_8").Replace(saved4), class, personal)
	check := func(what, title string, w int, page string) {
		if has(t, what, page, title+"Sam has changed the form Saving replaces their form-5 with your draft. See the differences under Changes", "Changes New question ticket", "Save as form-6"); w != http.StatusConflict {
			t.Errorf("%s: %d", what, w)
		}
	}
	answers[theForm] = theirs
	before := f.changes()
	answers[theForm] = strings.NewReplacer("Sam", "Nadia", "usr_8", "usr_7").Replace(theirs) // for example, the answer to Save was lost
	has(t, "own", text(send(h, "/compliance/edit", aDraft("save", nil))), "Not saved, you have already saved form-5 Saving replaces form-5 with your draft.")
	has(t, "own", text(send(h, "/compliance/edit", aDraft("show", nil))), "You have already saved form-5 Saving")
	answers[theForm] = theirs
	w = send(h, "/compliance/edit", aDraft("save", nil))
	check("outdated", "Not saved, ", w.Code, text(w))
	has(t, "outdated", w.Body.String(), `name="base" value="form-5"`)
	w = send(h, "/compliance/edit", aDraft("show", nil))
	check("noticed earlier", "", w.Code, text(w))
	if f.changes() != before {
		t.Error("an outdated draft was sent")
	}
	// It happens between the two requests.
	d := newDraft(&askedForm{Of: parcelForm, Questions: []question{{ID: "a", Type: "text", Label: "A"}}})
	d.compare(&askedForm{Questions: []question{{ID: "b", Label: "B"}, {ID: "a", Type: "text", Label: "A"}}})
	if !slices.Equal(d.Breaking, []edit{{"Removed", "b"}}) || len(d.Other) > 0 {
		t.Errorf("one removed: %v %v", d.Breaking, d.Other)
	}
	answers[theForm], answers[saveForm+"?replaces=form-4"] = inForce, `409 {"code":"form_outdated","message":"x"}`
	if w = send(h, "/compliance/edit", aDraft("save", nil)); w.Code != http.StatusConflict {
		t.Errorf("outdated just now: %d", w.Code)
	}
}
