package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/policy"
)

const (
	aPolicyAdmin = `200 {"id":"u-1","name":"Ada","groups":[],"permissions":["policy:manage"]}`
	readPolicy   = "GET /api/v1/policy"
	previewIt    = "POST /api/v1/policy/preview"
	savePolicy   = "PUT /api/v1/policy"
	first17      = "suspicious: deny\ndefault: review\n"
	draft18      = "suspicious: review\ndefault: review\n"
	harmless     = `200 {"outcomes":{"ALLOW_AUTOMATIC":0,"REQUIRE_APPROVAL":38,"DENY":0,"INDETERMINATE":9},"scan_again":6}`
	rejectsThree = `200 {"outcomes":{"ALLOW_AUTOMATIC":1,"REQUIRE_APPROVAL":38,"DENY":3,"INDETERMINATE":0},"scan_again":0}`
)

func inForce(t *testing.T, version, document, by, rest string) string {
	t.Helper()
	doc, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return `200 {"version":"` + version + `","document":` + string(doc) + `,"saved_at":"2026-12-27T08:30:00Z","saved_by":` + by + rest + `}`
}

const (
	byElif  = `{"id":"u-7","name":"Elif","source":"https://sso"}`
	bySamir = `{"id":"u-8","name":"Samir","source":"https://sso"}`
	idle    = `,"files_to_evaluate":0,"files_to_scan":0`
)

func TestShowPolicy(t *testing.T) {
	for name, tt := range map[string]struct {
		answer    string
		want, not []string
	}{
		"idle":              {inForce(t, "policy-17", first17+"# \u202e", byElif, idle), []string{"Policy Edit policy-17, saved by Elif on 27 Dec 2026, 09:30 CET suspicious: deny default: review # [U&#43;202E] The policy ignores"}, []string{"Waiting files"}},
		"from installation": {inForce(t, "policy-1", first17, "null", idle), []string{"policy-1, from the installation"}, []string{"saved"}},
		"after a restore":   {inForce(t, "policy-2001", first17, "null", idle), []string{"policy-2001, saved on 27 Dec 2026, 09:30"}, []string{"installation"}},
		"at work":           {inForce(t, "policy-18", first17, byElif, `,"files_to_evaluate":1240,"files_to_scan":86`), []string{"Waiting files Still to check with policy-18 Cannot be released until then 1240 Wait for a new scan New uploads are scanned first 86"}, nil},
		"scans only":        {inForce(t, "policy-18", first17, byElif, `,"files_to_evaluate":0,"files_to_scan":86`), []string{"Waiting files Wait for a new scan"}, []string{"Still to check"}},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: tt.answer})
		w := ask(h, "GET", "/policy")
		has(t, name, text(w), tt.want...)
		hasNot(t, name, text(w), tt.not...)
		has(t, name, w.Body.String(), `<a href="/policy" aria-current="page">Policy</a>`, `data-live="/policy"`)
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAuditor, readPolicy: inForce(t, "policy-17", first17, byElif, idle)})
	for _, path := range []string{"/policy", "/policy/edit"} {
		if w := ask(h, "GET", path); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "suspicious") {
			t.Errorf("%s as an auditor: %d", path, w.Code)
		}
	}
}

// The setting that says how long a release lasts has a name that not everybody understands.
func TestHowLongReleasesLast(t *testing.T) {
	const day, days = "expireAfter: 24h\n", "expireAfter: 168h\n"
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17+day, byElif, idle), previewIt: harmless})
	has(t, "in force", text(ask(h, "GET", "/policy")), "Releases last 24 hours")
	edit := ask(h, "GET", "/policy/edit")
	hasNot(t, "before a preview", text(edit), "releases last")
	has(t, "changed", text(send(h, "/policy/edit", pressed(edit, "preview", first17+days))), "New releases last 7 days, not 24 hours")
	hasNot(t, "something else has changed", text(send(h, "/policy/edit", pressed(edit, "preview", draft18+day))), "releases last")

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle)})
	hasNot(t, "not in the policy", text(ask(h, "GET", "/policy")), "last")
}

var (
	hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
	startField  = regexp.MustCompile(`(?s)<textarea name="start" hidden>\n(.*?)</textarea>`)
)

// pressed is what the browser sends when a button of this page is pressed. The draft comes with the line breaks of a browser.
func pressed(page *httptest.ResponseRecorder, do, document string) url.Values {
	in := url.Values{"do": {do}, "as": {"yaml"}, "document": {strings.ReplaceAll(document, "\n", "\r\n")}}
	for _, m := range hiddenField.FindAllStringSubmatch(page.Body.String(), -1) {
		in.Set(m[1], m[2])
	}
	if m := startField.FindStringSubmatch(page.Body.String()); m != nil {
		in.Set("start", strings.ReplaceAll(m[1], "\n", "\r\n"))
	}
	return in
}

// saved returns the documents that were sent to be saved, and to replace what.
func saved(f *fake) (all []string) {
	for i, r := range f.got {
		if r.Method == http.MethodPut {
			all = append(all, r.URL.RawQuery+" "+r.Header.Get("Content-Type")+"\n"+f.bodies[i])
		}
	}
	return all
}

func TestSavePolicy(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle), previewIt: harmless, savePolicy: "200 {}"}
	h, f, _ := newUI(t, answers)
	const edit = "/policy/edit"
	page := ask(h, "GET", edit)
	has(t, "draft", text(page), "Replaces policy-17, lost when you leave this page", "Changes Nothing has changed yet Preview Discard draft")
	hasNot(t, "draft", page.Body.String(), "data-unsaved", "Save as")
	has(t, "not changed", text(send(h, edit, pressed(page, "preview", first17))), "Nothing has changed yet Preview")

	// Without scripts, the button to save is also there for a text that nobody has previewed.
	page = send(h, edit, pressed(page, "save", draft18))
	has(t, "save without a preview", text(page), "Rejected for good 0 Released at once 0 Wait for a releaser 38 Scanned again 6 Files that are already released stay available Preview Save as policy-18")
	has(t, "save without a preview", page.Body.String(), "data-unsaved", `id="preview" form="draft" name="do" value="preview" hidden`)
	page2 := send(h, edit, pressed(page, "save", draft18+"# more\n"))
	has(t, "changed after the preview", text(page2), "Save as policy-18")
	if got := saved(f); got != nil {
		t.Fatalf("saved without a preview: %q", got)
	}

	// Nothing is rejected or released, so it does not ask.
	w := send(h, edit, pressed(page, "save", draft18))
	if got := saved(f); w.Header().Get("Location") != "/policy" || len(got) != 1 || got[0] != "replaces=policy-17 application/yaml\n"+draft18 {
		t.Errorf("%d to %q, saved %q", w.Code, w.Header().Get("Location"), got)
	}
}

func TestSavePolicyAsks(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle), previewIt: rejectsThree, savePolicy: "200 {}"}
	h, f, _ := newUI(t, answers)
	const edit = "/policy/edit"
	page := send(h, edit, pressed(ask(h, "GET", edit), "preview", draft18))
	hasNot(t, "preview", page.Body.String(), "<dialog")
	question := send(h, edit, pressed(page, "save", draft18))
	has(t, "question", text(question), "Save policy-18? Waiting files Rejected for good 3 Released at once 1 Save Back")
	hasNot(t, "question", text(question), "in the preview", "Undoes")

	// More files have arrived since, so it asks again, also after a yes.
	answers[previewIt] = strings.Replace(rejectsThree, `"DENY":3`, `"DENY":5`, 1)
	has(t, "more now", text(send(h, edit, pressed(page, "save", draft18))), "Save policy-18? Waiting files Rejected for good 3 in the preview 5 Released at once 1 Save Back")
	more := send(h, edit, pressed(question, "sure", draft18))
	has(t, "more after the yes", text(more), "Save policy-18? Waiting files Rejected for good 3 in the preview 5")
	if got := saved(f); got != nil {
		t.Fatalf("saved without a yes to these numbers: %q", got)
	}
	answers[savePolicy] = `503 {"code":"unavailable","message":"x"}`
	w := send(h, edit, pressed(more, "sure", draft18))
	has(t, "busy", text(w), "Nothing was saved. Try again.", "Rejected for good 5", "Save as policy-18", "suspicious: review")
	hasNot(t, "busy", w.Body.String(), "<dialog")
	answers[savePolicy] = `403 {"code":"automatic_release","message":"x"}`
	w = send(h, edit, pressed(more, "sure", draft18))
	has(t, "automatic releases", text(w), "Not saved. Your role does not allow automatic releases.", "Save as policy-18", "suspicious: review")
	hasNot(t, "automatic releases", w.Body.String(), "<dialog")
	answers[savePolicy] = "200 {}"
	answers[previewIt] = rejectsThree // fewer than in the question is fine
	if w = send(h, edit, pressed(more, "sure", draft18)); w.Header().Get("Location") != "/policy" {
		t.Errorf("yes: %d %s", w.Code, text(w))
	}
}

// The lists show which files the numbers are about, as far as the person can open them.
func TestAffectedFiles(t *testing.T) {
	const one = `{"id":"sub_%d","filename":%q,"created_at":"2026-12-20T08:40:00Z"}`
	some := func(n int) string {
		var all []string
		for i := range n {
			all = append(all, fmt.Sprintf(one, i, fmt.Sprintf("file-%d.csv", i)))
		}
		return "[" + strings.Join(all, ",") + "]"
	}
	answer := func(rejected int, files string) string {
		return fmt.Sprintf(`200 {"outcomes":{"ALLOW_AUTOMATIC":1,"REQUIRE_APPROVAL":38,"DENY":%d,"INDETERMINATE":2},"scan_again":2%s}`, rejected, files)
	}
	const link = `target="_blank" rel="noopener">`
	for name, tt := range map[string]struct {
		rejected          int
		files             string
		preview, question string // text
		links             int    // in the preview
	}{
		"all of them": {2, `,"files":{"rejected":` + some(2) + `,"released":[` + fmt.Sprintf(one, 7, "a.zip") + `],"scan_again":` + some(2) + `}`,
			"Rejected for good 2 file-0.csv (opens in a new tab) 20 Dec 2026, 09:40 file-1.csv (opens in a new tab) 20 Dec 2026, 09:40 Released at once 1 a.zip (opens in a new tab) 20 Dec 2026, 09:40 Wait for a releaser 38 Scanned again 2 file-0.csv",
			"Rejected for good 2 file-0.csv (opens in a new tab) 20 Dec 2026, 09:40 file-1.csv (opens in a new tab) 20 Dec 2026, 09:40 Released at once 1 a.zip (opens in a new tab) 20 Dec 2026, 09:40 Save Back", 5},
		"more than the API lists": {137, `,"files":{"rejected":` + some(100) + `,"released":[],"scan_again":[]}`,
			"file-99.csv (opens in a new tab) 20 Dec 2026, 09:40 and 37 more Released at once 1 Not visible to you Wait for a releaser 38 Scanned again 2 Not visible to you Files that", "and 37 more Released at once 1 Not visible to you Save Back", 100},
		"only some for this person": {3, `,"files":{"rejected":` + some(1) + `,"released":[],"scan_again":[]}`,
			"Rejected for good 3 file-0.csv (opens in a new tab) 20 Dec 2026, 09:40 and 2 more Released at once 1 Not visible to you Wait", "and 2 more Released at once 1 Not visible to you Save Back", 1},
		"none for this person":    {3, `,"files":{"rejected":[],"released":[],"scan_again":[]}`, "Rejected for good 3 Not visible to you Released at once 1 Not visible to you Wait", "Rejected for good 3 Not visible to you Released at once 1 Not visible to you Save Back", 0},
		"nothing to see":          {0, `,"files":{"rejected":[],"released":[],"scan_again":[]}`, "Rejected for good 0 Released at once 1 Not visible to you Wait", "Waiting files Released at once 1 Not visible to you Save Back", 0},
		"without the right":       {3, "", "Rejected for good 3 Released at once 1 Wait", "Rejected for good 3 Released at once 1 Save Back", 0},
		"more files than counted": {1, `,"files":{"rejected":` + some(2) + `}`, "file-1.csv (opens in a new tab) 20 Dec 2026, 09:40 Released at once 1 Wait", "09:40 Released at once 1 Save Back", 2},
		"strange names": {1, `,"files":{"rejected":[` + strings.Replace(fmt.Sprintf(one, 1, "NAME"), "NAME", `x\u202efdp.<b>\"exe`, 1) + `]}`,
			"Rejected for good 1 x[U&#43;202E]fdp.&lt;b&gt;&#34;exe (opens in a new tab)", "x[U&#43;202E]fdp.&lt;b&gt;&#34;exe (opens in a new tab)", 1},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle), previewIt: answer(tt.rejected, tt.files)})
		preview := send(h, "/policy/edit", pressed(ask(h, "GET", "/policy/edit"), "preview", draft18))
		has(t, name, text(preview), tt.preview)
		if got := strings.Count(preview.Body.String(), link); got != tt.links {
			t.Errorf("%s: %d links, want %d", name, got, tt.links)
		}
		has(t, name+", question", text(send(h, "/policy/edit", pressed(preview, "save", draft18))), tt.question)
		if tt.links > 0 {
			has(t, name, preview.Body.String(), `<ul aria-label="Rejected for good"><li><a href="/files/sub_`)
		} else {
			hasNot(t, name, preview.Body.String(), `<ul aria-label="Rejected`)
		}
		hasNot(t, name, text(preview), "and 0 more", "and -", "good 0 Not visible")
		if got := strings.Contains(preview.Body.String(), `<a class="btn skip" href="#save">Skip the files</a>`); got != (tt.links > 10) {
			t.Errorf("%s: a way around %d links: %v", name, tt.links, got)
		}
		if tt.files == "" {
			hasNot(t, name, text(preview), "Not visible")
		}
	}
}

// New uploads would wait for ever for a scanner that no worker has.
func TestPolicyWithoutWorker(t *testing.T) {
	const missing, want = `,"scanners_without_worker":["yara","sand\u202ebox"]`, "No worker scans with yara or sand[U&#43;202E]box Files wait until one does. Workers"
	answers := map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle+missing), previewIt: strings.Replace(harmless, `,"scan_again"`, missing+`,"scan_again"`, 1)}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/policy")
	has(t, "in force", text(w), want)
	has(t, "in force", w.Body.String(), `<a href="/workers">Workers</a>`)
	draft := ask(h, "GET", "/policy/edit")
	hasNot(t, "draft", text(draft), "No worker")
	has(t, "preview", text(send(h, "/policy/edit", pressed(draft, "preview", draft18))), "stay available "+want+" Preview")

	answers[readPolicy] = inForce(t, "policy-17", first17, byElif, idle+`,"scanners_without_worker":[]`)
	answers[previewIt] = strings.Replace(harmless, `,"scan_again"`, `,"scanners_without_worker":[],"scan_again"`, 1)
	hasNot(t, "all have one", text(ask(h, "GET", "/policy")), "No worker")
	hasNot(t, "all have one", text(send(h, "/policy/edit", pressed(draft, "preview", draft18))), "No worker")
}

// Files could be released although nobody has looked for malware.
func TestPolicyWithoutMalwareScanner(t *testing.T) {
	const (
		head    = "scanners: {acme: {maxSignatureAge: any, maxResultAge: 72h, suspicious: deny, unknown: deny}}\ndefault: review\nexpireAfter: 24h\n"
		warning = `,"no_malware_scanner":true`
		want    = "No scanner here has shown that it finds malware"
		edit    = "/policy/edit"
	)
	rule := func(name, action string) string {
		return "  - {name: " + name + ", to: {uploader: true, destinations: [central]}, action: " + action + "}\n"
	}
	inPreview := func(answer string) string {
		return strings.Replace(answer, `,"scan_again"`, warning+`,"scan_again"`, 1)
	}
	for name, tt := range map[string]struct{ rules, says string }{
		"no rules":        {"", ""},
		"only a person":   {"rules:\n" + rule("drafts", "review"), ""},
		"one":             {"rules:\n" + rule("drafts", "review") + rule("builds", "release"), " Rules that release files without a person: builds"},
		"two":             {"rules:\n" + rule("builds", "release") + rule("nightly", "release"), " Rules that release files without a person: builds, nightly"},
		"three":           {"rules:\n" + rule("builds", "release") + rule("nightly", "release") + rule("docs", "release"), " Rules that release files without a person: builds, nightly, docs"},
		"a strange name":  {"rules:\n" + rule(`"b\u202e<b>"`, "release"), " Rules that release files without a person: b[U&#43;202E]&lt;b&gt;"},
		"without a space": {"rules:\n" + rule("a.b", "release"), " Rules that release files without a person: a.b"},
	} {
		document := head + tt.rules
		if name != "a strange name" { // so that this test notices another form of the policy
			if p, err := policy.Parse(document); err != nil || p.Automatic() != (tt.says != "") {
				t.Fatalf("%s: %v", name, err)
			}
		}
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", document, byElif, idle+`,"scanners_without_worker":["acme"]`+warning), previewIt: inPreview(harmless)})
		has(t, name, text(ask(h, "GET", "/policy")), "Policy Edit "+want+tt.says+" policy-17, saved by")
		has(t, name+", YAML", text(ask(h, "GET", "/policy?as=yaml")), "No worker scans with acme Files wait until one does. Workers "+want+tt.says+" policy-17, saved by")
		has(t, name, text(send(h, edit, pressed(ask(h, "GET", edit), "preview", document+"# new\n"))), "stay available "+want+tt.says+map[bool]string{true: " Your role does not allow automatic releases"}[tt.says != ""]+" Preview")
	}

	// Save asks, also if the warning is new since the preview or since the question.
	draft := head + "rules:\n" + rule("builds", "release")
	answers := map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle), previewIt: harmless, savePolicy: "200 {}"}
	h, f, _ := newUI(t, answers)
	hasNot(t, "in force", text(ask(h, "GET", "/policy")), want)
	first := ask(h, "GET", edit)
	hasNot(t, "draft", text(first), want)
	before := send(h, edit, pressed(first, "preview", draft))
	hasNot(t, "preview without it", text(before), want)

	const question = "Save policy-18? " + want + " Rules that release files without a person: builds "
	answers[previewIt] = inPreview(harmless)
	page := send(h, edit, pressed(first, "preview", draft))
	hasNot(t, "preview", page.Body.String(), "<dialog")
	has(t, "preview", page.Body.String(), `<div data-previewed><div class="notice t-wait">`)
	asks := send(h, edit, pressed(page, "save", draft))
	has(t, "only the warning", text(asks), question+"Save Back")
	has(t, "new since the preview", text(send(h, edit, pressed(before, "save", draft))), question+"Save Back")

	answers[previewIt] = rejectsThree
	numbers := send(h, edit, pressed(before, "save", draft))
	hasNot(t, "a question without it", text(numbers), want)
	answers[previewIt] = inPreview(rejectsThree)
	both := send(h, edit, pressed(numbers, "sure", draft))
	has(t, "new since the question", text(both), question+"Waiting files Rejected for good 3 Released at once 1 Save Back")
	if got := saved(f); got != nil {
		t.Fatalf("saved without a yes: %q", got)
	}
	if w := send(h, edit, pressed(both, "sure", draft)); w.Header().Get("Location") != "/policy" || len(saved(f)) != 1 {
		t.Errorf("yes: %d %s", w.Code, text(w))
	}
	answers[previewIt] = harmless
	if w := send(h, edit, pressed(asks, "sure", draft)); w.Header().Get("Location") != "/policy" {
		t.Errorf("a yes, and the warning is gone: %d %s", w.Code, text(w))
	}
}

// A deny rule that cannot be checked stops all automatic releases.
func TestPolicyWithUnknownGroups(t *testing.T) {
	const (
		guests   = `{"rule":"no-guests","group":"ldap:1\u202e","member":null,"reason":"unknown"}`
		interns  = `{"rule":"no-interns","group":"ldap:2","member":null,"reason":"unknown"}`
		partners = `{"rule":"not-to-partners","group":"local:partners","member":"ldap:3","reason":"previous_directory"}`
		former   = `{"rule":"former","group":"ldap:4","member":null,"reason":"previous_directory"}`
		none     = "No file is released automatically"
	)
	for name, tt := range map[string]struct{ groups, says string }{
		"unknown":       {guests, none + " A deny rule has an unknown group. Add it under Groups , or change the rule. no-guests ldap:1[U&#43;202E]"},
		"two":           {guests + "," + interns, none + " Deny rules have unknown groups. Add them under Groups , or change the rules. no-guests ldap:1[U&#43;202E] no-interns ldap:2"},
		"old":           {former, none + " A deny rule has a group of the previous directory. Change the rule. former ldap:4"},
		"in a group":    {partners, none + " A deny rule has a group of the previous directory. Change the rule or the Packstation group. not-to-partners ldap:3 Member of local:partners"},
		"both, two old": {former + "," + guests + "," + partners, "or change the rule. no-guests ldap:1[U&#43;202E] Deny rules have groups of the previous directory. Change the rules or the Packstation group. former ldap:4 not-to-partners ldap:3 Member of local:partners"},
	} {
		rest := `,"unknown_groups":[` + tt.groups + `]`
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle+rest), previewIt: strings.Replace(harmless, `,"scan_again"`, rest+`,"scan_again"`, 1)})
		w := ask(h, "GET", "/policy")
		has(t, name, text(w), tt.says)
		if tt.groups == partners {
			has(t, name, w.Body.String(), `href="/access/groups?q=local%3apartners"`)
		}
		draft := ask(h, "GET", "/policy/edit")
		hasNot(t, name+", draft", text(draft), none)
		has(t, name+", preview", text(send(h, "/policy/edit", pressed(draft, "preview", draft18))), tt.says)
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle+`,"unknown_groups":[]`)})
	hasNot(t, "none", ask(h, "GET", "/policy").Body.String(), none, `class="tell`)
}

// The second admin must see what the first one has changed, and can never replace it with one click.
func TestTwoAdminsChangeThePolicy(t *testing.T) {
	const edit, theirs = "/policy/edit", "suspicious: deny\ndefault: review\nexpireAfter: 12h\n"
	answers := map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle), previewIt: harmless, savePolicy: "200 {}"}
	h, f, _ := newUI(t, answers)
	page := send(h, edit, pressed(ask(h, "GET", edit), "preview", draft18))
	before := answers[readPolicy]

	answers[readPolicy] = inForce(t, "policy-18", theirs, bySamir, idle)
	const warning = "Samir has changed the policy Saving your draft undoes what changed in policy-18"
	for _, do := range []string{"save", "sure"} {
		w := send(h, edit, pressed(page, do, draft18))
		if has(t, do, text(w), "Not saved, "+warning, "Replaces policy-18", "policy-18, saved by Samir on 27 Dec 2026, 09:30", "suspicious: review"); w.Code != http.StatusConflict {
			t.Errorf("%s: %d", do, w.Code)
		}
		has(t, do, w.Body.String(), "<ins>expireAfter: 12h</ins>")
		hasNot(t, do, w.Body.String(), "<dialog", "Save as", `name="previewed"`)
	}
	w := send(h, edit, pressed(page, "preview", draft18))
	has(t, "preview", text(w), warning, "Save as policy-19")
	hasNot(t, "preview", text(w), "Not saved")
	w = send(h, edit, pressed(w, "save", draft18)) // it rejects nothing, and asks nevertheless
	has(t, "question", text(w), "Save policy-19? Undoes what Samir changed in policy-18 , unless you have made the same changes Save Back")
	if got := saved(f); got != nil {
		t.Fatalf("saved over policy-18: %q", got)
	}
	send(h, edit, pressed(w, "sure", draft18))
	if got := saved(f); len(got) != 1 || got[0] != "replaces=policy-18 application/yaml\n"+draft18 {
		t.Errorf("saved %q", got)
	}

	// It happens between the two requests, so only the API notices it.
	answers[savePolicy] = `409 {"code":"policy_outdated","message":"x"}`
	var after string
	between := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.ServeHTTP(w, r); r.Method == http.MethodPut {
			answers[readPolicy] = after
		}
	}), Options{Zone: time.UTC, Providers: map[string]string{"https://sso": ""}})
	answers[readPolicy], after = before, answers[readPolicy]
	if w = send(between, edit, pressed(page, "save", draft18)); w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "Save as") {
		t.Errorf("in this moment: %d", w.Code)
	}
	has(t, "in this moment", text(w), "Not saved, "+warning)

	// Somebody has saved another policy and taken it back. There is nothing to warn about, only to look at again.
	back := inForce(t, "policy-19", first17, bySamir, idle)
	answers[readPolicy], after = before, back
	for _, name := range []string{"taken back in this moment", "taken back"} {
		at := between
		if name == "taken back" {
			at = h
		}
		w = send(at, edit, pressed(page, "save", draft18))
		has(t, name, text(w), "Replaces policy-19", "Wait for a releaser 38", "Save as policy-20")
		hasNot(t, name, w.Body.String(), "has changed the policy", "Not saved", "<dialog")
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", name, w.Code)
		}
		answers[readPolicy] = back
	}
	answers[savePolicy] = "200 {}"
	if w = send(h, edit, pressed(w, "save", draft18)); w.Header().Get("Location") != "/policy" {
		t.Errorf("after the new preview: %d %s", w.Code, text(w))
	}
}

// A file with the line breaks of Windows can be saved with the API. Nobody has changed the policy because of that.
func TestPolicyFromWindows(t *testing.T) {
	const edit = "/policy/edit"
	windows := strings.ReplaceAll(first17, "\n", "\r\n")
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", windows, byElif, idle), previewIt: harmless, savePolicy: "200 {}"})
	page := ask(h, "GET", edit)
	hasNot(t, "draft", page.Body.String(), "data-unsaved", "has changed the policy")
	w := send(h, edit, pressed(page, "preview", first17))
	has(t, "unchanged", text(w), "Nothing has changed yet")
	hasNot(t, "unchanged", w.Body.String(), "has changed the policy", "<ins>")
	w = send(h, edit, pressed(page, "preview", draft18))
	hasNot(t, "one change", w.Body.String(), "has changed the policy", "<ins>")
	if w = send(h, edit, pressed(w, "save", draft18)); w.Header().Get("Location") != "/policy" || len(saved(f)) != 1 {
		t.Errorf("save: %d %s", w.Code, text(w))
	}
	hasNot(t, "page", ask(h, "GET", "/policy").Body.String(), "U&#43;000D", "\r")
}

func TestPolicyMistakes(t *testing.T) {
	const document = "rules:\n  - name: never\n    action: deny\n  - name: builds\n    action: release\n"
	answers := map[string]string{"GET /api/v1/me": aPolicyAdmin, readPolicy: inForce(t, "policy-17", first17, byElif, idle),
		previewIt: `422 {"code":"invalid","message":"x","fields":[{"field":"suspicious","message":"Set deny or review."},{"field":"rules[1].to.destinations","message":"Name one."},{"field":"rules[7].name","message":"No."},{"field":"","message":"line 3: <b>"}]}`}
	h, _, _ := newUI(t, answers)
	w := send(h, "/policy/edit", pressed(ask(h, "GET", "/policy/edit"), "preview", document))
	has(t, "mistakes", text(w), "This policy has mistakes suspicious : Set deny or review. rules[1].to.destinations in builds: Name one. rules[7].name : No. line 3: &lt;b&gt; Replaces")
	has(t, "mistakes", w.Body.String(), `aria-invalid="true" aria-describedby="mistakes"`)
	hasNot(t, "mistakes", text(w), "Save as")
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("status %d", w.Code)
	}
}

func TestDiff(t *testing.T) {
	for _, tt := range [][3]string{
		{"a\nb\n", "a\nb\n", " a| b"},
		{"a\nb\nc\n", "a\nx\nc\n", " a|-b|+x| c"},
		{"a\n", "a\nb\nc", " a|+b|+c"},
		{"b\n", "", "-b|+"},
	} {
		var got []string
		for _, l := range diff(tt[0], tt[1]) {
			got = append(got, map[string]string{"": " ", "new": "+", "gone": "-"}[l.Change]+l.Text)
		}
		if strings.Join(got, "|") != tt[2] {
			t.Errorf("%q to %q: %q", tt[0], tt[1], got)
		}
	}
	if long := diff(strings.Repeat("a\n", 5000), strings.Repeat("b\n", 5000)); len(long) != 5000 || long[0].Change != "" {
		t.Errorf("long documents: %d lines", len(long))
	}
}
