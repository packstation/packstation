package ui

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/workflow"
)

const threeScanners = `# The policy of the site
scanners:
  clamav:
    maxSignatureAge: 2d
    maxResultAge: 3d
    suspicious: deny
    unknown: deny
  acme:
    maxSignatureAge: any
    maxResultAge: 3d
    suspicious: deny
    unknown: review # large archives
    unsupported: deny
  passwords: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: review, unknown: review}
rules:
  # Nothing leaves the company
  - name: never-external
    to: {groups: [/external]}
    action: deny
  - name: builds
    from:
      groups: [/build]
    to:
      groups: [/qa] # testers
      destinations: [central]
    action: release
  - name: no-contractors
    from: {groups: [/contractors]}
    action: deny
  - name: lab-results
    to: {groups: [/research], uploader: true, destinations: [central]}
    action: review
default: review
expireAfter: 1d
`

const (
	aReady    = `{"name":"clamav","in_policy":true,"state":"ready","signature_time":"2026-12-30T08:00:00Z","workers":1,"workers_ready":1,"finds_malware":true}`
	aPart     = `{"name":"acme","in_policy":true,"state":"ready","signature_time":null,"workers":2,"workers_ready":1,"finds_malware":false}`
	aMissing  = `{"name":"passwords","in_policy":true,"state":"no_worker","signature_time":null,"workers":0,"workers_ready":0,"finds_malware":null}`
	aFree     = `{"name":"sandbox","in_policy":false,"state":"ready","signature_time":null,"workers":1,"workers_ready":1,"finds_malware":null}`
	fullAdmin = `200 {"id":"u-1","name":"Ada","groups":[],"permissions":["policy:manage","policy:automatic-release","access:manage","components:manage"]}`
	editForm  = "/policy/edit"
)

// aForm is the page of the form for this document, and the answers of the API.
func aForm(t *testing.T, me, document string) (http.Handler, *fake, map[string]string) {
	t.Helper()
	list := `,"scanners":[` + strings.Join([]string{aPart, aReady, aMissing, aFree}, ",") + `]`
	answers := map[string]string{
		"GET /api/v1/me": me, readPolicy: inForce(t, "policy-17", document, byElif, idle+list), savePolicy: "200 {}",
		previewIt: strings.Replace(harmless, `,"scan_again"`, list+`,"scan_again"`, 1),
	}
	h, f, _ := newUI(t, answers)
	return h, f, answers
}

// filled is what a browser sends if this button of the page is pressed. changes are pairs of a field and its new value. An empty
// value of a checkbox takes the tick out.
func filled(t *testing.T, page *httptest.ResponseRecorder, do string, changes ...string) url.Values {
	t.Helper()
	root, err := html.Parse(strings.NewReader(page.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	in, known := url.Values{}, map[string]string{} // the kind of each field
	var walk func(n *html.Node, inside bool)
	walk = func(n *html.Node, inside bool) {
		at := func(name string) (string, bool) {
			i := slices.IndexFunc(n.Attr, func(a html.Attribute) bool { return a.Key == name })
			if i < 0 {
				return "", false
			}
			return n.Attr[i].Val, true
		}
		id, _ := at("id")
		form, _ := at("form")
		inside = inside || n.Data == "form" && id == "draft" || form == "draft"
		name, _ := at("name")
		kind, _ := at("type")
		if value, _ := at("value"); inside && name != "" {
			_, checked := at("checked")
			switch {
			case n.Data == "input" && kind == "text": // a field for one line
				in.Add(name, strings.NewReplacer("\r", "", "\n", "").Replace(value))
			case n.Data == "input" && (kind != "checkbox" && kind != "radio" || checked):
				in.Add(name, value)
			case n.Data == "textarea" && n.FirstChild != nil:
				in.Add(name, strings.ReplaceAll(n.FirstChild.Data, "\n", "\r\n"))
			case n.Data == "select":
				for o := range n.Descendants() {
					for _, a := range o.Attr {
						if o.Data == "option" && a.Key == "selected" {
							in.Set(name, optionValue(o))
						}
					}
				}
			}
			known[name] = n.Data + kind
		}
		for c := range n.ChildNodes() {
			walk(c, inside)
		}
	}
	walk(root, false)
	for pair := range slices.Chunk(changes, 2) {
		name, value := pair[0], pair[1]
		kind := known[strings.TrimSuffix(name, "_chosen")]
		if kind == "" {
			t.Fatalf("no field %s", name)
		}
		if in.Del(name); value != "" || kind != "inputcheckbox" && !strings.HasSuffix(name, "_chosen") {
			for one := range strings.SplitSeq(value, "|") {
				if strings.HasSuffix(name, "_chosen") {
					data, _ := json.Marshal(entry{Group: true, ID: one, Title: one})
					one = string(data)
				}
				in.Add(name, one)
			}
		}
	}
	in.Set("do", do)
	return in
}

func optionValue(o *html.Node) string {
	for _, a := range o.Attr {
		if a.Key == "value" {
			return a.Val
		}
	}
	return ""
}

// drafted is the document of a page.
func drafted(t *testing.T, page *httptest.ResponseRecorder) string {
	t.Helper()
	return unix.Replace(filled(t, page, "").Get("document"))
}

func TestShowPolicyAsSettings(t *testing.T) {
	h, _, answers := aForm(t, fullAdmin, threeScanners)
	page := ask(h, "GET", "/policy")
	has(t, "settings", text(page), "Policy Edit policy-17, saved by Elif",
		"clamav Ready Signatures 30 Dec 2026 Reject: suspicious, not fully scanned, unsupported format Signatures up to 2 days old, scan results up to 3 days old",
		"acme 1 of 2 workers ready. Workers Signatures have no date Reject: suspicious, unsupported format A releaser decides: not fully scanned Signatures of any age",
		"passwords No worker scans with it. Files wait until one does. Add a worker A releaser decides: suspicious, not fully scanned, unsupported format",
		"Checked first Applies as soon as one recipient is in the rule. Releasers cannot overrule it A group from single sign-on or LDAP is only compared by name, also as a member of a Packstation group: another group with the same people is not rejected. Packstation groups also match if they share a member. Single users are not checked for their groups never-external For /external Reject no-contractors From /contractors for anyone Reject Then the first match",
		"builds From /build for /qa Release automatically Clean files only, without a releaser lab-results For /research or the uploader A releaser decides All other files A releaser decides",
		"Releases last 1 day Unless the releaser chooses another day Longest release No limit Releasers cannot release files to themselves Releasers cannot download files that they release to their own groups Other members of the group are not affected Show as YAML")
	for value, times := range map[string]int{"deny": 2, "release": 1, "review": 2} { // text leaves them out
		if got := strings.Count(page.Body.String(), `<code class="value api">`+value+`</code>`); got != times {
			t.Errorf("%s stands %d times on the page, want %d", value, got, times)
		}
	}
	hasNot(t, "settings", text(page), "sandbox", "finds malware", "maxSignatureAge")
	has(t, "YAML", text(ask(h, "GET", "/policy?as=yaml")), "# The policy of the site scanners:", "Show as settings")

	for name, tt := range map[string]struct{ state, says string }{
		"too old":    {`"state":"signatures_too_old","signature_time":"2026-12-20T08:00:00Z"`, "Signatures too old, files wait. Workers Signatures 20 Dec 2026"},
		"undated":    {`"state":"signatures_undated","signature_time":null`, "Its signatures have no date, files wait. Workers Reject:"},
		"not ready":  {`"state":"not_ready","signature_time":null`, "Not ready, files wait. Workers Reject:"},
		"no contact": {`"state":"no_contact","signature_time":null`, "No contact, files wait. Workers Reject:"},
		"new state":  {`"state":"later","signature_time":null`, "clamav Reject:"},
	} {
		one := `{"name":"clamav","in_policy":true,` + tt.state + `,"workers":1,"workers_ready":0,"finds_malware":null}`
		answers[readPolicy] = inForce(t, "policy-17", threeScanners, byElif, idle+`,"scanners":[`+one+`]`)
		has(t, name, text(ask(h, "GET", "/policy")), tt.says)
	}
	answers[readPolicy] = inForce(t, "policy-17", threeScanners, byElif, idle+`,"no_malware_scanner":true,"scanners":[`+aPart+`,`+aMissing+`]`)
	answers["GET /api/v1/me"] = aPolicyAdmin
	has(t, "without the right", text(ask(h, "GET", "/policy")), "Signatures have no date Has not shown that it finds malware", "passwords No worker scans with it. Files wait until one does. Ask an administrator")
}

// What one button or field changes in the document, line by line. Everything else stays, also the comments.
func TestPolicyFormChangesOnlyItsLines(t *testing.T) {
	for name, tt := range map[string]struct {
		press       []string // open these first
		change      []string
		do          string
		gone, added []string
		says        string // in the list of changes
	}{
		"a verdict": {[]string{"scanner.1"}, []string{"suspicious.1", "review"}, "show", []string{"    suspicious: deny"}, []string{"    suspicious: review"}, "acme, suspicious: A releaser decides (was Reject)"},
		"any age":   {[]string{"scanner.0"}, []string{"signatures.0.kind", "any"}, "show", []string{"    maxSignatureAge: 2d"}, []string{"    maxSignatureAge: any"}, "clamav, signatures: of any age (was up to 2 days old)"},
		"results of any age": {[]string{"scanner.1"}, []string{"results.1.kind", "any"}, "show", []string{"    maxResultAge: 3d"}, []string{"    maxResultAge: any"},
			"acme, scan results: of any age (was up to 3 days old)"},
		"hours": {[]string{"scanner.1"}, []string{"signatures.1.kind", "limit", "signatures.1", "36", "signatures.1.unit", "h"}, "show", []string{"    maxSignatureAge: any"}, []string{"    maxSignatureAge: 36h"},
			"acme, signatures: up to 36 hours old (was of any age)"},
		"no own setting": {[]string{"scanner.1"}, []string{"unsupported.1", ""}, "show", []string{"    unsupported: deny"}, nil, "acme, unsupported format: Same as Not fully scanned (was Reject)"},
		"another scanner": {nil, []string{"on.3", "yes"}, "show", nil,
			[]string{"  sandbox:", "    maxSignatureAge: any", "    maxResultAge: 3d", "    suspicious: review", "    unknown: review"}, "sandbox: required"},
		"default":       {nil, []string{"default", "deny"}, "show", []string{"default: review"}, []string{"default: deny"}, "All other files: Reject (was A releaser decides)"},
		"releases last": {nil, []string{"lasts", "2"}, "show", []string{"expireAfter: 1d"}, []string{"expireAfter: 2d"}, "Releases last: 2 days (was 1 day)"},
		"a name":        {[]string{"edit.1"}, []string{"name.1", " nightly "}, "show", []string{"  - name: builds"}, []string{"  - name: nightly"}, "nightly: new name (was builds)"},
		"groups":        {[]string{"edit.1"}, []string{"from.1_chosen", "/build|/ci"}, "show", []string{"      groups: [/build]"}, []string{"      groups: [/build, /ci]"}, "builds, uploads from: /build or /ci (was /build)"},
		"everyone":      {[]string{"edit.1"}, []string{"uploads.1", "all"}, "show", []string{"    from:", "      groups: [/build]"}, nil, "builds, uploads from: everyone (was /build)"},
		"to reject": {[]string{"edit.1"}, []string{"action.1", "deny"}, "show", []string{"      groups: [/qa] # testers", "      destinations: [central]", "    action: release"},
			[]string{"      # testers", "      groups: [/qa]", "    action: deny"}, "builds: Reject (was Release automatically)"},
		"from reject": {[]string{"edit.0"}, []string{"action.0", "review"}, "show", []string{"    to: {groups: [/external]}", "    action: deny"},
			[]string{"    to: {groups: [/external], destinations: [central]}", "    action: review"}, "never-external: A releaser decides (was Reject)"},
		"for anyone": {[]string{"edit.0"}, []string{"audience.0", "all"}, "show", []string{"    to: {groups: [/external]}"}, nil, "never-external, for: anyone (was /external)"},
		"remove":     {nil, nil, "remove.2", []string{"  - name: no-contractors", "    from: {groups: [/contractors]}", "    action: deny"}, nil, "no-contractors: removed"},
	} {
		h, _, _ := aForm(t, fullAdmin, threeScanners)
		page := ask(h, "GET", editForm)
		for _, do := range tt.press {
			page = send(h, editForm, filled(t, page, do))
		}
		if tt.do == "show" {
			for i := 0; i < len(tt.change); i += 2 { // closed scanners and rules have no fields
				filled(t, page, "", tt.change[i], tt.change[i+1])
			}
		}
		w := send(h, editForm, filled(t, page, tt.do, tt.change...))
		after := drafted(t, w)
		if gone, added := changed(threeScanners, after); !slices.Equal(gone, tt.gone) || !slices.Equal(added, tt.added) {
			t.Errorf("%s:\ngone %q\nnew  %q", name, gone, added)
		}
		if _, err := policy.Parse(after); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		has(t, name, text(w), "Changes "+tt.says)
		hasNot(t, name, text(w), "Nothing has changed yet")
	}
}

func TestLongestReleaseInTheForm(t *testing.T) {
	const line = "maxExpireAfter: 30d # agreed with the lab\n"
	limited := threeScanners + line
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := ask(h, "GET", editForm)
	if in := filled(t, page, ""); in.Get("longest.kind") != "any" {
		t.Errorf("without the setting: %v", in)
	}
	page = send(h, editForm, filled(t, page, "show", "longest.kind", "limit", "longest", "30", "longest.unit", "d"))
	if got := drafted(t, page); got != threeScanners+"maxExpireAfter: 30d\n" {
		t.Errorf("added: %s", got)
	}
	has(t, "added", text(page), "Changes Longest release: 30 days (was no limit) Preview")

	h, _, _ = aForm(t, fullAdmin, limited)
	has(t, "view", text(ask(h, "GET", "/policy")), "Longest release 30 days Releasers")
	page = ask(h, "GET", editForm)
	for what, tt := range map[string]struct {
		fields        []string
		want, changes string
	}{
		"same":     {nil, limited, ""},
		"another":  {[]string{"longest", "48", "longest.unit", "h"}, strings.Replace(limited, "30d", "48h", 1), "Longest release: 48 hours (was 30 days)"},
		"no limit": {[]string{"longest.kind", "any"}, threeScanners + "# agreed with the lab\n", "Longest release: no limit (was 30 days)"},
		"wrong":    {[]string{"longest", "0"}, limited, "Longest release: not complete yet"},
	} {
		next := send(h, editForm, filled(t, page, "show", tt.fields...))
		if got := drafted(t, next); got != tt.want {
			t.Errorf("%s: %s", what, got)
		}
		has(t, what, text(next), tt.changes)
	}

	// The default has to be within the limit. Both are in the draft, and the preview says it at the field.
	for what, tt := range map[string]struct {
		fields []string
		want   string
	}{
		"longer than the limit": {[]string{"lasts", "31"}, "Releases last: enter at most 30 days, the longest release"},
		"as long as the limit":  {[]string{"lasts", "30"}, ""},
		"another unit":          {[]string{"lasts", "720", "lasts.unit", "h"}, ""},
		"one hour more":         {[]string{"lasts", "721", "lasts.unit", "h"}, "Releases last: enter at most 30 days, the longest release"},
		"a shorter limit":       {[]string{"longest", "23", "longest.unit", "h"}, "Releases last: enter at most 23 hours, the longest release"},
		"no limit":              {[]string{"lasts", "31", "longest.kind", "any"}, ""},
		"a wrong limit":         {[]string{"lasts", "31", "longest", "0"}, "Longest release: enter 1 or more"},
		"both":                  {[]string{"lasts", "0", "longest", "23", "longest.unit", "h"}, "Releases last: enter 1 or more"},
	} {
		w := send(h, editForm, filled(t, page, "preview", tt.fields...))
		if got := strings.Contains(w.Body.String(), `aria-invalid="true"`); got != (tt.want != "") {
			t.Errorf("%s: mistake %v", what, got)
		}
		has(t, what, text(w), tt.want)
		if !strings.HasSuffix(tt.want, "enter 1 or more") && strings.Contains(text(w), "not complete yet") {
			t.Errorf("%s: %s", what, text(w))
		}
	}
}

func TestFlagsInTheForm(t *testing.T) {
	const (
		self, group = "releaseToSelf", "releaserInGroupCanDownload"
		canSelf     = "Releasers can release files to themselves"
		canGroup    = "Releasers can download files that they release to their own groups"
	)
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := ask(h, "GET", editForm)
	if in := filled(t, page, ""); in.Has(self) || in.Has(group) {
		t.Errorf("ticked: %v", in)
	}
	page = send(h, editForm, filled(t, page, "show", "default", "deny")) // without them, they stay out of the document
	if got, want := drafted(t, page), strings.Replace(threeScanners, "default: review", "default: deny", 1); got != want {
		t.Errorf("another field: %s", got)
	}
	page = send(h, editForm, filled(t, ask(h, "GET", editForm), "show", group, "true"))
	if got := drafted(t, page); got != threeScanners+group+": true\n" {
		t.Errorf("one: %s", got)
	}
	has(t, "one", text(page), "Changes "+canGroup+" Preview")
	page = send(h, editForm, filled(t, page, "show", self, "true"))
	has(t, "both", text(page), "Changes "+canSelf+" "+canGroup+" Preview")

	both := threeScanners + self + ": true # for the lab\n" + group + ": true\n"
	h, _, _ = aForm(t, fullAdmin, both)
	has(t, "view", text(ask(h, "GET", "/policy")), "another day Longest release No limit "+canSelf+" "+canGroup+" Show as YAML")
	page = ask(h, "GET", editForm)
	if in := filled(t, page, ""); !in.Has(self) || !in.Has(group) {
		t.Errorf("not ticked: %v", in)
	}
	page = send(h, editForm, filled(t, page, "show", self, ""))
	if got, want := drafted(t, page), strings.Replace(both, "true #", "false #", 1); got != want {
		t.Errorf("off: %s", got)
	}
	has(t, "off", text(page), "Changes Releasers cannot release files to themselves Preview")

	// A form without this part changes nothing in it.
	limited := both + "maxExpireAfter: 30d\n"
	h, _, _ = aForm(t, fullAdmin, limited)
	in := filled(t, ask(h, "GET", editForm), "preview")
	for _, name := range []string{"flags", self, group, "longest", "longest.kind", "longest.unit"} {
		if !in.Has(name) {
			t.Errorf("no %s in the form", name)
		}
		in.Del(name)
	}
	page = send(h, editForm, in)
	if got := drafted(t, page); got != limited || strings.Contains(page.Body.String(), `aria-invalid="true"`) {
		t.Errorf("without the part: %s\n%s", got, text(page))
	}

	// The page with the YAML has no such fields. That does not turn them off.
	h, _, _ = aForm(t, fullAdmin, both)
	page = send(h, editForm, filled(t, ask(h, "GET", editForm), "yaml"))
	if got := drafted(t, send(h, editForm, filled(t, page, "fields"))); got != both {
		t.Errorf("after the YAML: %s", got)
	}
}

// The order of the rules that reject does not count, so a rule jumps over them.
func TestMoveRulesInTheForm(t *testing.T) {
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "edit.1"))
	page = send(h, editForm, filled(t, page, "down.1", "name.1", "")) // the mistake moves with it
	order := func(page *httptest.ResponseRecorder) string {
		var names []string
		for _, r := range rulesOf(t, policyText(t, drafted(t, page))) {
			names = append(names, r.Name)
		}
		return strings.Join(names, " ")
	}
	if got := order(page); got != "never-external lab-results no-contractors builds" {
		t.Errorf("down: %s", got)
	}
	has(t, "down", text(page), "Order of the rules: lab-results, builds")
	const row, button = `<li tabindex="-1" autofocus>`, `" autofocus>`
	if html := page.Body.String(); strings.Count(html, "autofocus") != 1 || !strings.Contains(html, row) { // the last one has no button that is on
		t.Errorf("down to the end, the focus: %s", html)
	}
	if in := filled(t, page, ""); in.Get("rule") != "3" || in.Get("name.3") != "" || !in.Has("name.3") {
		t.Errorf("the open rule: %v", in)
	}
	page = send(h, editForm, filled(t, page, "up.3", "name.3", "builds"))
	if got := drafted(t, page); got != threeScanners {
		t.Errorf("up again: %v", got)
	}
	if html := page.Body.String(); strings.Count(html, "autofocus") != 1 || !strings.Contains(html, row) {
		t.Errorf("up to the start, the focus: %s", html)
	}
	for _, do := range []string{"up.1", "down.3", "up.0", "down.2", "up.9", "edit.-1", "remove.x", "scanner.9", ""} {
		if got := drafted(t, send(h, editForm, filled(t, page, do))); got != threeScanners {
			t.Errorf("%q changed something: %s", do, got)
		}
	}

	// With a third one, the rule can still go further, and the button keeps the focus.
	h, _, _ = aForm(t, fullAdmin, strings.Replace(threeScanners, "rules:\n", "rules:\n  - {name: first, to: {uploader: true, destinations: [central]}, action: review}\n", 1))
	page = send(h, editForm, filled(t, ask(h, "GET", editForm), "up.4"))
	if html := page.Body.String(); strings.Count(html, "autofocus") != 1 || !strings.Contains(html, "up"+button) {
		t.Errorf("up by one, the focus: %s", html)
	}
}

func TestATickInTheForm(t *testing.T) {
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "show", "on.1", ""))
	has(t, "without a tick", text(page), "acme: not required any more", "clamav Ready Signatures 30 Dec 2026 Reject", "acme 1 of 2 workers ready. Workers Signatures have no date passwords")
	page = send(h, editForm, filled(t, page, "show", "on.1", "yes"))
	if got := drafted(t, page); got != threeScanners {
		t.Errorf("the scanner did not come back as it was: %s", got)
	}
	has(t, "with a tick", page.Body.String(), `name="suspicious.1"`)

	// Signatures without a date would never be young enough.
	bare := policy.First
	h, _, _ = aForm(t, fullAdmin, bare)
	page = send(h, editForm, filled(t, ask(h, "GET", editForm), "show", "on.1", "yes")) // acme: ready, without a date
	if _, added := changed(bare, drafted(t, page)); !slices.Contains(added, "    maxSignatureAge: any") {
		t.Errorf("%q", added)
	}
	has(t, "a limit all the same", text(send(h, editForm, filled(t, page, "show", "signatures.1.kind", "limit"))), "Its signatures have no date, so files would wait")
}

func TestAddARule(t *testing.T) {
	h, f, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "add"))
	has(t, "added", text(page), "New rule Remove Name")
	hasNot(t, "added", text(page), "Enter a name", "mistakes")
	for _, do := range []string{"preview", "save", "sure", "yaml"} {
		w := send(h, editForm, filled(t, page, do))
		has(t, do, text(w), "This policy has mistakes New rule: enter a name New rule: choose at least one recipient", "Enter a name What happens")
		has(t, do, w.Body.String(), `<a href="#name.4">`, `<a href="#to.4">`)
		hasNot(t, do, w.Body.String(), "Save as", `id="document"`)
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", do, w.Code)
		}
	}
	page = send(h, editForm, filled(t, page, "preview", "name.4", "drafts", "users.4", "yes", "to.4_chosen", "/a, b"))
	has(t, "complete", text(page), "New rule: drafts (A releaser decides), from everyone for /a, b or any single user, after lab-results", "Save as policy-18")
	send(h, editForm, filled(t, send(h, editForm, filled(t, page, "save")), "sure"))
	want := []string{"  - name: drafts", "    to:", `      groups: ["/a, b"]`, "      users: true", "      destinations: [central]", "    action: review"}
	all := saved(f)
	if len(all) != 1 {
		t.Fatalf("saved %q", all)
	}
	_, document, _ := strings.Cut(all[0], "\n")
	if gone, added := changed(threeScanners, document); gone != nil || !slices.Equal(added, want) {
		t.Errorf("gone %q\nnew  %q", gone, added)
	}
}

// A mistake never gets into the document, where it could be another policy, and what was typed stays.
func TestMistakesInTheForm(t *testing.T) {
	for name, tt := range map[string]struct {
		press  string
		change []string
		says   string
	}{
		"zero":            {"scanner.0", []string{"signatures.0", "0"}, "clamav, signatures: enter 1 or more"},
		"no number":       {"scanner.0", []string{"results.0", "x"}, "clamav, scan results: enter a whole number"},
		"too long":        {"scanner.0", []string{"results.0", "3651"}, "clamav, scan results: enter at most 3650"},
		"huge":            {"scanner.0", []string{"results.0", "99999999999999999999"}, "clamav, scan results: enter a whole number"},
		"no release time": {"", []string{"lasts", ""}, "Releases last: enter a whole number"},
		"no scanner":      {"", []string{"on.0", "", "on.1", "", "on.2", ""}, "Choose at least one scanner"},
		"same name":       {"edit.1", []string{"name.1", "lab-results"}, "lab-results: another rule has this name"},
		"no uploader":     {"edit.1", []string{"from.1_chosen", ""}, "builds: choose a group"},
		"no recipient":    {"edit.1", []string{"to.1_chosen", ""}, "builds: choose at least one recipient"},
		"reject nobody":   {"edit.0", []string{"to.0_chosen", ""}, "never-external: choose at least one recipient"},
	} {
		h, f, _ := aForm(t, fullAdmin, threeScanners)
		page := ask(h, "GET", editForm)
		if tt.press != "" {
			page = send(h, editForm, filled(t, page, tt.press))
		}
		quiet := send(h, editForm, filled(t, page, "show", tt.change...))
		hasNot(t, name+", before a preview", text(quiet), "mistakes")
		if gone, added := changed(threeScanners, drafted(t, quiet)); name != "no scanner" && (gone != nil || added != nil) {
			t.Errorf("%s: gone %q, new %q", name, gone, added)
		}
		for _, page := range []*httptest.ResponseRecorder{send(h, editForm, filled(t, page, "preview", tt.change...)), send(h, editForm, filled(t, quiet, "sure"))} {
			has(t, name, text(page), "This policy has mistakes "+tt.says)
			hasNot(t, name, page.Body.String(), "Save as")
		}
		if all := saved(f); all != nil || slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.Method == http.MethodPost }) {
			t.Errorf("%s: sent to the API", name)
		}
	}

	// Two rules can change their names in one step.
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "edit.1"))
	page = send(h, editForm, filled(t, page, "edit.3"))
	w := send(h, editForm, filled(t, page, "preview", "name.1", "lab-results", "name.3", "builds"))
	has(t, "names in turn", text(w), "Save as policy-18")
}

func TestMistakesOfTheAPIInTheForm(t *testing.T) {
	h, _, answers := aForm(t, fullAdmin, threeScanners)
	answers[previewIt] = `422 {"code":"invalid","message":"x","fields":[{"field":"scanners.acme.maxResultAge","message":"For now, no."},{"field":"rules[1].to.groups[0]","message":"Not <b>."},{"field":"other","message":"New."}]}`
	w := send(h, editForm, filled(t, ask(h, "GET", editForm), "preview", "default", "deny"))
	has(t, "mistakes", text(w), "acme, scan results: For now, no. builds: Not &lt;b&gt;. other : New.")
	has(t, "mistakes", w.Body.String(), `<a href="#results.1">`, `id="results.1"`, `<a href="#name.1">`, `id="name.1"`)
}

// The name that the API refuses is marked like one that the page refuses itself. Another mistake of the rule is not in its name.
func TestNameRefusedByTheAPI(t *testing.T) {
	h, _, answers := aForm(t, fullAdmin, threeScanners)
	page := ask(h, "GET", editForm)
	for field, marked := range map[string]bool{"rules[1].name": true, "rules[1].to.groups[0]": false} {
		answers[previewIt] = `422 {"code":"invalid","message":"x","fields":[{"field":"` + field + `","message":"Use <b>."}]}`
		w := send(h, editForm, filled(t, page, "preview", "default", "deny"))
		has(t, field, text(w), "This policy has mistakes builds: Use &lt;b&gt;.")
		has(t, field, w.Body.String(), `<a href="#name.1">`, `id="name.1"`)
		mark := []string{`aria-invalid="true" aria-describedby="name.1-error"`, `<span class="error" id="name.1-error">`}
		if !marked {
			hasNot(t, field, w.Body.String(), append(mark, "aria-invalid")...)
			continue
		}
		has(t, field, w.Body.String(), mark...)
		if n := strings.Count(w.Body.String(), "aria-invalid"); n != 1 {
			t.Errorf("%s: %d fields are marked", field, n)
		}
		if n := strings.Count(text(w), "Use &lt;b&gt;."); n != 2 { // in the notice and below the field
			t.Errorf("%s: said %d times", field, n)
		}
	}
}

// A file with the line breaks of Windows can be saved with the API, and browsers send them with every form.
func TestPolicyFormFromWindows(t *testing.T) {
	h, f, _ := aForm(t, fullAdmin, strings.ReplaceAll(threeScanners, "\n", "\r\n"))
	has(t, "view", text(ask(h, "GET", "/policy")), "Show as YAML", "acme 1 of 2 workers ready")
	page := ask(h, "GET", editForm)
	has(t, "nothing has changed", text(send(h, editForm, filled(t, page, "preview"))), "Nothing has changed yet")
	page = send(h, editForm, filled(t, page, "preview", "default", "deny"))
	send(h, editForm, filled(t, page, "save"))
	if got := saved(f); len(got) != 1 || got[0] != "replaces=policy-17 application/yaml\n"+strings.Replace(threeScanners, "default: review", "default: deny", 1) {
		t.Errorf("%q", got)
	}
}

func TestPolicyFormAndYAML(t *testing.T) {
	h, _, answers := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "yaml", "default", "deny"))
	has(t, "as YAML", page.Body.String(), `<textarea class="input code" id="document"`, "default: deny", "Edit with fields")
	has(t, "as YAML", text(page), "All other files: Reject (was A releaser decides)")
	page = send(h, editForm, filled(t, page, "fields", "document", strings.Replace(threeScanners, "expireAfter: 1d", "expireAfter: 9d", 1)))
	has(t, "with fields", page.Body.String(), `name="lasts" type="number" min="1" step="1" inputmode="numeric" value="9"`)

	const only = "This policy can only be edited as YAML"
	page = send(h, editForm, filled(t, page, "yaml"))
	for name, document := range map[string]string{"anchor": strings.Replace(threeScanners, "{groups: [/external]}", "&x {groups: [/external]}", 1), "empty": ""} {
		w := send(h, editForm, filled(t, page, "fields", "document", document))
		has(t, name, text(w), only)
		has(t, name, w.Body.String(), `id="document"`)
		hasNot(t, name, text(w), "unusual", "yaml:", "anchors")
	}
	// With a mistake in it, the page says which one: the fields come back once it is corrected.
	was := answers[previewIt]
	answers[previewIt] = `422 {"code":"invalid","message":"x","fields":[{"field":"rules[0].action","message":"Use deny, review or release"}]}`
	wrong := send(h, editForm, filled(t, page, "fields", "document", strings.Replace(threeScanners, "action: deny", "action: denyx", 1)))
	has(t, "a mistake", text(wrong), "This policy has mistakes rules[0].action in never-external: Use deny, review or release")
	has(t, "a mistake", wrong.Body.String(), `id="document"`, "action: denyx")
	hasNot(t, "a mistake", text(wrong), only)
	answers[previewIt] = was
	// The YAML of somebody who writes it in one line can be shown, but not changed.
	flow := strings.Replace(policy.First, policy.First[strings.Index(policy.First, "scanners:"):strings.Index(policy.First, "default:")],
		"scanners: {clamav: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: deny}}\n", 1)
	h, _, _ = aForm(t, fullAdmin, flow)
	w := send(h, editForm, filled(t, ask(h, "GET", editForm), "preview", "on.1", "yes"))
	has(t, "in one line", text(w), "This change is only possible as YAML Not changed: acme Edit as YAML")
	hasNot(t, "in one line", text(w), "Save as")
	if drafted(t, w) != flow {
		t.Errorf("changed all the same: %s", drafted(t, w))
	}
}

// The role security_officer can change the policy, but neither see who has which role nor let a rule release files.
func TestPolicyFormOfASecurityOfficer(t *testing.T) {
	const officer = `200 {"id":"u-1","name":"Ada","groups":[],"permissions":["submissions:read","submissions:release","submissions:reject","submissions:retry","releases:read","releases:revoke","policy:manage","forms:manage"]}`
	h, f, answers := aForm(t, officer, threeScanners)
	answers["GET /api/v1/groups"] = `200 {"items":[{"id":"grp_1","name":"/ci","display_name":"Build <servers>"}],"next_cursor":null}`
	answers[listGrants] = `403 {"code":"forbidden","message":"x"}`
	found := ask(h, "GET", "/access/find?in=groups&q=bu")
	has(t, "search", found.Body.String(), "Build &lt;servers&gt;", `<small class="value">/ci</small>`)
	hasNot(t, "search", found.Body.String(), "Never seen")
	if found.Code != http.StatusOK {
		t.Errorf("search: %d", found.Code)
	}

	page := ask(h, "GET", editForm)
	const warning = "Your role does not allow automatic releases Rules that release files without a person: builds. Ask an administrator to save it"
	has(t, "a rule that releases", text(page), warning, "To use another scanner, ask an administrator to add a worker for it")
	page = send(h, editForm, filled(t, page, "edit.3"))
	has(t, "another rule", page.Body.String(), `name="action.3" value="release" disabled`)
	hasNot(t, "search field", page.Body.String(), "data-offers")
	page = send(h, editForm, filled(t, page, "preview", "to.3", "/ci")) // without scripts
	has(t, "a typed group", text(page), warning, "lab-results, for: /research or /ci or the uploader", "stay available Your role does not allow automatic releases Preview Discard draft")
	hasNot(t, "a typed group", page.Body.String(), `value="save"`)
	page = send(h, editForm, filled(t, page, "edit.1"))
	hasNot(t, "the rule that has it", page.Body.String(), `name="action.1" value="release" checked disabled`)
	page = send(h, editForm, filled(t, page, "preview", "action.1", "review"))
	hasNot(t, "without the rule", text(page), warning, "available Your role does not allow")
	has(t, "without the rule", text(page), "Save as policy-18")
	if slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.URL.Path == "/api/v1/grants" }) {
		t.Error("asked for the grants")
	}
}

// The script puts the list of changes into the page as it is.
func TestListOfChanges(t *testing.T) {
	h, f, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "edit.1"))
	w := send(h, editForm, filled(t, page, "changes", "from.1_chosen", `/build|/"<img src=x onerror=alert(1)>`))
	if got, want := w.Body.String(), `<ul><li>builds, uploads from: /build or /&#34;&lt;img src=x onerror=alert(1)&gt; (was /build)</li></ul>`; got != want {
		t.Errorf("%s", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "private, no-cache" {
		t.Errorf("Chrome would not keep the page: %s", got)
	}
	has(t, "nothing", send(h, editForm, filled(t, page, "changes")).Body.String(), "Nothing has changed yet")
	if slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.Method != http.MethodGet }) {
		t.Error("a preview for the list")
	}
}

func TestCompareSettings(t *testing.T) {
	of := func(document string) *policySettings {
		_, s, err := settingsOf(document)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	swap := func(all ...string) string { return strings.NewReplacer(all...).Replace(threeScanners) }
	for name, tt := range map[string]struct {
		to   string
		want []string
	}{
		"nothing":           {threeScanners, nil},
		"comments":          {swap("# large archives", "# x"), nil},
		"the same scanners": {swap("maxResultAge: 3d", "maxResultAge: 7d"), []string{"clamav, scan results: up to 7 days old (was up to 3 days old)", "acme, scan results: up to 7 days old (was up to 3 days old)", "passwords, scan results: up to 7 days old (was up to 3 days old)"}},
		"both results":      {swap("    unknown: deny", "    unknown: review"), []string{"clamav, not fully scanned and unsupported format: A releaser decides (was Reject)"}},
		"names in turn":     {swap("name: builds", "name: lab-results", "name: lab-results", "name: builds"), []string{"lab-results: Release automatically (was A releaser decides), from /build for /qa", "lab-results, uploads from: /build (was everyone)", "lab-results, for: /qa (was /research or the uploader)", "builds: A releaser decides (was Release automatically), from everyone for /research or the uploader", "builds, uploads from: everyone (was /build)", "builds, for: /research or the uploader (was /qa)", "Order of the rules: lab-results, builds"}},
		"another rule":      {swap("name: builds", "name: nightly", "[/qa]", "[/test]"), []string{"nightly: new name (was builds)", "nightly, for: /test (was /qa)"}},
		"one more":          {swap("  - name: builds", "  - {name: nightly, to: {users: true, destinations: [central]}, action: release}\n  - name: builds"), []string{"New rule: nightly (Release automatically), from everyone for any single user, before builds"}},
		"above one that rejects": {swap("  - name: no-contractors", "  - {name: nightly, to: {users: true, destinations: [central]}, action: release}\n  - name: no-contractors"),
			[]string{"New rule: nightly (Release automatically), from everyone for any single user, before lab-results"}},
		"one more that rejects": {swap("  - name: builds", "  - {name: nobody, from: {groups: [/x]}, action: deny}\n  - name: builds"), []string{"New rule: nobody (Reject), from /x for anyone"}},
		"rejects no more": {swap("    to: {groups: [/external]}\n    action: deny", "    to: {groups: [/external], destinations: [central]}\n    action: review"),
			[]string{"never-external: A releaser decides (was Reject), from everyone for /external, before builds"}},
		"destinations": {swap("{groups: [/external]}", "{groups: [/external], destinations: [central]}"), []string{"never-external, destinations: central (was all)"}},
		"no rules": {threeScanners[:strings.Index(threeScanners, "rules:")] + "default: review\nexpireAfter: 1d\n", []string{"never-external: removed (was Reject, from everyone for /external)",
			"builds: removed (was Release automatically, from /build for /qa)", "no-contractors: removed (was Reject, from /contractors for anyone)",
			"lab-results: removed (was A releaser decides, from everyone for /research or the uploader)"}},
	} {
		if got := of(threeScanners).compare(of(tt.to)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Every change of meaning must be in the list: a person decides by it.
func TestCompareMissesNothing(t *testing.T) {
	_, was, err := settingsOf(threeScanners)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(threeScanners, "\n")
	seen := 0
	for i, line := range lines {
		for _, r := range [][2]string{{"deny", "review"}, {"review", "deny"}, {"release", "review"}, {"3d", "4d"}, {"2d", "3d"}, {"1d", "2d"}, {"any", "5d"}, {"[/", "[/x, /"}, {"name: ", "name: x"}, {", uploader: true", ""}, {"uploader: true", "users: true"}} {
			if !strings.Contains(line, r[0]) || isComment(line) {
				continue
			}
			next := slices.Clone(lines)
			next[i] = strings.Replace(line, r[0], r[1], 1)
			document := strings.Join(next, "\n")
			_, is, err := settingsOf(document)
			if _, invalid := policy.Parse(document); err != nil || invalid != nil && !strings.Contains(fmt.Sprint(invalid), "same for all") {
				continue
			}
			if seen++; len(was.compare(is)) == 0 {
				t.Errorf("not in the list: %s", next[i])
			}
		}
	}
	if seen < 25 {
		t.Errorf("only %d changes were tried", seen)
	}
}

func TestTwoAdminsAndTheForm(t *testing.T) {
	h, f, answers := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "preview", "lasts", "2"))
	answers[readPolicy] = inForce(t, "policy-18", strings.Replace(threeScanners, "default: review", "default: deny", 1), bySamir, idle)
	w := send(h, editForm, filled(t, page, "save"))
	has(t, "not saved", text(w), "Not saved, Samir has changed the policy", "unless you make the same changes here", "Changes All other files: A releaser decides (was Reject) Releases last: 2 days (was 1 day) Changed by Samir All other files: Reject (was A releaser decides)")
	if w.Code != http.StatusConflict || saved(f) != nil {
		t.Errorf("%d, saved %q", w.Code, saved(f))
	}
}

// The color of an action is the one that the state of a file has afterwards.
func TestActionOf(t *testing.T) {
	for value, want := range map[string]ruleAction{
		"deny":    {condition{"cross", "stop", "Reject"}, "deny"},
		"review":  {condition{"person", "wait", "A releaser decides"}, "review"},
		"release": {condition{"out", "ok", "Release automatically"}, "release"},
	} {
		if got := actionOf(value); got != want {
			t.Errorf("%s: %+v, want %+v", value, got, want)
		}
	}
}

// A value that the page does not offer never makes the policy weaker.
func TestVerdict(t *testing.T) {
	for in, want := range map[string]string{"deny": "deny", "review": "review", "allow": "review", "release": "review", "": "review"} {
		if got := verdict(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestNoteAboutGroupsInRulesThatReject(t *testing.T) {
	const note, choice = "A group from single sign-on or LDAP is only compared by name", "Checked first. Applies as soon as one recipient is in the rule"
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := ask(h, "GET", editForm)
	for button, want := range map[string][2]int{"show": {1, 0}, "edit.0": {1, 0}, "edit.1": {2, 1}, "edit.2": {2, 1}} { // the note, and that of the choice
		w := text(send(h, editForm, filled(t, page, button)))
		if got := [2]int{strings.Count(w, note), strings.Count(w, choice)}; got != want {
			t.Errorf("%s: %v, want %v", button, got, want)
		}
	}
	h, _, _ = aForm(t, fullAdmin, strings.Replace(threeScanners, "to: {groups: [/external]}", "to: {users: true}", 1))
	has(t, "no group", text(ask(h, "GET", "/policy")), "Releasers cannot overrule it never-external For any single user Reject")
}

// The form shows 90 minutes, but leaves the line as somebody has written it.
func TestFormLeavesAnAgeAsWritten(t *testing.T) {
	document := strings.Replace(threeScanners, "expireAfter: 1d", "expireAfter: 1h30m", 1)
	if document == threeScanners {
		t.Fatal("the document has no such line")
	}
	h, _, _ := aForm(t, fullAdmin, document)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "show", "default", "deny"))
	has(t, "draft", drafted(t, page), "expireAfter: 1h30m\n", "default: deny\n")
}

// Files can be released later without anybody being asked, so this is a question also while no file waits.
func TestSaveAsksAboutAutomaticReleases(t *testing.T) {
	const (
		builds  = "  - name: builds\n    from:\n      groups: [/build]\n    to:\n      groups: [/qa] # testers\n      destinations: [central]\n    action: release\n"
		nightly = "  - {name: nightly, to: {users: true, destinations: [central]}, action: release}\n"
		last    = "default: review\n"
		anchor  = "&x {groups: [/external]}" // the fields cannot show it
	)
	swap := func(document string, all ...string) string {
		t.Helper()
		for i := 0; i < len(all); i += 2 {
			if !strings.Contains(document, all[i]) {
				t.Fatalf("no %q", all[i])
			}
			document = strings.Replace(document, all[i], all[i+1], 1)
		}
		return document
	}
	without := swap(threeScanners, builds, "")
	const one, two = "builds", "builds, nightly"
	for name, tt := range map[string]struct{ now, next, asks string }{
		"a new rule":                 {threeScanners, swap(threeScanners, last, nightly+last), two},
		"the first one":              {without, swap(without, last, nightly+last), "nightly"},
		"review becomes release":     {threeScanners, swap(threeScanners, "action: review", "action: release"), "builds, lab-results"},
		"further up":                 {swap(without, last, builds+last), threeScanners, one},
		"no longer rejected":         {threeScanners, swap(threeScanners, "  - name: no-contractors\n    from: {groups: [/contractors]}\n    action: deny\n", ""), one},
		"a review rule less":         {threeScanners, threeScanners[:strings.Index(threeScanners, "  - name: lab-results")] + last + "expireAfter: 1d\n", one},
		"for more people":            {threeScanners, swap(threeScanners, "[/qa]", "[/qa, /x]"), one},
		"a scanner less":             {threeScanners, swap(threeScanners, "  passwords: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: review, unknown: review}\n", ""), one},
		"a scanner is less strict":   {threeScanners, swap(threeScanners, "maxSignatureAge: 2d", "maxSignatureAge: any"), one},
		"only as YAML":               {threeScanners, swap(threeScanners, "{groups: [/external]}", anchor), one},
		"was only as YAML":           {swap(threeScanners, "{groups: [/external]}", anchor), threeScanners, one},
		"a new name":                 {threeScanners, swap(threeScanners, "name: builds", "name: nightly"), ""},
		"comments":                   {threeScanners, swap(threeScanners, "# testers", "# all testers"), ""},
		"how long releases last":     {threeScanners, swap(threeScanners, "expireAfter: 1d", "expireAfter: 2d"), ""},
		"all other files":            {threeScanners, swap(threeScanners, last, "default: deny\n"), ""},
		"it releases nothing now":    {threeScanners, without, ""},
		"it never released anything": {without, swap(without, "[/research]", "[/x]"), ""},
		"only as YAML, no release":   {without, swap(without, "{groups: [/external]}", anchor), ""},
	} {
		h, f, answers := aForm(t, fullAdmin, tt.now)
		answers[previewIt] = `200 {"outcomes":{"ALLOW_AUTOMATIC":0,"REQUIRE_APPROVAL":0,"DENY":0,"INDETERMINATE":0},"scan_again":0}`
		if _, err := policy.Parse(tt.next); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		page := ask(h, "GET", editForm)
		if !strings.Contains(page.Body.String(), `name="as" value="yaml"`) {
			page = send(h, editForm, filled(t, page, "yaml"))
		}
		page = send(h, editForm, filled(t, page, "preview", "document", tt.next))
		hasNot(t, name, page.Body.String(), "<dialog")
		w := send(h, editForm, filled(t, page, "save"))
		if tt.asks == "" {
			if len(saved(f)) != 1 {
				t.Errorf("%s: not saved: %s", name, text(w))
			}
			continue
		}
		has(t, name, text(w), "Save policy-18? Rules that release files without a person: "+tt.asks+" Save Back")
		if got := saved(f); got != nil {
			t.Errorf("%s: saved without a yes", name)
		}
		if send(h, editForm, filled(t, w, "sure")); len(saved(f)) != 1 {
			t.Errorf("%s: not saved after the yes", name)
		}
	}
}

// A field that is missing must not make a rule count for more people.
func TestMissingFieldsAreNotEverybody(t *testing.T) {
	h, f, _ := aForm(t, fullAdmin, threeScanners)
	for button, fields := range map[string]map[string]string{
		"edit.1": {"uploads.1": "Choose a group"},
		"edit.2": {"uploads.2": "Choose a group", "audience.2": "Choose at least one recipient"},
	} {
		page := send(h, editForm, filled(t, ask(h, "GET", editForm), button))
		for field, says := range fields {
			for _, value := range []string{"", "x"} {
				in := filled(t, page, "preview", strings.Replace(strings.Replace(field, "uploads", "from", 1), "audience", "to", 1)+"_chosen", "")
				if in[field] = []string{value}; value == "" {
					delete(in, field)
				}
				w := send(h, editForm, in)
				has(t, field+" "+value, text(w), says)
				if got := drafted(t, w); got != threeScanners {
					t.Errorf("%s %q changed something: %s", field, value, got)
				}
			}
		}
	}
	if got := saved(f); got != nil {
		t.Errorf("saved %q", got)
	}
}

// Nothing is saved without a change that the page has not made.
func TestChangeOnlyAsYAMLIsNotSaved(t *testing.T) {
	from, to := strings.Index(threeScanners, "rules:"), strings.Index(threeScanners, "default:")
	h, f, _ := aForm(t, fullAdmin, threeScanners[:from]+"rules: [{name: a, action: deny}, {name: b, to: {groups: [/q]}, action: deny}]\n"+threeScanners[to:])
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "edit.0"))
	page = send(h, editForm, filled(t, page, "preview", "default", "deny"))
	has(t, "the preview", text(page), "Save as policy-18")
	for _, do := range []string{"save", "sure"} {
		w := send(h, editForm, filled(t, page, do, "uploads.0", "some", "from.0_chosen", "/x"))
		has(t, do, text(w), "This change is only possible as YAML")
		if got := saved(f); got != nil {
			t.Errorf("%s: saved %q", do, got)
		}
	}
	if send(h, editForm, filled(t, page, "save")); len(saved(f)) != 1 {
		t.Error("not saved without that change")
	}
}

// What was typed stays with its rule, also if one above it is gone.
func TestRemoveARuleAboveAnOpenOne(t *testing.T) {
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "edit.2"))
	page = send(h, editForm, filled(t, page, "remove.0", "name.2", "", "from.2_chosen", "/typed"))
	in := filled(t, page, "")
	if !slices.Equal(in["rule"], []string{"1"}) || !in.Has("name.1") || in.Get("name.1") != "" || !strings.Contains(in.Get("from.1_chosen"), "/typed") {
		t.Errorf("the open rule: %v", in)
	}
	has(t, "changes", text(page), "never-external: removed")
}

func TestNeverUsed(t *testing.T) {
	builds := ruleSettings{Name: "builds", From: []string{"/build"}, Groups: []string{"/qa"}, Destinations: []string{"central"}, Action: ruleReviews}
	with := func(r ruleSettings, change func(*ruleSettings)) ruleSettings { change(&r); return r }
	as := func(action string, to ...string) ruleSettings {
		return ruleSettings{Name: "x", Groups: to, Destinations: []string{"central"}, Action: action}
	}
	rejects := func(to ...string) ruleSettings { return ruleSettings{Name: "never", Groups: to, Action: ruleDenies} }
	const never, partly = "Never used, ", "Almost never used, "
	for name, tt := range map[string]struct {
		before, r, after ruleSettings
		want             string
	}{
		"the same":                       {before: builds, r: builds, want: never + "builds matches first"},
		"releases below":                 {before: builds, r: with(builds, func(r *ruleSettings) { r.Action = ruleReleases }), want: never + "builds matches first"},
		"releases above":                 {before: with(builds, func(r *ruleSettings) { r.Action = ruleReleases }), r: builds, want: partly + "builds matches first"},
		"without a name":                 {before: with(builds, func(r *ruleSettings) { r.Name = "" }), r: builds, want: never + "New rule matches first"},
		"from everybody":                 {before: with(builds, func(r *ruleSettings) { r.From = nil }), r: builds, want: never + "builds matches first"},
		"a service account":              {before: with(builds, func(r *ruleSettings) { r.From = []string{everyone} }), r: builds}, // is not in this group
		"more groups before":             {before: with(builds, func(r *ruleSettings) { r.Groups = []string{"/x", "/qa"} }), r: builds, want: never + "builds matches first"},
		"more groups":                    {before: builds, r: with(builds, func(r *ruleSettings) { r.Groups = []string{"/qa", "/x"} })},
		"more uploaders":                 {before: builds, r: with(builds, func(r *ruleSettings) { r.From = []string{"/build", "/x"} })},
		"all uploads":                    {before: builds, r: with(builds, func(r *ruleSettings) { r.From = nil })},
		"users":                          {before: builds, r: with(builds, func(r *ruleSettings) { r.Users = true })},
		"the uploader":                   {before: builds, r: with(builds, func(r *ruleSettings) { r.Uploader = true })},
		"another destination":            {before: builds, r: with(builds, func(r *ruleSettings) { r.Destinations = []string{"north"} })},
		"not complete":                   {before: builds, r: with(builds, func(r *ruleSettings) { r.Groups = nil })},
		"below":                          {r: builds, after: builds},
		"rejects its group":              {before: rejects("/qa", "/x"), r: as(ruleReleases, "/qa"), want: never + "never matches first"},
		"rejects from below":             {r: as(ruleReleases, "/qa"), after: rejects("/qa"), want: never + "never matches first"},
		"rejects, and a releaser":        {r: as(ruleReviews, "/qa"), after: rejects("/qa"), want: partly + "never matches first"},
		"rejects everything":             {r: as(ruleReviews, "/qa"), after: rejects(), want: never + "never matches first"},
		"rejects one of its groups":      {before: rejects("/qa"), r: as(ruleReleases, "/qa", "/x")}, // can still match for /x alone
		"rejects only here":              {before: with(rejects("/qa"), func(r *ruleSettings) { r.Destinations = []string{"north"} }), r: as(ruleReleases, "/qa")},
		"rejects the same again":         {before: rejects("/qa", "/x"), r: rejects("/x"), want: never + "never matches first"},
		"rejects the same below":         {r: rejects("/x"), after: rejects("/qa", "/x")},
		"rejects everything before":      {before: rejects(), r: rejects("/x")}, // while /x is unknown, nothing is released
		"rejects less than another one":  {before: rejects("/x"), r: rejects()},
		"rejects only for a destination": {before: with(rejects("/x"), func(r *ruleSettings) { r.Destinations = []string{"central"} }), r: rejects("/x")},
	} {
		rules := []ruleSettings{tt.before, tt.r, tt.after}
		if tt.before.Action == "" {
			rules[0] = as(ruleReviews, "/other")
		}
		if tt.after.Action == "" {
			rules[2] = as(ruleReviews, "/other")
		}
		if got := neverUsed(rules, 1); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// What the page says about random rules must be true for the policy itself: it decides the same without such a rule.
func TestNeverUsedIsTrue(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same rules in every run
	groups := []string{"/a", "/b", "local:x", "local:y", everyone}
	some := func(all ...string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(string) bool { return r.IntN(3) > 0 })
	}
	written := func(rules []ruleSettings) *policy.Policy {
		var b strings.Builder
		b.WriteString(policy.First)
		if len(rules) > 0 {
			b.WriteString("\nrules:\n")
		}
		for _, one := range rules {
			fmt.Fprintf(&b, "  - {name: %s, action: %s", one.Name, one.Action)
			if one.From != nil {
				fmt.Fprintf(&b, ", from: {groups: [%s]}", strings.Join(one.From, ", "))
			}
			var to []string
			if len(one.Groups) > 0 {
				to = append(to, "groups: ["+strings.Join(one.Groups, ", ")+"]")
			}
			if one.Users {
				to = append(to, "users: true")
			}
			if one.Uploader {
				to = append(to, "uploader: true")
			}
			if one.Destinations != nil {
				to = append(to, "destinations: ["+strings.Join(one.Destinations, ", ")+"]")
			}
			if to != nil {
				b.WriteString(", to: {" + strings.Join(to, ", ") + "}")
			}
			b.WriteString("}\n")
		}
		p, err := policy.Parse(b.String())
		if err != nil {
			t.Fatalf("%v\n%s", err, b.String())
		}
		return p
	}
	now, said := time.Now(), map[string]int{}
	for range 12000 {
		var rules []ruleSettings
		for n := range 2 + r.IntN(2) {
			one := ruleSettings{Name: fmt.Sprintf("r%d", n), Groups: some(groups...), Users: r.IntN(3) == 0, Uploader: r.IntN(3) == 0,
				Destinations: some("central", "north"), Action: []string{ruleDenies, ruleReviews, ruleReleases}[r.IntN(3)]}
			if from := some(groups...); len(from) > 0 {
				one.From = from
			}
			if len(one.Destinations) == 0 {
				one.Destinations = []string{"central"}
				if one.Action == ruleDenies {
					one.Destinations = nil
				}
			}
			if one.complete() {
				rules = append(rules, one)
			}
		}
		for n, one := range rules {
			why := neverUsed(rules, n)
			if why == "" {
				continue
			}
			kind, _, _ := strings.Cut(why, ",")
			almost := kind == "Almost never used"
			said[kind+" "+one.Action]++
			with, without := written(rules), written(slices.Delete(slices.Clone(rules), n, n+1))
			for range 60 {
				in := policy.Input{Evidence: []policy.Evidence{{Scanner: "clamav", Verdict: "CLEAN", FinishedAt: now, SignatureTime: &now}},
					Uploader: "u1", UploaderGroups: some(groups...), UploaderGroupsUnknown: r.IntN(4) == 0, SeveralSources: r.IntN(4) == 0,
					Members:      map[string]access.MemberList{"local:x": {Users: some("u1", "u2"), Groups: some("/a", "/b")}, "local:y": {Users: some("u1", "u2")}},
					Destinations: append(some("north"), "central"), At: now}
				if r.IntN(3) == 0 {
					in.Destinations = []string{"north"}
				}
				for _, g := range some(groups...) {
					in.UnknownGroups = append(in.UnknownGroups, access.UnknownGroup{Group: g})
				}
				audience := workflow.Audience{Uploader: r.IntN(3) == 0, Users: some("u1", "u2"), Groups: some(groups...)}
				nobody := !audience.Uploader && len(audience.Users)+len(audience.Groups) == 0
				if in.Audience = &audience; almost && (nobody || in.UploaderGroupsUnknown) {
					continue
				}
				a, b := with.Evaluate(in), without.Evaluate(in)
				if a.Rule == one.Name || a.Outcome != b.Outcome {
					t.Fatalf("%s, %s: %+v with the rule, %+v without\nrules %+v\ninput %+v\naudience %+v", one.Name, why, a, b, rules, in, audience)
				}
			}
		}
	}
	for _, kind := range []string{"Never used deny", "Never used review", "Never used release", "Almost never used review"} {
		if said[kind] < 20 {
			t.Errorf("%s: only %d times, so this shows little", kind, said[kind])
		}
	}
}

// A rule that is added below one for the same files never decides anything, and nobody would notice.
func TestRuleThatIsNeverUsed(t *testing.T) {
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "add"))
	page = send(h, editForm, filled(t, page, "show", "name.4", "lab-auto", "to.4_chosen", "/research", "action.4", "release"))
	const note, change = "Never used, lab-results matches first", "lab-auto is never used, lab-results matches first"
	has(t, "in the open rule", text(page), note, "New rule: lab-auto (Release automatically), from everyone for /research, after lab-results "+change)
	has(t, "for the script", send(h, editForm, filled(t, page, "changes")).Body.String(), change)
	page = send(h, editForm, filled(t, page, "up.4"))
	hasNot(t, "above", text(page), "ever used")

	// A rule that was like this before is no change.
	twice := strings.Replace(threeScanners, "default: review", "  - name: second\n    to: {groups: [/research], destinations: [central]}\n    action: release\ndefault: review", 1)
	h, _, _ = aForm(t, fullAdmin, twice)
	has(t, "view", text(ask(h, "GET", "/policy")), "Clean files only, without a releaser "+note)
	page = ask(h, "GET", editForm)
	has(t, "row", text(page), note)
	page = send(h, editForm, filled(t, page, "show", "default", "deny"))
	has(t, "changes", text(page), "Changes All other files: Reject (was A releaser decides) Preview")
}

// The list must not say that a releaser decides while the fields say something else.
func TestChangesWithUnfinishedFields(t *testing.T) {
	h, _, _ := aForm(t, fullAdmin, threeScanners)
	page := send(h, editForm, filled(t, ask(h, "GET", editForm), "add"))
	list := func(page *httptest.ResponseRecorder, change ...string) string {
		return send(h, editForm, filled(t, page, "changes", change...)).Body.String()
	}
	has(t, "at once", text(page), "Changes New rule: not complete yet Preview")
	if got, want := list(page, "action.4", "release"), "<ul><li>New rule: not complete yet</li></ul>"; got != want {
		t.Errorf("new rule: %s", got)
	}
	page = send(h, editForm, filled(t, ask(h, "GET", editForm), "edit.1"))
	if got, want := list(page, "action.1", "deny", "from.1_chosen", ""), "<ul><li>builds: not complete yet</li></ul>"; got != want {
		t.Errorf("a rule: %s", got)
	}
	page = send(h, editForm, filled(t, page, "show", "action.1", "review")) // this is in the draft already
	if got, want := list(page, "from.1_chosen", ""), "<ul><li>builds: not complete yet</li></ul>"; got != want {
		t.Errorf("a changed rule: %s", got)
	}
	page = send(h, editForm, filled(t, ask(h, "GET", editForm), "scanner.0"))
	if got, want := list(page, "signatures.0", "abc", "lasts", ""), "<ul><li>clamav, signatures: not complete yet</li><li>Releases last: not complete yet</li></ul>"; got != want {
		t.Errorf("ages: %s", got)
	}
}
