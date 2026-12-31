package ui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	anOperator  = `200 {"id":"u-1","name":"Ada Example","groups":[],"permissions":["audit:read","components:manage"]}`
	listWorkers = "GET /api/v1/components"
	addWorker   = "POST /api/v1/components"
	joinValue   = "pkj_0123456789"
)

// wrk is a worker that has joined and is in contact at testNow. More fields of the API follow in rest.
func wrk(id, name, scanners, rest string) string {
	return `{"id":"` + id + `","kind":"worker","name":"` + name + `","scanners":["` + strings.ReplaceAll(scanners, " ", `","`) + `"],"state":"joined","created_at":"2026-12-01T10:00:00Z","join_token_expires_at":null,
		"joined_at":"2026-12-01T10:05:00Z","certificate_expires_at":"2027-01-20T10:00:00Z","last_used_at":"2026-12-28T11:59:00Z","last_used_from":"192.0.2.10","in_contact":true` + rest + `}`
}

const (
	fresh   = `,"state":"waiting","joined_at":null,"certificate_expires_at":null,"last_used_at":null,"last_used_from":null,"in_contact":false`
	pending = `,"join_token_expires_at":"2026-12-28T12:40:00Z"`
)

func TestShowWorkers(t *testing.T) {
	for name, tt := range map[string]struct{ rest, want string }{
		"healthy":            {"", "Joined 28 Dec 2026, 12:59 192.0.2.10 New join token"},
		"with a new token":   {pending, "Joined Join token works until 28 Dec 2026, 13:40 28 Dec 2026, 12:59"},
		"waiting":            {fresh + pending, "Waiting to join Join token works until 28 Dec 2026, 13:40 New join token"},
		"token over":         {fresh, "Join token expired New join token"},
		"expired":            {`,"state":"expired","in_contact":false,"certificate_expires_at":"2026-12-25T10:00:00Z","last_used_at":"2026-12-24T02:12:00Z"`, "Certificate expired 24 Dec 2026, 03:12 192.0.2.10"},
		"no contact":         {`,"in_contact":false,"last_used_at":"2026-12-28T11:56:00Z"`, "No contact 28 Dec 2026, 12:56"},
		"just joined":        {`,"joined_at":"2026-12-28T11:55:00Z","last_used_at":null,"last_used_from":null`, "Joined 28 Dec 2026, 12:55 New join token"},
		"never after that":   {`,"in_contact":false,"joined_at":"2026-12-28T11:00:00Z","last_used_at":null,"last_used_from":null`, "No contact 28 Dec 2026, 12:00 New join token"},
		"seven days":         {`,"certificate_expires_at":"2027-01-04T12:00:00Z"`, "Joined 28 Dec 2026, 12:59"},
		"fewer":              {`,"certificate_expires_at":"2027-01-04T11:59:59Z"`, "Certificate not renewed It ends on 4 Jan 2027 28 Dec 2026, 12:59"},
		"silent and expires": {`,"certificate_expires_at":"2027-01-02T12:00:00Z","last_used_at":"2026-12-27T12:00:00Z","in_contact":false`, "No contact Certificate ends on 2 Jan 2027 27 Dec 2026, 13:00"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_1", "scanner-1", "clamav yara", tt.rest))})
		has(t, name, text(ask(h, "GET", "/workers")), "Actions scanner-1 Show in Audit clamav yara "+tt.want)
	}

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_2", "b", "clamav", ""), wrk("cmp_1", "a", "clamav", pending))})
	page := ask(h, "GET", "/workers").Body.String()
	has(t, "actions", page, `<a href="/workers" aria-current="page">Workers</a>`, `href="/workers/new"`, `href="/workers?token=cmp_1"`, `href="/workers?token=cmp_2"`, `href="/workers?remove=cmp_1"`, `href="/audit?actor=a&amp;actor_id=cmp_1&amp;actor_name=a"`)
	hasNot(t, "actions", page, "<dialog", "cannot join", "without a worker", "/token\"")
	if strings.Index(page, `id="cmp_1"`) > strings.Index(page, `id="cmp_2"`) {
		t.Error("not in the order of the names")
	}

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: noGrants})
	has(t, "none", text(ask(h, "GET", "/workers")), "Add a worker No file is scanned without a worker")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAuditor, listWorkers: "403 " + refused})
	for _, path := range []string{"/workers", "/workers/new"} {
		w := ask(h, "GET", path)
		hasNot(t, path, w.Body.String(), `href="/workers"`)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestWorkersCannotJoin(t *testing.T) {
	f := &fake{t: t, answers: map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_1", "a", "clamav", pending))}}
	h := Handler(f, Options{Zone: testNow.Location()})
	page := ask(h, "GET", "/workers?token=cmp_1")
	has(t, "off", text(page), "Workers cannot join Set internal.listen and keysDir in the configuration")
	has(t, "off", page.Body.String(), `aria-label="Remove a"`)
	hasNot(t, "off", page.Body.String(), "/workers/new", "New join token", "<dialog")
	f.answers[listWorkers] = noGrants
	hasNot(t, "off and none", text(ask(h, "GET", "/workers")), "without a worker")
	if w := ask(h, "GET", "/workers/new"); w.Header().Get("Location") != "/workers" {
		t.Errorf("form: %d", w.Code)
	}
}

func TestWorkerQuestions(t *testing.T) {
	const silent = `,"in_contact":false`
	question := func(query string, workers ...string) string {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(workers...)})
		page := ask(h, "GET", "/workers?"+query)
		if !strings.Contains(page.Body.String(), "<dialog") {
			return ""
		}
		all, _, _ := strings.Cut(text(page), " Times in ") // the table follows
		return strings.TrimPrefix(all, "Workers Add a worker ")
	}
	one := wrk("cmp_1", "a", "clamav yara", "")
	for name, tt := range map[string]struct{ got, want string }{
		"new token":        {question("token=cmp_1", wrk("cmp_1", "a", "clamav", fresh+pending)), "New join token for a? This worker needs it to join The old token stops working New join token Back"},
		"token, joined":    {question("token=cmp_1", one), "New join token for a? Already joined. It only needs a token if you set it up again. New join token Back"},
		"token, expired":   {question("token=cmp_1", wrk("cmp_1", "a", "clamav", `,"state":"expired","in_contact":false`)), "New join token for a? This worker needs it to join again New join token Back"},
		"token, waiting":   {question("token=cmp_1", wrk("cmp_1", "a", "clamav", fresh)), "New join token for a? This worker needs it to join New join token Back"},
		"the only one":     {question("remove=cmp_1", one), "Remove a? It gets no more files to scan No other worker scans with clamav or yara Remove Keep"},
		"another for one":  {question("remove=cmp_1", one, wrk("cmp_2", "b", "clamav", "")), "Remove a? It gets no more files to scan No other worker scans with yara Remove Keep"},
		"another for both": {question("remove=cmp_1", one, wrk("cmp_2", "b", "yara clamav", "")), "Remove a? It gets no more files to scan Remove Keep"},
		"a silent one":     {question("remove=cmp_1", one, wrk("cmp_2", "b", "yara clamav", silent)), "Remove a? It gets no more files to scan No other worker scans with clamav or yara Remove Keep"},
		"one that waits":   {question("remove=cmp_1", one, wrk("cmp_2", "b", "yara clamav", fresh+pending)), "Remove a? It gets no more files to scan No other worker scans with clamav or yara Remove Keep"},
		"waiting":          {question("remove=cmp_1", wrk("cmp_1", "a", "clamav", fresh+pending)), "Remove a? Its join token stops working Remove Keep"},
		"expired":          {question("remove=cmp_1", wrk("cmp_1", "a", "clamav", `,"state":"expired","in_contact":false`)), "Remove a? Remove Keep"},
		"unknown":          {question("remove=cmp_9", one), ""},
	} {
		if tt.got != tt.want {
			t.Errorf("%s: %q", name, tt.got)
		}
	}
}

func TestAddWorker(t *testing.T) {
	const added = `201 {"id":"cmp_1","name":"scanner-1","state":"waiting","join_token":{"value":"` + joinValue + `","expires_at":"2026-12-28T13:00:00Z"}}`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: noGrants})
	has(t, "form", ask(h, "GET", "/workers/new").Body.String(), `action="/workers/new"`, `<option value="clamav" selected>ClamAV</option><option value="custom">Custom</option>`)

	for name, tt := range map[string]struct {
		form, answer, sent string
		status             int
		says               string
	}{
		"one":         {"name=+scanner-1+&scanner=clamav&custom=", added, `{"kind":"worker","name":"scanner-1","scanners":["clamav"]}`, 200, "Join token for scanner-1 " + joinValue + " Works once, within 1 hour, until 28 Dec 2026, 14:00 CET. Not shown again."},
		"custom":      {"name=a&scanner=custom&custom=+yara+", added, `{"kind":"worker","name":"a","scanners":["yara"]}`, 200, joinValue},
		"not custom":  {"name=a&scanner=clamav&custom=yara", added, `{"kind":"worker","name":"a","scanners":["clamav"]}`, 200, joinValue},
		"empty":       {"scanner=clamav", "", "", 422, "Add a worker Name Enter a name Scanner ClamAV Custom Cannot be changed later Name of the scanner As in the policy Get join token"},
		"no name":     {"name=a&scanner=custom&custom=+", "", "", 422, "As in the policy Enter the name of the scanner Get join token"},
		"known":       {"name=a&scanner=custom&custom=clamav", "", "", 422, "As in the policy ClamAV is in the list above Get join token"},
		"known, name": {"name=a&scanner=custom&custom=ClamAV", "", "", 422, "As in the policy ClamAV is in the list above Get join token"},
		"no scanner":  {"name=a", "", "", 422, "Cannot be changed later Choose a scanner Name of the scanner"},
		"not in it":   {"name=a&scanner=yara", "", "", 422, "Cannot be changed later Choose a scanner Name of the scanner"},
		"taken":       {"name=a&scanner=clamav", `409 {"code":"already_exists"}`, `{"kind":"worker","name":"a","scanners":["clamav"]}`, 409, "This name is taken"},
		"bad name":    {"name=A&scanner=clamav", fmt.Sprintf(invalid, "name", "Use a-z."), `{"kind":"worker","name":"A","scanners":["clamav"]}`, 422, "Name Use a-z. Scanner"},
		"bad scanner": {"name=a&scanner=custom&custom=yara,Clam+AV", fmt.Sprintf(invalid, "scanners[0]", "Use a-z."), `{"kind":"worker","name":"a","scanners":["yara,Clam AV"]}`, 422, "As in the policy Use a-z. Get join token"},
		"refused":     {"name=a&scanner=clamav", fmt.Sprintf(invalid, "scanners", "Name 1 to 20 scanners."), `{"kind":"worker","name":"a","scanners":["clamav"]}`, 422, "Cannot be changed later Name 1 to 20 scanners. Name of the scanner"},
		"off":         {"name=a&scanner=clamav", `409 {"code":"internal_port_off","message":"Set internal.listen and keysDir."}`, `{"kind":"worker","name":"a","scanners":["clamav"]}`, 409, "Nothing was changed Set internal.listen and keysDir."},
		"no rights":   {"name=a&scanner=clamav", "403 " + refused, `{"kind":"worker","name":"a","scanners":["clamav"]}`, 403, "No access"},
	} {
		h, f, log := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_1", "scanner-1", "clamav", fresh+pending)), addWorker: tt.answer})
		w := send(h, "/workers/new", values(t, tt.form))
		if w.Code != tt.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		if got := strings.TrimPrefix(f.changes(), addWorker); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, text(w), tt.says)
		if tt.answer == added {
			has(t, name, w.Body.String(), "data-secret", `data-from="cmp_1"`, `id="cmp_1"`)
			if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(log.String(), joinValue) {
				t.Errorf("%s: the value is kept: %v %s", name, w.Header(), log)
			}
		}
	}
}

func TestAddWorkerKeepsTheChoice(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: noGrants})
	has(t, "custom", send(h, "/workers/new", values(t, "scanner=custom&custom=yara")).Body.String(), `<option value="custom" selected>`, `name="custom" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="64" value="yara"`)
	has(t, "ClamAV", send(h, "/workers/new", values(t, "scanner=clamav&custom=yara")).Body.String(), `<option value="clamav" selected>`, `value="yara"`)
}

func TestChangeWorker(t *testing.T) {
	const read, renew, remove = "GET /api/v1/components/cmp_1", "POST /api/v1/components/cmp_1/join-token", "DELETE /api/v1/components/cmp_1"
	answers := map[string]string{
		"GET /api/v1/me": anOperator, listWorkers: noGrants, read: "200 " + wrk("cmp_1", "scanner-1", "clamav", ""), remove: "204",
		renew: `201 {"value":"` + joinValue + `","expires_at":"2026-12-28T13:00:00Z"}`,
	}
	h, f, _ := newUI(t, answers)
	w := send(h, "/workers/cmp_1/token", nil)
	has(t, "new token", text(w), "Join token for scanner-1 "+joinValue+" Works once, within 1 hour, until 28 Dec 2026, 14:00 CET. Not shown again. Save it on the worker, in the file that PACKSTATION_WORKER_JOIN_TOKEN_FILE points to Copy")
	if w := send(h, "/workers/cmp_1/remove", nil); w.Header().Get("Location") != "/workers" {
		t.Errorf("remove: %d", w.Code)
	}
	if got := f.changes(); got != renew+"\n"+remove {
		t.Errorf("got %s", got)
	}
	if w := send(h, "/workers/cmp_9/token", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown: %d", w.Code)
	}

	// The value is only in this answer. A list that cannot be read must not take it away.
	answers[listWorkers] = `500 {"code":"internal"}`
	h, _, log := newUI(t, answers)
	w = send(h, "/workers/cmp_1/token", nil)
	has(t, "alone", w.Body.String(), joinValue, `href="/workers" data-close`)
	hasNot(t, "alone", w.Body.String(), "/workers/new", "without a worker", "cannot join")
	if w.Code != http.StatusOK || !strings.Contains(log.String(), "page after a new join token") || strings.Contains(log.String(), joinValue) {
		t.Errorf("alone: %d %s", w.Code, log)
	}
}

// says is what a worker answered about its scanners: NAME STATE DAY, or without a day.
func says(answers ...string) string {
	var all []string
	for _, a := range answers {
		p := append(strings.Fields(a), "null")
		if p[2] != "null" {
			p[2] = `"` + p[2] + `T10:00:00Z"`
		}
		all = append(all, `{"scanner":"`+p[0]+`","state":"`+p[1]+`","signature_time":`+p[2]+`}`)
	}
	return `,"scanner_states":[` + strings.Join(all, ",") + `]`
}

func TestScannersOfWorkers(t *testing.T) {
	const (
		silent = `,"in_contact":false,"last_used_at":"2026-12-28T11:00:00Z"`
		ending = `,"certificate_expires_at":"2027-01-02T12:00:00Z"`
	)
	for name, tt := range map[string]struct{ scanners, rest, want, amber string }{
		"ready":              {"clamav", says("clamav ready 2026-12-28"), "clamav Signatures 28 Dec 2026 Joined 28 Dec 2026, 12:59", ""},
		"too old":            {"clamav", says("clamav signatures_too_old 2026-12-24"), "clamav Signatures 24 Dec 2026 Signatures too old 28 Dec 2026, 12:59", "24 Dec 2026"},
		"undated":            {"macros", says("macros signatures_undated"), "macros Signatures without a date 28 Dec 2026, 12:59", ""},
		"not asked yet":      {"clamav", says("clamav not_ready"), "clamav Scanner not ready 28 Dec 2026, 12:59", ""},
		"one of two":         {"clamav yara", says("clamav ready 2026-12-28", "yara not_ready 2026-12-21"), "clamav Signatures 28 Dec 2026 yara Signatures 21 Dec 2026 Scanner not ready yara 28 Dec 2026, 12:59", ""},
		"every reason":       {"a b c", says("a signatures_too_old 2026-12-24", "b signatures_undated", "c not_ready"), "Scanner not ready c Signatures without a date: b Signatures too old: a 28 Dec 2026, 12:59", "24 Dec 2026"},
		"no contact":         {"clamav", silent + says("clamav signatures_too_old 2026-12-24"), "clamav Signatures 24 Dec 2026 No contact 28 Dec 2026, 12:00", ""},
		"expired":            {"clamav", `,"state":"expired","in_contact":false` + says("clamav not_ready 2026-12-24"), "clamav Signatures 24 Dec 2026 Certificate expired 28 Dec 2026, 12:59", ""},
		"not joined":         {"clamav", fresh + pending + says("clamav not_ready"), "clamav Waiting to join Join token works", ""},
		"certificate, ready": {"clamav", ending + says("clamav ready 2026-12-28"), "Certificate not renewed It ends on 2 Jan 2027", ""},
		"certificate, not":   {"clamav", ending + says("clamav not_ready"), "Scanner not ready Certificate ends on 2 Jan 2027", ""},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_1", "a", tt.scanners, tt.rest))})
		w := ask(h, "GET", "/workers")
		has(t, name, text(w), tt.want)
		if tt.amber != "" {
			has(t, name, w.Body.String(), `<small class="t-wait">Signatures `+tt.amber)
		} else {
			hasNot(t, name, w.Body.String(), `<small class="t-wait">`)
		}
	}
	for state, alone := range map[string]bool{"ready 2026-12-28": false, "not_ready": true, "signatures_too_old 2026-12-24": true} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_1", "a", "clamav", says("clamav ready 2026-12-28")), wrk("cmp_2", "b", "clamav", says("clamav "+state)))})
		if page := text(ask(h, "GET", "/workers?remove=cmp_1")); strings.Contains(page, "No other worker scans with clamav") != alone {
			t.Errorf("the other one is %s: %s", state, page)
		}
	}
}
