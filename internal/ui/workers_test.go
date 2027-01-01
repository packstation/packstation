package ui

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	anOperator  = `200 {"id":"u-1","name":"Ada Example","groups":[],"permissions":["audit:read","components:manage"]}`
	listWorkers = "GET /api/v1/components"
	addWorker   = "POST /api/v1/components"
	readWorker  = "GET /api/v1/components/cmp_1"
	nowScans    = readWorker + "/scans?state=running&limit=200"
	lastScans   = readWorker + "/scans?limit=20&state=ended"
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

// oneWorker has the answers for the page of the worker cmp_1, without any scans. more are pairs of a request and its answer.
func oneWorker(w string, more ...string) map[string]string {
	answers := map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(w), readWorker: "200 " + w, nowScans: noGrants, lastScans: noGrants}
	for pair := range slices.Chunk(more, 2) {
		answers[pair[0]] = pair[1]
	}
	return answers
}

func TestShowWorkers(t *testing.T) {
	const names = "clamav yara "
	for name, tt := range map[string]struct{ rest, list, page string }{ // page: the state, and the facts after the names of the scanners
		"healthy":            {"", "Joined Nothing " + names + "28 Dec 2026, 12:59", "Joined|Last contact 28 Dec 2026, 12:59 192.0.2.10 Certificate Until 20 Jan 2027 Events Show in Audit Scanning now Nothing"},
		"busy":               {`,"running_scans":2,"failed_scans":1`, "Joined 1 failed scan in 24 hours 2 scans " + names, "Joined 1 failed scan in 24 hours|Last contact"},
		"busy, one":          {`,"running_scans":1,"failed_scans":12`, "Joined 12 failed scans in 24 hours 1 scan " + names, "Joined 12 failed scans in 24 hours|Last contact"},
		"with a new token":   {pending, "Joined Join token works until 28 Dec 2026, 13:40 Nothing " + names + "28 Dec 2026, 12:59", "Joined Join token works until 28 Dec 2026, 13:40|Last contact"},
		"waiting":            {fresh + pending, "Waiting to join Join token works until 28 Dec 2026, 13:40 " + names, "Waiting to join Join token works until 28 Dec 2026, 13:40|Events Show in Audit"},
		"token over":         {fresh, "Join token expired " + names, "Join token expired|Events"},
		"expired":            {`,"state":"expired","in_contact":false,"certificate_expires_at":"2026-12-25T10:00:00Z","last_used_at":"2026-12-24T02:12:00Z"`, "Certificate expired Nothing " + names + "24 Dec 2026, 03:12", "Certificate expired|Last contact 24 Dec 2026, 03:12 192.0.2.10 Certificate Until 25 Dec 2026"},
		"no contact":         {`,"in_contact":false,"last_used_at":"2026-12-28T11:56:00Z"`, "No contact Nothing " + names + "28 Dec 2026, 12:56", "No contact|Last contact 28 Dec 2026, 12:56"},
		"just joined":        {`,"joined_at":"2026-12-28T11:55:00Z","last_used_at":null,"last_used_from":null`, "Joined Nothing " + names + "28 Dec 2026, 12:55", "Joined|Last contact 28 Dec 2026, 12:55 Certificate"},
		"never after that":   {`,"in_contact":false,"joined_at":"2026-12-28T11:00:00Z","last_used_at":null,"last_used_from":null`, "No contact Nothing " + names + "28 Dec 2026, 12:00", "No contact|Last contact 28 Dec 2026, 12:00 Certificate"},
		"seven days":         {`,"certificate_expires_at":"2027-01-04T12:00:00Z"`, "Joined Nothing " + names, "Joined|Last contact"},
		"fewer":              {`,"certificate_expires_at":"2027-01-04T11:59:59Z"`, "Certificate not renewed It expires on 4 Jan 2027 Nothing " + names, "Certificate not renewed It expires on 4 Jan 2027|Last contact"},
		"silent and expires": {`,"certificate_expires_at":"2027-01-02T12:00:00Z","last_used_at":"2026-12-27T12:00:00Z","in_contact":false`, "No contact Certificate expires on 2 Jan 2027 Nothing " + names + "27 Dec 2026, 13:00", "No contact Certificate expires on 2 Jan 2027|Last contact"},
	} {
		h, f, _ := newUI(t, oneWorker(wrk("cmp_1", "scanner-1", "clamav yara", tt.rest)))
		has(t, name, text(ask(h, "GET", "/workers")), "Last contact scanner-1 "+strings.TrimSpace(tt.list))
		f.got = nil
		page := text(ask(h, "GET", "/workers/cmp_1"))
		state, facts, _ := strings.Cut(tt.page, "|")
		has(t, name, page, "Workers scanner-1 "+state+" New join token Remove Scanners "+names+facts)
		if never := strings.Contains(tt.rest, `"waiting"`); never == strings.Contains(page, "Last scans") || never != (len(f.got) == 2) { // who asks, and the worker
			t.Errorf("%s: %d requests for %s", name, len(f.got), page)
		}
	}

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: grants(wrk("cmp_2", "b", "clamav", ""), wrk("cmp_1", "a", "clamav", pending))})
	page := ask(h, "GET", "/workers").Body.String()
	has(t, "links", page, `<a href="/workers" aria-current="page">Workers</a>`, `href="/workers/new"`, `<a class="row-link" href="/workers/cmp_1">`)
	hasNot(t, "links", page, "<dialog", "cannot join", "without a worker", "New join token", "Remove")
	if strings.Index(page, `id="cmp_1"`) > strings.Index(page, `id="cmp_2"`) {
		t.Error("not in the order of the names")
	}
	h, _, _ = newUI(t, oneWorker(wrk("cmp_1", "a", "clamav", "")))
	has(t, "page", ask(h, "GET", "/workers/cmp_1").Body.String(), `<a href="/workers" aria-current="page">Workers</a>`, `href="/workers/cmp_1?token"`, `href="/workers/cmp_1?remove"`, `href="/audit?actor=a&amp;actor_id=cmp_1&amp;actor_name=a"`)
	if w := ask(h, "GET", "/workers/cmp_9"); w.Code != http.StatusNotFound {
		t.Errorf("unknown: %d", w.Code)
	}

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anOperator, listWorkers: noGrants})
	has(t, "none", text(ask(h, "GET", "/workers")), "Add a worker No file is scanned without a worker")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAuditor, listWorkers: "403 " + refused, readWorker: "403 " + refused})
	for _, path := range []string{"/workers", "/workers/new", "/workers/cmp_1"} {
		w := ask(h, "GET", path)
		hasNot(t, path, w.Body.String(), `href="/workers"`)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestWorkersCannotJoin(t *testing.T) {
	f := &fake{t: t, answers: oneWorker(wrk("cmp_1", "a", "clamav", pending))}
	h := Handler(f, Options{Zone: testNow.Location()})
	page := ask(h, "GET", "/workers")
	has(t, "off", text(page), "Workers cannot join Set internal.listen and keysDir in the configuration")
	hasNot(t, "off", page.Body.String(), "/workers/new")
	page = ask(h, "GET", "/workers/cmp_1?token")
	has(t, "off, its page", page.Body.String(), `href="/workers/cmp_1?remove"`)
	hasNot(t, "off, its page", page.Body.String(), "New join token", "<dialog")
	f.answers[listWorkers] = noGrants
	hasNot(t, "off and none", text(ask(h, "GET", "/workers")), "without a worker")
	if w := ask(h, "GET", "/workers/new"); w.Header().Get("Location") != "/workers" {
		t.Errorf("form: %d", w.Code)
	}
}

func TestWorkerQuestions(t *testing.T) {
	const silent = `,"in_contact":false`
	question := func(query string, workers ...string) string {
		answers := oneWorker(workers[0])
		answers[listWorkers] = grants(workers...)
		h, _, _ := newUI(t, answers)
		page := ask(h, "GET", "/workers/cmp_1?"+query)
		has(t, query, page.Body.String(), "<dialog", `data-from="`+query+`"`, `id="`+query+`"`, `href="/workers/cmp_1" data-close`)
		all, _, _ := strings.Cut(text(page), " Scanner") // the facts follow
		_, all, _ = strings.Cut(all, " New join token Remove ")
		return all
	}
	one := wrk("cmp_1", "a", "clamav yara", "")
	for name, tt := range map[string]struct{ got, want string }{
		"new token":        {question("token", wrk("cmp_1", "a", "clamav", fresh+pending)), "New join token for a? This worker needs it to join The old token stops working New join token Back"},
		"token, joined":    {question("token", one), "New join token for a? Already joined. It only needs a token if you set it up again. New join token Back"},
		"token, expired":   {question("token", wrk("cmp_1", "a", "clamav", `,"state":"expired","in_contact":false`)), "New join token for a? This worker needs it to join again New join token Back"},
		"token, waiting":   {question("token", wrk("cmp_1", "a", "clamav", fresh)), "New join token for a? This worker needs it to join New join token Back"},
		"the only one":     {question("remove", one), "Remove a? It gets no more files to scan No other worker scans with clamav or yara Remove Keep"},
		"another for one":  {question("remove", one, wrk("cmp_2", "b", "clamav", "")), "Remove a? It gets no more files to scan No other worker scans with yara Remove Keep"},
		"another for both": {question("remove", one, wrk("cmp_2", "b", "yara clamav", "")), "Remove a? It gets no more files to scan Remove Keep"},
		"a silent one":     {question("remove", one, wrk("cmp_2", "b", "yara clamav", silent)), "Remove a? It gets no more files to scan No other worker scans with clamav or yara Remove Keep"},
		"one that waits":   {question("remove", one, wrk("cmp_2", "b", "yara clamav", fresh+pending)), "Remove a? It gets no more files to scan No other worker scans with clamav or yara Remove Keep"},
		"waiting":          {question("remove", wrk("cmp_1", "a", "clamav", fresh+pending)), "Remove a? Its join token stops working Remove Keep"},
		"expired":          {question("remove", wrk("cmp_1", "a", "clamav", `,"state":"expired","in_contact":false`)), "Remove a? Remove Keep"},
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
	const renew, remove = "POST /api/v1/components/cmp_1/join-token", "DELETE /api/v1/components/cmp_1"
	answers := oneWorker(wrk("cmp_1", "scanner-1", "clamav", ""), remove, "204", renew, `201 {"value":"`+joinValue+`","expires_at":"2026-12-28T13:00:00Z"}`)
	h, f, _ := newUI(t, answers)
	w := send(h, "/workers/cmp_1/token", nil)
	has(t, "new token", text(w), "Join token for scanner-1 "+joinValue+" Works once, within 1 hour, until 28 Dec 2026, 14:00 CET. Not shown again. Save it on the worker, in the file that PACKSTATION_WORKER_JOIN_TOKEN_FILE points to Copy")
	has(t, "new token", w.Body.String(), "data-secret", `data-from="token"`, `href="/workers/cmp_1" data-close`, "Last scans")
	if w := send(h, "/workers/cmp_1/remove", nil); w.Header().Get("Location") != "/workers" {
		t.Errorf("remove: %d", w.Code)
	}
	if got := f.changes(); got != renew+"\n"+remove {
		t.Errorf("got %s", got)
	}
	if w := send(h, "/workers/cmp_9/token", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown: %d", w.Code)
	}

	// The value is only in this answer. Scans that cannot be read must not take it away.
	answers[lastScans] = `500 {"code":"internal"}`
	h, _, log := newUI(t, answers)
	w = send(h, "/workers/cmp_1/token", nil)
	has(t, "alone", w.Body.String(), joinValue, `href="/workers/cmp_1" data-close`)
	hasNot(t, "alone", w.Body.String(), "Last scans", "?token", "?remove")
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
		amber  = `<span class="scanner t-wait">`
	)
	for name, tt := range map[string]struct {
		scanners, rest, list, page string
		old                        bool
	}{
		"ready":              {"clamav", says("clamav ready 2026-12-28"), "Joined Nothing clamav 2 hours old 28 Dec 2026, 12:59", "Scanner clamav Signatures 2 hours old 28 Dec 2026 Last contact", false},
		"too old":            {"clamav", says("clamav signatures_too_old 2026-12-24"), "Signatures too old Nothing clamav 4 days old 28 Dec", "Signatures 4 days old 24 Dec 2026", true},
		"undated":            {"macros", says("macros signatures_undated"), "Signatures without a date Nothing macros 28 Dec 2026, 12:59", "Scanner macros Last contact", false},
		"not asked yet":      {"clamav", says("clamav not_ready"), "Scanner not ready Nothing clamav 28 Dec 2026, 12:59", "Scanner clamav Last contact", false},
		"one of two":         {"clamav yara", says("clamav ready 2026-12-28", "yara not_ready 2026-12-21"), "Scanner not ready yara Nothing clamav yara clamav: 2 hours old yara: 7 days old 28 Dec", "Scanners clamav yara Signatures clamav: 2 hours old yara: 7 days old Last contact", false},
		"every reason":       {"a b c", says("a signatures_too_old 2026-12-24", "b signatures_undated", "c not_ready"), "Scanner not ready c Signatures without a date: b Signatures too old: a Nothing a b c a: 4 days old 28 Dec", "Signatures a: 4 days old Last contact", true},
		"no contact":         {"clamav", silent + says("clamav signatures_too_old 2026-12-24"), "No contact Nothing clamav 4 days old 28 Dec 2026, 12:00", "Signatures 4 days old", false},
		"expired":            {"clamav", `,"state":"expired","in_contact":false` + says("clamav not_ready 2026-12-24"), "Certificate expired Nothing clamav 4 days old", "Signatures 4 days old", false},
		"not joined":         {"clamav", fresh + pending + says("clamav not_ready"), "Waiting to join Join token works until 28 Dec 2026, 13:40 clamav", "Scanner clamav Events", false},
		"certificate, ready": {"clamav", ending + says("clamav ready 2026-12-28"), "Certificate not renewed It expires on 2 Jan 2027", "Certificate Until 2 Jan 2027", false},
		"certificate, not":   {"clamav", ending + says("clamav not_ready"), "Scanner not ready Certificate expires on 2 Jan 2027", "Certificate Until 2 Jan 2027", false},
	} {
		h, _, _ := newUI(t, oneWorker(wrk("cmp_1", "a", tt.scanners, tt.rest)))
		for path, want := range map[string]string{"/workers": tt.list, "/workers/cmp_1": tt.page} {
			w := ask(h, "GET", path)
			has(t, name+" "+path, text(w), want)
			if strings.Contains(w.Body.String(), amber) != tt.old {
				t.Errorf("%s %s: old signatures: %s", name, path, w.Body)
			}
		}
	}
	for state, alone := range map[string]bool{"ready 2026-12-28": false, "not_ready": true, "signatures_too_old 2026-12-24": true} {
		one := wrk("cmp_1", "a", "clamav", says("clamav ready 2026-12-28"))
		answers := oneWorker(one)
		answers[listWorkers] = grants(one, wrk("cmp_2", "b", "clamav", says("clamav "+state)))
		h, _, _ := newUI(t, answers)
		if page := text(ask(h, "GET", "/workers/cmp_1?remove")); strings.Contains(page, "No other worker scans with clamav") != alone {
			t.Errorf("the other one is %s: %s", state, page)
		}
	}
	for d, want := range map[time.Duration]string{-time.Minute: "Less than 1 hour old", 59 * time.Minute: "Less than 1 hour old", time.Hour: "1 hour old", 47 * time.Hour: "47 hours old", 48 * time.Hour: "2 days old"} {
		if got := ageOf(d); got != want {
			t.Errorf("%s: %q instead of %q", d, got, want)
		}
	}
}

// tried is an attempt on the page of its worker. file is a submission or null.
func tried(id, start, end, outcome, file, rest string) string {
	quote := func(s string) string {
		if s == "" {
			return "null"
		}
		return `"` + s + `"`
	}
	return `{"inspection_id":"` + id + `","attempt":1,"scanner":"clamav","started_at":"` + start + `","ended_at":` + quote(end) + `,"timeout_at":null,"outcome":` + quote(outcome) + `,"error":null,"bytes":2100000,"verdict":null,"submission":` + file + rest + `}`
}

func TestScansOfWorker(t *testing.T) {
	const (
		start, end = "2026-12-28T11:00:00Z", "2026-12-28T11:00:04Z"
		ofUma      = `{"id":"sub_1","filename":"in\u202evoice<b>.exe","uploader":{"id":"usr_1","name":"Uma","username":"uma.k","source":"https://sso"}}`
		mine       = `{"id":"sub_2","filename":"b.zip","uploader":{"id":"u-1","name":"Ada Example"}}`
		older      = readWorker + "/scans?cursor=n%2B1&limit=20&state=ended"
		failed     = readWorker + "/scans?limit=20&state=failed"
	)
	answers := oneWorker(wrk("cmp_1", "a", "clamav", ""),
		nowScans, grants(tried("job_1", "2026-12-28T11:54:00Z", "", "", ofUma, `,"attempt":2`), tried("job_2", "2026-12-28T11:59:40Z", "", "", "null", "")),
		lastScans, `200 {"next_cursor":"n+1","items":[`+strings.Join([]string{
			tried("job_3", start, end, "finished", ofUma, `,"verdict":"CLEAN"`), tried("job_4", start, end, "finished", mine, `,"verdict":"MALICIOUS"`),
			tried("job_5", start, end, "finished", "null", ""), tried("job_6", start, "2026-12-28T11:30:00Z", "failed", mine, `,"attempt":3,"error":"clamd <i> did not answer."`),
			tried("job_7", start, end, "returned", mine, ""), tried("job_8", start, end, "lost", mine, `,"error":"There was no answer in time."`), tried("job_9", start, end, "cancelled", "null", ""),
		}, ",")+`]}`,
		older, noGrants, failed, noGrants)
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/workers/cmp_1")
	const at = "28 Dec 2026, 12:00"
	has(t, "all", text(w), "For in[U&#43;202E]voice&lt;b&gt;.exe job_1 Uma uma.k 2.1 MB 6 min Attempt 2 No access to this file job_2 2.1 MB less than 1 min Last scans All Failed",
		"voice&lt;b&gt;.exe job_3 Uma uma.k Nothing found 4 s "+at, "b.zip job_4 You Malware found 4 s", "No access to this file job_5 Finished 4 s",
		"job_6 You Failed clamd &lt;i&gt; did not answer 30 min Attempt 3 28 Dec 2026, 12:30", "job_7 You Interrupted 4 s", "job_8 You Failed There was no answer in time 4 s", "job_9 Interrupted 4 s")
	has(t, "all", w.Body.String(), `href="/files/sub_1?scan=job_1#job_1"`, `data-live="/workers/cmp_1"`, `<a href="/workers/cmp_1#last" aria-current="page">All</a>`, `href="/workers/cmp_1?cursor=n%2B1#last">Older scans`)
	hasNot(t, "all", w.Body.String(), "Newest scans", "job_5#")

	w = ask(h, "GET", "/workers/cmp_1?cursor=n%2B1")
	has(t, "older", text(w), "Failed None Newest scans")
	has(t, "older", w.Body.String(), `data-live="/workers/cmp_1?cursor=n%2B1"`, `href="/workers/cmp_1#last">Newest scans`)
	w = ask(h, "GET", "/workers/cmp_1?failed=1")
	has(t, "failed", w.Body.String(), `<a href="/workers/cmp_1?failed=1#last" aria-current="page">Failed</a>`, `data-live="/workers/cmp_1?failed=1"`)
	hasNot(t, "failed", w.Body.String(), "Newest scans", "Older scans")

	answers[readWorker] = "200 " + wrk("cmp_1", "a", "clamav yara", "")
	has(t, "two scanners", text(ask(h, "GET", "/workers/cmp_1")), "No access to this file clamav job_2", "b.zip clamav job_4")

	answers[lastScans] = "403 " + refused
	if w := ask(h, "GET", "/workers/cmp_1"); w.Code != http.StatusForbidden {
		t.Errorf("without the right: %d", w.Code)
	}
}
