package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/filesystem"
	"github.com/packstation/packstation/internal/workflow"
)

// file adds a submission that waits for its scans.
func (p *port) file(content []byte, scanners ...string) (submission string) {
	p.Helper()
	ctx := p.Context()
	sum := sha256.Sum256(content)
	key := rand.Text()
	if err := p.store.Create(ctx, key, bytes.NewReader(content)); err != nil {
		p.Fatal(err)
	}
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) (err error) {
		for _, sql := range []string{
			"INSERT INTO users (id, issuer, subject, name) VALUES ('usr_file', 'i', 'file', 'Ada') ON CONFLICT DO NOTHING",
		} {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
		}
		submission, err = workflow.Create(ctx, tx, workflow.Submission{
			Source: audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_file", Name: "Ada", Source: "i"}, CorrelationID: "c"}, Filename: "a.zip", Destinations: []string{"central"},
		})
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($5, $1, $2, $3, $4)", submission, hex.EncodeToString(sum[:]), len(content), key, "obj_"+strings.TrimPrefix(submission, "sub_")); err != nil {
			return err
		}
		if err = queue.AddScans(ctx, tx, submission, scanners); err != nil {
			return err
		}
		return workflow.Move(ctx, tx, workflow.Step{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}, Submission: submission, To: workflow.Quarantined})
	})
	if err != nil {
		p.Fatal(err)
	}
	return submission
}

func (p *port) state(submission, want string) {
	p.Helper()
	var got string
	if err := p.db.QueryRow(p.Context(), "SELECT concat_ws(' ', state, state_reason) FROM submissions WHERE id = $1", submission).Scan(&got); err != nil {
		p.Fatal(err)
	}
	if !strings.HasPrefix(got, want) {
		p.Errorf("the state is %q, not %q", got, want)
	}
}

const jobs = "/internal/v1/jobs"

func (w *worker) take(want int) (path string, a answer) {
	w.Helper()
	return w.takeWith("clamav", `"works":true,"signature_time":"`+signed(0)+`"`, want)
}

// signed is the time of signatures that are this old.
func signed(age time.Duration) string { return time.Now().Add(-age).UTC().Format(time.RFC3339) }

// takeWith asks with what the worker says about its scanner.
func (w *worker) takeWith(scanner, says string, want int) (path string, a answer) {
	w.Helper()
	if says != "" {
		says = "," + says
	}
	a = w.send(w.cert, "POST", jobs, `{"scanners":[{"name":"`+scanner+`"`+says+`}]}`)
	expect(w.T, "take a job, "+scanner+says, a, want, "")
	return fmt.Sprintf("%s/%s/attempts/%v", jobs, text(a, "job_id"), a.body["attempt"]), a
}

// whole says whether the worker got a file that looks complete.
func (w *worker) whole(path string) bool {
	_, whole := w.read(path)
	return whole
}

func (w *worker) read(path string) (n int64, whole bool) {
	tr := &http.Transport{TLSClientConfig: pki.ClientTLS(w.ca.Certificate, func() (*tls.Certificate, error) { return w.cert, nil }, w.now), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	r, _ := http.NewRequestWithContext(w.Context(), "GET", w.url+path, nil)
	r.Header.Set(direct, "1")
	a, err := tr.RoundTrip(r)
	if err != nil {
		return 0, false
	}
	defer func() { _ = a.Body.Close() }()
	n, err = io.Copy(io.Discard, a.Body)
	return n, a.StatusCode == http.StatusOK && err == nil && n == a.ContentLength
}

func report(content []byte, change map[string]any) string {
	sum := sha256.Sum256(content)
	r := map[string]any{"verdict": "CLEAN", "digest": hex.EncodeToString(sum[:]), "bytes": len(content), "adapter_version": "1", "engine_version": "1.5.5", "signature_version": "28210", "signature_time": time.Now().Format(time.RFC3339)}
	for k, v := range change {
		if r[k] = v; v == nil {
			delete(r, k)
		}
	}
	data, _ := json.Marshal(r)
	return string(data)
}

func TestScanJob(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	w.take(204)
	content := make([]byte, 2*filePart+1)
	_, _ = rand.Read(content)
	sub := p.file(content, "clamav")
	path, a := w.take(200)
	if a.body["scanner"] != "clamav" || a.body["bytes"] != float64(len(content)) || a.body["attempt"] != 1.0 {
		t.Errorf("the job: %s", a.Body)
	}
	if strings.Contains(a.Body.String(), "a.zip") || strings.Contains(a.Body.String(), sub) {
		t.Errorf("a worker does not need to know this: %s", a.Body)
	}
	if a.body["seconds_left"] != p.scanTime.Seconds() {
		t.Errorf("%v seconds for the scan, not %v", a.body["seconds_left"], p.scanTime.Seconds())
	}
	p.state(sub, "INSPECTING")
	w.take(204) // nobody gets it twice

	got := w.send(w.cert, "GET", path+"/file", "")
	if got.Code != 200 || !bytes.Equal(got.Body.Bytes(), content) {
		t.Errorf("the file: %d with %d bytes", got.Code, got.Body.Len())
	}
	a = w.send(w.cert, "POST", path+"/extend", "")
	expect(t, "extend", a, 200, "")
	if until, err := time.Parse(time.RFC3339, text(a, "held_until")); err != nil || time.Until(until) < 4*time.Minute {
		t.Errorf("held until %v, %v", until, err)
	}
	expect(t, "result", w.send(w.cert, "POST", path+"/result", report(content, nil)), 204, "")
	p.state(sub, "PENDING_RELEASE")
	for _, late := range []answer{
		w.send(w.cert, "POST", path+"/result", report(content, nil)), w.send(w.cert, "POST", path+"/extend", ""),
		w.send(w.cert, "POST", path+"/failure", `{"message":"x"}`), w.send(w.cert, "GET", path+"/file", ""),
	} {
		expect(t, "after the result", late, 409, "not_held")
	}
	e := p.events("submission.scan")
	if len(e) != 1 || e[0].Actor.ID != w.id || e[0].Details["verdict"] != "CLEAN" {
		t.Errorf("recorded: %+v", e)
	}
}

// heldStore is a store whose files wait until they are allowed to go on.
type heldStore struct {
	storage.Store
	opened, goOn chan struct{}
}

type heldFile struct {
	io.ReadCloser
	s *heldStore
}

func (s *heldStore) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	f, err := s.Store.Open(ctx, key)
	s.opened <- struct{}{}
	return heldFile{f, s}, err
}

func (f heldFile) Read(p []byte) (int, error) { <-f.s.goOn; return f.ReadCloser.Read(p) }

func TestOneDownloadForEachJob(t *testing.T) {
	p := newPort(t)
	s := &heldStore{p.store, make(chan struct{}, 99), make(chan struct{})}
	p.store = s
	p.start()
	w := p.joined("scan-1")
	content := []byte("file")
	p.file(content, "clamav")
	p.file(content, "clamav")
	first, _ := w.take(200)
	second, _ := w.take(200)
	done := make(chan answer, 2)
	for _, path := range []string{first, second} { // another job does not wait
		go func() { done <- w.send(w.cert, "GET", path+"/file", "") }()
		<-s.opened
	}
	a := w.send(w.cert, "GET", first+"/file", "")
	expect(t, "the same file again", a, 429, "too_many_attempts")
	if a.Header().Get("Retry-After") != "1" {
		t.Errorf("Retry-After: %q", a.Header().Get("Retry-After"))
	}
	close(s.goOn)
	for range 2 {
		if got := <-done; got.Code != 200 || got.Body.String() != "file" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
	}
	if got := w.send(w.cert, "GET", first+"/file", ""); got.Code != 200 {
		t.Errorf("after that: %d", got.Code)
	}
}

func (p *port) cancel(submission string) {
	p.Helper()
	err := pgx.BeginFunc(p.Context(), p.db, func(tx pgx.Tx) error {
		by := audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_file", Name: "Ada", Source: "i"}, CorrelationID: "c"}
		return workflow.Move(p.Context(), tx, workflow.Step{Source: by, Submission: submission, To: workflow.Cancelled})
	})
	if err != nil {
		p.Fatal(err)
	}
}

// gone is a store whose file disappears, or its content does, just before it is opened.
type gone struct {
	storage.Store
	first func()
	empty bool
}

func (s gone) Open(context.Context, string) (io.ReadCloser, error) {
	s.first()
	if s.empty {
		return io.NopCloser(strings.NewReader("")), nil
	}
	return nil, storage.ErrNotFound
}

// A cancelled file can be deleted while a worker asks for it. That is no reason for an error in the log. A changed file
// always is one.
func TestCancelledBeforeTheFileIsOpen(t *testing.T) {
	for _, empty := range []bool{false, true} {
		p := newPort(t)
		var sub string
		good := p.store
		p.store = gone{good, func() { p.cancel(sub) }, empty}
		p.start()
		w := p.joined("scan-1")
		p.store = good
		sub = p.file([]byte("file"), "clamav")
		path, _ := w.take(200)
		if w.whole(path + "/file") {
			t.Error("the worker got a complete file")
		}
		p.state(sub, "CANCELLED")
		if log := p.log.String(); strings.Contains(log, "level=ERROR") != empty {
			t.Errorf("log: %s", log)
		}
	}
}

// The uploader cancels while a worker scans the file.
func TestCancelledDuringAScan(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	sub := p.file([]byte("file"), "clamav")
	path, _ := w.take(200)
	p.cancel(sub)
	expect(t, "read", w.send(w.cert, "GET", path+"/file", ""), 409, "not_held")
	expect(t, "result", w.send(w.cert, "POST", path+"/result", report([]byte("file"), nil)), 409, "not_held")
	p.state(sub, "CANCELLED")
}

// Sizes at which the last part is empty, complete or only just begun.
func TestFileSizes(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	for _, size := range []int{0, 1, filePart - 1, filePart, filePart + 1, 2 * filePart} {
		content := bytes.Repeat([]byte{7}, size)
		p.file(content, "clamav")
		path, _ := w.take(200)
		if got := w.send(w.cert, "GET", path+"/file", ""); got.Code != 200 || !bytes.Equal(got.Body.Bytes(), content) {
			t.Errorf("%d bytes: %d with %d bytes", size, got.Code, got.Body.Len())
		}
		expect(t, "result", w.send(w.cert, "POST", path+"/result", report(content, nil)), 204, "")
	}
}

func TestJobOfAnotherWorker(t *testing.T) {
	p := newPort(t)
	w, other := p.joined("scan-1"), p.joined("scan-2")
	content := []byte("file")
	sub := p.file(content, "clamav")
	path, _ := w.take(200)
	next := strings.TrimSuffix(path, "1") + "2"
	for name, try := range map[string]struct {
		w    *worker
		path string
	}{"another worker": {other, path}, "another attempt": {w, next}, "a job that does not exist": {w, jobs + "/job_x/attempts/1"}} {
		expect(t, name+" reads", try.w.send(try.w.cert, "GET", try.path+"/file", ""), 409, "not_held")
		expect(t, name+" extends", try.w.send(try.w.cert, "POST", try.path+"/extend", ""), 409, "not_held")
		expect(t, name+" fails", try.w.send(try.w.cert, "POST", try.path+"/failure", `{"message":"x"}`), 409, "not_held")
		expect(t, name+" sends a result", try.w.send(try.w.cert, "POST", try.path+"/result", report(content, nil)), 409, "not_held")
	}
	p.state(sub, "INSPECTING")
	if !strings.Contains(p.log.String(), "does not hold the job") || !strings.Contains(p.log.String(), other.id) {
		t.Error("the log does not name the other worker")
	}
	for _, bad := range []string{jobs + "/job_x/attempts/0x1/extend", jobs + "/job_x/attempts/-1/extend", jobs + "/job_x/attempts/99999999999/extend", jobs + "/x%20y/attempts/1/extend"} {
		a := w.send(w.cert, "POST", bad, "")
		if a.Code != 404 {
			t.Errorf("%s: %d", bad, a.Code)
		}
	}
	expect(t, "the right one", w.send(w.cert, "POST", path+"/result", report(content, nil)), 204, "")
}

// policy puts a policy in force that has these scanners, with this age of their signatures.
func (p *port) policy(scanners, age string) {
	p.Helper()
	document := "scanners:\n"
	for name := range strings.SplitSeq(scanners, ", ") {
		document += "  " + name + ": {maxSignatureAge: " + age + ", maxResultAge: 72h, suspicious: deny, unknown: deny}\n"
	}
	if _, err := p.db.Exec(p.Context(), "INSERT INTO policy_versions (version, document) SELECT coalesce(max(version), 0) + 1, $1 FROM policy_versions",
		document+"default: review\nexpireAfter: 24h\n"); err != nil {
		p.Fatal(err)
	}
}

// untouched checks that a file waits as if no worker had asked for it.
func (p *port) untouched(submission string) {
	p.Helper()
	p.state(submission, "QUARANTINED")
	var attempts int
	if err := p.db.QueryRow(p.Context(), "SELECT sum(attempts) FROM jobs WHERE submission_id = $1", submission).Scan(&attempts); err != nil || attempts != 0 {
		p.Errorf("%d attempts, %v", attempts, err)
	}
}

// A scan with old signatures would not count, so the file waits for a worker that has newer ones.
func TestFilesWaitForAScanner(t *testing.T) {
	p := newPort(t)
	w, behind := p.joined("scan-1"), p.joined("scan-2")
	sub := p.file([]byte("x"), "clamav")
	for _, says := range []string{
		`"works":true,"signature_time":"` + signed(48*time.Hour+time.Minute) + `"`, `"works":true`, `"works":true,"signature_time":null`,
		`"works":false,"signature_time":"` + signed(0) + `"`, `"works":false`, `"signature_time":"` + signed(0) + `"`, "",
	} {
		behind.takeWith("clamav", says, 204)
	}
	p.untouched(sub)
	p.later(49 * time.Hour) // of this process. An evaluation uses the clock of the database.
	path, _ := w.takeWith("clamav", `"works":true,"signature_time":"`+signed(48*time.Hour-time.Minute)+`"`, 200)
	expect(t, "the result", w.send(w.cert, "POST", path+"/result", report([]byte("x"), nil)), 204, "")
	p.state(sub, "PENDING_RELEASE")
}

func TestThePolicyDecidesWhichSignaturesAreTooOld(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	sub := p.file([]byte("x"), "clamav")
	day := `"works":true,"signature_time":"` + signed(24*time.Hour) + `"`
	p.policy("clamav", "12h")
	w.takeWith("clamav", day, 204)
	p.untouched(sub)
	p.policy("clamav", "25h")
	w.takeWith("clamav", day, 200)

	p.file([]byte("y"), "clamav")
	p.policy("clamav", "12h")
	w.takeWith("clamav", day, 204)
	p.policy("clamav", "any")
	w.takeWith("clamav", `"works":false`, 204)
	w.takeWith("clamav", `"works":true`, 200)

	p.file([]byte("z"), "clamav")
	p.policy("second", "12h")
	w.takeWith("clamav", day, 200)
}

// shows checks what the API says about the scanners of a worker, alone and in the list.
func (w *worker) shows(state string, signatures any) {
	w.Helper()
	want := fmt.Sprintf("[map[scanner:clamav signature_time:%v state:%s]]", signatures, state)
	if got := fmt.Sprint(call(w.T, w.public, admin, "GET", components+"/"+w.id, "").body["scanner_states"]); got != want {
		w.Errorf("the worker shows %s, not %s", got, want)
	}
	for _, c := range call(w.T, w.public, admin, "GET", components, "").items() {
		if c := c.(map[string]any); c["id"] == w.id && fmt.Sprint(c["scanner_states"]) != want {
			w.Errorf("the list shows %v, not %s", c["scanner_states"], want)
		}
	}
}

func TestStatesOfAScanner(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	now, day := signed(0), signed(24*time.Hour)
	w.shows("not_ready", nil)
	w.takeWith("clamav", `"works":true,"signature_time":"`+now+`"`, 204)
	w.shows("ready", now)
	row := func() (version string) {
		if err := p.db.QueryRow(t.Context(), "SELECT xmin::text FROM components WHERE id = $1", w.id).Scan(&version); err != nil {
			t.Fatal(err)
		}
		return version
	}
	before := row()
	w.takeWith("clamav", `"works":true,"signature_time":"`+now+`"`, 204)
	if row() != before {
		t.Error("the same answer is written again")
	}
	w.takeWith("clamav", `"works":false,"signature_time":"`+now+`"`, 204)
	w.shows("not_ready", now)
	w.takeWith("clamav", `"works":true`, 204)
	w.shows("signatures_undated", nil)
	w.takeWith("clamav", `"works":true,"signature_time":"`+day+`"`, 204)
	w.shows("ready", day)
	p.policy("clamav", "12h")
	w.shows("signatures_too_old", day)
	p.policy("clamav", "any")
	w.shows("ready", day)
	created := call(t, p.public, admin, "POST", components, `{"kind":"worker","name":"scan-2","scanners":["clamav"]}`)
	if got := fmt.Sprint(created.body["scanner_states"]); got != "[map[scanner:clamav signature_time:<nil> state:not_ready]]" {
		t.Errorf("a new worker shows %s", got)
	}
}

// missing checks which scanners the file waits for.
func (p *port) missing(what, sub, want string) {
	p.Helper()
	if got := fmt.Sprint(call(p.T, p.public, admin, "GET", submissions+"/"+sub, "").body["missing_scanners"]); got != want {
		p.Errorf("%s: %s, not %s", what, got, want)
	}
}

// Shipments warns an admin if new files wait because a scanner is not ready.
func TestScannersNotReady(t *testing.T) {
	p := newPort(t)
	is := func(what, want string) {
		t.Helper()
		for _, query := range []string{"", "?max=1&releasable=true&state=PENDING_RELEASE"} {
			a := call(t, p.public, admin, "GET", submissions+"/counts"+query, "")
			expect(t, what, a, 200, "")
			if got := fmt.Sprint(a.body["scanners_not_ready"]); got != want {
				t.Errorf("%s: %s, want %s", what, got, want)
			}
		}
	}
	set := func(w *worker, sql string, args ...any) {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET "+sql+" WHERE id = $1", append([]any{w.id}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	p.policy("second, clamav", "48h")
	is("no worker", "[clamav second]")
	w, other := p.joined("scan-1"), p.joined("scan-2")
	set(w, "scanners = '{clamav,second,third}'")
	is("no worker has said anything", "[clamav second]")
	says := func(second string) {
		t.Helper()
		expect(t, "ask", w.send(w.cert, "POST", jobs, `{"scanners":[{"name":"clamav","works":true,"signature_time":"`+signed(0)+`"},{"name":"second",`+second+`},{"name":"third","works":false}]}`), 204, "")
	}
	says(`"works":false,"signature_time":"` + signed(0) + `"`)
	is("one does not work, and one that does not work is not in the policy", "[second]")
	says(`"works":true`)
	is("signatures without a date", "[second]")
	says(`"works":true,"signature_time":"` + signed(49*time.Hour) + `"`)
	is("old signatures", "[second]")
	says(`"works":true,"signature_time":"` + signed(47*time.Hour) + `"`)
	is("all are ready", "[]")
	other.takeWith("clamav", `"works":false`, 204)
	is("one of two workers is ready", "[]")
	set(w, "used_at = now() - interval '181 seconds'")
	is("a worker is off, and the other one is not ready", "[clamav second]")
	other.take(204)
	is("the other one is ready", "[second]")
	p.policy("clamav", "48h")
	is("the policy does not need it any more", "[]")
	expect(t, "remove", call(t, p.public, admin, "DELETE", components+"/"+other.id, ""), 204, "")
	is("the worker was removed", "[clamav]")

	for who, role := range map[string]string{"bob:leads": "releaser", "ada:staff": "submitter"} {
		_, group, _ := strings.Cut(who, ":")
		expect(t, "grant "+role, call(t, p.public, admin, "POST", "/api/v1/grants", `{"role":"`+role+`","group":"`+group+`"}`), 201, "")
		a := call(t, p.public, who, "GET", submissions+"/counts", "")
		expect(t, role, a, 200, "")
		if _, there := a.body["scanners_not_ready"]; there {
			t.Errorf("a %s sees which scanners are not ready", role)
		}
	}
}

func TestWaitingForAScanner(t *testing.T) {
	p := newPort(t)
	content := []byte("x")
	sub := p.file(content, "clamav")
	waits := func(what string, want bool) {
		t.Helper()
		p.missing(what, sub, map[bool]string{true: "[clamav]", false: "[]"}[want])
	}
	says := func(w *worker, what string) {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET said = $2::text::jsonb WHERE id = $1", w.id, `{"clamav":{"works":true,"signature_time":"`+what+`"}}`); err != nil {
			t.Fatal(err)
		}
	}
	waits("without a worker", true)
	w, other := p.joined("scan-1"), p.joined("scan-2")
	waits("nobody has asked", true)
	says(w, signed(49*time.Hour))
	waits("old signatures", true)
	says(other, signed(0))
	waits("another worker is ready", false)
	last := func(ago string) {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET used_at = now() - $2::text::interval WHERE id = $1", other.id, ago); err != nil {
			t.Fatal(err)
		}
	}
	last("181 seconds")
	waits("it has no contact", true)
	last("170 seconds")
	waits("it has contact again", false)
	ends := func(in string) {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET certificate_expires_at = now() + $2::text::interval WHERE id = $1", other.id, in); err != nil {
			t.Fatal(err)
		}
	}
	ends("-1 second")
	waits("its certificate has expired", true)
	ends("1 hour")
	path, _ := other.take(200)
	says(other, signed(49*time.Hour))
	waits("a scan is running", false)
	expect(t, "return", other.send(other.cert, "POST", path+"/return", ""), 204, "")
	p.state(sub, "INSPECTING")
	waits("the scan was interrupted", true)
	if _, err := p.db.Exec(t.Context(), "UPDATE jobs SET run_after = now()"); err != nil {
		t.Fatal(err)
	}
	path, _ = other.take(200)
	expect(t, "the result", other.send(other.cert, "POST", path+"/result", report(content, nil)), 204, "")
	waits("after the scan", false)
	for _, sql := range []string{
		"INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) SELECT 'aut_1', id, 'r', now() + interval '1 day' FROM evaluations WHERE submission_id = $1",
		"INSERT INTO jobs (id, submission_id, uploader, kind, authorization_id) VALUES ('job_copy', $1, 'usr_file', 'release', 'aut_1')",
	} {
		if _, err := p.db.Exec(t.Context(), sql, sub); err != nil {
			t.Fatal(err)
		}
	}
	waits("a release waits", false)
	for _, s := range call(t, p.public, admin, "GET", submissions, "").items() {
		if _, there := s.(map[string]any)["missing_scanners"]; there {
			t.Error("it is in the list")
		}
	}
}

func TestSignaturesThatAreTooOldAfterTheScan(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	content := []byte("x")
	sub := p.file(content, "clamav")
	old := map[string]any{"signature_time": signed(49 * time.Hour)}
	for range 2 {
		path, _ := w.take(200)
		expect(t, "the result", w.send(w.cert, "POST", path+"/result", report(content, old)), 204, "")
		p.state(sub, "QUARANTINED")
		w.takeWith("clamav", `"works":true,"signature_time":"`+signed(49*time.Hour)+`"`, 204)
	}
	path, _ := w.take(200)
	expect(t, "the last result", w.send(w.cert, "POST", path+"/result", report(content, old)), 204, "")
	p.state(sub, "INSPECTION_FAILED")
	w.take(204)
}

func TestWorkerWithOneScannerReady(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET scanners = '{clamav,second}' WHERE id = $1", w.id); err != nil {
		t.Fatal(err)
	}
	p.policy("clamav, second", "48h")
	asks := func(clamav, second time.Duration, want string) {
		t.Helper()
		a := w.send(w.cert, "POST", jobs, fmt.Sprintf(`{"scanners":[{"name":"clamav","works":true,"signature_time":%q},{"name":"second","works":true,"signature_time":%q}]}`, signed(clamav), signed(second)))
		if got := text(a, "scanner"); got != want {
			t.Errorf("signatures of %v and %v: %d, a scan for %q, not %q", clamav, second, a.Code, got, want)
		}
	}
	const tooOld = 49 * time.Hour
	sub := p.file([]byte("x"), "clamav", "second")
	asks(tooOld, tooOld, "")
	p.untouched(sub)
	p.missing("no scanner is ready", sub, "[clamav second]")
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET said = jsonb_set(said, '{second,signature_time}', to_jsonb(now()))"); err != nil {
		t.Fatal(err)
	}
	p.missing("both scans wait, and one scanner is ready", sub, "[clamav]")
	asks(tooOld, 0, "second")
	asks(tooOld, 0, "") // only the scan for the other one is left
	p.missing("one scan runs, and the other one waits", sub, "[clamav]")
	asks(0, tooOld, "clamav")
	p.file([]byte("y"), "clamav", "second")
	asks(0, tooOld, "clamav")
	asks(0, tooOld, "")
}

// The policy page warns if maybe nobody looks for malware.
func TestNoMalwareScanner(t *testing.T) {
	const (
		block     = "clamav: {maxSignatureAge: any, maxResultAge: 72h, suspicious: deny, unknown: deny}"
		rest      = "}\ndefault: review\nexpireAfter: 24h\n"
		one       = "scanners: {" + block + rest
		automatic = "rules: [{name: builds, to: {uploader: true, destinations: [central]}, action: release}]\n"
	)
	two := "scanners: {" + block + ", " + strings.Replace(block, "clamav", "second", 1) + rest
	p := newPort(t)
	p.policy("clamav", "any")
	warns := func(what string, want bool, documents ...string) {
		t.Helper()
		for _, document := range documents {
			a := call(t, p.public, admin, "POST", policyPath+"/preview", document)
			expect(t, what, a, 200, "")
			if a.body["no_malware_scanner"] != want {
				t.Errorf("%s: %v, not %v, for %s", what, a.body["no_malware_scanner"], want, document)
			}
		}
	}
	inForce := func(what string, want bool) {
		t.Helper()
		if got := call(t, p.public, admin, "GET", policyPath, "").body["no_malware_scanner"]; got != want {
			t.Errorf("%s, in force: %v, not %v", what, got, want)
		}
	}
	const yes, no = `"works":true,"finds_malware":true`, `"works":true,"finds_malware":false`

	warns("no worker", false, one, two)
	warns("no worker", true, one+automatic)
	w, other := p.joined("scan-1"), p.joined("scan-2")
	warns("nothing said yet", false, one)
	warns("nothing said yet", true, one+automatic)
	w.takeWith("clamav", `"works":true`, 204)
	warns("from a worker that does not say it", false, one)
	w.takeWith("clamav", no, 204)
	warns("a no", true, one, two, one+automatic)
	inForce("a no", true)
	w.takeWith("clamav", yes, 204)
	warns("a yes, the other worker has said nothing", false, one, two, one+automatic, two+automatic)
	inForce("a yes", false)
	other.takeWith("clamav", no, 204)
	warns("a yes and a no", true, one, one+automatic)

	lost := func(w *worker) {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET used_at = now() - interval '1 hour' WHERE id = $1", w.id); err != nil {
			t.Fatal(err)
		}
	}
	lost(other)
	warns("the no has no contact", false, one, one+automatic)
	lost(w)
	warns("nobody has contact", true, one)
	other.takeWith("clamav", yes, 204)
	warns("only a yes has contact", false, one)

	// A scanner that is not in the policy finds malware, and the one in the policy does not.
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET scanners = '{second}', said = '{}' WHERE id = $1", w.id); err != nil {
		t.Fatal(err)
	}
	w.takeWith("second", no, 204)
	warns("another scanner finds it", false, one, two)
	warns("another scanner finds it", true, strings.ReplaceAll(one, "clamav", "second"))
	lost(other)
	warns("only a worker without this scanner has contact", false, one+automatic)
	expect(t, "remove", call(t, p.public, admin, "DELETE", components+"/"+other.id, ""), 204, "")
	warns("it was removed", false, one)
	warns("it was removed", true, two)
}

// The list of scanners in the policy, in a preview and after a save.
func TestScannersOfThePolicy(t *testing.T) {
	p := newPort(t)
	p.policy("clamav, second", "48h")
	w, other := p.joined("scan-1"), p.joined("scan-2")
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET scanners = '{acme}' WHERE id = $1", other.id); err != nil {
		t.Fatal(err)
	}
	signatures := signed(49 * time.Hour)
	w.takeWith("clamav", `"works":true,"finds_malware":true,"signature_time":"`+signatures+`"`, 204)
	other.takeWith("acme", `"works":true,"finds_malware":false`, 204)
	scanners := func(a answer) string {
		t.Helper()
		expect(t, "answer", a, 200, "")
		list, err := json.Marshal(a.body["scanners"])
		if err != nil {
			t.Fatal(err)
		}
		return string(list)
	}
	entry := func(name string, inPolicy bool, state, signatures string, workers, ready int, malware string) string {
		return fmt.Sprintf(`{"finds_malware":%s,"in_policy":%v,"name":%q,"signature_time":%s,"state":%q,"workers":%d,"workers_ready":%d}`, malware, inPolicy, name, signatures, state, workers, ready)
	}
	at := `"` + signatures + `"`
	inForce := "[" + strings.Join([]string{
		entry("acme", false, "ready", "null", 1, 1, "false"),
		entry("clamav", true, "signatures_too_old", at, 1, 0, "true"),
		entry("second", true, "no_worker", "null", 0, 0, "null"),
	}, ",") + "]"
	if got := scanners(call(t, p.public, admin, "GET", policyPath, "")); got != inForce {
		t.Errorf("in force: %s\nwant %s", got, inForce)
	}
	draft := "scanners:\n  acme: {maxSignatureAge: 1d, maxResultAge: any, suspicious: review, unknown: review}\ndefault: review\nexpireAfter: 24h\n"
	changed := "[" + entry("acme", true, "signatures_undated", "null", 1, 0, "false") + "," + entry("clamav", false, "ready", at, 1, 1, "true") + "]"
	if got := scanners(call(t, p.public, admin, "POST", policyPath+"/preview", draft)); got != changed {
		t.Errorf("preview: %s\nwant %s", got, changed)
	}
	if got := scanners(call(t, p.public, admin, "GET", policyPath, "")); got != inForce {
		t.Errorf("after the preview: %s", got)
	}
	version := text(call(t, p.public, admin, "GET", policyPath, ""), "version")
	if got := scanners(call(t, p.public, admin, "PUT", policyPath+"?replaces="+version, draft)); got != changed {
		t.Errorf("after the save: %s", got)
	}
}

// A worker that has just started does not know yet whether its scanner finds malware. That does not delete its last answer.
func TestLastAnswerAboutMalware(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET scanners = '{clamav,second}' WHERE id = $1", w.id); err != nil {
		t.Fatal(err)
	}
	said := func(what, want string) (row string) {
		t.Helper()
		var got string
		if err := p.db.QueryRow(t.Context(), "SELECT said::text, xmin::text FROM components WHERE id = $1", w.id).Scan(&got, &row); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
		return row
	}
	says := func(body string) {
		t.Helper()
		expect(t, body, w.send(w.cert, "POST", jobs, `{"scanners":[`+body+`]}`), 204, "")
	}
	says(`{"name":"clamav","works":true}`)
	said("no answer yet", `{"clamav": {"works": true, "finds_malware": null, "signature_time": null}}`)
	says(`{"name":"clamav","works":true,"finds_malware":true}`)
	said("a yes", `{"clamav": {"works": true, "finds_malware": true, "signature_time": null}}`)
	says(`{"name":"clamav","works":false}`)
	before := said("after a start", `{"clamav": {"works": false, "finds_malware": true, "signature_time": null}}`)
	says(`{"name":"clamav","works":false}`)
	says(`{"name":"clamav","works":false,"finds_malware":null}`)
	if said("the same again", `{"clamav": {"works": false, "finds_malware": true, "signature_time": null}}`) != before {
		t.Error("the same answer is written again")
	}
	says(`{"name":"clamav","works":true,"finds_malware":false}`)
	said("a no", `{"clamav": {"works": true, "finds_malware": false, "signature_time": null}}`)
	says(`{"name":"second","works":true,"finds_malware":true}`)
	said("only about the other one", `{"clamav": {"works": false, "finds_malware": false}, "second": {"works": true, "finds_malware": true, "signature_time": null}}`)
}

func TestScannerOfAnotherWorker(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	p.file([]byte("x"), "second")
	w.take(204)
	expect(t, "another scanner", w.send(w.cert, "POST", jobs, `{"scanners":[{"name":"clamav","works":true},{"name":"second"}]}`), 403, "forbidden")
	expect(t, "no scanner", w.send(w.cert, "POST", jobs, `{"scanners":[]}`), 422, "invalid")
	expect(t, "the same again", w.send(w.cert, "POST", jobs, `{"scanners":[{"name":"second"}]}`), 403, "forbidden")
	if e := p.events("job.take"); len(e) != 1 || e[0].Result != audit.Refused || e[0].Actor.ID != w.id {
		t.Errorf("recorded: %+v", e)
	}
	other := p.joined("scan-2")
	expect(t, "another worker", other.send(other.cert, "POST", jobs, `{"scanners":[{"name":"second"}]}`), 403, "forbidden")
	if e := p.events("job.take"); len(e) != 2 {
		t.Errorf("recorded for two workers: %+v", e)
	}
}

func TestWrongResults(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	content := []byte("file")
	sub := p.file(content, "clamav")
	path, _ := w.take(200)
	many := make([]string, 101)
	for i := range many {
		many[i] = "x"
	}
	for name, tt := range map[string]struct {
		field  string
		change map[string]any
	}{
		"no verdict":               {"verdict", map[string]any{"verdict": nil}},
		"an error":                 {"verdict", map[string]any{"verdict": "ERROR"}},
		"clean with a finding":     {"verdict", map[string]any{"findings": []any{map[string]any{"code": "Eicar"}}}},
		"clean with a gap":         {"verdict", map[string]any{"coverage_gaps": []string{"macros"}}},
		"a finding without a code": {"findings", map[string]any{"verdict": "MALICIOUS", "findings": []any{map[string]any{"code": ""}}}},
		"a line break":             {"findings", map[string]any{"verdict": "MALICIOUS", "findings": []any{map[string]any{"code": "a\nb"}}}},
		"a long code":              {"findings", map[string]any{"verdict": "MALICIOUS", "findings": []any{map[string]any{"code": strings.Repeat("a", 201)}}}},
		"a long summary":           {"findings", map[string]any{"verdict": "MALICIOUS", "findings": []any{map[string]any{"code": "a", "summary": strings.Repeat("a", 501)}}}},
		"a long type":              {"findings", map[string]any{"verdict": "SUSPICIOUS", "findings": []any{map[string]any{"code": "a", "type": strings.Repeat("a", 51)}}}},
		"a line break in a type":   {"findings", map[string]any{"verdict": "SUSPICIOUS", "findings": []any{map[string]any{"code": "a", "type": "a\nb"}}}},
		"unsupported, no gap":      {"verdict", map[string]any{"verdict": "UNSUPPORTED"}},
		"unsupported, a finding":   {"verdict", map[string]any{"verdict": "UNSUPPORTED", "coverage_gaps": []string{"a"}, "findings": []any{map[string]any{"code": "a"}}}},
		"many gaps":                {"coverage_gaps", map[string]any{"verdict": "UNKNOWN", "coverage_gaps": many}},
		"no digest":                {"digest", map[string]any{"digest": nil}},
		"negative":                 {"bytes", map[string]any{"bytes": -1}},
		"no adapter":               {"adapter_version", map[string]any{"adapter_version": nil}},
		"control character":        {"engine_version", map[string]any{"engine_version": "a\u0007"}},
		"long version":             {"signature_version", map[string]any{"signature_version": strings.Repeat("a", 101)}},
		"from the future":          {"signature_time", map[string]any{"signature_time": time.Now().Add(25 * time.Hour).Format(time.RFC3339)}},
		"below the year 0 in UTC":  {"signature_time", map[string]any{"signature_time": "0000-01-01T00:00:00+10:00"}},
		"above 9999 in UTC":        {"signature_time", map[string]any{"signature_time": "9999-12-31T23:59:59-10:00"}},
	} {
		a := w.send(w.cert, "POST", path+"/result", report(content, tt.change))
		expect(t, name, a, 422, "invalid")
		if !strings.Contains(a.Body.String(), `"field":"`+tt.field+`"`) {
			t.Errorf("%s: the answer does not name %s: %s", name, tt.field, a.Body)
		}
	}
	p.state(sub, "INSPECTING") // the worker still holds the job
	for _, m := range []string{"", "a\nb", strings.Repeat("a", 501)} {
		data, _ := json.Marshal(map[string]string{"message": m})
		expect(t, "a failure", w.send(w.cert, "POST", path+"/failure", string(data)), 422, "invalid")
	}
	a := w.send(w.cert, "POST", path+"/result", report([]byte("another file"), nil))
	expect(t, "another file", a, 422, "invalid")
	expect(t, "after that", w.send(w.cert, "POST", path+"/result", report(content, nil)), 409, "not_held")
	next, a := w.take(200)
	if a.body["attempt"] != 2.0 {
		t.Errorf("the attempt is %v", a.body["attempt"])
	}
	expect(t, "malware", w.send(w.cert, "POST", next+"/result", report(content, map[string]any{"verdict": "MALICIOUS", "findings": []any{map[string]any{"code": "Eicar"}}})), 204, "")
	p.state(sub, "REJECTED clamav found malware.")
}

func TestFailedScans(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	sub := p.file([]byte("x"), "clamav")
	for i := range 3 {
		p.state(sub, map[bool]string{true: "QUARANTINED", false: "INSPECTING"}[i == 0])
		path, _ := w.take(200)
		expect(t, "failure", w.send(w.cert, "POST", path+"/failure", `{"message":"the scan took too long"}`), 204, "")
	}
	p.state(sub, "INSPECTION_FAILED")
	if !strings.Contains(p.log.String(), "the scan took too long") {
		t.Error("the message is not in the log")
	}
}

// A worker that is restarted during a scan does not use up the attempts of the file, but only so often.
func TestReturnedScans(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	sub := p.file([]byte("x"), "clamav")
	var pauses []time.Duration
	giveBack := func(want int, code string) (path string) {
		t.Helper()
		path, _ = w.take(200)
		expect(t, "return", w.send(w.cert, "POST", path+"/return", ""), want, code)
		var pause float64
		if err := p.db.QueryRow(t.Context(), "SELECT extract(epoch FROM run_after - clock_timestamp()) FROM jobs").Scan(&pause); err != nil {
			t.Fatal(err)
		}
		pauses = append(pauses, time.Duration(pause*float64(time.Second)))
		if _, err := p.db.Exec(t.Context(), "UPDATE jobs SET run_after = clock_timestamp()"); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first := giveBack(204, "")
	second := giveBack(204, "")
	if first == second {
		t.Error("two attempts have the same number")
	}
	expect(t, "the same again", w.send(w.cert, "POST", second+"/return", ""), 409, "not_held")
	expect(t, "a late result", w.send(w.cert, "POST", first+"/result", report([]byte("x"), nil)), 409, "not_held")
	fail := func() {
		t.Helper()
		path, _ := w.take(200)
		expect(t, "failure", w.send(w.cert, "POST", path+"/failure", `{"message":"no"}`), 204, "")
	}
	fail()
	for range 8 {
		giveBack(204, "")
	}
	shown := func(want int) {
		t.Helper()
		list, err := inspection.List(t.Context(), p.db, access.User{}, access.File{}, sub, nil, 10)
		if err != nil || len(list) != 1 || list[0].Attempts != want {
			t.Errorf("%+v, %v, want %d attempts", list, err, want)
		}
	}
	shown(1)
	p.state(sub, "INSPECTING")
	if longest := slices.Max(pauses); pauses[0] > 0 || longest < 10*time.Second || longest > 9*time.Minute {
		t.Errorf("the pauses are %v", pauses)
	}
	giveBack(204, "") // the eleventh counts
	shown(2)
	fail()
	p.state(sub, "INSPECTION_FAILED")
}

// losing is a store that loses the connection after some bytes, the way an HTTP client reports it.
type losing struct{ storage.Store }

type lostFile struct{ io.ReadCloser }

func (s losing) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	f, err := s.Store.Open(ctx, key)
	return lostFile{f}, err
}

func (f lostFile) Read(p []byte) (int, error) {
	n, _ := f.ReadCloser.Read(p[:min(len(p), 100)])
	return n, io.ErrUnexpectedEOF
}

// All files that the scanner had when it stopped are scanned again alone, so only the one that is the reason fails.
func TestStoppedScanner(t *testing.T) {
	const stopped = `{"scanner_stopped":true}`
	p := newPort(t)
	w := p.joined("scan-1")
	subs := map[string]string{}
	for _, content := range []string{"x", "y"} {
		sum := sha256.Sum256([]byte(content))
		subs[hex.EncodeToString(sum[:])] = p.file([]byte(content), "clamav")
	}
	sum := sha256.Sum256([]byte("y"))
	bad := subs[hex.EncodeToString(sum[:])]
	soon := func() {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE jobs SET run_after = clock_timestamp()"); err != nil {
			t.Fatal(err)
		}
	}
	next := func() *time.Time {
		t.Helper()
		list, err := inspection.List(t.Context(), p.db, access.User{}, access.File{}, bad, nil, 10)
		if err != nil || len(list) != 1 {
			t.Fatalf("%+v, %v", list, err)
		}
		return list[0].NextAttemptAt
	}
	one, _ := w.take(200)
	two, _ := w.take(200)
	expect(t, "a body with something else", w.send(w.cert, "POST", one+"/return", `{"scanner_stopped":1}`), 422, "invalid")
	for _, path := range []string{one, two} {
		expect(t, "return", w.send(w.cert, "POST", path+"/return", stopped), 204, "")
		expect(t, "the same again", w.send(w.cert, "POST", path+"/return", stopped), 409, "not_held")
	}
	w.take(204)
	if at := next(); at == nil || time.Until(*at) < 30*time.Second || time.Until(*at) > 90*time.Second {
		t.Errorf("next attempt at %v", at)
	}
	soon()
	if at := next(); at != nil {
		t.Errorf("nothing to wait for, but %v", at)
	}
	stops := 1
	for done := false; !done || stops < 3; {
		path, a := w.take(200)
		w.take(204) // it has a file alone
		if sub := subs[a.body["digest"].(string)]; sub == bad {
			p.state(bad, "INSPECTING")
			expect(t, "return", w.send(w.cert, "POST", path+"/return", stopped), 204, "")
			stops++
		} else {
			expect(t, "the normal file", w.send(w.cert, "POST", path+"/result", report([]byte("x"), nil)), 204, "")
			p.state(sub, "PENDING_RELEASE")
			done = true
		}
		soon()
	}
	p.state(bad, "INSPECTION_FAILED")
	if at := next(); at != nil {
		t.Errorf("it is over, but the next attempt is at %v", at)
	}
	w.take(204)
	for i := range 3 {
		line := fmt.Sprintf("level=WARN msg=\"the scanner stopped during a scan\" component_id=%s submission_id=%s job_id=", w.id, bad)
		if !slices.ContainsFunc(strings.Split(p.log.String(), "\n"), func(l string) bool {
			return strings.Contains(l, line) && strings.Contains(l, fmt.Sprintf(" attempt=%d last_attempt=%v", i+1, i == 2))
		}) {
			t.Errorf("attempt %d is not in the log", i+1)
		}
	}
}

// A main instance of an older version reads no body of a return. This one reads none when a job is extended.
func TestBodyThatIsNotRead(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	p.file([]byte("x"), "clamav")
	path, _ := w.take(200)
	expect(t, "extend", w.send(w.cert, "POST", path+"/extend", `{"scanner_stopped":true}`), 200, "")
}

// Without this, an interruption of the storage would reject good files for ever.
func TestLostConnectionToTheStorage(t *testing.T) {
	p := newPort(t)
	good := p.store
	p.store = losing{good}
	p.start()
	w := p.joined("scan-1")
	content := bytes.Repeat([]byte("a"), 1000)
	sub := p.file(content, "clamav")
	path, _ := w.take(200)
	if w.whole(path + "/file") {
		t.Error("the worker got a complete file")
	}
	p.state(sub, "INSPECTING")
	if log := p.log.String(); strings.Contains(log, "damaged") || !strings.Contains(log, "the connection to the storage was lost") {
		t.Errorf("log: %s", log)
	}
	p.store = good
	p.start()
	if !w.whole(path + "/file") {
		t.Error("the worker cannot read the file after that")
	}
}

// The stored file changes after the upload. The worker never gets a complete file, and the attempt fails. Nothing is rejected:
// the reason can be a storage that answers wrongly for a while.
func TestDamagedFiles(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	big := bytes.Repeat([]byte("a"), 2*filePart)
	for name, change := range map[string]func(path string) error{
		"changed": func(f string) error { return os.WriteFile(f, append(bytes.Clone(big[1:]), 'b'), 0o600) },
		"shorter": func(f string) error { return os.WriteFile(f, big[1:], 0o600) },
		"empty":   func(f string) error { return os.WriteFile(f, nil, 0o600) },
		"longer":  func(f string) error { return os.WriteFile(f, append(bytes.Clone(big), 'a'), 0o600) },
	} {
		sub := p.file(big, "clamav")
		var key string
		if err := p.db.QueryRow(t.Context(), "SELECT storage_key FROM objects WHERE submission_id = $1", sub).Scan(&key); err != nil {
			t.Fatal(err)
		}
		var files []string
		_ = filepath.WalkDir(p.dir, func(path string, d fs.DirEntry, _ error) error {
			if d.Name() == key {
				files = append(files, path)
			}
			return nil
		})
		if len(files) != 1 {
			t.Fatalf("%s: files %v", name, files)
		}
		_ = os.Chmod(files[0], 0o600)
		if err := change(files[0]); err != nil {
			t.Fatal(err)
		}
		path, _ := w.take(200)
		if got := w.whole(path + "/file"); got {
			t.Errorf("%s: the worker got a complete file", name)
		}
		expect(t, name+", then a result", w.send(w.cert, "POST", path+"/result", report(big, nil)), 409, "not_held")
		p.state(sub, "INSPECTING")
		if log := p.log.String(); !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "is not the one that was uploaded") || !strings.Contains(log, "storage_key="+key) {
			t.Errorf("%s: log: %s", name, log)
		}
		if _, err := p.db.Exec(t.Context(), "UPDATE jobs SET run_after = 'infinity' WHERE status = 'waiting'"); err != nil {
			t.Fatal(err)
		}
	}
}

// A volume that is not mounted looks like this. The files come back with it, so nothing is rejected.
func TestMissingFiles(t *testing.T) {
	p := newPort(t)
	good := p.store
	empty, err := filesystem.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := p.joined("scan-1")
	sub := p.file([]byte("file"), "clamav")
	var key string
	if err := p.db.QueryRow(t.Context(), "SELECT storage_key FROM objects WHERE submission_id = $1", sub).Scan(&key); err != nil {
		t.Fatal(err)
	}
	p.store = empty
	p.start()
	for range 2 {
		path, _ := w.take(200)
		a := w.send(w.cert, "GET", path+"/file", "")
		expect(t, "read", a, 409, "not_held")
		if text(a, "message") != "The stored file is missing. The attempt has failed." {
			t.Error(a.body)
		}
		p.state(sub, "INSPECTING")
	}
	if log := p.log.String(); strings.Count(log, "storage_key="+key) != 2 || !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "mounted") {
		t.Errorf("log: %s", log)
	}
	p.store = good
	p.start()
	path, _ := w.take(200)
	if !w.whole(path + "/file") {
		t.Error("the file does not come back")
	}
}

func TestMissingUntilTheLastAttempt(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	sub := p.file([]byte("file"), "clamav")
	if err := os.RemoveAll(p.dir + "/objects"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		path, _ := w.take(200)
		expect(t, "read", w.send(w.cert, "GET", path+"/file", ""), 409, "not_held")
	}
	p.state(sub, "INSPECTION_FAILED")
}

// A worker starts a download, says that the scan failed, and takes the next job.
func TestManyDownloads(t *testing.T) {
	p := newPort(t)
	s := &heldStore{p.store, make(chan struct{}, 99), make(chan struct{})}
	p.store = s
	p.start()
	w, other := p.joined("scan-1"), p.joined("scan-2")
	for range maxDownloads + 2 {
		p.file([]byte("file"), "clamav")
	}
	done := make(chan bool, 99)
	read := func(w *worker, path string) {
		go func() { done <- w.whole(path + "/file") }()
		<-s.opened
	}
	for range maxDownloads {
		path, _ := w.take(200)
		read(w, path)
		expect(t, "failure", w.send(w.cert, "POST", path+"/failure", `{"message":"no"}`), 204, "")
		if _, err := p.db.Exec(t.Context(), "UPDATE jobs SET run_after = 'infinity' WHERE status = 'waiting' AND attempts > 0"); err != nil {
			t.Fatal(err)
		}
	}
	path, _ := w.take(200)
	a := w.send(w.cert, "GET", path+"/file", "")
	expect(t, "one more", a, 429, "too_many_attempts")
	if a.Header().Get("Retry-After") != "1" {
		t.Errorf("Retry-After: %q", a.Header().Get("Retry-After"))
	}
	theirs, _ := other.take(200)
	read(other, theirs)
	close(s.goOn)
	whole := 0
	for range maxDownloads + 1 {
		if <-done {
			whole++
		}
	}
	if whole != 1 { // the one whose job has not ended
		t.Errorf("%d complete downloads", whole)
	}
	p.eventually("a place is free again", func() bool { return w.whole(path + "/file") })
}

// closing is a store that says when a file is closed. Its files are slow if it has a pause.
type closing struct {
	storage.Store
	closed chan struct{}
	pause  time.Duration
}

type closingFile struct {
	io.ReadCloser
	s closing
}

func (s closing) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	f, err := s.Store.Open(ctx, key)
	return closingFile{f, s}, err
}

func (f closingFile) Read(p []byte) (int, error) {
	if f.s.pause > 0 {
		time.Sleep(f.s.pause)
		p = p[:min(len(p), 100)]
	}
	return f.ReadCloser.Read(p)
}

func (f closingFile) Close() error {
	f.s.closed <- struct{}{}
	return f.ReadCloser.Close()
}

// Nothing keeps a file open for longer than a scan can take, however slow the storage or the worker is.
func TestEndOfADownload(t *testing.T) {
	for name, pause := range map[string]time.Duration{"slow storage": 10 * time.Millisecond, "a worker that does not read": 0} {
		t.Run(name, func(t *testing.T) {
			p := newPort(t)
			s := closing{p.store, make(chan struct{}, 9), pause}
			p.store, p.scanTime = s, time.Second
			p.start()
			w := p.joined("scan-1")
			tr := &http.Transport{TLSClientConfig: pki.ClientTLS(w.ca.Certificate, func() (*tls.Certificate, error) { return w.cert, nil }, w.now), ForceAttemptHTTP2: true}
			defer tr.CloseIdleConnections()
			for range 10 { // on a busy computer, the job can end before the download begins, and then the next one is taken
				p.file(bytes.Repeat([]byte("a"), 20*filePart), "clamav")
				a := w.send(w.cert, "POST", jobs, `{"scanners":[{"name":"clamav","works":true,"signature_time":"`+signed(0)+`"}]}`)
				if a.Code == http.StatusConflict && text(a, "code") == "not_held" { // it ended before the answer
					continue
				}
				expect(t, "take a job", a, 200, "")
				path := fmt.Sprintf("%s/%s/attempts/%v", jobs, text(a, "job_id"), a.body["attempt"])
				start := time.Now()
				late := make(chan struct{})
				go func() {
					r, _ := http.NewRequestWithContext(context.WithoutCancel(t.Context()), "GET", w.url+path+"/file", nil)
					r.Header.Set(direct, "1")
					if a, err := tr.RoundTrip(r); err == nil {
						defer a.Body.Close() //nolint:errcheck // nothing to lose
						if a.StatusCode == http.StatusConflict {
							close(late)
						}
						<-t.Context().Done()
					}
				}()
				select {
				case <-late:
					continue
				case <-s.closed:
					if d := time.Since(start); d < 500*time.Millisecond {
						t.Errorf("it ended after %s", d)
					}
				case <-time.After(10 * time.Second):
					t.Error("the file is still open")
				}
				return
			}
			t.Error("every job ended before its download began")
		})
	}
}

// A worker that loses the job never gets the rest of the file. The checks are after some time and before the last part.
func TestLosesTheJobDuringADownload(t *testing.T) {
	for _, how := range []string{"cancelled", "expired", "removed", "finished"} {
		for when, every := range map[string]time.Duration{"after some time": time.Nanosecond, "before the last part": time.Hour} {
			t.Run(how+", "+when, func(t *testing.T) {
				p := newPort(t)
				s := &heldStore{p.store, make(chan struct{}, 9), make(chan struct{})}
				p.store, p.checkEvery = s, every
				p.start()
				w := p.joined("scan-1")
				content := bytes.Repeat([]byte("a"), 3*filePart)
				sub := p.file(content, "clamav")
				path, _ := w.take(200)
				got := make(chan int64, 1)
				go func() {
					n, _ := w.read(path + "/file")
					got <- n
				}()
				<-s.opened
				var err error
				switch how {
				case "cancelled":
					p.cancel(sub)
				case "expired":
					_, err = p.db.Exec(t.Context(), "UPDATE jobs SET held_until = clock_timestamp() - interval '1 s'")
				case "removed":
					expect(t, "remove", call(t, p.public, admin, "DELETE", components+"/"+w.id, ""), 204, "")
				case "finished":
					expect(t, "result", w.send(w.cert, "POST", path+"/result", report(content, nil)), 204, "")
				}
				if err != nil {
					t.Fatal(err)
				}
				close(s.goOn)
				want := map[bool]int64{true: 0, false: 2 * filePart}[every < time.Second]
				if n := <-got; n > want {
					t.Errorf("the worker got %d bytes, not %d", n, want)
				}
				if !strings.Contains(p.log.String(), "does not hold the job any more") {
					t.Errorf("log: %s", p.log)
				}
			})
		}
	}
}

// A worker that hangs up before it has a job does not cost an attempt. Without the check, this needs the queue.
func TestHangsUpBeforeItHasAJob(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	r := httptest.NewRequestWithContext(ctx, "POST", jobs, strings.NewReader(`{"scanners":[{"name":"clamav","works":true,"signature_time":"`+signed(0)+`"}]}`))
	r.Header.Set("Content-Type", "application/json")
	cancel()
	err := (&internal{}).takeJob(httptest.NewRecorder(), r, peer{Component: component.Component{Scanners: []string{"clamav"}}})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestRecordedOncePerHour(t *testing.T) {
	r, now := &recorded{}, time.Now()
	for _, tt := range []struct {
		key   string
		after time.Duration
		want  bool
	}{{"a", 0, true}, {"a", time.Minute, false}, {"b", time.Minute, true}, {"a", 59 * time.Minute, false}, {"a", time.Hour, true}, {"a", 61 * time.Minute, false}} {
		if got := r.due(tt.key, now.Add(tt.after)); got != tt.want {
			t.Errorf("%s after %s: %v", tt.key, tt.after, got)
		}
	}
	if r.forget("b"); !r.due("b", now) {
		t.Error("a refusal that was not recorded counts")
	}
}

// unreachable is a store that does not answer.
type unreachable struct{ storage.Store }

func (unreachable) Open(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("no route to host")
}

// A worker can ask for a file again and again while the storage is away, or loses the connection.
func TestUnreachableStorage(t *testing.T) {
	for line, broken := range map[string]func(storage.Store) storage.Store{
		"no route to host":                   func(s storage.Store) storage.Store { return unreachable{s} },
		"connection to the storage was lost": func(s storage.Store) storage.Store { return losing{s} },
	} {
		p := newPort(t)
		good := p.store
		p.store = broken(good)
		p.start()
		p.store = good
		w := p.joined("scan-1")
		sub := p.file(make([]byte, 1000), "clamav")
		path, _ := w.take(200)
		for range maxLines + 5 {
			if w.whole(path + "/file") {
				t.Fatal("the worker got a complete file")
			}
		}
		p.state(sub, "INSPECTING")
		if n := strings.Count(p.log.String(), line); n != maxLines {
			t.Errorf("%s: %d lines in the log", line, n)
		}
	}
}
