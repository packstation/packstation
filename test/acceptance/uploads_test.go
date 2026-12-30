package acceptance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// polite sends the bytes of a file only when the server starts to read them. So a refusal arrives before the bytes
// are sent, and a slow upload knows that it has begun.
var polite = &http.Client{Transport: &http.Transport{ExpectContinueTimeout: time.Minute}}

func put(ctx context.Context, token, id string, body io.Reader) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/api/v1/submissions/"+id+"/content", body)
	if err != nil {
		return reply{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	return politely(req)
}

func politely(req *http.Request) (reply, error) {
	req.Header.Set("Expect", "100-continue")
	res, err := polite.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	return reply{res.StatusCode, res.Header, data}, err
}

// store uploads bytes. unsized leaves out how many there are.
func store(t *testing.T, token, id string, data []byte, unsized bool) reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var body io.Reader = bytes.NewReader(data)
	if unsized {
		body = io.MultiReader(body)
	}
	r, err := put(ctx, token, id, body)
	if err != nil {
		t.Errorf("upload: %v", err)
		return r
	}
	r.checkContract(t, http.MethodPut, "/api/v1/submissions/"+id+"/content")
	return r
}

// begin starts an upload and returns when the server reads it. finish sends the rest and returns the answer.
func begin(t *testing.T, token, id, first string) (finish func(rest string) reply) {
	t.Helper()
	return slowly(t, first, func(ctx context.Context, body io.Reader) (reply, error) { return put(ctx, token, id, body) })
}

// slowly makes a request that sends its body in two parts. It returns when the server has taken the first one.
func slowly(t *testing.T, first string, request func(ctx context.Context, body io.Reader) (reply, error)) (finish func(rest string) reply) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	in, out := io.Pipe()
	answer := make(chan reply, 1)
	go func() {
		r, err := request(ctx, in)
		if err != nil {
			t.Errorf("slow request: %v", err)
		}
		_ = in.Close() // so that a write after an early answer does not block
		answer <- r
	}()
	if _, err := io.WriteString(out, first); err != nil {
		t.Fatalf("the server did not take the request: %d %s", (<-answer).status, err)
	}
	return func(rest string) reply {
		_, _ = io.WriteString(out, rest)
		_ = out.Close()
		return <-answer
	}
}

// together makes n requests at the same time.
func together(n int, request func(i int) reply) []reply {
	all := make([]reply, n)
	var wg sync.WaitGroup
	for i := range all {
		wg.Go(func() { all[i] = request(i) })
	}
	wg.Wait()
	return all
}

// accepted counts the answers with this status. Every other one has to name the limit.
func accepted(t *testing.T, all []reply, status int, limit string, highest int) (n int) {
	t.Helper()
	for _, r := range all {
		if r.status == status {
			n++
			continue
		}
		reached(t, r, limit, highest)
	}
	return n
}

func reached(t *testing.T, r reply, limit string, highest int) {
	t.Helper()
	used, ok := r.at("limit.used").(float64)
	if r.status != http.StatusTooManyRequests || r.str("code") != "limit_reached" || r.str("limit.name") != limit || r.at("limit.max") != float64(highest) || !ok || used > float64(highest) {
		t.Errorf("got %d %.300s, want 429 for the limit %s of %d", r.status, r.body, limit, highest)
	}
}

func TestOneUserCannotOpenTooManySubmissions(t *testing.T) {
	need(t, "uploadContent", "cancelSubmission")
	uploader := newPerson(t, "submitter")
	file := map[string]any{"filename": "report.pdf"}
	open := func() reply { return call(t, uploader, "POST", "/api/v1/submissions", file) }
	key := unique("key")
	first := call(t, uploader, "POST", "/api/v1/submissions", file, "Idempotency-Key", key).want(t, http.StatusCreated).str("id")

	// As many at the same time as one user can run. More would have to wait, and on a busy computer some are refused for that.
	slots := make(chan struct{}, 10)
	all := together(2*maxOpen, func(int) reply {
		slots <- struct{}{}
		defer func() { <-slots }()
		return send(t, uploader.token(), "POST", "/api/v1/submissions", file)
	})
	if n := 1 + accepted(t, all, http.StatusCreated, "open_submissions", maxOpen); n != maxOpen {
		t.Errorf("%d submissions are open, the limit is %d", n, maxOpen)
	}
	create(t, newPerson(t, "submitter"), "report.pdf") // others are not affected
	again := call(t, uploader, "POST", "/api/v1/submissions", file, "Idempotency-Key", key).want(t, http.StatusCreated)
	if again.str("id") != first {
		t.Errorf("a repeated request opened %s, not %s", again.str("id"), first)
	}

	replace := func(id string) string {
		t.Helper()
		call(t, uploader, "POST", "/api/v1/submissions/"+id+"/cancel", nil).want(t, http.StatusOK)
		next := open().want(t, http.StatusCreated).str("id")
		reached(t, open(), "open_submissions", maxOpen)
		return next
	}
	second := replace(first)

	// A file that waits for a scan or for a person is still open.
	call(t, uploader, "PUT", "/api/v1/submissions/"+second+"/content", content(verdictClean)).want(t, http.StatusOK)
	reached(t, open(), "open_submissions", maxOpen)
	reach(t, uploader, second, "PENDING_RELEASE")
	reached(t, open(), "open_submissions", maxOpen)
	replace(second)
}

func TestOneUserCannotFillTheQuarantine(t *testing.T) {
	need(t, "uploadContent", "cancelSubmission")
	full := append([]byte(verdictClean+" "), make([]byte, maxUpload-len(verdictClean)-1)...)
	const fit = maxQuarantine / maxUpload
	for name, unsized := range map[string]bool{"with a length": false, "without a length": true} {
		t.Run(name, func(t *testing.T) {
			uploader := newPerson(t, "submitter")
			ids := make([]string, fit+3)
			for i := range ids {
				ids[i] = create(t, uploader, "big.bin")
			}
			all := together(len(ids), func(i int) reply { return store(t, uploader.token(), ids[i], full, unsized) })
			n := accepted(t, all, http.StatusOK, "quarantine_bytes", maxQuarantine)
			// Without a length, uploads can take the last space from each other.
			if n > fit || n < fit && !unsized {
				t.Errorf("%d files of %d bytes are in quarantine, %d fit", n, len(full), fit)
			}
			stored := ""
			for i, r := range all {
				if r.status == http.StatusOK {
					stored = ids[i]
				} else if s := reach(t, uploader, ids[i], "RECEIVING"); s.at("object") != nil {
					t.Errorf("a refused file was kept: %s", s.body)
				}
			}
			for i, r := range all { // one after the other, they fit
				if n < fit && r.status != http.StatusOK {
					store(t, uploader.token(), ids[i], full, unsized).want(t, http.StatusOK)
					n++
				}
			}
			more := create(t, uploader, "small.txt")
			reached(t, store(t, uploader.token(), more, content(verdictClean), unsized), "quarantine_bytes", maxQuarantine)
			if stored != "" { // the bytes are still there after this
				call(t, uploader, "POST", "/api/v1/submissions/"+stored+"/cancel", nil).want(t, http.StatusOK)
				reached(t, store(t, uploader.token(), more, content(verdictClean), unsized), "quarantine_bytes", maxQuarantine)
			}
			upload(t, newPerson(t, "submitter"), content(verdictClean)) // others are not affected
		})
	}
}

func TestOnlyOneUploadOfAFileRuns(t *testing.T) {
	need(t, "uploadContent")
	uploader := newPerson(t, "submitter")
	id := create(t, uploader, "report.pdf")
	data := string(content(verdictClean))
	finish := begin(t, uploader.token(), id, data[:3])
	store(t, uploader.token(), id, content(verdictClean), false).want(t, http.StatusConflict, "upload_in_progress")
	sum := sha256.Sum256([]byte(data))
	if r := finish(data[3:]).want(t, http.StatusOK); r.str("object.digest.value") != hex.EncodeToString(sum[:]) {
		t.Errorf("another file was stored: %s", r.body)
	}
}

// What was allowed when an upload began can be forbidden when it ends.
func TestRightsAreCheckedAgainAfterTheUpload(t *testing.T) {
	need(t, "uploadContent", "cancelSubmission")
	automation := func(t *testing.T) (r robot, id string) {
		t.Helper()
		r = newRobot(t, responsible(nil, unique("team")))
		r.grant(t, "submitter")
		return r, r.call(t, "POST", "/api/v1/submissions", map[string]any{"filename": "build.zip"}).want(t, http.StatusCreated).str("id")
	}
	for name, start := range map[string]func(t *testing.T) (token, id string, end func(), status int){
		"token revoked": func(t *testing.T) (string, string, func(), int) {
			r, id := automation(t)
			return r.token, id, func() {
				call(t, admin, "DELETE", "/api/v1/service-accounts/"+r.id+"/tokens/"+r.tokenID, nil).want(t, http.StatusNoContent)
			}, http.StatusUnauthorized
		},
		"account turned off": func(t *testing.T) (string, string, func(), int) {
			r, id := automation(t)
			return r.token, id, func() {
				call(t, admin, "PATCH", "/api/v1/service-accounts/"+r.id, map[string]any{"disabled": true}).want(t, http.StatusOK)
			}, http.StatusUnauthorized
		},
		"role revoked": func(t *testing.T) (string, string, func(), int) {
			group := unique("group")
			grant, uploader := grantTo(t, "submitter", group), member(group)
			return uploader.token(), create(t, uploader, "report.pdf"), func() {
				call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent)
			}, http.StatusForbidden
		},
		"submission cancelled": func(t *testing.T) (string, string, func(), int) {
			uploader := newPerson(t, "submitter")
			id := create(t, uploader, "report.pdf")
			return uploader.token(), id, func() {
				call(t, uploader, "POST", "/api/v1/submissions/"+id+"/cancel", nil).want(t, http.StatusOK)
			}, http.StatusConflict
		},
	} {
		t.Run(name, func(t *testing.T) {
			token, id, end, status := start(t)
			data := string(content(verdictClean))
			finish := begin(t, token, id, data[:3])
			end()
			if r := finish(data[3:]); r.status != status {
				t.Errorf("the upload ended with %d %s, want %d", r.status, r.body, status)
			}
			r := call(t, admin, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK)
			if state := r.str("state"); r.at("object") != nil || state != "RECEIVING" && state != "CANCELLED" {
				t.Errorf("the file was kept: %s", r.body)
			}
		})
	}
}

// Many clients send a file as a form by default. The form would be stored, not the file.
func TestAFormIsNotStoredAsAFile(t *testing.T) {
	uploader := newPerson(t, "submitter")
	id := create(t, uploader, "report.pdf")
	path, data := "/api/v1/submissions/"+id+"/content", content(verdictClean)
	for _, kind := range []string{"multipart/form-data; boundary=x", "Multipart/Form-Data; boundary=x", "application/x-www-form-urlencoded"} {
		call(t, uploader, "PUT", path, data, "Content-Type", kind).want(t, http.StatusBadRequest)
	}
	if r := reach(t, uploader, id, "RECEIVING"); r.at("object") != nil {
		t.Errorf("the form was stored: %s", r.body)
	}
	call(t, uploader, "PUT", path, data, "Content-Type", "application/pdf").want(t, http.StatusOK)
}

func TestAFilenameIsWhatItLooksLike(t *testing.T) {
	uploader := newPerson(t, "submitter")
	file := func(name string) reply {
		return call(t, uploader, "POST", "/api/v1/submissions", map[string]any{"filename": name})
	}
	for _, name := range []string{
		"", ".", "..", "a/b.pdf", "/etc/passwd", `a\b.pdf`, "a\nb.pdf", "a\x7f.pdf", "a\u0085.pdf",
		"invoice\u202efdp.exe", "a\u2066b.pdf", "a\u200fb.pdf", "a\u200bb.pdf", "\ufeffa.pdf", "a\u2028b.pdf", strings.Repeat("a", 256),
	} {
		if r := file(name); r.status != http.StatusUnprocessableEntity || !strings.Contains(string(r.body), `"filename"`) {
			t.Errorf("%q: got %d %.200s, want 422 for the filename", name, r.status, r.body)
		}
	}
	file("a\x00.pdf").want(t, http.StatusBadRequest) // as in every request
	for _, name := range []string{
		"a b (1).tar.gz", ".gitignore", "Smith et al..pdf", `5" pipe.txt`, "größe.pdf", "名前.txt", "gro\u0308ße.pdf",
		"می\u200cخواهم.pdf", "\U0001f469\u200d\U0001f4bb.png", strings.Repeat("ä", 255),
	} {
		r := file(name)
		if r.status != http.StatusCreated {
			t.Errorf("%q: got %d %.200s, want 201", name, r.status, r.body)
			continue
		}
		id := r.str("id")
		if got := call(t, uploader, "GET", "/api/v1/submissions/"+id, nil).str("filename"); got != name {
			t.Errorf("%q is stored as %q", name, got)
		}
	}
}
