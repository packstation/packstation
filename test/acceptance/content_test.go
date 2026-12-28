package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAFileInQuarantineCannotBeRead(t *testing.T) {
	uploader := newPerson(t, "submitter")
	data := content(verdictClean)
	id := upload(t, uploader, data)
	for _, who := range []person{uploader, newPerson(t, "releaser"), admin} {
		for _, path := range []string{"", "/content", "/inspections", "/history"} {
			r := send(t, who.token(), "GET", "/api/v1/submissions/"+id+path, nil)
			if bytes.Contains(r.body, data) {
				t.Errorf("GET %s returns the file", path)
			}
			if path == "/content" && r.status < 400 {
				t.Errorf("GET %s answers %d", path, r.status)
			}
		}
	}
}

func TestOnlyTheAudienceDownloads(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	group := unique("group")
	member := member(group)
	named, stranger := newPerson(t), newPerson(t)
	data := content(verdictClean)
	id := released(t, uploader, releaser, data, map[string]any{"groups": []string{group}, "users": []string{named.id(t)}})

	for _, who := range []person{member, named} {
		r := download(t, who, id).want(t, http.StatusOK)
		if !bytes.Equal(r.body, data) {
			t.Error("the download differs from the upload")
		}
		sum := sha256.Sum256(data)
		if r.header.Get("X-Checksum-Sha256") != hex.EncodeToString(sum[:]) {
			t.Error("the checksum header is wrong")
		}
		if _, params, _ := mime.ParseMediaType(r.header.Get("Content-Disposition")); params["filename"] != "report.pdf" {
			t.Errorf("the file is saved as %q", params["filename"])
		}
	}
	download(t, stranger, id).want(t, http.StatusNotFound)
	download(t, uploader, id).want(t, http.StatusNotFound)
	download(t, releaser, id).want(t, http.StatusForbidden) // knows about it, but is not in the audience
	download(t, admin, id).want(t, http.StatusForbidden)

	left, shouting, similar, twin := member, member, member, named
	left.groups = nil
	shouting.groups = []string{strings.ToUpper(group)}
	similar.groups = []string{group[:len(group)-2], group + "-2"}
	twin.sub = unique("twin")
	for what, who := range map[string]person{
		"left the group": left, "is in a group written in capitals": shouting, "is in a group with a similar name": similar,
		"has the name and email of a named user": twin,
	} {
		if r := download(t, who, id); r.status != http.StatusNotFound {
			t.Errorf("someone who %s: got %d, want 404", what, r.status)
		}
	}
	for who, want := range map[*person]bool{&member: true, &releaser: false} {
		if got := call(t, *who, "GET", "/api/v1/releases/"+id, nil).want(t, http.StatusOK).at("downloadable"); got != want {
			t.Errorf("downloadable is %v, want %v", got, want)
		}
	}

	mine := released(t, uploader, releaser, data, map[string]any{"uploader": true})
	download(t, uploader, mine).want(t, http.StatusOK)
	download(t, member, mine).want(t, http.StatusNotFound)
}

func TestARevokedReleaseIsGoneForGood(t *testing.T) {
	releaser, group := newPerson(t, "releaser"), unique("group")
	member := member(group)
	id := released(t, newPerson(t, "submitter"), releaser, content(verdictClean), audience(group))
	download(t, member, id).want(t, http.StatusOK)
	path := "/api/v1/releases/" + id
	call(t, releaser, "POST", path+"/revoke", map[string]any{}).want(t, http.StatusUnprocessableEntity, "invalid")
	call(t, releaser, "POST", path+"/revoke", map[string]any{"reason": "Wrong file"}).want(t, http.StatusOK)

	download(t, member, id).want(t, http.StatusGone, "release_inactive")
	download(t, newPerson(t), id).want(t, http.StatusNotFound)
	if n := len(call(t, member, "GET", "/api/v1/releases", nil).want(t, http.StatusOK).items()); n != 0 {
		t.Error("a revoked release is still among the downloads")
	}
	sub := call(t, releaser, "GET", path, nil).want(t, http.StatusOK).str("submission_id")
	release(t, releaser, sub, audience(group)).want(t, http.StatusConflict)
	download(t, member, id).want(t, http.StatusGone, "release_inactive")
}

func TestAnExpiredReleaseCannotBeDownloaded(t *testing.T) {
	group := unique("group")
	member := member(group)
	releaser := newPerson(t, "releaser")
	sub := upload(t, newPerson(t, "submitter"), content(verdictClean))
	reach(t, releaser, sub, "PENDING_RELEASE")
	release(t, releaser, sub, audience(group), "expires_at", "2020-01-01T00:00:00Z").want(t, http.StatusUnprocessableEntity, "invalid")

	end := time.Now().Add(3 * time.Second)
	release(t, releaser, sub, audience(group), "expires_at", end.UTC().Format(time.RFC3339Nano)).want(t, http.StatusAccepted)
	id := ""
	eventually(t, "the file is released", func() bool { // on a slow machine it has already expired by then
		id = call(t, releaser, "GET", "/api/v1/submissions/"+sub, nil).want(t, http.StatusOK).str("release_id")
		return id != ""
	})
	if r := download(t, member, id); r.status != http.StatusOK && time.Now().Before(end) {
		t.Errorf("before the end: got %d, want 200", r.status)
	}
	time.Sleep(time.Until(end) + 100*time.Millisecond)
	download(t, member, id).want(t, http.StatusGone, "release_inactive")
	release(t, releaser, sub, audience(group)).want(t, http.StatusConflict)
}

// Nothing may tell a person that somebody else uploaded the same file before.
func TestTheSameFileTwiceIsTwoFiles(t *testing.T) {
	releaser, group := newPerson(t, "releaser"), unique("group")
	data := content(verdictClean)
	first := released(t, newPerson(t, "submitter"), releaser, data, audience(group))
	second := newPerson(t, "submitter")
	id := create(t, second, "report.pdf")
	r := call(t, second, "PUT", "/api/v1/submissions/"+id+"/content", data).want(t, http.StatusOK)
	if state := r.str("state"); state != "QUARANTINED" && state != "INSPECTING" {
		t.Errorf("known bytes are in state %s at once", state)
	}
	again := reach(t, second, id, "PENDING_RELEASE")
	object := call(t, releaser, "GET", "/api/v1/submissions/"+call(t, releaser, "GET", "/api/v1/releases/"+first, nil).str("submission_id"), nil).str("object.id")
	if again.str("object.id") == object {
		t.Error("two uploads share an object")
	}
	download(t, second, first).want(t, http.StatusNotFound)
}

func TestAFilenameCannotBreakOutOfTheDownload(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	member := member(group)
	for _, name := range []string{
		`a.pdf"; filename="evil.exe`, "a.pdf\r\nSet-Cookie: session=1", "../../etc/passwd", `..\..\evil.exe`, "a\x00.pdf", "invoice\u202efdp.exe", "größe 1.pdf",
	} {
		r := call(t, uploader, "POST", "/api/v1/submissions", map[string]any{"filename": name})
		if r.status == http.StatusUnprocessableEntity || r.status == http.StatusBadRequest && strings.Contains(name, "\x00") {
			continue // refusing the name is fine too
		}
		id := r.want(t, http.StatusCreated).str("id")
		call(t, uploader, "PUT", "/api/v1/submissions/"+id+"/content", content(verdictClean)).want(t, http.StatusOK)
		reach(t, releaser, id, "PENDING_RELEASE")
		release(t, releaser, id, audience(group)).want(t, http.StatusAccepted)
		got := download(t, member, reach(t, releaser, id, "RELEASED").str("release_id")).want(t, http.StatusOK)
		kind, params, err := mime.ParseMediaType(got.header.Get("Content-Disposition"))
		if err != nil || kind != "attachment" {
			t.Errorf("%q: Content-Disposition is %q: %v", name, got.header.Get("Content-Disposition"), err)
		}
		if f := params["filename"]; strings.Contains(name, `"`) && f == "evil.exe" || strings.ContainsAny(f, "/\\\r\n\x00\u202e") {
			t.Errorf("%q is saved as %q", name, f)
		}
		if got.header.Get("Set-Cookie") != "" {
			t.Errorf("%q sets a cookie", name)
		}
		if got.header.Get("X-Content-Type-Options") != "nosniff" || got.header.Get("Content-Type") != "application/octet-stream" {
			t.Errorf("%q can run in the browser: %v", name, got.header)
		}
	}
}

func TestLookingAtADownloadIsNotADownload(t *testing.T) {
	group := unique("group")
	member := member(group)
	id := released(t, newPerson(t, "submitter"), newPerson(t, "releaser"), content(verdictClean), audience(group))
	events := func() int {
		return len(call(t, admin, "GET", "/api/v1/events?limit=200&release_id="+id, nil).want(t, http.StatusOK).items())
	}
	before := events()
	call(t, member, "HEAD", "/api/v1/releases/"+id+"/content", nil).want(t, http.StatusOK)
	if events() != before {
		t.Error("HEAD is recorded like a download")
	}
	call(t, newPerson(t), "HEAD", "/api/v1/releases/"+id+"/content", nil).want(t, http.StatusNotFound)
	before = events() // the refused look may be recorded
	download(t, member, id).want(t, http.StatusOK)
	eventually(t, "the download is in the audit trail", func() bool { return events() > before })
	eventually(t, "one download is counted", func() bool {
		return call(t, admin, "GET", "/api/v1/releases/"+id, nil).want(t, http.StatusOK).at("download_count") == 1.0
	})
}

func TestAnUploadIsWhatTheUploaderSent(t *testing.T) {
	uploader := newPerson(t, "submitter")
	id := create(t, uploader, "report.pdf")
	path, data := "/api/v1/submissions/"+id, content(verdictClean)

	call(t, uploader, "PUT", path+"/content", data, "X-Checksum-Sha256", strings.Repeat("0", 64)).want(t, http.StatusUnprocessableEntity, "digest_mismatch")
	if r := reach(t, uploader, id, "RECEIVING"); r.at("object") != nil {
		t.Errorf("the damaged upload was kept: %s", r.body)
	}
	call(t, newPerson(t, "submitter"), "PUT", path+"/content", data).want(t, http.StatusNotFound)
	call(t, admin, "PUT", path+"/content", data).want(t, http.StatusForbidden) // may see it, but did not create it

	sum := sha256.Sum256(data)
	r := call(t, uploader, "PUT", path+"/content", data, "X-Checksum-Sha256", hex.EncodeToString(sum[:])).want(t, http.StatusOK)
	if r.str("object.digest.value") != hex.EncodeToString(sum[:]) {
		t.Errorf("wrong digest: %s", r.body)
	}
	call(t, uploader, "PUT", path+"/content", content(verdictClean)).want(t, http.StatusConflict) // bytes never change
}

// A connection that breaks must not leave the first half of a file behind as if it were the whole.
func TestAnUploadThatBreaksOffIsNotKept(t *testing.T) {
	uploader := newPerson(t, "submitter")
	half := string(content(verdictClean))
	for name, body := range map[string]string{
		"with a length":    fmt.Sprintf("Content-Length: %d\r\n\r\n%s", 2*len(half), half),
		"without a length": fmt.Sprintf("Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(half), half),
	} {
		t.Run(name, func(t *testing.T) {
			id := create(t, uploader, "half.bin")
			var d net.Dialer
			conn, err := d.DialContext(t.Context(), "tcp", strings.TrimPrefix(baseURL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			fmt.Fprintf(conn, "PUT /api/v1/submissions/%s/content HTTP/1.1\r\nHost: packstation\r\nAuthorization: Bearer %s\r\n"+
				"Content-Type: application/octet-stream\r\n%s", id, uploader.token(), body)
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, conn) // until the server has given up on the request
			if r := reach(t, uploader, id, "RECEIVING"); r.at("object") != nil {
				t.Errorf("half a file was kept: %s", r.body)
			}
			call(t, uploader, "PUT", "/api/v1/submissions/"+id+"/content", content(verdictClean)).want(t, http.StatusOK)
		})
	}
}

func TestAnUploadStopsAtTheLimit(t *testing.T) {
	uploader := newPerson(t, "submitter")
	id := create(t, uploader, "big.bin")
	limit, _ := reach(t, uploader, id, "RECEIVING").at("upload.max_bytes").(float64)
	if limit != maxUpload {
		t.Fatalf("the limit is %v, launch has to set it to %d", limit, maxUpload)
	}
	call(t, uploader, "PUT", "/api/v1/submissions/"+id+"/content", make([]byte, maxUpload+1)).want(t, http.StatusRequestEntityTooLarge)
	// Without a length up front, the server has to count.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, baseURL+"/api/v1/submissions/"+id+"/content",
		io.MultiReader(bytes.NewReader(make([]byte, maxUpload)), strings.NewReader("x")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+uploader.token())
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("one byte too many: got %d, want 413", res.StatusCode)
	}
	if r := reach(t, uploader, id, "RECEIVING"); r.at("object") != nil {
		t.Errorf("the file was kept: %s", r.body)
	}
	call(t, uploader, "PUT", "/api/v1/submissions/"+id+"/content", make([]byte, maxUpload)).want(t, http.StatusOK)
}

// Whoever starts a slow upload first must not finish it after another one was scanned.
func TestASlowUploadCannotReplaceAScannedFile(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	id := create(t, uploader, "report.pdf")
	good, bad := content(verdictClean), content(verdictMalicious)
	in, out := io.Pipe()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, baseURL+"/api/v1/submissions/"+id+"/content", in)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+uploader.token())
	req.Header.Set("Content-Type", "application/octet-stream")
	slow := make(chan struct{})
	go func() {
		defer close(slow)
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
		}
		_ = in.Close() // so that a write after an early answer does not block
	}()
	_, _ = out.Write(bad[:3])
	time.Sleep(100 * time.Millisecond) // the server has seen the start
	fast := call(t, uploader, "PUT", "/api/v1/submissions/"+id+"/content", good)
	if fast.status == http.StatusOK {
		reach(t, releaser, id, "PENDING_RELEASE")
	}
	_, _ = out.Write(bad[3:])
	_ = out.Close()
	<-slow
	if fast.status != http.StatusOK {
		fast.want(t, http.StatusConflict, "upload_in_progress") // the slow one counts, and is scanned
		reach(t, releaser, id, "REJECTED")
		return
	}
	release(t, releaser, id, audience(group)).want(t, http.StatusAccepted)
	got := download(t, member(group), reach(t, releaser, id, "RELEASED").str("release_id")).want(t, http.StatusOK)
	if !bytes.Equal(got.body, good) {
		t.Errorf("bytes that were never scanned are released: %q", got.body)
	}
}

func TestAClientCannotChooseTheOutcome(t *testing.T) {
	uploader := newPerson(t, "submitter")
	for _, field := range []string{"state", "digest", "verdict", "release_id", "uploader", "id"} {
		r := call(t, uploader, "POST", "/api/v1/submissions", map[string]any{"filename": "a.pdf", field: "RELEASED"})
		if r.status != http.StatusBadRequest && r.status != http.StatusUnprocessableEntity {
			t.Errorf("%s in the request: got %d, want 400 or 422", field, r.status)
		}
	}
}

func TestARepeatedRequestDoesNothingTwice(t *testing.T) {
	p, q := newPerson(t, "submitter"), newPerson(t, "submitter")
	key := unique("key")
	post := func(who person, name string) reply {
		return call(t, who, "POST", "/api/v1/submissions", map[string]any{"filename": name}, "Idempotency-Key", key)
	}
	first := post(p, "a.pdf").want(t, http.StatusCreated).str("id")
	if again := post(p, "a.pdf").want(t, http.StatusCreated).str("id"); again != first {
		t.Errorf("the repeated request created %s after %s", again, first)
	}
	post(p, "b.pdf").want(t, http.StatusConflict, "idempotency_key_reused")
	if other := post(q, "a.pdf").want(t, http.StatusCreated).str("id"); other == first {
		t.Error("the key of one person returns the file of another")
	}
}
