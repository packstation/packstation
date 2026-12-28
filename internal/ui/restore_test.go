package ui

import (
	"net/http"
	"strings"
	"testing"
)

const (
	restoringAdmin = `200 {"id":"u-1","name":"Ada Example","groups":[],"restoring":true,"permissions":["rbac:manage","components:manage","submissions:create","submissions:release","submissions:read","submissions:read-own","submissions:retry","submissions:cancel-own"]}`
	isRestored     = `503 {"code":"restore_mode","message":"later","correlation_id":"req-1"}`
	restoredAt     = "2026-12-28T10:11:12.123456Z"
)

func TestRestoreModeForOthers(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": isRestored})
	for _, method := range []string{"GET", "POST"} {
		w := ask(h, method, "/files/new")
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", method, w.Code)
		}
		has(t, method, text(w), "Packstation was restored from a backup It is being checked. Try again later. Try again")
		hasNot(t, method, w.Body.String(), "End restore mode", "req-1", "/sign-out")
	}
	has(t, "with a session", ask(h, "GET", "/files", "Cookie", sessionCookie+"=x").Body.String(), `action="/sign-out"`)
}

func TestRestoreModeForAdmins(t *testing.T) {
	mine := func(state, rest string) string {
		return `{"id":"sub_1","filename":"a.txt","state":"` + state + `","uploader":{"id":"u-1","name":"Ada Example"},"created_at":"2026-12-28T09:00:00Z"` + rest + `}`
	}
	answers := map[string]string{
		"GET /api/v1/me": restoringAdmin, "GET /api/v1/components": noGrants, "GET /api/v1/submissions": noGrants,
		"GET /api/v1/submissions/sub_1/history": noGrants, "GET /api/v1/submissions/sub_1/inspections": noGrants,
		"POST /api/v1/submissions/sub_1/retry": isRestored,
	}
	h, _, _ := newUI(t, answers)
	has(t, "notice", ask(h, "GET", "/workers?a=b").Body.String(), "Restore mode, only admins can work", `href="/restore?from=%2Fworkers%3Fa%3Db"`)
	hasNot(t, "files", ask(h, "GET", "/files").Body.String(), "/files/new")
	for state, tt := range map[string][2]string{
		"RECEIVING":         {`,"upload":{"path":"/x","expires_at":"2026-12-28T13:00:00Z"}`, "Choose the file"},
		"INSPECTION_FAILED": {"", "Scan again"},
		"REJECTED":          {"", "Upload a new version"},
	} {
		answers["GET /api/v1/submissions/sub_1"] = "200 " + mine(state, tt[0])
		answers["GET /api/v1/me"] = strings.Replace(restoringAdmin, "true", "false", 1)
		w := ask(h, "GET", "/files/sub_1")
		has(t, state, text(w), tt[1])
		hasNot(t, state, w.Body.String(), "estore mode")
		answers["GET /api/v1/me"] = restoringAdmin
		hasNot(t, state+", paused", text(ask(h, "GET", "/files/sub_1")), tt[1])
	}
	answers["GET /api/v1/submissions/sub_1"] = "200 " + mine("RECEIVING", `,"upload":{"path":"/x","expires_at":"2026-12-28T13:00:00Z"}`)
	for _, path := range []string{"GET /files/new", "GET /files/sub_1/upload", "POST /files/sub_1/retry", "POST /files/sub_1/release"} {
		method, path, _ := strings.Cut(path, " ")
		w := ask(h, method, path)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", path, w.Code)
		}
		has(t, path, text(w), "Paused in restore mode")
	}
}

// Admins reject what was not to be released. Everything else about releasing waits.
func TestRejectInRestoreMode(t *testing.T) {
	answers := releaseAnswers()
	me := strings.Replace(answers["GET /api/v1/me"], `"permissions":[`, `"restoring":true,"permissions":["rbac:manage",`, 1)
	if me == answers["GET /api/v1/me"] {
		t.Fatal("no permissions")
	}
	answers["GET /api/v1/me"] = me
	h, _, _ := newUI(t, answers)
	for _, path := range []string{"/files/sub_1", "/files/sub_1?release"} {
		w := ask(h, "GET", path)
		has(t, path, w.Body.String(), `href="/queue" aria-current="page"`, `href="/files/sub_1?reject"`)
		hasNot(t, path, w.Body.String(), "/files/sub_1?release", "/files/sub_1/release")
	}
	has(t, "question", text(ask(h, "GET", "/files/sub_1?reject")), "Reject this file?")
	answers["GET /api/v1/submissions/counts?releasable=true"] = `200 {"counts":{}}`
	answers["GET /api/v1/submissions"] = noGrants
	if w := ask(h, "GET", "/queue"); w.Code != http.StatusOK {
		t.Errorf("queue: %d %s", w.Code, text(w))
	}
	answers["POST /api/v1/submissions/sub_1/reject"] = "200 {}"
	if w := post(h, "/files/sub_1/reject", "reason", "Rejected after the backup"); w.Code != http.StatusSeeOther {
		t.Errorf("reject: %d %s", w.Code, text(w))
	}
}

func TestEndRestoreMode(t *testing.T) {
	const finish = "POST /api/v1/restore/finish"
	answers := map[string]string{"GET /api/v1/me": restoringAdmin, "GET /api/v1/restore": `200 {"restoring":true,"restored_at":"` + restoredAt + `"}`, finish: "200 {}"}
	h, f, _ := newUI(t, answers)
	w := ask(h, "GET", "/restore?from=/workers")
	has(t, "question", text(w), "End restore mode? Did you repeat the changes made after the backup, such as blocked users? Everyone can work again, and this cannot be undone End restore mode Back")
	has(t, "question", w.Body.String(), `name="restored_at" value="`+restoredAt+`"`, `name="from" value="/workers"`)
	hasNot(t, "question", w.Body.String(), "only admins can work")

	for from, to := range map[string]string{"/workers": "/workers", "https://evil.example": "/", "": "/"} {
		w = post(h, "/restore", "restored_at", restoredAt, "from", from)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != to {
			t.Errorf("from %q: %d %v", from, w.Code, w.Header())
		}
	}
	if sent := f.bodies[len(f.bodies)-1]; sent != `{"restored_at":"`+restoredAt+`"}` {
		t.Errorf("sent %s", sent)
	}
	answers[finish] = `409 {"code":"state_conflict","message":"Restored again."}`
	has(t, "restored again", text(post(h, "/restore", "restored_at", restoredAt)), "Nothing was changed Restored again.")

	answers["GET /api/v1/restore"] = `200 {"restoring":false,"restored_at":null}`
	if w := ask(h, "GET", "/restore?from=/workers"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/workers" {
		t.Errorf("off: %d %v", w.Code, w.Header())
	}
}
