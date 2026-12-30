package ui

import (
	"net/http"
	"strings"
	"testing"
)

func TestLogin(t *testing.T) {
	for _, tt := range []struct{ name, username, mark, login, full string }{
		{"Kim Berger", "kim.a", "", "kim.a", "Kim Berger (kim.a)"},
		{"Kim Berger", "kim.a", "Local", "kim.a", "Kim Berger (kim.a, Local)"},
		{"Kim Berger", "", "Local", "", "Kim Berger (Local)"},
		{"kim.a", "Kim.A", "", "", "kim.a"},
		{"Kim\u202e", "kim\u202e.a", "", "kim[U+202E].a", "Kim[U+202E] (kim[U+202E].a)"},
		{"Kim", "kim@example.org", "", "kim@example.org", "Kim (kim@example.org)"},
	} {
		p := person{Name: tt.name, Username: tt.username, Source: source{Mark: tt.mark}}
		if p.Login() != tt.login || p.Full() != tt.full {
			t.Errorf("%q, %q: %q and %q", tt.name, tt.username, p.Login(), p.Full())
		}
	}
}

// Two people with one name can be told apart on every page.
func TestUsernamesOnPages(t *testing.T) {
	const kim = `{"id":"usr_1","name":"Kim","username":"kim.a","source":"https://sso"}`
	named := `{"id":"g-1","role":"releaser","user":` + kim + `,"created_by":` + kim + `,"created_at":"2026-12-01T10:00:00Z","uploads_from":{"groups":[],"users":[` + kim + `]}}`
	me := strings.Replace(anAdmin, `"name":`, `"username":"root.a","name":`, 1)
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": me, listGrants: grants(named), listAccounts: noGrants, findGroups: noGrants, signInWays: bothWays,
		findUsers:                                    grants(kim),
		listUsers:                                    grants(`{"id":"usr_1","name":"Kim","username":"kim.a","source":"https://sso","email":"kim@example.org","grants":[],"other_accounts":[]}`, `{"id":"usr_2","name":"Jo","username":"jo@example.org","source":"https://sso","email":"jo@example.org","grants":[],"other_accounts":[`+kim+`]}`),
		"GET /api/v1/users/usr_1/access":             `200 {"user":` + kim + `,"email":"kim@example.org","grants":[` + named + `]}`,
		"GET /api/v1/local-users/usr_1":              `404 {"code":"not_found","message":"x"}`,
		"GET /api/v1/events?limit=50":                `200 {"items":[{"id":"e-1","time":"2026-12-27T10:00:00Z","action":"session.create","result":"ok","actor":{"type":"user","id":"usr_1","name":"Kim","username":"kim.old","source":"https://sso"}}]}`,
		"GET /api/v1/users?limit=20&q=kim.a":         grants(kim, `{"id":"usr_9","name":"Kim.A","username":"kim.b","source":"local"}`),
		"GET /api/v1/users?limit=20&q=KIM.A":         grants(kim, `{"id":"usr_9","name":"Kim.Adams","username":"kim.b","source":"local"}`),
		"GET /api/v1/events?actor_id=usr_1&limit=50": noGrants,
	})
	for path, want := range map[string][]string{
		"/access/users":                  {"root.a", "User Role State", "Kim kim.a kim@example.org", "Jo jo@example.org Same email address as Kim (kim.a) None"},
		"/access/users/usr_1":            {"Kim kim.a Assign Role", "Uploads from Kim (kim.a)"},
		"/access/users/usr_1?block":      {"Block Kim (kim.a)?"},
		"/access/users/usr_1?revoke=g-1": {"Kim (kim.a)"},
		"/access/roles/releaser":         {"Kim kim.a", "Kim (kim.a)"},
		"/access/find?in=users&q=kim":    {"Kim kim.a"},
		"/audit":                         {"Kim kim.old Sign-in"},
	} {
		w := ask(h, "GET", path)
		if w.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, w.Code)
		}
		got := text(w)
		if strings.HasPrefix(path, "/access/find") {
			got = options(w)
		}
		if path == "/access/users" {
			has(t, "menu", w.Body.String(), `<span class="value">root.a</span>`)
			want = want[1:]
		}
		has(t, path, got, want...)
	}
	has(t, "a username that is the name of another one", text(ask(h, "GET", "/audit?actor=kim.a")), "Several people match Kim kim.a Kim.A Local kim.b")
	if w := ask(h, "GET", "/audit?actor=KIM.A"); w.Code != http.StatusOK || strings.Contains(text(w), "Several people match") {
		t.Errorf("a username that is part of another name: status %d, %s", w.Code, text(w))
	}
}

func TestUsernamesOfRequested(t *testing.T) {
	kims := `"requested_audience":{"uploader":true,"users":[{"id":"usr_1","name":"Kim","username":"kim.a","email":"a@example.org","source":"https://sso"},{"id":"usr_2","name":"Kim","username":"kim.b","email":"b@example.org","source":"https://sso"}]`
	answers := releaseAnswers()
	answers[oneFile] = strings.Replace(answers[oneFile], `"requested_audience":{"uploader":true,"users":[]`, kims, 1)
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/sub_1?release")
	has(t, "form", text(w), "Kim kim.a", "Kim kim.b")
	has(t, "form", w.Body.String(), `data-full="Kim (kim.a)"`, `data-full="Kim (kim.b)"`)
}
