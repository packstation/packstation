package ui

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	bothWays   = `200 {"providers":[{"id":"default","name":"single sign-on"}],"local":true}`
	onlyLocal  = `200 {"providers":[],"local":true}`
	onlyOthers = `200 {"providers":[{"id":"default","name":"single sign-on"}],"local":false}`
	twoOthers  = `200 {"providers":[{"id":"default","name":"Example Corp"},{"id":"north","name":"North <b>"}],"local":false}`
	threeWays  = `200 {"providers":[{"id":"default","name":"Example Corp"},{"id":"north","name":"North <b>"}],"local":true}`
	notLocal   = `400 {"code":"sign_in_failed","message":"The sign-in did not work.","correlation_id":"req-1"}`
	unready    = `503 {"code":"unavailable","message":"later","correlation_id":"req-1"}`

	aSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" //nolint:gosec // of no real user
	aURI    = "otpauth://totp/packstation.example:8443:jane?issuer=packstation.example%3A8443&secret=" + aSecret
	aSetup  = `200 {"username":"jane","name":"Jane Doe","secret":"` + aSecret + `","otpauth_uri":"` + aURI + `"}`
)

func post(h http.Handler, path string, pairs ...string) *httptest.ResponseRecorder {
	form := url.Values{}
	for pair := range slices.Chunk(pairs, 2) {
		form.Set(pair[0], pair[1])
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", path, strings.NewReader(form.Encode()))
	for name, value := range map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html", "Cookie": "__Host-packstation-known=k",
		"Origin": "https://packstation.example", "X-Forwarded-For": "192.0.2.7",
	} {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The API and the pages check where a sign-in may lead in two places, so both use this list. An empty result is refused.
func TestOwnPath(t *testing.T) {
	data, err := os.ReadFile("../server/testdata/return_to.json")
	if err != nil {
		t.Fatal(err)
	}
	var addresses map[string]string
	if err := json.Unmarshal(data, &addresses); err != nil {
		t.Fatal(err)
	}
	addresses["/"+strings.Repeat("a", maxReturn-1)] = "/" + strings.Repeat("a", maxReturn-1)
	addresses["/"+strings.Repeat("a", maxReturn)] = ""
	for in, want := range addresses {
		if got := ownPath(in); got != cmp.Or(want, "/") {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestWhereToSignIn(t *testing.T) {
	for _, tt := range []struct{ methods, path, want string }{
		{bothWays, "/access?q=x", "/sign-in/local?return_to=%2Faccess%3Fq%3Dx"},
		{onlyLocal, "/access", "/sign-in/local?return_to=%2Faccess"},
		{onlyOthers, "/access", "/sign-in?return_to=%2Faccess"},
		{onlyOthers, "/sign-in/local?return_to=%2Faudit", "/sign-in?return_to=%2Faudit"},
		{onlyLocal, "/sign-in?return_to=%2Faudit", "/sign-in/local?return_to=%2Faudit"},
		{twoOthers, "/access", "/sign-in/local?return_to=%2Faccess"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": "401 " + noOne, "GET /api/v1/sign-in-methods": tt.methods})
		if w := ask(h, "GET", tt.path); w.Code != http.StatusSeeOther || w.Header().Get("Location") != tt.want {
			t.Errorf("%s %s: %d %q", tt.methods, tt.path, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestShowSignIn(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/sign-in-methods": bothWays, "GET /sign-in": unready})
	w := ask(h, "GET", "/sign-in/local?return_to=%2Faudit")
	has(t, "both", w.Body.String(), `href="/sign-in?return_to=%2Faudit&amp;provider=default"`, `name="return_to" value="/audit"`, `autocomplete="username"`, `autocomplete="current-password"`, `autocomplete="one-time-code"`)
	hasNot(t, "both", w.Body.String(), "autofocus", `role="alert"`)
	has(t, "steps", w.Body.String(), `data-at="1"`, `<div class="field" data-step="1"><label for="username">`, `<div class="field" data-step="1"><label for="password">`, `<div class="field" data-step="2"><label for="code">`)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control: %q", got)
	}
	w = ask(h, "GET", "/sign-in/local?return_to=https://evil.example/")
	hasNot(t, "another site", w.Body.String(), "evil")

	w = ask(h, "GET", "/sign-in?return_to=%2Faudit")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("provider down: %d", w.Code)
	}
	has(t, "provider down", text(w), "Only local users can sign in right now", "Username")
	has(t, "provider down", w.Body.String(), `href="/sign-in?return_to=%2Faudit&amp;provider=default">Retry`, `value="/audit"`)

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/sign-in-methods": onlyLocal})
	w = ask(h, "GET", "/sign-in/local")
	has(t, "local only", w.Body.String(), "autofocus", `class="btn btn-primary" type="submit"`)
	hasNot(t, "local only", w.Body.String(), "single sign-on", `href="/sign-in?`)
}

// The page is the only place with a choice, so it must not send anybody on, also without local users.
func TestSignInWithSeveralProviders(t *testing.T) {
	for methods, local := range map[string]bool{twoOthers: false, threeWays: true} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/sign-in-methods": methods, "GET /sign-in": unready})
		w := ask(h, "GET", "/sign-in/local?return_to=%2Faudit")
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "<form") != local {
			t.Errorf("%s: %d %s", methods, w.Code, w.Body)
		}
		const corp, north = `href="/sign-in?return_to=%2Faudit&amp;provider=default">`, `href="/sign-in?return_to=%2Faudit&amp;provider=north">`
		has(t, methods, w.Body.String(), corp+"Sign in with Example Corp</a>", north+"Sign in with North &lt;b&gt;</a>")
		hasNot(t, methods, w.Body.String(), `role="alert"`)

		w = ask(h, "GET", "/sign-in?provider=north&return_to=%2Faudit")
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "<form") != local {
			t.Errorf("%s: %d", methods, w.Code)
		}
		has(t, "one is down", w.Body.String(), corp+"Sign in with Example Corp</a>", "North &lt;b&gt; can't be reached", north+"Retry</a>")
		hasNot(t, "one is down", text(w), "Only local users")
	}
}

func TestSignInLocal(t *testing.T) {
	h, f, log := newUI(t, map[string]string{"GET /api/v1/sign-in-methods": bothWays, "POST /api/v1/session": `201 {}`})
	f.cookies = map[string][]string{"POST /api/v1/session": {"__Host-packstation=s; Path=/", "__Host-packstation-known=n; Path=/"}}
	w := post(h, "/sign-in/local", "username", "jane ", "password", " secret words ", "code", "123 456", "return_to", "/audit?q=1")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/audit?q=1" {
		t.Errorf("got %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if got := w.Header().Values("Set-Cookie"); !slices.Equal(got, f.cookies["POST /api/v1/session"]) {
		t.Errorf("cookies: %q", got)
	}
	last := len(f.got) - 1
	if want := `{"code":"123 456","password":" secret words ","username":"jane"}`; f.bodies[last] != want {
		t.Errorf("sent %s", f.bodies[last])
	}
	if r := f.got[last].Header; r.Get("Cookie") != "__Host-packstation-known=k" || r.Get("Origin") != "https://packstation.example" || r.Get("X-Forwarded-For") != "192.0.2.7" {
		t.Errorf("the API does not see who asks: %v", r)
	}
	w = post(h, "/sign-in/local", "username", "jane", "password", "p", "code", "1", "return_to", "//evil.example")
	if got := w.Header().Get("Location"); got != "/" {
		t.Errorf("another site: %q", got)
	}

	for _, tt := range []struct {
		answer string
		status int
		want   string
	}{
		{notLocal, 400, "Not signed in Check the username, the password and the code. Each code works only once."},
		{`422 {"code":"invalid","fields":[{"field":"code","message":"Use 1 to 16 characters."}]}`, 422, "Not signed in Check the username, the password and the code. Each code works only once."},
		{`429 {"code":"too_many_attempts"}`, 429, "Not signed in Too many attempts. Try again in 2 minutes, or ask an administrator."},
		{unready, 503, "Not signed in Something Packstation needs is not available. Try again."},
	} {
		f.answers["POST /api/v1/session"], f.cookies = tt.answer, nil
		w := post(h, "/sign-in/local", "username", "jane<b>", "password", "hidden words", "code", "654321", "return_to", "/audit")
		if w.Code != tt.status || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %v", tt.answer, w.Code, w.Header())
		}
		has(t, tt.answer, text(w), tt.want)
		has(t, tt.answer, w.Body.String(), `value="jane&lt;b&gt;"`, `name="return_to" value="/audit"`)
		hasNot(t, tt.answer, w.Body.String(), "hidden words", "654321")
		if got := w.Header().Get("Retry-After"); (got == "95") != (tt.status == 429) {
			t.Errorf("%s: Retry-After %q", tt.answer, got)
		}
	}

	f.answers["POST /api/v1/session"] = `403 {"code":"cross_site","message":"This change did not come from a page of Packstation."}`
	w = post(h, "/sign-in/local", "username", "jane")
	has(t, "another site", text(w), "did not come from a page of Packstation")
	hasNot(t, "another site", text(w), "blocked")

	f.answers["GET /api/v1/sign-in-methods"] = onlyOthers
	if w = post(h, "/sign-in/local", "return_to", "/audit"); w.Header().Get("Location") != "/sign-in?return_to=%2Faudit" {
		t.Errorf("turned off: %d %v", w.Code, w.Header())
	}
	if strings.Contains(log.String(), "words") {
		t.Errorf("the log has a password: %s", log)
	}
}

const (
	labNetwork = `"directories":[{"id":"default","name":"Lab <b>","available":true}]`
	labAway    = `"directories":[{"id":"default","name":"Lab <b>","available":false}]`
	noProvider = `200 {"providers":[],`
	aProvider  = `200 {"providers":[{"id":"default","name":"Example Corp"}],`
)

func TestShowSignInDirectory(t *testing.T) {
	const form, choice, code, setup = `action="/sign-in/local"`, `role="radiogroup"`, `name="code"`, `href="/setup"`
	const main, plain = `class="btn btn-primary" href="/sign-in?`, `class="btn" href="/sign-in?`
	for _, tt := range []struct {
		methods, text string
		has, hasNot   []string
	}{
		{noProvider + labNetwork + `,"local":false}`, "Sign in With your account of Lab &lt;b&gt; Username Password Sign in",
			[]string{form, `type="hidden" name="source" value="default"`, "autofocus"}, []string{choice, code, setup, "data-at", `role="alert"`}},
		{noProvider + labNetwork + `,"local":true}`, "Sign in Lab &lt;b&gt; Local user Username Password",
			[]string{form, choice, code, setup, `data-at="1"`, `value="default" checked`, `value="local">`}, []string{"With your account", "With a password"}},
		{aProvider + labNetwork + `,"local":true}`, "Sign in Sign in with Example Corp With a password Lab &lt;b&gt; Local user Username",
			[]string{plain, choice, `class="btn btn-primary" type="submit"`}, []string{main}},
		{aProvider + labAway + `,"local":true}`, "Sign in Sign-in with Lab &lt;b&gt; is unavailable Contact an administrator Sign in with Example Corp Local users Username",
			[]string{main, `type="hidden" name="source" value="local"`, code}, []string{choice, `value="default"`}},
		{noProvider + labAway + `,"local":false}`, "Sign in Sign-in with Lab &lt;b&gt; is unavailable Contact an administrator", nil, []string{"<form"}},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": "401 " + noOne, "GET /api/v1/sign-in-methods": tt.methods, "GET /sign-in": unready})
		if got := ask(h, "GET", "/access").Header().Get("Location"); got != "/sign-in/local?return_to=%2Faccess" {
			t.Errorf("%s: leads to %q", tt.methods, got)
		}
		w := ask(h, "GET", "/sign-in/local")
		if w.Code != http.StatusOK || !strings.HasPrefix(text(w), tt.text) {
			t.Errorf("%s: %d %s", tt.methods, w.Code, text(w))
		}
		has(t, tt.methods, w.Body.String(), tt.has...)
		hasNot(t, tt.methods, w.Body.String(), tt.hasNot...)
	}

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/sign-in-methods": noProvider + labNetwork + `,"local":true}`})
	has(t, "after the setup", ask(h, "GET", "/sign-in/local?source=local").Body.String(), `value="local" checked`)

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/sign-in-methods": aProvider + labNetwork + `,"local":false}`, "GET /sign-in": unready})
	w := ask(h, "GET", "/sign-in?return_to=%2Faudit")
	has(t, "provider down", text(w), "Sign-in with Example Corp is unavailable Retry With your account of Lab")
	hasNot(t, "provider down", text(w), "Only local users")

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/sign-in-methods": noProvider + labNetwork + `,"local":false}`})
	if got := ask(h, "GET", "/sign-in?return_to=%2Faudit").Header().Get("Location"); got != "/sign-in/local?return_to=%2Faudit" {
		t.Errorf("without a provider: %q", got)
	}
}

func TestSignInDirectory(t *testing.T) {
	const session = "POST /api/v1/session"
	h, f, log := newUI(t, map[string]string{"GET /api/v1/sign-in-methods": noProvider + labNetwork + `,"local":true}`, session: `201 {}`})
	f.cookies = map[string][]string{session: {"__Host-packstation=s; Path=/", "__Host-packstation-known-directory=n; Path=/"}}
	in := []string{"source", "default", "username", "mara ", "password", " hidden words ", "code", "654321", "return_to", "/audit"}
	w := post(h, "/sign-in/local", in...)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/audit" || !slices.Equal(w.Header().Values("Set-Cookie"), f.cookies[session]) {
		t.Errorf("got %d %v", w.Code, w.Header())
	}
	if got, want := f.bodies[len(f.bodies)-1], `{"password":" hidden words ","source":"default","username":"mara"}`; got != want {
		t.Errorf("sent %s", got)
	}

	f.cookies = nil
	const chosen, other = `value="default" checked`, `value="local" checked`
	for _, tt := range []struct {
		answer string
		status int
		want   string
	}{
		{notLocal, 400, "Not signed in Check the username and the password before you try again. After a few wrong attempts, you have to wait. Local users choose &#34;Local user&#34; first. Username"},
		{`422 {"code":"invalid","fields":[{"field":"password","message":"Use 1 to 255 characters."}]}`, 422, "Not signed in Check the username and the password before you try again. After a few wrong attempts, you have to wait. Local users"},
		{`429 {"code":"too_many_attempts"}`, 429, "Not signed in Too many attempts. Try again in 2 minutes, or ask an administrator. Local users choose &#34;Local user&#34; first."},
		{unready, 503, "Sign-in with Lab &lt;b&gt; is unavailable Try again in a few minutes"},
	} {
		f.answers[session] = tt.answer
		w := post(h, "/sign-in/local", in...)
		if w.Code != tt.status {
			t.Errorf("%s: %d", tt.answer, w.Code)
		}
		has(t, tt.answer, text(w), tt.want)
		has(t, tt.answer, w.Body.String(), `value="mara"`, `value="/audit"`, chosen)
		hasNot(t, tt.answer, w.Body.String(), "hidden words", "654321", other)
	}

	// A local user stays chosen after a mistake, and the password goes to no other source.
	f.answers[session] = notLocal
	w = post(h, "/sign-in/local", "source", "local", "username", "jane", "password", "p", "code", "1")
	has(t, "local", w.Body.String(), other, "Each code works only once. Users of Lab &lt;b&gt; choose &#34;Lab &lt;b&gt;&#34; first.")
	hasNot(t, "local", w.Body.String(), chosen)
	if got := f.bodies[len(f.bodies)-1]; got != `{"code":"1","password":"p","username":"jane"}` {
		t.Errorf("sent %s", got)
	}

	// The directory was there when the page was opened, and is not any more.
	f.answers["GET /api/v1/sign-in-methods"], f.answers[session] = noProvider+labAway+`,"local":true}`, unready
	w = post(h, "/sign-in/local", in...)
	if w.Code != http.StatusServiceUnavailable || strings.Count(text(w), "is unavailable") != 1 {
		t.Errorf("away: %d %s", w.Code, text(w))
	}
	if strings.Contains(log.String(), "words") {
		t.Errorf("the log has a password: %s", log)
	}
}

func TestWait(t *testing.T) {
	for in, want := range map[int]string{1: "1 second", 5: "5 seconds", 60: "60 seconds", 61: "2 minutes", 900: "15 minutes", 3600: "1 hour", 3601: "1 hour 1 minute", 7500: "2 hours 5 minutes"} {
		if got := wait(in); got != want {
			t.Errorf("%d: %q", in, got)
		}
	}
}

func TestSetup(t *testing.T) {
	h, f, log := newUI(t, map[string]string{"GET /api/v1/sign-in-methods": onlyLocal, "POST /api/v1/setup": aSetup, "POST /api/v1/setup/finish": "204 "})
	has(t, "first step", ask(h, "GET", "/setup").Body.String(), `name="setup_code"`, `action="/setup"`)

	w := post(h, "/setup", "setup_code", " K7QF-2M9X ")
	page := w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("second step: %d %v", w.Code, w.Header())
	}
	if got := f.bodies[len(f.bodies)-1]; got != `{"setup_code":"K7QF-2M9X"}` {
		t.Errorf("sent %s", got)
	}
	has(t, "second step", page, `value="jane" readonly`, "<span>JBSW</span><wbr><span>Y3DP</span>", `name="setup_code" value="K7QF-2M9X"`, `autocomplete="new-password"`, `<svg class="qr" viewBox="0 0 `, `data-copies="key" hidden>`)
	code := regexp.MustCompile(`<path d="(M[^"]+)"/></svg>`).FindStringSubmatch(page)
	if want, err := drawCode(aURI); err != nil || code == nil || code[1] != want.Path || want.Size%want.Side != 0 || want.Size > widest {
		t.Errorf("QR code: %v %v", want, err)
	}

	f.cookies = map[string][]string{"POST /api/v1/setup/finish": {"__Host-packstation-known=n; Path=/"}}
	w = post(h, "/setup/finish", "setup_code", "K7QF-2M9X", "password", "correct horse", "code", "123456", "uri", aURI)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/setup/done" || w.Header().Get("Set-Cookie") != "__Host-packstation-known=n; Path=/" {
		t.Errorf("finish: %d %v", w.Code, w.Header())
	}
	has(t, "done", ask(h, "GET", "/setup/done").Body.String(), "Your account is ready", "Sign in with the next one.", `href="/sign-in/local?source=local"`)

	wrong := func(field string) string {
		return `422 {"code":"invalid","fields":[{"field":"` + field + `","message":"This password is too common."}]}`
	}
	for _, tt := range []struct {
		answer, uri string
		status      int
		want        string
		again       bool // the second step with the same secret
	}{
		{wrong("password"), aURI, 422, "This password is too common Show", true},
		{wrong("code"), aURI, 422, "Enter the password again Show the password", true},
		{wrong("code"), aURI, 422, "Wrong code. If you reloaded the page, scan the QR code again.", true},
		{unready, aURI, 503, "Not saved Something Packstation needs is not available. Try again.", true},
		{notLocal, aURI, 400, "Not accepted Check the code, or ask an administrator for a new one", false},
		{wrong("setup_code"), aURI, 422, "Not accepted Check the code", false},
		{wrong("code"), strings.ReplaceAll(aURI, "J", "<"), 422, "Not accepted", false},
		{wrong("code"), "https://evil.example/?secret=" + aSecret, 422, "Not accepted", false},
		{wrong("code"), "", 422, "Not accepted", false},
	} {
		f.answers["POST /api/v1/setup/finish"], f.cookies = tt.answer, nil
		w := post(h, "/setup/finish", "setup_code", "K7QF-2M9X", "password", "hidden words", "code", "654321", "uri", tt.uri)
		if w.Code != tt.status {
			t.Errorf("%s %s: %d", tt.answer, tt.uri, w.Code)
		}
		has(t, tt.answer, text(w), tt.want)
		hasNot(t, tt.answer, w.Body.String(), "hidden words", "654321", "evil")
		if again := strings.Contains(w.Body.String(), code[1]); again != tt.again {
			t.Errorf("%s %s: the QR code is there: %t", tt.answer, tt.uri, again)
		}
	}

	// Empty fields are named at once, and the API is not asked.
	for fields, want := range map[[2]string][]string{{"", ""}: {"Enter a password", "Enter the code from the app"}, {"", "654321"}: {"Enter a password", "Enter the code from the app"}, {"hidden words", ""}: {"Enter the password again", "Enter the code from the app"}} {
		before := len(f.got)
		w := post(h, "/setup/finish", "setup_code", "K7QF-2M9X", "password", fields[0], "code", fields[1], "uri", aURI)
		has(t, "empty", text(w), want...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), code[1]) || slices.ContainsFunc(f.got[before:], func(r *http.Request) bool { return r.URL.Path == "/api/v1/setup/finish" }) {
			t.Errorf("empty %v: %d", fields, w.Code)
		}
	}

	f.got = nil
	if w = post(h, "/setup", "setup_code", " "); w.Code != http.StatusUnprocessableEntity || slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.Method == http.MethodPost }) {
		t.Errorf("no setup code: %d", w.Code)
	}
	has(t, "no setup code", text(w), "Enter the setup code")
	f.answers["POST /api/v1/setup"] = notLocal
	w = post(h, "/setup", "setup_code", "WRONG")
	if w.Code != http.StatusBadRequest {
		t.Errorf("wrong setup code: %d", w.Code)
	}
	has(t, "wrong setup code", w.Body.String(), "Not accepted", `value="WRONG"`)
	f.answers["POST /api/v1/setup"] = `200 {"otpauth_uri":"otpauth://totp/x:jane?issuer=x&secret=TOP"}`
	if w = post(h, "/setup", "setup_code", "K7QF"); w.Code != http.StatusInternalServerError {
		t.Errorf("unreadable: %d", w.Code)
	}
	if got := log.String(); !strings.Contains(got, "not readable") || strings.Contains(got, "TOP") || strings.Contains(got, aSecret) || strings.Contains(got, "words") {
		t.Errorf("log: %s", got)
	}

	f.answers["GET /api/v1/sign-in-methods"] = onlyOthers
	if w = ask(h, "GET", "/setup"); w.Code != http.StatusNotFound {
		t.Errorf("turned off: %d", w.Code)
	}
}
