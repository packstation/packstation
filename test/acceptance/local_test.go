package acceptance

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // what authenticator apps use
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// local is a local user, with what the person knows and has.
type local struct {
	id, username, password string
	secret                 string // of the authenticator app
	last                   int64  // time step of the code used last
}

const localUsers = "/api/v1/local-users"

// post sends what a page sends before somebody is signed in.
func post(t *testing.T, path string, body any, headers ...string) reply {
	t.Helper()
	need(t, "signInLocal", "startSetup", "finishSetup", "createLocalUser", "createSetupCode", "updateLocalUser", "getLocalUser", "listLocalUsers")
	r := send(t, "", "POST", path, body, append([]string{"Sec-Fetch-Site", "same-origin"}, headers...)...)
	r.checkContract(t, "POST", path)
	return r
}

func totp(t *testing.T, secret string, step int64) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("the secret %q: %v", secret, err)
	}
	m := hmac.New(sha1.New, key)
	_ = binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1000000)
}

// code returns one that was not used. An instance also takes the one before and the one after, because clocks differ.
func (l *local) code(t *testing.T) string {
	t.Helper()
	step, left := time.Now().Unix()/30, 30-time.Now().Unix()%30
	next := max(l.last+1, step-1)
	if next == step-1 && left < 6 {
		next = step
	}
	for next > time.Now().Unix()/30+1 {
		time.Sleep(200 * time.Millisecond)
	}
	l.last = next
	return totp(t, l.secret, next)
}

// unused returns the next code without counting it as used, for attempts that have to fail for another reason.
func (l *local) unused(t *testing.T) string {
	t.Helper()
	last := l.last
	defer func() { l.last = last }()
	return l.code(t)
}

func (l *local) wrongCode(t *testing.T) string {
	t.Helper()
	near := []string{}
	for d := range int64(7) {
		near = append(near, totp(t, l.secret, time.Now().Unix()/30+d-3))
	}
	for i := 0; ; i++ {
		if c := fmt.Sprintf("%06d", i); !slices.Contains(near, c) {
			return c
		}
	}
}

// createLocal returns a local user who has to set up their account, and the setup code.
func createLocal(t *testing.T, more ...any) (*local, string) {
	t.Helper()
	body := map[string]any{"username": unique("jane"), "name": "Jane Example"}
	for pair := range slices.Chunk(more, 2) {
		body[pair[0].(string)] = pair[1]
	}
	r := call(t, admin, "POST", localUsers, body).want(t, http.StatusCreated)
	return &local{id: r.str("id"), username: body["username"].(string), password: "pass " + rand.Text()}, r.str("setup_code")
}

func (l *local) setUp(t *testing.T, setup string) {
	t.Helper()
	l.secret, l.last = post(t, "/api/v1/setup", map[string]any{"setup_code": setup}).want(t, http.StatusOK).str("secret"), 0
	l.finish(t, setup, l.password, l.code(t)).want(t, http.StatusNoContent)
}

func (l *local) finish(t *testing.T, setup, password, code string) reply {
	t.Helper()
	return post(t, "/api/v1/setup/finish", map[string]any{"setup_code": setup, "password": password, "code": code})
}

func newLocal(t *testing.T, roles ...string) *local {
	t.Helper()
	l, setup := createLocal(t)
	l.setUp(t, setup)
	for _, role := range roles {
		call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": role, "user_id": l.id}).want(t, http.StatusCreated)
	}
	return l
}

func try(t *testing.T, username, password, code string, headers ...string) reply {
	t.Helper()
	return post(t, "/api/v1/session", map[string]any{"username": username, "password": password, "code": code}, headers...)
}

// signIn returns the session cookie.
func (l *local) signIn(t *testing.T, headers ...string) string {
	t.Helper()
	session := sessionOf(try(t, l.username, l.password, l.code(t), headers...).want(t, http.StatusCreated))
	if session == "" {
		t.Fatal("no session cookie")
	}
	return session
}

func change(t *testing.T, l *local, body map[string]any) reply {
	t.Helper()
	return call(t, admin, "PATCH", localUsers+"/"+l.id, body)
}

func signedOut(t *testing.T, session string) bool {
	t.Helper()
	return browse(t, session, "GET", "/api/v1/me", nil).status == http.StatusUnauthorized
}

func TestALocalUserSignsIn(t *testing.T) {
	l, setup := createLocal(t, "email", "jane@example.org")
	if r := call(t, admin, "GET", localUsers+"/"+l.id, nil).want(t, http.StatusOK); r.str("state") != "not_set_up" || r.str("source") != "local" || strings.Contains(string(r.body), "destination") {
		t.Errorf("a new local user is %s", r.body)
	}
	l.setUp(t, setup)
	if r := call(t, admin, "GET", localUsers+"/"+l.id, nil).want(t, http.StatusOK); r.str("state") != "ready" || r.at("setup_code_expires_at") != nil {
		t.Errorf("after the setup, the local user is %s", r.body)
	}
	session := l.signIn(t)
	me := browse(t, session, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	if me.str("id") != l.id || me.str("source") != "local" || me.str("username") != l.username || me.str("name") != "Jane Example" {
		t.Errorf("signed in as %s", me.body)
	}
	if groups := me.names("groups"); !slices.Equal(groups, []string{"local:everyone"}) || len(me.texts("permissions")) != 0 {
		t.Errorf("a new local user has the groups %q and the permissions %q", groups, me.texts("permissions"))
	}

	// Rights count from the next request on, as for everyone.
	grant := call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "user_id": l.id}).want(t, http.StatusCreated).str("id")
	if !mayBrowse(t, session, "audit:read") {
		t.Error("a grant has no effect on the session")
	}
	call(t, admin, "DELETE", "/api/v1/grants/"+grant, nil).want(t, http.StatusNoContent)
	if mayBrowse(t, session, "audit:read") {
		t.Error("the session keeps the rights of a grant that is gone")
	}

	next := l.signIn(t, "Cookie", session)
	if next == session || !signedOut(t, session) {
		t.Error("the browser still has its earlier session after a new sign-in")
	}
	if r := browse(t, next, "DELETE", "/api/v1/session", nil).want(t, http.StatusOK); r.at("provider_sign_out_url") != nil {
		t.Errorf("a local user should sign out at the identity provider: %s", r.body)
	}
	if !signedOut(t, next) {
		t.Error("the session goes on after signing out")
	}
}

// The same name in two places means two users, whatever a token says.
func TestALocalUserIsNobodyElse(t *testing.T) {
	l := newLocal(t, "auditor")
	session := l.signIn(t)
	others := []person{
		{sub: l.username, name: "Jane Example", email: "jane@example.org"}, {sub: "local:" + l.username, name: "local:" + l.username},
		{sub: l.id, name: l.username}, {sub: unique("other"), name: "local:" + l.username, email: "local:" + l.username},
	}
	for _, p := range others {
		if p.id(t) == l.id || p.can(t, "audit:read") {
			t.Errorf("the user %q of the provider has the rights of the local user", p.sub)
		}
		call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "submitter", "user_id": p.id(t)}).want(t, http.StatusCreated)
	}
	if mayBrowse(t, session, "submissions:create") {
		t.Error("the local user has the rights of a user of the provider")
	}

	// Nor is it the service account or the group with this name.
	robot := call(t, admin, "POST", "/api/v1/service-accounts", map[string]any{"name": l.username, "responsible": responsible(nil, unique("team"))}).want(t, http.StatusCreated).str("id")
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "releaser", "user_id": robot}).want(t, http.StatusCreated)
	call(t, admin, "POST", "/api/v1/groups", map[string]any{"name": "local:" + l.username}).want(t, http.StatusCreated)
	grantTo(t, "security_officer", "local:"+l.username)
	if me := browse(t, session, "GET", "/api/v1/me", nil).want(t, http.StatusOK); robot == l.id || !slices.Equal(me.texts("permissions"), []string{"audit:read"}) {
		t.Errorf("the local user has the rights of the service account or the group with this name: %s", me.body)
	}

	found := 0
	for _, u := range call(t, admin, "GET", "/api/v1/users?source=local&limit=200&q="+l.username, nil).want(t, http.StatusOK).items() {
		u := u.(map[string]any)
		if u["id"] != l.id || u["source"] != "local" || u["username"] != l.username {
			t.Errorf("a search for local users finds %v", u)
		}
		found++
	}
	if found != 1 {
		t.Errorf("the search finds %d local users, want 1", found)
	}
	for _, u := range call(t, admin, "GET", "/api/v1/users?source=provider&limit=200&q="+l.username, nil).want(t, http.StatusOK).items() {
		if u := u.(map[string]any); u["id"] == l.id || u["source"] == "local" || u["username"] != nil {
			t.Errorf("a user of the provider looks like a local one: %v", u)
		}
	}

	change(t, l, map[string]any{"blocked": true}).want(t, http.StatusOK)
	for _, p := range others {
		call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	}
}

func TestAUsernameIsUsedOnce(t *testing.T) {
	l, _ := createLocal(t)
	create := func(username string) reply {
		return call(t, admin, "POST", localUsers, map[string]any{"username": username, "name": "Jane"})
	}
	create(l.username).want(t, http.StatusConflict, "already_exists")
	change(t, l, map[string]any{"blocked": true}).want(t, http.StatusOK)
	create(l.username).want(t, http.StatusConflict, "already_exists")
	for _, name := range []string{"", "Jane", "ja ne", "-jane", "local:jane", "j\u0430ne", "j\u00e4ne", "jane\n", "jane@example.org", strings.Repeat("a", 65)} {
		if r := create(name); r.status != http.StatusUnprocessableEntity {
			t.Errorf("the username %q: got %d, want 422", name, r.status)
		}
	}
	change(t, l, map[string]any{"username": "other"}).want(t, http.StatusUnprocessableEntity)
	change(t, l, map[string]any{"destination": "central"}).want(t, http.StatusUnprocessableEntity)
	// A password works on Central Packstation only, so there is nothing to choose.
	call(t, admin, "POST", localUsers, map[string]any{"username": unique("jane"), "name": "Jane", "destination": "central"}).want(t, http.StatusUnprocessableEntity)
}

// An answer that says what was wrong helps to guess the rest.
func TestAFailedSignInDoesNotSayWhy(t *testing.T) {
	l, blocked, session := newLocal(t), newLocal(t), ""
	unready, _ := createLocal(t)
	change(t, blocked, map[string]any{"blocked": true}).want(t, http.StatusOK)
	used := l.code(t)
	session = sessionOf(try(t, l.username, l.password, used).want(t, http.StatusCreated))

	first := ""
	for what, r := range map[string]reply{
		"an unknown username":    try(t, unique("nobody"), l.password, l.unused(t)),
		"a wrong password":       try(t, l.username, l.password+"x", l.unused(t)),
		"a wrong code":           try(t, l.username, l.password, l.wrongCode(t)),
		"a used code":            try(t, l.username, l.password, used),
		"a blocked user":         try(t, blocked.username, blocked.password, blocked.unused(t)),
		"a user without a setup": try(t, unready.username, unready.password, "123456"),
		"the wrong case":         try(t, strings.ToUpper(l.username), l.password, l.unused(t)),
		"the name with its mark": try(t, "local:"+l.username, l.password, l.unused(t)),
		"a password in capitals": try(t, l.username, strings.ToUpper(l.password[:4])+l.password[4:], l.unused(t)),
	} {
		answer := fmt.Sprintln(r.status, r.str("code"), r.str("message"), slices.Sorted(maps.Keys(r.header)))
		if r.status != http.StatusBadRequest || r.str("code") != "sign_in_failed" || len(cookiesOf(r)) != 0 {
			t.Errorf("%s: got %d %.200s, want 400 sign_in_failed", what, r.status, r.body)
		} else if first == "" {
			first = answer
		} else if answer != first {
			t.Errorf("%s: the answer %q differs from %q", what, answer, first)
		}
	}
	if signedOut(t, session) {
		t.Error("the failed attempts of somebody have ended the session")
	}

	// Checking a password takes a while on purpose. Without that wait, a username does not exist. The two take turns, so that a
	// busy moment of the computer slows down both. Each name has 4 attempts, a fifth one could already have to wait.
	takes := func(username string) time.Duration {
		start := time.Now()
		try(t, username, "wrong "+rand.Text(), "123456").want(t, http.StatusBadRequest)
		return time.Since(start)
	}
	other, nobody := newLocal(t).username, unique("nobody")
	known, unknown := time.Hour, time.Hour // the quickest
	for range 4 {
		known, unknown = min(known, takes(other)), min(unknown, takes(nobody))
	}
	if unknown < known/2 || known < unknown/2 {
		t.Errorf("a wrong password takes %s, an unknown username %s", known, unknown)
	}
}

func TestPasswordsCannotBeTriedOut(t *testing.T) {
	l, calm := newLocal(t), newLocal(t)
	var r reply
	for _, username := range []string{l.username, unique("nobody")} {
		for i := range 5 {
			try(t, username, "wrong "+rand.Text(), "123456", "X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i)).want(t, http.StatusBadRequest, "sign_in_failed")
		}
		// Another address in a header of the client is no other network.
		try(t, username, "wrong "+rand.Text(), "123456", "X-Forwarded-For", "192.0.2.99").want(t, http.StatusTooManyRequests, "too_many_attempts")
		if username == l.username { // at once, because the wait is short
			r = try(t, l.username, l.password, l.code(t)).want(t, http.StatusTooManyRequests, "too_many_attempts")
			if len(cookiesOf(r)) != 0 {
				t.Error("a session in spite of the wait")
			}
		}
	}
	calm.signIn(t) // the wait is for one username
	seconds, err := strconv.Atoi(r.header.Get("Retry-After"))
	if err != nil || seconds < 1 || seconds > 60 {
		t.Fatalf("the first wait is %q, want 1 to 60 seconds", r.header.Get("Retry-After"))
	}
	if seconds <= 10 {
		time.Sleep(time.Duration(seconds)*time.Second + 100*time.Millisecond)
		l.signIn(t) // nobody is locked out for good
	}
}

func TestManyAttemptsAtOnceAreCounted(t *testing.T) {
	l := newLocal(t)
	var all sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for range 40 {
		all.Go(func() {
			r := try(t, l.username, "wrong "+rand.Text(), "123456")
			mu.Lock()
			defer mu.Unlock()
			got[r.status]++
		})
	}
	all.Wait()
	if got[http.StatusBadRequest] > 5 || got[http.StatusBadRequest]+got[http.StatusTooManyRequests]+got[http.StatusServiceUnavailable] != 40 {
		t.Errorf("of 40 attempts at once, the answers are %v, want at most 5 times 400 and else 429 or 503", got)
	}
}

func TestASetupCodeWorksOnce(t *testing.T) {
	l, setup := createLocal(t)
	start := func(setup string) reply { return post(t, "/api/v1/setup", map[string]any{"setup_code": setup}) }
	r := start(strings.ToLower(strings.ReplaceAll(setup, "-", " "))).want(t, http.StatusOK)
	if r.str("username") != l.username || !strings.Contains(r.str("otpauth_uri"), "secret="+r.str("secret")) {
		t.Errorf("the setup starts with %s", r.body)
	}
	// Someone who saw the setup code first would otherwise have the same second factor, and nobody would notice.
	old := &local{secret: r.str("secret")}
	l.secret = start(setup).want(t, http.StatusOK).str("secret")
	if l.secret == old.secret {
		t.Error("two starts of the setup give the same secret")
	} else {
		l.finish(t, setup, l.password, old.code(t)).want(t, http.StatusUnprocessableEntity, "invalid")
	}
	l.finish(t, setup, l.password, l.wrongCode(t)).want(t, http.StatusUnprocessableEntity, "invalid")
	for what, password := range map[string]string{
		"11 characters": "Kd83-ydQe2!", "11 characters, one of them in two parts": "Kd83-ydQe2e\u0301", "129 characters": rand.Text() + strings.Repeat("\u00e4", 103),
		"a common one": "123456789012", "the username": l.username + "-1", "the username in capitals": "x" + strings.ToUpper(l.username),
	} {
		if r := l.finish(t, setup, password, l.unused(t)); r.status != http.StatusUnprocessableEntity {
			t.Errorf("a password with %s: got %d %.200s, want 422", what, r.status, r.body)
			return // the setup code is used up
		}
	}
	// Keyboards write this letter in one part or in two.
	l.password = rand.Text() + "e\u0301" + strings.Repeat("\u00e4", 101)
	code := l.code(t)
	l.finish(t, setup, l.password, code).want(t, http.StatusNoContent)
	try(t, l.username, l.password, code).want(t, http.StatusBadRequest, "sign_in_failed") // the code was used
	l.password = strings.Replace(l.password, "e\u0301", "\u00e9", 1)
	session := l.signIn(t)

	unknown := start("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG")
	for what, r := range map[string]reply{"the used code": start(setup), "the used code at the end": l.finish(t, setup, "another password", l.wrongCode(t)), "an unknown code": unknown} {
		if r.status != http.StatusBadRequest || r.str("code") != "sign_in_failed" || r.str("message") != unknown.str("message") {
			t.Errorf("%s: got %d %.200s, want 400 sign_in_failed", what, r.status, r.body)
		}
	}
	if signedOut(t, session) {
		t.Error("a used setup code ends the session")
	}
}

func TestANewSetupCodeReplacesEverything(t *testing.T) {
	l := newLocal(t)
	session := l.signIn(t)
	path := localUsers + "/" + l.id + "/setup-code"
	first := call(t, admin, "POST", path, nil).want(t, http.StatusCreated).str("setup_code")
	if !signedOut(t, session) {
		t.Error("the session goes on after a new setup code")
	}
	try(t, l.username, l.password, l.unused(t)).want(t, http.StatusBadRequest, "sign_in_failed")
	second := call(t, admin, "POST", path, nil).want(t, http.StatusCreated).str("setup_code")
	post(t, "/api/v1/setup", map[string]any{"setup_code": first}).want(t, http.StatusBadRequest, "sign_in_failed")

	change(t, l, map[string]any{"blocked": true}).want(t, http.StatusOK)
	post(t, "/api/v1/setup", map[string]any{"setup_code": second}).want(t, http.StatusBadRequest, "sign_in_failed")
	change(t, l, map[string]any{"blocked": false}).want(t, http.StatusOK)

	before := *l
	l.password = "pass " + rand.Text()
	l.setUp(t, second)
	try(t, l.username, before.password, l.unused(t)).want(t, http.StatusBadRequest, "sign_in_failed")
	try(t, l.username, l.password, before.unused(t)).want(t, http.StatusBadRequest, "sign_in_failed")
	l.signIn(t)
}

func TestABlockedLocalUserIsOut(t *testing.T) {
	l := newLocal(t)
	session := l.signIn(t)
	r := change(t, l, map[string]any{"blocked": true}).want(t, http.StatusOK)
	if r.at("blocked") != true || r.str("blocked_by.id") != admin.id(t) || r.at("blocked_at") == nil {
		t.Errorf("a blocked user is %s", r.body)
	}
	if !signedOut(t, session) {
		t.Error("the session of a blocked user goes on")
	}
	try(t, l.username, l.password, l.unused(t)).want(t, http.StatusBadRequest, "sign_in_failed")
	if r := change(t, l, map[string]any{"blocked": false}).want(t, http.StatusOK); r.at("blocked") != false || r.at("blocked_by") != nil {
		t.Errorf("an unblocked user is %s", r.body)
	}
	if !signedOut(t, session) {
		t.Error("the old session works again")
	}
	l.signIn(t)
}

// Otherwise a page could sign somebody in to the account of an attacker, who then sees what they upload.
func TestAnotherSiteCannotSignSomebodyIn(t *testing.T) {
	l, setup := newLocal(t), ""
	fresh, setup := createLocal(t)
	fresh.secret = post(t, "/api/v1/setup", map[string]any{"setup_code": setup}).want(t, http.StatusOK).str("secret")
	for what, headers := range map[string][]string{
		"another site": {"Sec-Fetch-Site", "cross-site"}, "another name of the domain": {"Sec-Fetch-Site", "same-site"}, "another origin": {"Origin", "https://evil.example.net"},
	} {
		for path, body := range map[string]map[string]any{
			"/api/v1/session":      {"username": l.username, "password": l.password, "code": l.unused(t)},
			"/api/v1/setup":        {"setup_code": setup},
			"/api/v1/setup/finish": {"setup_code": setup, "password": fresh.password, "code": fresh.wrongCode(t)},
		} {
			if r := send(t, "", "POST", path, body, headers...); r.status != http.StatusForbidden || r.str("code") != "cross_site" || len(cookiesOf(r)) != 0 {
				t.Errorf("%s from %s: got %d %.200s, want 403 cross_site", path, what, r.status, r.body)
			}
		}
	}
	l.signIn(t)
}

func TestWhatLocalUsersDoIsAudited(t *testing.T) {
	l := newLocal(t)
	session := l.signIn(t)
	try(t, l.username, "wrong "+rand.Text(), "123456").want(t, http.StatusBadRequest)
	browse(t, session, "DELETE", "/api/v1/session", nil).want(t, http.StatusOK)
	change(t, l, map[string]any{"name": "Jane Other"}).want(t, http.StatusOK)
	change(t, l, map[string]any{"blocked": true}).want(t, http.StatusOK)
	change(t, l, map[string]any{"blocked": false}).want(t, http.StatusOK)
	again := call(t, admin, "POST", localUsers+"/"+l.id+"/setup-code", nil).want(t, http.StatusCreated).str("setup_code")

	auditor := newPerson(t, "auditor")
	for _, want := range [][2]string{
		{"local_user.create", "ok"}, {"local_user.setup", "ok"}, {"local_user.update", "ok"}, {"local_user.setup_code", "ok"}, {"user.block", "ok"}, {"user.unblock", "ok"},
		{"session.create", "ok"}, {"session.create", "refused"}, {"session.end", "ok"},
	} {
		if !slices.ContainsFunc(call(t, auditor, "GET", "/api/v1/events?limit=200&action="+want[0]+"&result="+want[1], nil).want(t, http.StatusOK).items(), func(e any) bool {
			d, _ := e.(map[string]any)["details"].(map[string]any)
			a, _ := e.(map[string]any)["actor"].(map[string]any)
			return d["user_id"] == l.id || a["id"] == l.id && a["source"] == "local"
		}) {
			t.Errorf("%s with the result %s is not audited", want[0], want[1])
		}
	}

	// What opens the account appears once, in the answer to the person who needs it.
	secrets := []string{again, strings.ReplaceAll(again, "-", ""), l.password, l.secret}
	for _, path := range []string{localUsers + "/" + l.id, localUsers + "?limit=200", "/api/v1/users/" + l.id + "/access", "/api/v1/users?q=" + l.username, "/api/v1/events?limit=200"} {
		body := string(call(t, admin, "GET", path, nil).want(t, http.StatusOK).body)
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Errorf("%s shows %q", path, secret)
			}
		}
	}
	for _, path := range []string{localUsers, localUsers + "/" + l.id + "/setup-code"} {
		if r := call(t, admin, "POST", path, map[string]any{"username": unique("jane"), "name": "Jane"}, "Idempotency-Key", unique("key")); r.status != http.StatusBadRequest {
			t.Errorf("POST %s stores its answer for a repeat: got %d, want 400", path, r.status)
		}
	}
}

func TestTheSamePersonIsAUserOfTheProvider(t *testing.T) {
	l, _ := createLocal(t)
	other, _ := createLocal(t)
	robot := newRobot(t, responsible(nil, unique("team")))
	for what, id := range map[string]string{"an unknown user": "usr_DoesNotExist", "a local user": other.id, "the user itself": l.id, "a service account": robot.id} {
		change(t, l, map[string]any{"same_person": id}).want(t, http.StatusUnprocessableEntity)
		if r := call(t, admin, "POST", localUsers, map[string]any{"username": unique("jane"), "name": "Jane", "same_person": id}); r.status != http.StatusUnprocessableEntity {
			t.Errorf("%s as the same person: got %d, want 422", what, r.status)
		}
	}
	// It connects two accounts for one rule and gives no rights.
	p := newPerson(t, "auditor")
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "submitter", "user_id": p.id(t)}).want(t, http.StatusCreated)
	l = newLocal(t)
	if r := change(t, l, map[string]any{"same_person": p.id(t)}).want(t, http.StatusOK); r.str("same_person.id") != p.id(t) {
		t.Errorf("the local user is %s", r.body)
	}
	if session := l.signIn(t); mayBrowse(t, session, "audit:read") || mayBrowse(t, session, "submissions:create") {
		t.Error("the local user has the rights of the user of the provider")
	}
}

// Otherwise a releaser with two accounts could upload with one and release the file with the other.
func TestTwoAccountsOfAPersonCountAsOne(t *testing.T) {
	need(t, "uploadContent", "releaseSubmission")
	team := unique("team")
	p, stranger := newPerson(t, "submitter", "releaser"), newPerson(t, "releaser")
	p.groups = append(p.groups, team)
	l, twin := newLocal(t, "submitter", "releaser"), newLocal(t, "releaser")
	session, other := l.signIn(t), twin.signIn(t)
	connect := func(l *local, id any) {
		t.Helper()
		change(t, l, map[string]any{"same_person": id}).want(t, http.StatusOK)
	}

	ready := func(id string) string { reach(t, stranger, id, "PENDING_RELEASE"); return id }
	uploadAs := func(session string) string {
		id := browse(t, session, "POST", "/api/v1/submissions", map[string]any{"filename": "report.pdf"}).want(t, http.StatusCreated).str("id")
		browse(t, session, "PUT", "/api/v1/submissions/"+id+"/content", content(verdictClean)).want(t, http.StatusOK)
		return ready(id)
	}
	own := func(what string, r reply) {
		t.Helper()
		if r.status != http.StatusForbidden || r.str("code") != "own_upload" {
			t.Errorf("%s: got %d %.200s, want 403 own_upload", what, r.status, r.body)
		}
	}
	releaseAs := func(session, id string) reply {
		evaluation := browse(t, session, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK).str("evaluation.id")
		return browse(t, session, "POST", "/api/v1/submissions/"+id+"/release", map[string]any{"evaluation_id": evaluation, "audience": audience("everyone"), "reason": "Asked for"})
	}

	before := uploadAs(session)
	connect(l, p.id(t))
	connect(twin, p.id(t))
	during, theirs := uploadAs(session), ready(upload(t, p, content(verdictClean)))
	own("connected after the upload", release(t, p, before, audience("everyone")))
	own("the user of the provider", release(t, p, during, audience("everyone")))
	own("the local user", releaseAs(session, theirs))
	own("a second local user", releaseAs(other, during))
	if slices.Contains(every(t, p, "/api/v1/submissions?releasable=true&limit=200"), during) {
		t.Error("the file is listed as releasable")
	}

	// The people responsible for a service account have second accounts too.
	robot := newRobot(t, responsible(nil, team))
	robot.grant(t, "submitter")
	id := robot.call(t, "POST", "/api/v1/submissions", map[string]any{"filename": "build.tar"}).want(t, http.StatusCreated).str("id")
	robot.call(t, "PUT", "/api/v1/submissions/"+id+"/content", content(verdictClean)).want(t, http.StatusOK)
	own("the second account of a responsible person", releaseAs(session, ready(id)))

	connect(l, nil)
	own("connected at the upload, not any longer", release(t, p, during, audience("everyone")))
	release(t, p, before, audience("everyone")).want(t, http.StatusAccepted)
	release(t, stranger, during, audience("everyone")).want(t, http.StatusAccepted)
}
