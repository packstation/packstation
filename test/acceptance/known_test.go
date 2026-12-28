package acceptance

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

const knownCookie = "__Host-packstation-known"

// knownOf returns the cookie that marks the browser of a local user, or nothing.
func knownOf(r reply) string {
	for _, c := range cookiesOf(r) {
		if c.Name == knownCookie && c.Value != "" && c.MaxAge > 0 {
			return knownCookie + "=" + c.Value
		}
	}
	return ""
}

// setUpKnown is setUp, and returns the cookie that marks the browser.
func (l *local) setUpKnown(t *testing.T, setup string) string {
	t.Helper()
	l.secret, l.last = post(t, "/api/v1/setup", map[string]any{"setup_code": setup}).want(t, http.StatusOK).str("secret"), 0
	r := l.finish(t, setup, l.password, l.code(t)).want(t, http.StatusNoContent)
	known := knownOf(r)
	if known == "" {
		t.Fatalf("no cookie marks the browser after the setup: %v", r.header)
	}
	checkKnown(t, l, r)
	return known
}

func checkKnown(t *testing.T, l *local, r reply) {
	t.Helper()
	for _, c := range cookiesOf(r) {
		if c.Name == knownCookie && (!c.HttpOnly || !c.Secure || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode || strings.Contains(c.Value, l.id) || strings.Contains(c.Value, l.username)) {
			t.Errorf("the cookie that marks the browser is %s", c)
		}
	}
}

// guess makes wrong attempts until there is a wait, and returns how many were checked.
func (l *local) guess(t *testing.T, headers ...string) (n int) {
	t.Helper()
	for ; n < 7; n++ {
		if r := try(t, l.username, "wrong password", "123456", headers...); r.status != http.StatusBadRequest {
			r.want(t, http.StatusTooManyRequests, "too_many_attempts")
			return n
		}
	}
	t.Fatalf("no wait after %d wrong attempts", n)
	return n
}

// Whoever knows a username can make its owner wait by guessing, over and over. That must not work against the
// browser in which the owner has signed in.
func TestAStrangerCannotKeepSomebodyOut(t *testing.T) {
	l, setup := createLocal(t)
	known := l.setUpKnown(t, setup)
	other, setup := createLocal(t)
	foreign := other.setUpKnown(t, setup)

	l.guess(t)
	refused := try(t, l.username, l.password, l.unused(t)).want(t, http.StatusTooManyRequests, "too_many_attempts")
	end := byte('A')
	if known[len(known)-1] == end {
		end = 'B'
	}
	for what, cookie := range map[string]string{
		"of another user": foreign, "that was changed": known[:len(known)/2] + string(end) + known[len(known)/2+1:], "that was cut": known[:len(known)-4], "without a value": knownCookie + "=",
	} {
		if what == "that was changed" && known[len(known)/2] == end {
			continue
		}
		r := try(t, l.username, l.password, l.unused(t), "Cookie", cookie)
		if r.status != http.StatusTooManyRequests || r.str("message") != refused.str("message") {
			t.Errorf("a cookie %s: got %d %s, want 429 as without one", what, r.status, r.body)
		}
	}
	// It ends the wait, and nothing else.
	try(t, l.username, "wrong password", l.unused(t), "Cookie", known).want(t, http.StatusBadRequest, "sign_in_failed")
	try(t, l.username, l.password, l.wrongCode(t), "Cookie", known).want(t, http.StatusBadRequest, "sign_in_failed")
	in := try(t, l.username, l.password, l.code(t), "Cookie", known).want(t, http.StatusCreated)
	if knownOf(in) == "" {
		t.Errorf("no cookie marks the browser after the sign-in: %v", in.header)
	}
	checkKnown(t, l, in)

	// Someone who got hold of the cookie cannot guess without an end either.
	if n := l.guess(t, "Cookie", known); n > 5 {
		t.Errorf("a known browser has %d attempts before the first wait, want at most 5", n)
	}
}

// The way out for somebody on a new device.
func TestANewSetupCodeEndsTheWait(t *testing.T) {
	l := newLocal(t)
	l.guess(t)
	setup := call(t, admin, "POST", localUsers+"/"+l.id+"/setup-code", nil).want(t, http.StatusCreated).str("setup_code")
	known := l.setUpKnown(t, setup)
	try(t, l.username, l.password, l.code(t), "Cookie", known).want(t, http.StatusCreated)
}

// Someone who took over a session can hold back the end of a request until the owner has a new password.
func TestANewSetupCodeStopsARequestThatHasBegun(t *testing.T) {
	l := newLocal(t, "admin")
	session, group := l.signIn(t), unique("group")
	finish := slowly(t, `{"role": "auditor", `, func(ctx context.Context, body io.Reader) (reply, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/grants", body)
		if err != nil {
			return reply{}, err
		}
		req.Header.Set("Cookie", session)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		return politely(req)
	})
	setup := call(t, admin, "POST", localUsers+"/"+l.id+"/setup-code", nil).want(t, http.StatusCreated).str("setup_code")
	l.setUp(t, setup)
	if r := finish(`"group": "` + group + `"}`); r.status != http.StatusUnauthorized {
		t.Errorf("a request of the old session ended with %d %s, want 401", r.status, r.body)
	}
	if (person{sub: unique("member"), name: "Mia", groups: []string{group}}).can(t, "audit:read") {
		t.Error("the old session has given a role")
	}
}
