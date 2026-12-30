package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/packstation/packstation/internal/legible"
)

// message is a page with one thing to say.
type message struct {
	Heading, Text string
	Request       string // to find it in the log
	Action, To    string // the button and where it leads
	Main          bool   // the button is what the person came for
	Alert         bool
	SignOut       bool // there is no menu to do it with
}

// back is the page to return to: this one, or for a form the page it is on.
func (v *visit) back() string {
	path := v.r.URL.RequestURI()
	if v.r.Method != http.MethodGet {
		from, err := url.Parse(v.r.Referer())
		if err != nil || from.Host != v.r.Host {
			return "/"
		}
		path = from.RequestURI()
	}
	return ownPath(path)
}

// fail answers with a page that says what went wrong and what to do about it.
func (v *visit) fail(err error) {
	var no *refusal
	if !errors.As(err, &no) {
		v.Log.Error("page failed", "path", legible.Start(v.r.URL.Path, 200), "correlation_id", v.w.Header().Get("X-Correlation-Id"), "error", err)
		no = &refusal{Status: http.StatusInternalServerError, Request: v.w.Header().Get("X-Correlation-Id")}
	}
	if err := v.explain(no); err != nil {
		v.Log.Error("page failed", "path", legible.Start(v.r.URL.Path, 200), "error", err)
		http.Error(v.w, "Packstation could not show this page.", http.StatusInternalServerError)
	}
}

func (v *visit) explain(no *refusal) error {
	if no.Wait > 0 {
		v.w.Header().Set("Retry-After", strconv.Itoa(no.Wait))
	}
	reading := v.r.Method == http.MethodGet
	m := message{Request: no.Request, Action: "Retry", To: v.back(), Alert: true}
	switch {
	case no.Code == restoreMode && v.me == nil:
		m.Heading, m.Text, m.Request, m.Alert = "Packstation was restored from a backup", "It is being checked. Try again later.", "", !reading
		_, err := v.r.Cookie(sessionCookie)
		m.SignOut = err == nil // an admin can have a second account
	case no.Code == restoreMode:
		m = message{Heading: "Paused in restore mode", Action: "Back", To: v.back(), Alert: true}
		if reading {
			m.Action, m.To = "Start page", "/"
		}
	case no.Status == http.StatusUnauthorized:
		if _, err := v.r.Cookie(sessionCookie); err != nil && reading {
			return v.goTo(v.signInAddress(v.back()))
		}
		m = message{Heading: "Sign in again", Text: "Your session has ended", Action: "Sign in", To: v.signInAddress(v.back()), Main: true}
		if !reading {
			m.Heading, m.Alert = "Not saved, your session has ended", true
			m.Text = ""
		}
	case no.Code == "sign_in_failed":
		m.Heading, m.Text = "You are not signed in", "Packstation could not accept the answer from single sign-on"
		m.To, m.Main = v.signInAddress("/"), true
	case strings.HasPrefix(v.r.URL.Path, "/sign-in") && no.Code == "forbidden":
		m = message{Heading: "Your account is blocked", Text: "Ask an administrator", Request: no.Request, Alert: true}
	case v.r.URL.Path == "/sign-in" && no.Status == http.StatusNotFound: // no identity provider is in use
		if m, err := v.methods(); err == nil && m.choice() {
			return v.goTo(withReturn("/sign-in/local", v.r.URL.Query().Get("return_to")))
		}
		m.Heading, m.Text, m.Request = "Sign-in is not available", "Contact an administrator. The server log shows the reason.", ""
	case strings.HasPrefix(v.r.URL.Path, "/sign-in/callback") && no.Status == http.StatusServiceUnavailable: // the browser has just reached the provider
		m.Heading, m.Text = "Sign-in is not available", "Packstation could not complete it. If this happens again, ask an administrator."
		m.To, m.Main = v.signInAddress("/"), true
	case strings.HasPrefix(v.r.URL.Path, "/sign-in") && no.Status == http.StatusServiceUnavailable:
		if m, err := v.methods(); err == nil && m.choice() {
			q := v.r.URL.Query()
			down := q.Get("provider")
			if len(m.Providers) == 1 {
				down = m.Providers[0].ID // the API takes the only one
			}
			return v.drawSignIn(no.Status, m, down, signInForm{Back: ownPath(q.Get("return_to"))})
		}
		m.Heading, m.Text, m.To = "Sign-in is not available", "Packstation can't reach single sign-on", v.signInAddress("/")
	case no.Limit.Name == "running_requests":
		m.Heading, m.Request = "Too many requests at the same time", ""
		if !reading {
			m.Heading, m.Action = "Not saved, too many requests at the same time", "Back"
		}
	case no.Code == "forbidden":
		m = message{Heading: "No access", Text: "Access comes from your groups. Ask an administrator."}
	case no.Status == http.StatusNotFound:
		m = message{Heading: "There is nothing here", Action: "Start page", To: "/"}
	case no.Status >= http.StatusInternalServerError:
		m.Heading = "This page could not be loaded"
		if !reading { // nobody knows how far it got
			m.Heading, m.Action = "This did not work", "Back"
		}
		if no.Status == http.StatusServiceUnavailable {
			m.Text = "Something Packstation needs is not available"
		}
	default:
		m.Heading, m.Text, m.Action = "Nothing was changed", no.Message, "Back"
		if reading {
			m.Heading, m.Action, m.To = "This page does not work with these values", "Start again", v.r.URL.Path
		}
	}
	return v.show(no.Status, "message", m.Heading, m)
}

// other passes a request on to the API. A person who opens an address of the API that fails, such as the sign-in, gets
// a page. Programs get the answer of the API.
func (u *ui) other(w http.ResponseWriter, r *http.Request) {
	forPrograms := strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/healthz" || r.URL.Path == "/readyz"
	if forPrograms || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		u.api.ServeHTTP(w, r)
		return
	}
	a := &answer{header: w.Header()} // the cookies of the sign-in are part of the answer, also if it fails
	u.api.ServeHTTP(a, r)
	a.WriteHeader(http.StatusOK) // if the API has not set a status
	if a.status >= http.StatusBadRequest {
		w.Header().Del("Content-Type")
		w.Header().Del("WWW-Authenticate")
		v := &visit{ui: u, w: w, r: r}
		var who me
		if !strings.HasPrefix(r.URL.Path, "/sign-in") && v.call(http.MethodGet, "/api/v1/me", nil, &who) == nil {
			v.me = &who // the page keeps its menu
		}
		v.fail(a.refusal())
		return
	}
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body.Bytes())
}

// signOut ends the session. Somebody whose session has ended already sees the same page.
func (u *ui) signOut(w http.ResponseWriter, r *http.Request) {
	v := &visit{ui: u, w: w, r: r}
	var out struct {
		Provider *string `json:"provider_sign_out_url"`
	}
	header, err := v.send(http.MethodDelete, "/api/v1/session", nil, &out)
	if err != nil && !isRefusal(err, "unauthenticated") {
		v.fail(err)
		return
	}
	v.takeCookies(header)
	page := struct{ SignIn, Provider string }{SignIn: v.signInAddress("/")}
	if out.Provider != nil {
		page.Provider = *out.Provider
	}
	if err := v.show(http.StatusOK, "signed-out", "Signed out", page); err != nil {
		v.fail(err)
	}
}
