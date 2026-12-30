package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/session"
)

const (
	// Browsers accept a name that starts with __Host- only from this host over HTTPS, and never from a subdomain.
	sessionCookie    = "__Host-packstation"
	attemptCookie    = "__Host-packstation-sign-in-" // and the start of the state, so several tabs can sign in at once
	attemptTime      = 10 * time.Minute
	knownCookie      = "__Host-packstation-known"           // a local user has signed in with this browser before
	knownInDirectory = "__Host-packstation-known-directory" // the same for a user of the LDAP directory. One browser can have both.
	knownTime        = 365 * 24 * time.Hour
	callbackPath     = "/sign-in/callback"
	signInPage       = "/sign-in/local" // of the UI, where a person chooses how to sign in
	maxAttempts      = 5                // cookies at the same time; proxies often accept only 8 KB of them
	maxReturn        = 1024
)

// Browsers is the sign-in with a browser.
type Browsers struct {
	PublicURL string     // scheme and host that people open, without a path
	Providers []Provider // none: only local users can sign in
	Sessions  *session.Sessions
}

// Provider is an identity provider where people can sign in.
type Provider struct {
	// ID is part of the addresses for signing in, and nothing else depends on it. It is empty for the one that is
	// configured without an ID. Then /sign-in knows it as DefaultProvider.
	ID   string
	Name string // on the sign-in page
	*auth.Browser
}

// DefaultProvider is the ID of the provider that is configured without one.
const DefaultProvider = "default"

func (p Provider) id() string { return cmp.Or(p.ID, DefaultProvider) }

// CallbackURL returns the address that has to be registered at the identity provider with this ID. Each one has its own.
// Otherwise one could pass on its answer as that of another.
func CallbackURL(publicURL, provider string) string {
	if provider != "" {
		provider = "/" + provider
	}
	return publicURL + callbackPath + provider
}

// find returns the first provider that fits, or nil.
func (b *Browsers) find(fits func(Provider) bool) *Provider {
	if i := slices.IndexFunc(b.Providers, fits); i >= 0 {
		return &b.Providers[i]
	}
	return nil
}

func cookie(name, value string, age time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(age.Seconds())}
	if age == 0 {
		c.MaxAge = -1 // remove it
	}
	return c
}

func notConfigured() error {
	return &problem{status: http.StatusNotFound, code: "not_found", message: "Sign-in with a browser is not configured."}
}

func signInFailed() error {
	return &problem{status: http.StatusBadRequest, code: "sign_in_failed", message: "The sign-in did not work. Start again."}
}

// signIn sends the browser to the identity provider.
func (a *api) signIn(w http.ResponseWriter, r *http.Request) error {
	if a.Browsers == nil || len(a.Browsers.Providers) == 0 {
		return notConfigured()
	}
	if err := checkQuery(r, []string{"return_to", "provider"}); err != nil {
		return err
	}
	back := "/"
	if q := r.URL.Query(); q.Has("return_to") {
		if back = localPath(q.Get("return_to")); back == "" {
			return badRequest("return_to must be a path on this instance, such as /downloads.")
		}
	}
	provider := a.Browsers.find(func(p Provider) bool { return p.id() == r.URL.Query().Get("provider") })
	if provider == nil && len(a.Browsers.Providers) > 1 {
		seeOther(w, signInPage+"?"+url.Values{"return_to": {back}}.Encode())
		return nil
	} else if provider == nil {
		provider = &a.Browsers.Providers[0]
	}
	at := auth.Attempt{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier()}
	to, err := provider.URL(r.Context(), at)
	if err != nil {
		a.Log.Error("nobody can sign in with this identity provider", "issuer", provider.Issuer(), "error", err)
		return unavailable()
	}
	// None of this is a secret from the person, and stored here, everybody could fill the database.
	encode := base64.RawURLEncoding.EncodeToString
	value := strings.Join([]string{at.State, at.Nonce, at.Verifier, shortIssuer(provider.Issuer()), encode([]byte(back))}, ".")
	forgetAttempts(w, r)
	http.SetCookie(w, cookie(attemptName(at.State), value, attemptTime))
	seeOther(w, to)
	return nil
}

// forgetAttempts removes the sign-ins that a browser has started and not finished, if there are too many of them.
func forgetAttempts(w http.ResponseWriter, r *http.Request) {
	var old []string
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, attemptCookie) {
			old = append(old, c.Name)
		}
	}
	if len(old) < maxAttempts {
		return
	}
	for _, name := range old {
		http.SetCookie(w, cookie(name, "", 0))
	}
}

// localPath returns the path in a form that cannot leave this instance, or nothing.
func localPath(s string) string {
	local := func(s string) bool {
		return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.Contains(s, `\`)
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || !local(s) {
		return ""
	}
	if s = u.String(); len(s) > maxReturn || !local(s) { // encoded, it can be longer, and %2F can become a slash
		return ""
	}
	return s
}

// shortIssuer stands for an issuer in a cookie. Issuers can be long, and there can be several of these cookies.
func shortIssuer(issuer string) string {
	sum := sha256.Sum256([]byte(issuer))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

func attemptName(state string) string { return attemptCookie + state[:min(8, len(state))] }

func seeOther(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to) // http.Redirect would change the path
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

// finishSignIn is where the identity provider sends the browser afterwards.
func (a *api) finishSignIn(w http.ResponseWriter, r *http.Request) error {
	if a.Browsers == nil || len(a.Browsers.Providers) == 0 {
		return notConfigured()
	}
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	refuse := func(reason string, more ...any) error {
		a.refusedSignIn(source, reason, more...)
		return signInFailed()
	}
	q := r.URL.Query()
	at, startedAt, back, ok := attempt(r, q.Get("state"))
	if !ok {
		return refuse("no sign-in was started in this browser, or it took too long")
	}
	http.SetCookie(w, cookie(attemptName(at.State), "", 0)) // it is for one try
	provider := a.Browsers.find(func(p Provider) bool { return p.ID == r.PathValue("provider") })
	switch {
	case provider == nil || shortIssuer(provider.Issuer()) != startedAt:
		return refuse("the answer came to the address of another identity provider", "provider", short(r.PathValue("provider")))
	case q.Has("error"):
		return refuse("refused by the identity provider", "error", short(q.Get("error")), "description", short(q.Get("error_description")))
	case q.Get("code") == "":
		return refuse("no code from the identity provider")
	}
	// The code works once. If the browser hangs up now, the person would have to start again.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
	defer cancel()
	grant, err := provider.Finish(ctx, q.Get("code"), q.Get("iss"), at)
	if errors.Is(err, auth.ErrRefused) {
		return refuse(err.Error())
	}
	if err != nil {
		a.Log.Error("sign-in failed", "error", err, "correlation_id", source.CorrelationID)
		return unavailable()
	}
	user, err := access.Identify(ctx, a.DB, grant.Token, false)
	var id string
	if err == nil {
		source.Actor = audit.Actor{Type: audit.User, ID: user.ID, Name: user.Name, Username: user.Username, Source: user.Source}
		source.ClientID = grant.Token.ClientID
		id, err = a.Browsers.Sessions.Start(ctx, user.ID, grant, sessionID(r), source)
	}
	if errors.Is(err, access.ErrBlocked) {
		a.refusedSignIn(source, "blocked", "user_id", user.ID)
		return &problem{status: http.StatusForbidden, code: "forbidden", message: "Your account is blocked in Packstation."}
	}
	if errors.Is(err, access.ErrNoSource) {
		return refuse(err.Error(), "issuer", grant.Token.Issuer)
	}
	if err != nil {
		return err
	}
	// The browser forgets the cookie at the latest when the session ends.
	http.SetCookie(w, cookie(sessionCookie, id, a.Browsers.Sessions.Max))
	seeOther(w, a.Browsers.PublicURL+back)
	return nil
}

// attempt reads what signIn stored in the browser. issuer is the shortIssuer.
func attempt(r *http.Request, state string) (at auth.Attempt, issuer, back string, ok bool) {
	c, err := r.Cookie(attemptName(state))
	if err != nil {
		return auth.Attempt{}, "", "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 5 || parts[0] != state || state == "" {
		return auth.Attempt{}, "", "", false
	}
	path, err := base64.RawURLEncoding.DecodeString(parts[4])
	back = localPath(string(path))
	return auth.Attempt{State: state, Nonce: parts[1], Verifier: parts[2]}, parts[3], back, err == nil && back != ""
}

// short keeps a line of the log readable. The text comes from the address, so it can be anything.
func short(s string) string {
	if utf8.RuneCountInString(s) > maxShown {
		return string([]rune(s)[:maxShown])
	}
	return s
}

func sessionID(r *http.Request) string { return cookieValue(r, sessionCookie) }

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// withSession reports whether the cookie says who sends a request. An Authorization header always takes precedence,
// also a wrong one.
func (a *api) withSession(r *http.Request) bool {
	return a.Browsers != nil && len(r.Header.Values("Authorization")) == 0 && sessionID(r) != ""
}

// sameSite refuses a change that a page of another site has caused: the browser would send the cookie with it.
func (a *api) sameSite(next http.Handler) http.Handler {
	protection := http.NewCrossOriginProtection()
	fromOutside := func(r *http.Request) bool {
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		// An older browser. The library would accept a request with a session but without Origin, and one whose Origin
		// fits the Host header.
		if origin := r.Header.Get("Origin"); !safe && r.Header.Get("Sec-Fetch-Site") == "" && a.Browsers != nil && (origin != "" || a.withSession(r)) {
			return origin != a.Browsers.PublicURL
		}
		return protection.Check(r) != nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fromOutside(r) {
			a.Log.Warn("refused a change that did not come from a page of Packstation", "origin", short(r.Header.Get("Origin")), "sec_fetch_site", short(r.Header.Get("Sec-Fetch-Site")), "correlation_id", correlationID(r))
			a.fail(w, r, &problem{status: http.StatusForbidden, code: "cross_site", message: "This change did not come from a page of Packstation."})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *api) readSession(w http.ResponseWriter, _ *http.Request, c caller) error {
	if c.session == nil {
		return noSession()
	}
	a.writeSession(w, http.StatusOK, *c.session)
	return nil
}

func (a *api) writeSession(w http.ResponseWriter, status int, s session.Session) {
	idle, latest := a.Browsers.Sessions.Ends(s)
	write(w, status, struct {
		Created time.Time `json:"created_at"`
		Idle    time.Time `json:"idle_until"`
		Latest  time.Time `json:"ends_at"`
	}{s.Created, idle, latest})
}

func noSession() error {
	return &problem{status: http.StatusNotFound, code: "not_found", message: "You use a token, so there is no session."}
}

// signOut does not check who calls as other endpoints do: that could need the identity provider.
func (a *api) signOut(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
	defer cancel()
	if !a.withSession(r) {
		if _, err := a.identify(ctx, r); err != nil {
			return err
		}
		return noSession()
	}
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	ended, err := a.Browsers.Sessions.End(ctx, sessionID(r), source)
	if errors.Is(err, session.ErrEnded) {
		return a.unauthenticated(source, err.Error())
	}
	if err != nil {
		return err
	}
	var provider *string
	if p := a.Browsers.find(func(p Provider) bool { return p.Issuer() == ended.Token.Issuer }); p != nil {
		if s := p.SignOutURL(); s != "" {
			provider = &s
		}
	}
	http.SetCookie(w, cookie(sessionCookie, "", 0))
	write(w, http.StatusOK, map[string]*string{"provider_sign_out_url": provider})
	return nil
}
