package ui

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"rsc.io/qr"
)

// methods are the ways in which people can sign in.
type methods struct {
	Providers []struct{ ID, Name string } `json:"providers"`
	Local     bool                        `json:"local"`

	Directories []directory `json:"directories"` // at most one
}

type directory struct {
	ID, Name  string
	Available bool // it has answered since the start
}

// choice reports whether there is a page for it. A single identity provider needs none.
func (m methods) choice() bool { return m.password() || len(m.Providers) > 1 }

// password reports whether there are users who sign in with a password.
func (m methods) password() bool { return m.Local || len(m.Directories) > 0 }

func (v *visit) methods() (m methods, err error) {
	err = v.call(http.MethodGet, "/api/v1/sign-in-methods", nil, &m)
	return m, err
}

// ownPath returns the path in a form that cannot leave this site, or the start page.
func ownPath(s string) string {
	// Browsers read //host and /\host as the address of another site.
	own := func(s string) bool {
		return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.Contains(s, `\`)
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || !own(s) {
		return "/"
	}
	if s = u.String(); len(s) > maxReturn || !own(s) { // encoded, it can be longer, and %2F can become a slash
		return "/"
	}
	return s
}

func withReturn(path, back string) string {
	return path + "?" + url.Values{"return_to": {ownPath(back)}}.Encode()
}

// signInAddress is where a person signs in and comes back from. The page for the choice has all ways.
func (v *visit) signInAddress(back string) string {
	if m, err := v.methods(); err == nil && m.choice() {
		return withReturn("/sign-in/local", back)
	}
	return withReturn("/sign-in", back)
}

// notice stands above a form.
type notice struct{ Heading, Text string }

// wayIn is an identity provider, and where the sign-in there starts.
type wayIn struct {
	Name, Address string
	Down          bool // it cannot be reached at the moment
}

type signInForm struct {
	Providers []wayIn
	Down      *wayIn // the only provider, and it cannot be reached at the moment
	Local     bool
	Directory *directory // nil: there is none, or it is Away
	Away      *directory // nobody can sign in with it
	Source    string     // whose password it is: localUsers or the ID of the directory
	Problem   *notice
	Failed    bool // the directory did not answer this attempt
	Username  string
	Back      string
}

const localUsers = "local" // the source of a password that belongs to a local user

// public answers with a page for a person who is not signed in.
func (u *ui) public(show func(*visit) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := &visit{ui: u, w: w, r: r}
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		if err := show(v); err != nil {
			v.fail(err)
		}
	}
}

// drawSignIn shows all ways in. down is the ID of an identity provider that cannot be reached, or empty.
func (v *visit) drawSignIn(status int, m methods, down string, f signInForm) error {
	f.Local = m.Local
	for _, d := range m.Directories {
		if !d.Available {
			f.Away = &d
			continue
		}
		f.Directory = &d
		if f.Source == "" {
			f.Source = d.ID
		}
	}
	for _, p := range m.Providers {
		f.Providers = append(f.Providers, wayIn{p.Name, withReturn("/sign-in", f.Back) + "&" + url.Values{"provider": {p.ID}}.Encode(), p.ID == down})
	}
	if len(f.Providers) == 1 && f.Providers[0].Down {
		f.Providers, f.Down = nil, &f.Providers[0]
	}
	return v.show(status, "sign-in", "Sign in", f)
}

func (u *ui) showSignIn(v *visit) error {
	back := ownPath(v.r.URL.Query().Get("return_to"))
	m, err := v.methods()
	if err != nil {
		return err
	}
	if !m.choice() {
		return v.goTo(withReturn("/sign-in", back))
	}
	return v.drawSignIn(http.StatusOK, m, "", signInForm{Source: v.r.URL.Query().Get("source"), Back: back})
}

func (u *ui) signInLocal(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	// Keyboards of phones add a space after a word that they complete.
	f := signInForm{Username: strings.TrimSpace(in.Get("username")), Source: in.Get("source"), Back: ownPath(in.Get("return_to"))}
	m, err := v.methods()
	if err != nil {
		return err
	}
	if !m.password() {
		return v.goTo(v.signInAddress(f.Back))
	}
	sent, wrong := map[string]string{"username": f.Username, "password": in.Get("password")}, "Check the username and the password"
	// The source is always the one that the page has shown. A password must never reach another one.
	local, other := f.Source == localUsers || f.Source == "", ""
	if local {
		sent["code"], wrong = in.Get("code"), "Check the username, the password and the code. Each code works only once."
		if at := slices.IndexFunc(m.Directories, func(d directory) bool { return d.Available }); at >= 0 {
			other = fmt.Sprintf("Users of %s choose \"%[1]s\" first.", visible(m.Directories[at].Name))
		}
	} else {
		sent["source"], wrong = f.Source, wrong+" before you try again. After a few wrong attempts, you have to wait."
		if m.Local {
			other = "Local users choose \"Local user\" first."
		}
	}
	header, err := v.send(http.MethodPost, "/api/v1/session", sent, nil)
	if err == nil {
		v.takeCookies(header)
		return v.goTo(f.Back)
	}
	status, problem := v.notAccepted(err, "Not signed in", wrong)
	if problem == nil {
		return err
	}
	if !local && status == http.StatusServiceUnavailable {
		f.Failed = true
	} else {
		if status != http.StatusServiceUnavailable && other != "" {
			problem.Text += " " + other
		}
		f.Problem = problem
	}
	return v.drawSignIn(status, m, "", f)
}

// takeCookies hands the cookies that the API sets to the browser.
func (v *visit) takeCookies(header http.Header) {
	for _, c := range header.Values("Set-Cookie") {
		v.w.Header().Add("Set-Cookie", c)
	}
}

// notAccepted returns what to write above a form for people who are not signed in, or nil if the error does not belong
// there. It says the same about every mistake, so that nobody learns which part was right.
func (v *visit) notAccepted(err error, heading, text string) (int, *notice) {
	var no *refusal
	if !errors.As(err, &no) {
		return 0, nil
	}
	switch {
	case no.Status == http.StatusTooManyRequests:
		text = "Too many attempts. Try again later."
		if no.Wait > 0 {
			text = "Too many attempts. Try again in " + wait(no.Wait)
			if no.Wait > 60 {
				text += ", or ask an administrator"
			}
			text += "."
			v.w.Header().Set("Retry-After", fmt.Sprint(no.Wait))
		}
	case no.Status == http.StatusServiceUnavailable:
		text = "Something Packstation needs is not available. Try again."
	case no.Code != "sign_in_failed" && no.Code != "invalid":
		return 0, nil
	}
	return no.Status, &notice{heading, text}
}

func wait(seconds int) string {
	count := func(n int, unit string) string {
		if n != 1 {
			unit += "s"
		}
		return fmt.Sprintf("%d %s", n, unit)
	}
	if seconds <= 60 {
		return count(seconds, "second")
	}
	minutes := (seconds + 59) / 60
	hours, rest := minutes/60, minutes%60
	switch {
	case hours == 0:
		return count(rest, "minute")
	case rest == 0:
		return count(hours, "hour")
	}
	return count(hours, "hour") + " " + count(rest, "minute")
}

type setupForm struct {
	Problem *notice
	Code    string // the setup code
	Empty   bool   // it was not entered

	// The second step.
	Username, Secret, URI   string
	PasswordError, AppError string
}

// Parts returns the secret in groups that are easy to type.
func (f setupForm) Parts() []string {
	var parts []string
	for s := f.Secret; s != ""; s = s[min(4, len(s)):] {
		parts = append(parts, s[:min(4, len(s))])
	}
	return parts
}

func (u *ui) showSetup(v *visit) error {
	m, err := v.methods()
	if err != nil {
		return err
	}
	if !m.Local {
		return &refusal{Status: http.StatusNotFound, Code: "not_found"}
	}
	return v.show(http.StatusOK, "setup", "Set up your account", setupForm{})
}

// setupRefused shows the first step again.
func (v *visit) setupRefused(err error, code string) error {
	status, problem := v.notAccepted(err, "Not accepted", "Check the code, or ask an administrator for a new one")
	if problem == nil {
		return err
	}
	return v.show(status, "setup", "Set up your account", setupForm{Problem: problem, Code: code})
}

// startSetup answers with the second step itself, so that the secret of the authenticator app is in no address.
func (u *ui) startSetup(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := setupForm{Code: strings.TrimSpace(in.Get("setup_code"))}
	if f.Code == "" {
		return v.show(http.StatusUnprocessableEntity, "setup", "Set up your account", setupForm{Empty: true})
	}
	var answer struct {
		URI string `json:"otpauth_uri"`
	}
	if err := v.call(http.MethodPost, "/api/v1/setup", map[string]string{"setup_code": f.Code}, &answer); err != nil {
		return v.setupRefused(err, f.Code)
	}
	if err := f.read(answer.URI); err != nil {
		return err
	}
	return v.show(http.StatusOK, "setup-app", "Set up your account", f)
}

var secretPattern = regexp.MustCompile(`^[A-Z2-7]{32}$`)

// read takes the secret and the username out of the address for the authenticator app. After a mistake it comes back
// with the form, so only what has the right form is used again.
func (f *setupForm) read(uri string) error {
	u, err := url.Parse(uri)
	if err == nil {
		q := u.Query()
		label := strings.TrimPrefix(u.Path, "/")
		end := max(0, strings.LastIndexByte(label, ':')) // the issuer can have a port
		issuer, username := label[:end], strings.TrimPrefix(label[end:], ":")
		if u.Scheme == "otpauth" && u.Host == "totp" && len(uri) <= maxReturn && username != "" && issuer == q.Get("issuer") && secretPattern.MatchString(q.Get("secret")) {
			f.Username, f.Secret = username, q.Get("secret")
			f.URI = (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + username, RawQuery: url.Values{"secret": {f.Secret}, "issuer": {issuer}}.Encode()}).String()
			return nil
		}
	}
	return errors.New("the address for the authenticator app is not readable") // without the address, it holds the secret
}

func (u *ui) finishSetup(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := setupForm{Code: in.Get("setup_code")}
	// Neither is sent back, so after a mistake both are empty.
	const passwordAgain, enterCode = "Enter the password again", "Enter the code from the app"
	if in.Get("password") == "" || in.Get("code") == "" {
		f.PasswordError, f.AppError = passwordAgain, enterCode
		if in.Get("password") == "" {
			f.PasswordError = "Enter a password"
		}
	}
	if f.PasswordError != "" && f.read(in.Get("uri")) == nil {
		return v.show(http.StatusUnprocessableEntity, "setup-app", "Set up your account", f)
	}
	header, err := v.send(http.MethodPost, "/api/v1/setup/finish", map[string]string{"setup_code": f.Code, "password": in.Get("password"), "code": in.Get("code")}, nil)
	if err == nil {
		v.takeCookies(header)
		return v.goTo("/setup/done")
	}
	wrong := invalidFields(err)
	f.PasswordError = strings.TrimSuffix(wrong["password"], ".")
	if wrong["code"] != "" {
		f.AppError = "Wrong code. If you reloaded the page, scan the QR code again."
	}
	status, problem := v.notAccepted(err, "Not saved", "")
	if problem == nil || problem.Text == "" && f.PasswordError == "" && f.AppError == "" || f.read(in.Get("uri")) != nil {
		return v.setupRefused(err, "")
	}
	if problem.Text != "" {
		f.Problem = problem
	} else {
		f.PasswordError, f.AppError = cmp.Or(f.PasswordError, passwordAgain), cmp.Or(f.AppError, enterCode)
	}
	return v.show(status, "setup-app", "Set up your account", f)
}

func (u *ui) showSetupDone(v *visit) error {
	return v.show(http.StatusOK, "message", "Your account is ready", message{Heading: "Your account is ready", Text: "The app shows a new code every 30 seconds. Sign in with the next one.", Action: "Sign in", To: "/sign-in/local?source=" + localUsers, Main: true})
}

// picture is a QR code as an SVG path with one unit per module.
type picture struct {
	Path string
	Side int // modules, with the empty border
	Size int // CSS pixels
}

const (
	quiet  = 4   // empty modules around a QR code. Scanners need them.
	widest = 264 // CSS pixels. It fits on the narrowest phones.
)

func drawCode(text string) (picture, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return picture{}, err
	}
	var path strings.Builder
	for y := range code.Size {
		for x := 0; x < code.Size; x++ {
			from := x
			for code.Black(x, y) { // false outside
				x++
			}
			if n := x - from; n > 0 {
				fmt.Fprintf(&path, "M%d %dh%dv1h-%dz", from+quiet, y+quiet, n, n)
			}
		}
	}
	side := code.Size + 2*quiet
	return picture{path.String(), side, side * max(2, widest/side)}, nil // whole pixels for each module
}
