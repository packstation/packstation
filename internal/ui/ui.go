// Package ui draws the pages that people open in a browser.
//
// A page never reads the database. It calls the API in the same process with the session of the person, so it shows and
// changes only what the API permits, and everything is checked and recorded in one place.
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed assets
var assetFiles embed.FS

//go:embed scripts
var scriptFiles embed.FS

// scripts are the parts of app.js in their order. Browsers get them as one file: with several files they can show a page before its script has run, and it flickers.
var scripts = []string{
	"basics.js", "back.js", "forms.js", "drafts.js", "in-place.js", "search.js", "live.js", "sign-in.js", "release.js",
	"access.js", "start.js",
}

//go:embed templates
var templateFiles embed.FS

const (
	maxForm       = 64 << 10
	maxQuestions  = 1 << 20 // a form, and the answers to it
	maxPolicy     = 6 << 20 // the draft and the document it was made from, each up to 1 MB and longer in a form
	maxReturn     = 1024    // that sign-in accepts
	sessionCookie = "__Host-packstation"
)

// A page loads nothing from elsewhere, and text in it can never run as a script.
const contentPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// Options is what the pages need besides the API.
type Options struct {
	Version  string         // of this program, for the menu of the administration
	Zone     *time.Location // of the times and dates on pages
	MaxBytes int64          // of the largest file that can be uploaded
	// KeepFinished is how long a file stays in quarantine after its release. A release that lasts longer cannot be followed by
	// another one.
	KeepFinished time.Duration
	Workers      bool // workers can join
	// Providers has the name of each configured identity provider by its issuer, empty: it has none.
	Providers map[string]string
	// DirectoryName is empty without an LDAP directory. IsDirectory says whether an ID is the one of the directory that is in use.
	DirectoryName string
	IsDirectory   func(id string) bool
	Log           *slog.Logger
	Now           func() time.Time // nil: the clock
}

type ui struct {
	Options
	api       http.Handler
	assets    string // the address of the embedded files. It changes with them, so browsers can keep them.
	templates map[string]*template.Template
}

// Handler answers requests for pages and passes all others on to api.
func Handler(api http.Handler, o Options) http.Handler {
	if o.Now == nil {
		o.Now = time.Now
	}
	u := &ui{Options: o, api: api}
	files, err := fs.Sub(assetFiles, "assets")
	if err != nil {
		panic(err)
	}
	script := joinScripts(scriptFiles)
	u.assets = "/assets/" + fingerprint(files, script) + "/"
	u.templates = u.parse()

	mux := http.NewServeMux()
	mux.Handle("GET "+u.assets, forever(http.StripPrefix(u.assets, http.FileServerFS(files))))
	mux.Handle("GET "+u.assets+"app.js", forever(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "app.js", time.Time{}, bytes.NewReader(script))
	})))
	mux.HandleFunc("GET /{$}", u.page(u.home))
	for _, t := range queueTabs() {
		mux.HandleFunc("GET "+t.Path, u.page(u.showQueue))
	}
	mux.HandleFunc("POST "+pausedPath, u.page(u.confirmAll))
	mux.HandleFunc("GET /files", u.page(u.showFiles))
	mux.HandleFunc("GET /files/new", u.page(u.showUploadForm))
	mux.HandleFunc("POST /files/new", u.pageUpTo(maxQuestions, u.createFile))
	mux.HandleFunc("GET /files/{id}/upload", u.page(u.showUpload))
	mux.HandleFunc("GET /files/{id}", u.page(u.showFile))
	mux.HandleFunc("POST /files/{id}/withdraw", u.page(u.withdrawFile))
	mux.HandleFunc("POST /files/{id}/retry", u.page(u.retryFile))
	mux.HandleFunc("POST /files/{id}/release", u.pageUpTo(maxQuestions, u.releaseFile))
	mux.HandleFunc("POST /files/{id}/reject", u.page(u.rejectFile))
	mux.HandleFunc("POST /files/{id}/revoke", u.page(u.revokeRelease))
	mux.HandleFunc("POST /files/{id}/confirm", u.page(u.confirmRelease))
	// A form that was refused stands at the address to which it was sent. Back leads there from the next page.
	form := func(end string) http.HandlerFunc {
		return u.page(func(v *visit) error { return v.goTo("/files/" + url.PathEscape(v.r.PathValue("id")) + end) })
	}
	mux.HandleFunc("GET /files/{id}/release", form("?release#release"))
	mux.HandleFunc("GET /files/{id}/reject", form("?reject"))
	mux.HandleFunc("GET /files/{id}/revoke", form("?revoke"))
	mux.HandleFunc("GET /files/{id}/withdraw", form("?withdraw"))
	mux.HandleFunc("GET /files/{id}/confirm", form("?confirm"))
	mux.HandleFunc("GET /files/{id}/retry", form(""))
	mux.HandleFunc("GET "+parcelsPath, u.page(u.showParcels))
	mux.HandleFunc("GET /downloads", u.page(u.showDownloads))
	mux.HandleFunc("GET /downloads/{id}", u.page(u.download))
	mux.HandleFunc("GET /received/{id}", u.page(u.showReceived))
	mux.HandleFunc("GET /access", u.page(u.showAccess))
	mux.HandleFunc("GET /access/new", u.page(u.showGrantForm))
	mux.HandleFunc("POST /access/new", u.page(u.giveRole))
	mux.HandleFunc("GET /access/find", u.page(u.showFound))
	mux.HandleFunc("POST /access/grants/{id}/revoke", u.page(u.revokeRole))
	mux.HandleFunc("GET /access/roles/{role}", u.page(u.showRole))
	mux.HandleFunc("GET /access/roles/new", u.page(u.showRoleForm))
	mux.HandleFunc("POST /access/roles/new", u.page(u.addRole))
	mux.HandleFunc("POST /access/roles/{role}/delete", u.page(u.deleteRole))
	mux.HandleFunc("GET /access/roles/{role}/edit", u.page(u.showRoleEdit))
	mux.HandleFunc("POST /access/roles/{role}/edit", u.page(u.saveRole))
	mux.HandleFunc("GET /access/groups", u.page(u.showGroups))
	mux.HandleFunc("POST /access/groups", u.page(u.addGroup))
	mux.HandleFunc("GET /access/groups/directory", u.page(u.showDirectory))
	mux.HandleFunc("POST /access/groups/directory", u.page(u.addFromDirectory))
	mux.HandleFunc("GET /access/groups/{id}", u.page(u.showGroup))
	mux.HandleFunc("POST /access/groups/{id}/name", u.page(u.nameGroup))
	mux.HandleFunc("POST /access/groups/{id}/delete", u.page(u.deleteGroup))
	mux.HandleFunc("POST /access/groups/{id}/members", u.page(u.addMember))
	mux.HandleFunc("POST /access/groups/{id}/members/{member}/remove", u.page(u.removeMember))
	mux.HandleFunc("GET /access/users", u.page(u.showUsers))
	mux.HandleFunc("GET /access/users/new", u.page(u.showUserForm))
	mux.HandleFunc("POST /access/users/new", u.page(u.createUser))
	mux.HandleFunc("GET /access/users/{id}", u.page(u.showUser))
	mux.HandleFunc("GET /access/users/{id}/edit", u.page(u.showUserChange))
	mux.HandleFunc("GET /access/users/{id}/groups", u.page(u.showJoining))
	mux.HandleFunc("POST /access/users/{id}/groups", u.page(u.join))
	mux.HandleFunc("POST /access/users/{id}/edit", u.page(u.changeUser))
	mux.HandleFunc("POST /access/users/{id}/code", u.page(u.renewCode))
	mux.HandleFunc("POST /access/users/{id}/block", u.page(u.blockUser(true)))
	mux.HandleFunc("POST /access/users/{id}/unblock", u.page(u.blockUser(false)))
	mux.HandleFunc("POST /access/users/{id}/reset", u.page(u.resetSignIns))
	mux.HandleFunc("GET /access/accounts", u.page(u.showAccounts))
	mux.HandleFunc("GET /access/accounts/new", u.page(u.showAccountForm))
	mux.HandleFunc("POST /access/accounts/new", u.page(u.createAccount))
	mux.HandleFunc("GET /access/accounts/{id}", u.page(u.showAccount))
	mux.HandleFunc("GET /access/accounts/{id}/edit", u.page(u.showAccountChange))
	mux.HandleFunc("POST /access/accounts/{id}/edit", u.page(u.changeAccount))
	mux.HandleFunc("POST /access/accounts/{id}/confirm", u.page(u.confirmAccount))
	mux.HandleFunc("POST /access/accounts/{id}/off", u.page(u.turnAccount(true)))
	mux.HandleFunc("POST /access/accounts/{id}/on", u.page(u.turnAccount(false)))
	mux.HandleFunc("POST /access/accounts/{id}/tokens", u.page(u.createToken))
	mux.HandleFunc("POST /access/accounts/{id}/tokens/{token}/revoke", u.page(u.revokeToken))
	mux.HandleFunc("GET /audit", u.page(u.showAudit))
	for _, of := range []*formOf{parcelForm, approvalForm} {
		mux.HandleFunc("GET "+of.Path, u.page(u.showQuestions(of)))
		mux.HandleFunc("GET "+of.Path+"/edit", u.page(u.showDraft(of)))
		mux.HandleFunc("POST "+of.Path+"/edit", u.pageUpTo(maxQuestions, u.changeDraft(of)))
	}
	mux.HandleFunc("GET /policy", u.page(u.showPolicy))
	mux.HandleFunc("GET /policy/edit", u.page(u.showPolicyDraft))
	mux.HandleFunc("POST /policy/edit", u.pageUpTo(maxPolicy, u.changePolicy))
	mux.HandleFunc("GET "+statisticsPath, u.page(u.showStatistics))
	mux.HandleFunc("GET /workers", u.page(u.showWorkers))
	mux.HandleFunc("GET /workers/new", u.page(u.showWorkerForm))
	mux.HandleFunc("POST /workers/new", u.page(u.addWorker))
	mux.HandleFunc("GET /workers/{id}", u.page(u.showWorker))
	mux.HandleFunc("POST /workers/{id}/token", u.page(u.renewJoinToken))
	mux.HandleFunc("POST /workers/{id}/remove", u.page(u.removeWorker))
	mux.HandleFunc("GET "+sourcesPath, u.page(u.showSources))
	mux.HandleFunc("GET "+sourcesPath+"/{kind}/{id}", u.page(u.showSource))
	mux.HandleFunc("POST "+sourcesPath+"/{kind}/{id}", u.page(u.testSource))
	mux.HandleFunc("POST "+sourcesPath+"/{kind}/{id}/reset", u.page(u.resetTested))
	mux.HandleFunc("GET /restore", u.page(u.askRestored))
	mux.HandleFunc("POST /restore", u.page(u.endRestore))
	mux.HandleFunc("GET /sign-in/local", u.public(u.showSignIn))
	mux.HandleFunc("POST /sign-in/local", u.public(u.signInLocal))
	mux.HandleFunc("GET /setup", u.public(u.showSetup))
	mux.HandleFunc("POST /setup", u.public(u.startSetup))
	mux.HandleFunc("POST /setup/finish", u.public(u.finishSetup))
	mux.HandleFunc("GET /setup/done", u.public(u.showSetupDone))
	mux.HandleFunc("POST /sign-out", u.signOut)
	mux.HandleFunc("/", u.other)
	return mux
}

// joinScripts returns app.js. The name of each part is in it, for whoever reads it in the browser.
func joinScripts(files fs.FS) []byte {
	var all bytes.Buffer
	for _, name := range scripts {
		data, err := fs.ReadFile(files, "scripts/"+name)
		if err != nil {
			panic(err) // the files are part of the binary
		}
		fmt.Fprintf(&all, "// %s\n%s\n", name, data)
	}
	return all.Bytes()
}

func fingerprint(files fs.FS, script []byte) string {
	sum := sha256.New()
	sum.Write(script)
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(files, path)
		fmt.Fprintf(sum, "%s %d\n", path, len(data))
		sum.Write(data)
		return err
	})
	if err != nil {
		panic(err) // the files are part of the binary
	}
	return hex.EncodeToString(sum.Sum(nil))[:12]
}

func forever(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") { // no lists of files
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// mailto is an address for a link. What has a meaning in such a link cannot add recipients or text.
func mailto(address string) string {
	return "mailto:" + strings.NewReplacer("&", "%26", "=", "%3D").Replace(url.PathEscape(address))
}

// parse reads the templates. Each page is a file that fills the frame.
func (u *ui) parse() map[string]*template.Template {
	funcs := template.FuncMap{
		"asset":   func(name string) string { return u.assets + name },
		"day":     u.day,
		"until":   u.until,
		"stamp":   u.stamp,
		"lasts":   func(seconds int64) string { return period(time.Duration(seconds) * time.Second) },
		"ended":   u.ended,
		"clock":   func(t time.Time) string { return t.In(u.Zone).Format(time.TimeOnly) },
		"facts":   func(e event) []fact { return e.Facts(u) },
		"visible": visible,
		"lines":   func(s string) []string { return strings.Split(asTyped(s), "\n") },
		"source":  groupSource,
		"mailto":  mailto,
		"lower":   func(s string) string { return strings.ToLower(s[:1]) + s[1:] },
		"zone":    u.Zone.String,
		"at":      u.at,
		"fours":   fours,
		"parts":   parts,
		"breaks":  breaks,
		"qr":      drawCode,
		"kinds":   func() []kind { return kinds },
		"action":  actionOf,
	}
	frame := template.Must(template.New("frame.html").Funcs(funcs).ParseFS(templateFiles, "templates/*.html"))
	pages, err := fs.Glob(templateFiles, "templates/pages/*.html")
	if err != nil {
		panic(err)
	}
	all := map[string]*template.Template{}
	for _, path := range pages {
		name := strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".html")
		all[name] = template.Must(template.Must(frame.Clone()).ParseFS(templateFiles, path))
	}
	return all
}

// breaks cuts an address after its scheme and its dots, where a line can end without cutting a word.
func breaks(s string) []string { return addressParts.FindAllString(s, -1) }

var addressParts = regexp.MustCompile(`^[a-z]+://|[^.]+\.?|\.`)

// fours cuts a digest into groups of four, so that two of them can be compared by eye.
func fours(s string) []string {
	var all []string
	for part := range slices.Chunk([]rune(s), 4) {
		all = append(all, string(part))
	}
	return all
}

const dayFormat, clockFormat = "2 Jan 2006", "15:04 MST"

func (u *ui) day(t time.Time) string { return t.In(u.Zone).Format(dayFormat) }

// until writes when something ends. A day counts as a whole, so the end of 31 December is midnight on 1 January.
func (u *ui) until(t time.Time) string {
	t = t.In(u.Zone)
	if u.wholeDay(t) {
		return t.Add(-time.Nanosecond).Format(dayFormat)
	}
	return t.Format(dayFormat + ", " + clockFormat)
}

// wholeDay reports whether t is the end of a day.
func (u *ui) wholeDay(t time.Time) bool {
	y, m, d := t.In(u.Zone).Date()
	return t.Equal(time.Date(y, m, d, 0, 0, 0, 0, u.Zone))
}

// visit is one request for a page.
type visit struct {
	*ui
	w  http.ResponseWriter
	r  *http.Request
	me *me    // nil until it is known who asks
	in string // the page of the navigation that this one belongs to, if its address does not say so

	known   []role // see roles
	offered []offer
}

// me is the person who asks for a page.
type me struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Username    string   `json:"username"`
	Source      source   `json:"source"`
	Groups      []group  `json:"groups"`
	OtherGroups int      `json:"other_groups"` // of the directory, that no admin has added
	Permissions []string `json:"permissions"`
	Limits      []limit  `json:"limits"`
	Restoring   bool     `json:"restoring"` // restore mode is on
	SignIn      bool     `json:"sign_in_problem"`
}

func (m *me) Login() string { return person{Name: m.Name, Username: m.Username}.Login() }

// in reports whether the group has this person.
func (m *me) in(name string) bool {
	return name == everyone || slices.ContainsFunc(m.Groups, func(g group) bool { return g.Name == name })
}

func (m *me) can(permission string) bool { return m.need(permission) == nil }

// has also counts what is paused.
func (m *me) has(permission string) bool { return slices.Contains(m.Permissions, permission) }

// limit is for which files somebody has these permissions. Those in no limit are for all files.
type limit struct {
	Permissions []string `json:"permissions"`
	Uploads     uploads  `json:"uploads_from"`
}

// from is whose uploads a permission of this person is for, or nil for everyone's. One of several limits is enough.
func (m *me) from(permission string) (all *uploads) {
	for _, l := range m.Limits {
		if !slices.Contains(l.Permissions, permission) {
			continue
		}
		if all == nil {
			all = &uploads{}
		}
		for _, g := range l.Uploads.Groups {
			if !slices.ContainsFunc(all.Groups, func(have group) bool { return have.Name == g.Name }) {
				all.Groups = append(all.Groups, g)
			}
		}
		for _, p := range l.Uploads.Users {
			if !slices.ContainsFunc(all.Users, func(have person) bool { return have.ID == p.ID }) {
				all.Users = append(all.Users, p)
			}
		}
	}
	return all
}

// covers reports whether this person can do this with the file, as far as it depends on who uploaded it.
func (m *me) covers(permission string, f file) bool {
	return m.has(permission) && m.from(permission).covers(f)
}

// need returns the answer of the API to somebody who can't do this now.
func (m *me) need(permission string) error {
	if !m.has(permission) {
		return &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	if m.Restoring && slices.Contains(paused, permission) {
		return &refusal{Status: http.StatusServiceUnavailable, Code: restoreMode}
	}
	return nil
}

// GroupNames is what the menu shows.
func (m *me) GroupNames() string {
	var names []string
	for _, g := range m.Groups {
		if g.Name != everyone {
			names = append(names, g.title())
		}
	}
	return strings.Join(names, ", ")
}

// page answers with a page for a person who is signed in.
func (u *ui) page(show func(*visit) error) http.HandlerFunc { return u.pageUpTo(maxForm, show) }

// pageUpTo is a page whose form can have this many bytes.
func (u *ui) pageUpTo(longest int64, show func(*visit) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := &visit{ui: u, w: w, r: r}
		r.Body = http.MaxBytesReader(w, r.Body, longest)
		var who me
		err := v.call(http.MethodGet, "/api/v1/me", nil, &who)
		if err == nil {
			v.me = &who
			err = show(v)
		}
		if err != nil {
			v.fail(err)
		}
	}
}

// refusal is an error that the API has answered with.
type refusal struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Request string `json:"correlation_id"`
	Wait    int    `json:"-"` // seconds until another try makes sense
	Fields  []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
	} `json:"fields"`
	Rule   string `json:"rule"`   // of the policy that does not allow a release
	Reason string `json:"reason"` // why a grant is in the way of a new version of a role
	Grant  struct {
		ID string `json:"id"`
	} `json:"grant"`
	Limit struct {
		Name string `json:"name"`
		Max  int64  `json:"max"`
		Used int64  `json:"used"`
	} `json:"limit"`
}

func (e *refusal) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

func isRefusal(err error, code string) bool {
	var no *refusal
	return errors.As(err, &no) && no.Code == code
}

// call sends a request to the API as the person who asks for the page, and reads the answer into out.
func (v *visit) call(method, path string, in, out any) error {
	_, err := v.send(method, path, in, out)
	return err
}

func (v *visit) send(method, path string, in, out any) (http.Header, error) {
	var body io.Reader = http.NoBody
	document, isYAML := in.(yamlDocument)
	if isYAML {
		body = strings.NewReader(string(document))
	} else if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	r, err := http.NewRequestWithContext(v.r.Context(), method, path, body)
	if err != nil {
		return nil, err
	}
	// Who asks, from where, and what the browser says about the page that caused it.
	for _, name := range []string{"Cookie", "Authorization", "Origin", "Sec-Fetch-Site", "X-Forwarded-For", "X-Packstation-Background"} {
		if values := v.r.Header.Values(name); len(values) > 0 {
			r.Header[http.CanonicalHeaderKey(name)] = values
		}
	}
	if isYAML {
		r.Header.Set("Content-Type", "application/yaml")
	}
	r.Host, r.RemoteAddr = v.r.Host, v.r.RemoteAddr
	a := &answer{header: http.Header{}}
	v.api.ServeHTTP(a, r)
	if a.status >= http.StatusBadRequest {
		return nil, a.refusal()
	}
	if out == nil {
		return a.header, nil
	}
	if err := v.read(a.body.Bytes(), out); err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return a.header, nil
}

// answer keeps what the API answers.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header { return a.header }

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answer) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(p)
}

func (a *answer) refusal() *refusal {
	no := &refusal{}
	if json.Unmarshal(a.body.Bytes(), no) != nil {
		no = &refusal{}
	}
	no.Status = a.status
	no.Wait, _ = strconv.Atoi(a.header.Get("Retry-After")) // 0 without one
	return no
}

// all reads every page of a list. path can have a query.
func all[T any](v *visit, path string) ([]T, error) {
	var items []T
	next, more := "", "?"
	if strings.Contains(path, "?") {
		more = "&"
	}
	for {
		q := url.Values{"limit": {"200"}}
		if next != "" {
			q.Set("cursor", next)
		}
		var page struct {
			Items []T     `json:"items"`
			Next  *string `json:"next_cursor"`
		}
		if err := v.call(http.MethodGet, path+more+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		items = append(items, page.Items...)
		if page.Next == nil {
			return items, nil
		}
		next = *page.Next
	}
}

// link is one entry of the navigation.
type link struct {
	Name, Path string
	Current    bool
	Problem    bool // something needs an admin

	needs string // the permission
}

// places lists the pages for daily work.
func (v *visit) places() []link {
	if v.me == nil {
		return nil
	}
	var links []link
	if v.me.has("submissions:read") {
		links = append(links, link{Name: "Shipments", Path: "/queue", Current: v.under("/queue")})
	}
	// Everyone has it: what somebody can download depends on the releases, not on a role.
	return append(links, link{Name: parcelsTitle, Path: parcelsPath, Current: v.under("/downloads") || v.under("/received") || v.under("/files")})
}

// under reports whether the page belongs to this path in the menu.
func (v *visit) under(path string) bool {
	at := v.in
	if at == "" {
		at = v.r.URL.Path
	}
	return at == path || strings.HasPrefix(at, path+"/")
}

// section is a part of the administration in the menu.
type section struct {
	Name  string
	Links []link
}

// administration lists the pages that this person may open.
func (v *visit) administration() []section {
	if v.me == nil {
		return nil
	}
	var all []section
	current := "" // the longest address that fits, because all pages about users are below /access
	add := func(name string, links ...link) {
		s := section{Name: name}
		for _, l := range links {
			if !v.me.can(l.needs) {
				continue
			}
			s.Links = append(s.Links, l)
			if v.under(l.Path) && len(l.Path) > len(current) {
				current = l.Path
			}
		}
		if len(s.Links) > 0 {
			all = append(all, s)
		}
	}
	add("User Management",
		link{Name: "Users", Path: "/access/users", needs: "access:manage"},
		link{Name: "Groups", Path: "/access/groups", needs: "access:manage"},
		link{Name: "Service accounts", Path: "/access/accounts", needs: "access:manage"},
		link{Name: "Roles", Path: "/access", needs: "access:manage"})
	add("Rules",
		link{Name: "Policy", Path: "/policy", needs: "policy:manage"},
		link{Name: parcelForm.Title, Path: parcelForm.Path, needs: "forms:manage"},
		link{Name: approvalForm.Title, Path: approvalForm.Path, needs: "forms:manage"})
	add("System",
		link{Name: "Statistics", Path: statisticsPath, needs: "statistics:read"},
		link{Name: "Workers", Path: "/workers", needs: "components:manage"},
		link{Name: "Sign-in", Path: sourcesPath, Problem: v.me.SignIn, needs: "access:manage"},
		link{Name: "Audit", Path: "/audit", needs: "audit:read"})
	for _, s := range all {
		for i := range s.Links {
			s.Links[i].Current = s.Links[i].Path == current
		}
	}
	return all
}

// view is what every template gets.
type view struct {
	Title string
	Me    *me
	Main  []link
	Admin []section
	Page  any

	Version    string
	EndRestore string // where restore mode ends, empty: it is off, or this is that page
}

// OnePage reports whether this person has a single page of the administration. It then stands alone in the top bar.
func (v view) OnePage() bool { return len(v.Admin) == 1 && len(v.Admin[0].Links) == 1 }

// InAdmin reports whether this page has the menu of the administration beside it.
func (v view) InAdmin() bool { return !v.OnePage() && v.Here() != "" }

// Here names the page of the administration with its section, or is empty on any other page.
func (v view) Here() string {
	for _, s := range v.Admin {
		for _, l := range s.Links {
			if l.Current {
				return s.Name + " / " + l.Name
			}
		}
	}
	return ""
}

func (v *visit) show(status int, page, title string, data any) error {
	all := view{Title: title, Me: v.me, Main: v.places(), Admin: v.administration(), Page: data, Version: v.Version}
	if v.me != nil && v.me.Restoring && page != "restore" {
		all.EndRestore = "/restore?" + url.Values{"from": {v.back()}}.Encode()
	}
	return v.write(status, page, "frame.html", all)
}

// writeTimeout is for sending a whole page, see the server package.
const writeTimeout = time.Minute

// write answers with a template of a page.
func (v *visit) write(status int, page, name string, data any) error {
	var body bytes.Buffer // so that a mistake in a template does not end in half a page
	if err := v.templates[page].ExecuteTemplate(&body, name, data); err != nil {
		return fmt.Errorf("draw page %s: %w", page, err)
	}
	h := v.w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", contentPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin") // without one, browsers would send no Origin with a form
	h.Set("Cache-Control", "no-store")
	if name == "options" || name == "changes" || name == "follows" { // After a no-store answer to a script, Chrome does not keep the page for Back. The script asks for no copy instead.
		h.Set("Cache-Control", "private, no-cache")
	}
	_ = http.NewResponseController(v.w).SetWriteDeadline(time.Now().Add(writeTimeout)) // fails only in tests without a connection
	v.w.WriteHeader(status)
	_, _ = v.w.Write(body.Bytes())
	return nil
}

func (v *visit) goTo(path string) error {
	v.w.Header().Set("Cache-Control", "no-store")
	v.w.Header().Set("Location", path)
	v.w.WriteHeader(http.StatusSeeOther)
	return nil
}

// home opens the first page that this person has. Everyone has My Parcels, so it comes last for those who cannot upload.
func (u *ui) home(v *visit) error {
	links := v.places()
	if len(links) == 1 && !v.me.can("submissions:read-own") {
		if admin := v.administration(); len(admin) > 0 {
			links = admin[0].Links
		}
	}
	return v.goTo(links[0].Path)
}
