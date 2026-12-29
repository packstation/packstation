package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// worker is a host that scans files.
type worker struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Scanners       []string   `json:"scanners"`
	State          string     `json:"state"`
	TokenEnd       *time.Time `json:"join_token_expires_at"` // nil without a token that works
	JoinedAt       *time.Time `json:"joined_at"`
	CertificateEnd *time.Time `json:"certificate_expires_at"`
	UsedAt         *time.Time `json:"last_used_at"`
	UsedFrom       *string    `json:"last_used_from"`
	Said           []said     `json:"scanner_states"`
}

// said is the last answer of a worker about one of its scanners.
type said struct {
	Scanner    string     `json:"scanner"`
	State      string     `json:"state"`
	Signatures *time.Time `json:"signature_time"`
}

func (w worker) Joined() bool { return w.State == "joined" }

// in returns the scanners of the worker that are in this state.
func (w worker) in(state string) (names []string) {
	for _, s := range w.Said {
		if s.State == state {
			names = append(names, s.Scanner)
		}
	}
	return names
}

// waits reports whether a scanner gets no files.
func (w worker) waits(scanner string) bool {
	return slices.ContainsFunc(w.Said, func(s said) bool { return s.Scanner == scanner && s.State != "ready" })
}

// unready says why scanners get no files, the first reason that applies first.
func (w worker) unready() (reasons []string) {
	for _, r := range []struct{ state, text string }{
		{"not_ready", "Scanner not ready"}, {"signatures_undated", "Signatures without a date"}, {"signatures_too_old", "Signatures too old"},
	} {
		names := visible(strings.Join(w.in(r.state), ", "))
		switch {
		case names == "":
		case len(w.Scanners) == 1:
			reasons = append(reasons, r.text)
		case reasons == nil:
			reasons = append(reasons, r.text, names)
		default:
			reasons = append(reasons, r.text+": "+names)
		}
	}
	return reasons
}

// Contact is the last time that Packstation heard from the worker.
func (w worker) Contact() *time.Time {
	if w.UsedAt != nil {
		return w.UsedAt
	}
	return w.JoinedAt
}

const (
	// A worker asks for work all the time. After this silence it is down or cannot reach Packstation.
	silence = 10 * time.Minute
	// A worker renews its certificate 10 days before the end, and tries again until it works.
	renewed = 7 * 24 * time.Hour
)

// silent reports whether a worker that has joined is out of contact.
func (u *ui) silent(w worker) bool {
	last := w.Contact()
	return w.Joined() && (last == nil || u.Now().Sub(*last) > silence)
}

// shownScanner is a scanner in the row of its worker.
type shownScanner struct {
	Name, Signatures string // the day of its signatures, empty if that is not known
	Old              bool
}

type workerRow struct {
	worker
	Shown       []shownScanner
	Condition   condition
	Notes       []string
	LastContact string
	Events      string // what it did, for people who may see it
}

func (u *ui) workerRow(w worker) workerRow {
	row := workerRow{worker: w}
	if last := w.Contact(); last != nil {
		row.LastContact = u.at(*last, u.Now())
	}
	var unready []string
	if w.Joined() && !u.silent(w) { // the last answer of the others may be long over
		unready = w.unready()
	}
	for _, name := range w.Scanners {
		s := shownScanner{Name: name}
		for _, last := range w.Said {
			if last.Scanner == name && last.Signatures != nil {
				s.Signatures, s.Old = u.day(*last.Signatures), unready != nil && last.State == "signatures_too_old"
			}
		}
		row.Shown = append(row.Shown, s)
	}
	ends := w.Joined() && w.CertificateEnd != nil && w.CertificateEnd.Sub(u.Now()) < renewed
	switch {
	case w.State == "expired":
		row.Condition = condition{"alert", "stop", "Certificate expired"}
	case !w.Joined() && w.TokenEnd == nil:
		row.Condition = condition{"warn", "wait", "Join token expired"}
	case !w.Joined():
		row.Condition = condition{"clock", "", "Waiting to join"}
	case u.silent(w):
		row.Condition = condition{"warn", "wait", "No contact"}
	case unready != nil:
		row.Condition, row.Notes = condition{"warn", "wait", unready[0]}, unready[1:]
	case ends:
		row.Condition = condition{"warn", "wait", "Certificate not renewed"}
	default:
		row.Condition = condition{"tick", "ok", "Joined"}
	}
	if ends {
		what := "It"
		if u.silent(w) || unready != nil {
			what = "Certificate"
		}
		row.Notes = append(row.Notes, what+" ends on "+u.day(*w.CertificateEnd))
	}
	if w.TokenEnd != nil {
		row.Notes = append(row.Notes, "Join token works until "+w.TokenEnd.In(u.Zone).Format("15:04"))
	}
	return row
}

// removal is the question before a worker is removed.
type removal struct {
	worker
	Only string // the scanners that no other worker has
}

func (u *ui) removal(w worker, all []worker) *removal {
	q := &removal{worker: w}
	if !w.Joined() { // it scans nothing now
		return q
	}
	var only []string
	for _, s := range w.Scanners {
		if !slices.ContainsFunc(all, func(o worker) bool {
			return o.ID != w.ID && o.Joined() && !u.silent(o) && slices.Contains(o.Scanners, s) && !o.waits(s)
		}) {
			only = append(only, s)
		}
	}
	q.Only = strings.Join(only, " or ")
	return q
}

// joinToken is shown once.
type joinToken struct {
	ID, Name string    // of the worker
	Value    string    `json:"value"`
	End      time.Time `json:"expires_at"`
}

type workersPage struct {
	listing
	Off    bool // no worker can join
	Rows   []workerRow
	Renew  *worker // the question before a token that works is replaced
	Remove *removal
	Add    *workerForm
	Shown  *joinToken
	Alone  bool // nothing else could be read
}

const workersPath = "/workers"

func (u *ui) showWorkers(v *visit) error { return u.drawWorkers(v, http.StatusOK, workersPage{}) }

func (u *ui) drawWorkers(v *visit, status int, page workersPage) error {
	workers, err := all[worker](v, "/api/v1/components")
	if err != nil {
		return err
	}
	slices.SortFunc(workers, func(a, b worker) int { return strings.Compare(a.Name, b.Name) })
	page.Off = !u.Workers
	q := v.r.URL.Query()
	for _, w := range workers {
		if w.ID == q.Get("token") && w.TokenEnd != nil && !page.Off {
			page.Renew = &w
		}
		if w.ID == q.Get("remove") {
			page.Remove = u.removal(w, workers)
		}
	}
	page.listing = v.list(workersPath, "Name", "workers")
	for _, w := range cut(&page.listing, workers, func(w worker) []string { return []string{w.Name} }) {
		row := u.workerRow(w)
		if v.me.can("audit:read") {
			row.Events = auditBy(w.ID, w.Name)
		}
		page.Rows = append(page.Rows, row)
	}
	return v.show(status, "workers", "Workers", page)
}

// showJoinToken answers with the only page that has the value, so it has to come even if the list does not.
func (u *ui) showJoinToken(v *visit, t *joinToken) error {
	if err := u.drawWorkers(v, http.StatusOK, workersPage{Shown: t}); err != nil {
		u.Log.Warn("page after a new join token", "error", err)
		return v.show(http.StatusOK, "workers", "Workers", workersPage{listing: v.list(workersPath, "", ""), Shown: t, Alone: true})
	}
	return nil
}

type workerForm struct {
	Name, NameError         string
	Scanners, ScannersError string
}

// Mistakes lists what is wrong, in the order of the fields.
func (f *workerForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"name", f.NameError}, {"scanners", f.ScannersError}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return all
}

func (u *ui) showWorkerForm(v *visit) error {
	if !u.Workers {
		return v.goTo("/workers")
	}
	return u.drawWorkers(v, http.StatusOK, workersPage{Add: &workerForm{Scanners: "clamav"}})
}

func (u *ui) addWorker(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := &workerForm{Name: strings.TrimSpace(in.Get("name")), Scanners: strings.TrimSpace(in.Get("scanners"))}
	again := func(status int) error { return u.drawWorkers(v, status, workersPage{Add: f}) }
	scanners := []string{}
	for s := range strings.SplitSeq(f.Scanners, ",") {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(scanners, s) {
			scanners = append(scanners, s)
		}
	}
	if f.Name == "" {
		f.NameError = "Enter a name"
	}
	if len(scanners) == 0 {
		f.ScannersError = "Enter a scanner"
	}
	if len(f.Mistakes()) > 0 {
		return again(http.StatusUnprocessableEntity)
	}

	var added struct {
		worker
		Token joinToken `json:"join_token"`
	}
	err = v.call(http.MethodPost, "/api/v1/components", map[string]any{"kind": "worker", "name": f.Name, "scanners": scanners}, &added)
	if err == nil {
		added.Token.ID, added.Token.Name = added.ID, added.Name
		return u.showJoinToken(v, &added.Token)
	}
	if isRefusal(err, "already_exists") {
		f.NameError = "This name is taken"
		return again(http.StatusConflict)
	}
	wrong := invalidFields(err)
	f.NameError, f.ScannersError = wrong["name"], wrong["scanners"]
	for i, s := range scanners {
		if wrong["scanners["+strconv.Itoa(i)+"]"] != "" {
			f.ScannersError = `Not a scanner name: "` + visible(s) + `"`
			break
		}
	}
	if len(f.Mistakes()) == 0 {
		return err
	}
	return again(http.StatusUnprocessableEntity)
}

func (u *ui) renewJoinToken(v *visit) error {
	path := "/api/v1/components/" + url.PathEscape(v.r.PathValue("id"))
	var w worker
	if err := v.call(http.MethodGet, path, nil, &w); err != nil {
		return err
	}
	t := joinToken{ID: w.ID, Name: w.Name}
	if err := v.call(http.MethodPost, path+"/join-token", nil, &t); err != nil {
		return err
	}
	return u.showJoinToken(v, &t)
}

func (u *ui) removeWorker(v *visit) error {
	if err := v.call(http.MethodDelete, "/api/v1/components/"+url.PathEscape(v.r.PathValue("id")), nil, nil); err != nil {
		return err
	}
	return v.goTo(v.list(workersPath, "", "").Back())
}
