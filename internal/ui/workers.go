package ui

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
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
	InContact      bool       `json:"in_contact"`
	Said           []said     `json:"scanner_states"`
	Running        int        `json:"running_scans"`
	Failures       int        `json:"failed_scans"` // attempts of the last 24 hours
}

func (w worker) Address() string { return workersPath + "/" + url.PathEscape(w.ID) }

// Link is Address for those who may open the page. Only they get the ID.
func (w worker) Link() string {
	if w.ID == "" {
		return ""
	}
	return w.Address()
}

// said is the last answer of a worker about one of its scanners.
type said struct {
	Scanner    string     `json:"scanner"`
	State      string     `json:"state"`
	Signatures *time.Time `json:"signature_time"`
}

func (w worker) Joined() bool { return w.State == "joined" }

// silent reports whether a worker that has joined is out of contact.
func (w worker) silent() bool { return w.Joined() && !w.InContact }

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

// A worker renews its certificate 10 days before the end, and tries again until it works.
const renewed = 7 * 24 * time.Hour

// shownScanner is a scanner of a worker with the age of its signatures.
type shownScanner struct {
	Name, Age, Day string // Age and Day are empty if that is not known
	Old            bool   // too old for the policy
}

type workerRow struct {
	worker
	Shown       []shownScanner
	Condition   condition
	Notes       []string
	LastContact string
}

// Dated reports whether the age of any signatures is known.
func (r workerRow) Dated() bool {
	return slices.ContainsFunc(r.Shown, func(s shownScanner) bool { return s.Age != "" })
}

// Several reports whether a value has to say which scanner it is about.
func (w worker) Several() bool { return len(w.Scanners) > 1 }

// Scans reports whether the worker can have scanned something.
func (w worker) Scans() bool { return w.State != "waiting" }

// Busy says how much the worker scans now.
func (w worker) Busy() string { return plural(w.Running, "scan") }

// ageOf says how old signatures are.
func ageOf(d time.Duration) string {
	switch hours := int(d.Hours()); {
	case hours < 1:
		return "Less than 1 hour old"
	case hours < 48:
		return plural(hours, "hour") + " old"
	default:
		return plural(hours/24, "day") + " old"
	}
}

func (u *ui) workerRow(w worker) workerRow {
	row := workerRow{worker: w}
	if last := w.Contact(); last != nil {
		row.LastContact = u.at(*last)
	}
	var unready []string
	if w.InContact { // the last answer of the others may be long over
		unready = w.unready()
	}
	for _, name := range w.Scanners {
		s := shownScanner{Name: name}
		for _, last := range w.Said {
			if last.Scanner == name && last.Signatures != nil {
				s.Age, s.Day, s.Old = ageOf(u.Now().Sub(*last.Signatures)), u.day(*last.Signatures), unready != nil && last.State == "signatures_too_old"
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
	case w.silent():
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
		if w.silent() || unready != nil {
			what = "Certificate"
		}
		row.Notes = append(row.Notes, what+" ends on "+u.day(*w.CertificateEnd))
	}
	if w.TokenEnd != nil {
		row.Notes = append(row.Notes, "Join token works until "+u.at(*w.TokenEnd))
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
			return o.ID != w.ID && o.InContact && slices.Contains(o.Scanners, s) && !o.waits(s)
		}) {
			only = append(only, s)
		}
	}
	q.Only = strings.Join(only, " or ")
	return q
}

// joinToken is shown once.
type joinToken struct {
	Name   string    // of the worker
	Back   string    // the page without it
	From   string    // the row or the button that gets the focus afterwards
	Value  string    `json:"value"`
	End    time.Time `json:"expires_at"`
	Within string    `json:"-"` // how long it works. The end alone can look over, because it is in the zone of the server.
}

type workersPage struct {
	listing
	Off   bool // no worker can join
	Rows  []workerRow
	Add   *workerForm
	Token *joinToken
	Alone bool // nothing else could be read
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
	page.listing = v.list(workersPath, "Name", "workers")
	for _, w := range cut(&page.listing, workers, func(w worker) []string { return []string{w.Name} }) {
		row := u.workerRow(w)
		if w.Failures > 0 {
			row.Notes = append(row.Notes, plural(w.Failures, "failed scan")+" in 24 hours")
		}
		page.Rows = append(page.Rows, row)
	}
	return v.show(status, "workers", "Workers", page)
}

// showAdded answers with the only page that has the join token, so it has to come even if the list does not.
func (u *ui) showAdded(v *visit, t *joinToken) error {
	t.Within = period(t.End.Sub(u.Now()).Round(time.Minute))
	if err := u.drawWorkers(v, http.StatusOK, workersPage{Token: t}); err != nil {
		u.Log.Warn("page after a new join token", "error", err)
		return v.show(http.StatusOK, "workers", "Workers", workersPage{listing: v.list(workersPath, "", ""), Token: t, Alone: true})
	}
	return nil
}

// knownScanner is a scanner with a worker of its own in Packstation. ID is its name in the policy.
type knownScanner struct{ ID, Name string }

func knownScanners() []knownScanner { return []knownScanner{{"clamav", "ClamAV"}} }

// customScanner is the choice for all other scanners. Their name is in a field of its own.
const customScanner = "custom"

type workerForm struct {
	Name, NameError       string
	Scanner, ScannerError string // the ID of a known one, or customScanner
	Custom, CustomError   string
}

func (f *workerForm) Known() []knownScanner { return knownScanners() }

// scanner returns its name in the policy. What stands in the field for a custom one counts only with that choice.
func (f *workerForm) scanner() string {
	if f.Scanner == customScanner {
		return f.Custom
	}
	return f.Scanner
}

// Mistakes lists what is wrong, in the order of the fields.
func (f *workerForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"name", f.NameError}, {"scanner", f.ScannerError}, {"custom", f.CustomError}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return all
}

func (u *ui) showWorkerForm(v *visit) error {
	if !u.Workers {
		return v.goTo(workersPath)
	}
	return u.drawWorkers(v, http.StatusOK, workersPage{Add: &workerForm{Scanner: knownScanners()[0].ID}})
}

func (u *ui) addWorker(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := &workerForm{Name: strings.TrimSpace(in.Get("name")), Scanner: in.Get("scanner"), Custom: strings.TrimSpace(in.Get("custom"))}
	again := func(status int) error { return u.drawWorkers(v, status, workersPage{Add: f}) }
	if f.Name == "" {
		f.NameError = "Enter a name"
	}
	switch {
	case f.Scanner == customScanner:
		if f.Custom == "" {
			f.CustomError = "Enter the name of the scanner"
		}
		// The results of both would count as those of the same scanner.
		for _, k := range f.Known() {
			if strings.EqualFold(f.Custom, k.ID) || strings.EqualFold(f.Custom, k.Name) {
				f.CustomError = k.Name + " is in the list above"
			}
		}
	case !slices.ContainsFunc(f.Known(), func(k knownScanner) bool { return k.ID == f.Scanner }):
		f.ScannerError = "Choose a scanner"
	}
	if len(f.Mistakes()) > 0 {
		return again(http.StatusUnprocessableEntity)
	}

	var added struct {
		worker
		Token joinToken `json:"join_token"`
	}
	err = v.call(http.MethodPost, "/api/v1/components", map[string]any{"kind": "worker", "name": f.Name, "scanners": []string{f.scanner()}}, &added)
	if err == nil {
		added.Token.Name, added.Token.Back, added.Token.From = added.Name, workersPath, added.ID
		return u.showAdded(v, &added.Token)
	}
	if isRefusal(err, "already_exists") {
		f.NameError = "This name is taken"
		return again(http.StatusConflict)
	}
	wrong := invalidFields(err)
	f.NameError = wrong["name"]
	if text := cmp.Or(wrong["scanners[0]"], wrong["scanners"]); f.Scanner == customScanner {
		f.CustomError = text
	} else {
		f.ScannerError = text
	}
	if len(f.Mistakes()) == 0 {
		return err
	}
	return again(http.StatusUnprocessableEntity)
}
