package ui

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// file is a submission.
type file struct {
	ID         string      `json:"id"`
	State      string      `json:"state"`
	Reason     string      `json:"state_reason"`
	Name       string      `json:"filename"`
	FileDate   *time.Time  `json:"file_modified_at"`
	Uploader   user        `json:"uploader"`
	Groups     []group     `json:"uploader_groups"`
	Places     []string    `json:"requested_destinations"`
	Evaluation *evaluation `json:"evaluation"`
	Object     *struct {
		Bytes  int64 `json:"bytes"`
		Digest struct {
			Value string `json:"value"`
		} `json:"digest"`
		DeletedAt *time.Time `json:"deleted_at"` // from quarantine
	} `json:"object"`
	Audience      *audience  `json:"requested_audience"`
	AskedUntil    *time.Time `json:"requested_expires_at"`
	ReleaseID     *string    `json:"release_id"`          // the newest one
	ReleasedTo    *audience  `json:"released_to"`         // of that release, only for own uploads
	AgainUntil    *time.Time `json:"release_again_until"` // of an expired file that can still be released again
	OwnUpload     *bool      `json:"own_upload"`          // only for those who can release it
	OwnReason     string     `json:"own_upload_reason"`   // empty if it is not
	ToSelf        *bool      `json:"release_to_self"`     // whether they can name themselves. Only for those who can release it.
	ByGroup       *bool      `json:"releaser_in_group_can_download"`
	RefusedBefore bool       `json:"refused_before"` // another file with the same content. Only for those who can release it.
	Authorization *struct {
		Audience *audience `json:"audience"`
		Ends     time.Time `json:"expires_at"`
	} `json:"authorization"`
	Compliance struct {
		Answers []struct {
			Label string `json:"label"`
			Value any    `json:"value"`
		} `json:"answers"`
	} `json:"compliance"`
	Upload *struct {
		Path      string    `json:"path"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"upload"`
	CreatedAt time.Time  `json:"created_at"`
	Cancelled *time.Time `json:"cancelled_after"`  // when the system cancels it if nothing happens
	Missing   []string   `json:"missing_scanners"` // a scan of it waits for them, and they are not ready. Only for a single file.
}

// audience is who can download a file.
type audience struct {
	Uploader bool    `json:"uploader"`
	Users    []user  `json:"users"` // with an email address only for those who can release the file
	Groups   []group `json:"groups"`
	Others   int     `json:"other_people"` // users without a name, for the uploader
}

// has reports whether it names this person as a user.
func (a *audience) has(m *me) bool {
	return a != nil && slices.ContainsFunc(a.Users, func(p user) bool { return p.ID == m.ID })
}

// short names an audience in a table, everyone first, so that a long list does not hide it.
func (a *audience) short(uploader string) string {
	if a == nil {
		return ""
	}
	var names []string
	if a.Uploader {
		names = append(names, uploader)
	}
	for _, g := range a.Groups {
		if g.Name == everyone {
			names = slices.Insert(names, 0, g.title())
		} else {
			names = append(names, g.title())
		}
	}
	for _, p := range a.Users {
		names = append(names, p.Full())
	}
	if len(names) > 3 && len(names)+a.Others > 4 {
		names = append(names[:3:3], strconv.Itoa(len(names)-3+a.Others)+" more")
	} else if a.Others > 0 {
		names = append(names, a.others())
	}
	return list(names)
}

func (a *audience) others() string {
	if a.Others == 1 {
		return "1 other person"
	}
	return strconv.Itoa(a.Others) + " other people"
}

// For names who got the uploader's own file, or who should get it. It is empty while a release is under way, because
// the releaser can have chosen others than the uploader asked for.
func (f file) For() string {
	switch {
	case f.State == "RELEASING" || f.State == "RELEASE_FAILED":
		return ""
	case f.ReleasedTo != nil:
		return f.ReleasedTo.short("You")
	}
	return f.Audience.short("You")
}

func (f file) Address() string { return "/files/" + url.PathEscape(f.ID) }

// From names the groups of the uploader at the time of the upload, without the one for everyone.
func (f file) From() string {
	var names []string
	for _, g := range f.Groups {
		if g.Name != everyone {
			names = append(names, g.title())
		}
	}
	return some(names)
}

func (f file) Size() string {
	if f.Object == nil {
		return ""
	}
	return size(f.Object.Bytes)
}

// size writes a number of bytes in decimal units.
func size(n int64) string {
	switch f := float64(n); {
	case n < 1000:
		return fmt.Sprintf("%d bytes", n)
	case n < 999_500:
		return fmt.Sprintf("%.0f kB", f/1e3)
	case n < 999_950_000:
		return fmt.Sprintf("%.1f MB", f/1e6)
	}
	return fmt.Sprintf("%.2f GB", float64(n)/1e9)
}

// Out reports whether people could or can download the file.
func (f file) Out() bool { return slices.Contains([]string{"RELEASED", "REVOKED", "EXPIRED"}, f.State) }

// open reports whether the uploader can still withdraw the file.
func (f file) open() bool {
	return slices.Contains([]string{"RECEIVING", "QUARANTINED", "INSPECTING", "INSPECTION_FAILED", "PENDING_RELEASE"}, f.State)
}

// idle reports whether nothing scans the file until a scanner is ready or a pause has ended.
func (f file) idle(scans []scan) bool {
	return !nextScan(scans).IsZero() || len(f.Missing) > 0 && !slices.ContainsFunc(scans, func(s scan) bool { return s.Status == "running" })
}

// noScanner says what the scan waits for. then is what it does when that is ready.
func (f file) noScanner(then string) string {
	is := " is"
	if len(f.Missing) > 1 {
		is = " are"
	}
	return list(f.Missing) + is + " not ready. The scan " + then + " automatically."
}

// Condition is the state in a list. The page of a file knows more, see filePage.
func (f file) Condition() condition {
	c := stateOf(f.State)
	if f.State == "INSPECTING" && f.Cancelled != nil { // no scan of it runs
		c.Icon = "soon"
	}
	return c
}

var pausedState = condition{"warn", "wait", "Paused after a restore"}

// stateOf names a state. The icon busy is for those in which Packstation itself has to do the next step. While it cannot
// do it yet, the icon is soon, which looks like a clock. With both, the page updates.
func stateOf(state string) condition {
	c, ok := map[string]condition{
		"RECEIVING":         {"upload", "", "Uploading"},
		"QUARANTINED":       {"busy", "", "Waiting for scan"},
		"INSPECTING":        {"busy", "", "Scanning"},
		"INSPECTION_FAILED": {"warn", "stop", "Scan incomplete"},
		"EVALUATING":        {"busy", "", "Checking policy"},
		"PENDING_RELEASE":   {"person", "wait", "Waiting for release"},
		"RELEASING":         {"busy", "", "Releasing"},
		"RELEASE_FAILED":    {"alert", "stop", "Release failed"},
		"RELEASED":          {"out", "ok", "Released"},
		"REJECTED":          {"cross", "stop", "Rejected"},
		"CANCELLED":         {"minus", "closed", "Cancelled"},
		"REVOKED":           {"slash", "stop", "Revoked"},
		"EXPIRED":           {"clock", "closed", "Expired"},
	}[state]
	if !ok {
		return condition{"box", "", visible(state)}
	}
	return c
}

// at writes the time of something, always with the day.
func (u *ui) at(t time.Time) string { return t.In(u.Zone).Format(dayFormat + ", 15:04") }

// parcels is the head of both lists under My Parcels.
type parcels struct {
	Create bool // a file can be uploaded now
	Sends  bool // has a list of own uploads
	Sent   bool // it is the one on the page
}

const (
	parcelsTitle = "My Parcels"
	parcelsPath  = "/parcels" // opens one of the two lists
)

func (v *visit) parcels(sent bool) parcels {
	return parcels{Create: v.me.can("submissions:create"), Sends: v.me.can("submissions:read-own"), Sent: sent}
}

// showParcels opens the own uploads, or the received files for who cannot upload.
func (u *ui) showParcels(v *visit) error {
	if v.me.can("submissions:read-own") {
		return v.goTo("/files")
	}
	return v.goTo("/downloads")
}

type filesPage struct {
	parcels
	listing
	Files []file
}

func (u *ui) showFiles(v *visit) error {
	page := filesPage{parcels: v.parcels(true), listing: v.list("/files", "Filename", "")}
	var states []choice
	for _, s := range []string{"PENDING_RELEASE", "RELEASED", "EXPIRED", "REVOKED", "REJECTED", "CANCELLED"} {
		states = append(states, choice{s, stateOf(s).Text})
	}
	var err error
	if page.Files, err = parcelList[file](v, &page.listing, "/api/v1/submissions", url.Values{"uploader": {"me"}}, "state", states); err != nil {
		return err
	}
	return v.show(http.StatusOK, "files", parcelsTitle, page)
}

// change is one entry of the history.
type change struct {
	From   *string   `json:"from"`
	To     string    `json:"to"`
	At     time.Time `json:"at"`
	By     string    `json:"by"`   // person, policy or system
	User   *person   `json:"user"` // who made it, only for those who release files
	Reason string    `json:"reason"`
}

// stop is one step on the way of a file.
type stop struct {
	Scan    string // the ID, if the step is about one scan
	Here    bool   // the link led to it
	Head    condition
	Time    string
	Said    string // the words of a person
	Text    string // the words of Packstation
	Workers bool   // with a link to them, because it waits for one
	Policy  string // the version that decided
	Answers []answered
	Digest  string
	Rows    []row
	Folded  []folded
	Before  *repeated
	Refused bool // the same content, and Before does not show it
}

type answered struct{ Label, Value string } // no value: no answer

type filePage struct {
	file
	Idle     bool // nothing scans it for now
	Mine     bool
	Received bool // opened in the list Received
	Stops    []stop
	Shows    string // the ID of the scan that the link led to
	Audience string
	Places   string
	Open     bool       // the request is still to be decided
	Can      bool       // the file can be withdrawn
	Again    string     // the button that starts a scan or a release again
	Withdraw bool       // the question
	Replace  bool       // the upload form can start with what was asked for
	Release  bool       // it can be released
	Another  bool       // but only by somebody else
	OwnFrom  string     // whose uploads count for the right to release own ones, if this file is outside that limit
	Turn     *condition // for the uploader: who can do the next step
	Form     *releaseForm
	CanTurn  bool // it can be rejected
	Reject   *reasonForm
	Released *released
	InPaused bool // it is in this person's list of paused releases
	Revoke   *reasonForm
	Next     []row // whether an expired file can be released again
	Earlier  []row // releases before the one that the page shows
	Confirm  *reasonForm
	Others   bool   // the file was released, but not to the uploader who asks
	GoneTo   string // who got it then
	Decided  *authorized
	Problem  string
	Details  string
	Events   string // the address of its events in Audit
}

// Condition is that of the file, or of its release if that is paused.
func (p filePage) Condition() condition {
	if p.Released != nil && p.Released.Paused {
		return pausedState
	}
	c := stateOf(p.State)
	if p.Idle {
		c.Icon = "soon"
	}
	return c
}

// authorized is a release that has started.
type authorized struct{ By, For, Until, Wish string }

// drawing is what a page of a file shows besides the file.
type drawing struct {
	Withdraw bool
	Form     *releaseForm
	Late     bool // the form was sent, but the file has changed
	Reject   *reasonForm
	Revoke   *reasonForm
	Confirm  *reasonForm
	Own      bool // not confirmed, because it counts as an own upload
	Lost     bool // the storage does not have the released file
	Problem  string
	Details  string
}

func (u *ui) showFile(v *visit) error {
	var d drawing
	switch q := v.r.URL.Query(); {
	case q.Has("withdraw"):
		d.Withdraw = true
	case q.Has("reject"):
		d.Reject = &reasonForm{}
	case q.Has("revoke"):
		d.Revoke = &reasonForm{}
	case q.Has("confirm"):
		d.Confirm = &reasonForm{}
	case q.Has("release"):
		d.Form = u.newReleaseForm(v)
	}
	return u.drawFile(v, http.StatusOK, d)
}

func (u *ui) drawFile(v *visit, status int, d drawing) error {
	var f file
	path := "/api/v1/submissions/" + url.PathEscape(v.r.PathValue("id"))
	if err := v.call(http.MethodGet, path, nil, &f); err != nil {
		return err
	}
	changes, err := all[change](v, path+"/history")
	if err != nil {
		return err
	}
	slices.Reverse(changes) // the API starts with the newest
	var scans []scan
	if f.Object != nil {
		if scans, err = all[scan](v, path+"/inspections"); err != nil {
			return err
		}
	}
	before, err := v.before(f)
	if err != nil {
		return err
	}
	page := filePage{file: f, Mine: f.Uploader.ID == v.me.ID, Received: v.r.URL.Query().Has("received"), Again: v.me.again(f, u.Now()), Problem: d.Problem, Details: d.Details}
	if d.Problem == notWaiting && f.State == "RELEASED" { // the copy was faster
		page.Problem = "Not rejected, the file is already released"
	}
	if d.Own {
		page.Problem = "Not confirmed, " + f.whyNot("confirm this release")
	}
	page.Open = f.open() || f.State == "EVALUATING" || f.State == "RELEASING" || f.State == "RELEASE_FAILED"
	if page.Earlier, err = v.earlierReleases(f, page.Open); err != nil {
		return err
	}
	steps := changes
	if page.Earlier != nil {
		steps = withoutEarlier(changes, page.Open)
	}
	page.Idle = f.idle(scans)
	page.Stops = u.stops(f, steps, scans, v.me)
	if id := v.r.URL.Query().Get("scan"); slices.ContainsFunc(scans, func(s scan) bool { return s.ID == id }) {
		page.Shows = id
		showHere(page.Stops, id)
	}
	for i, s := range page.Stops {
		if s.Digest != "" {
			r := repeats(before)
			page.Stops[i].Before, page.Stops[i].Refused = r, f.RefusedBefore && (r == nil || !slices.ContainsFunc(r.Files, earlier.bad))
		}
	}
	if !page.Mine && !page.Received {
		v.in = "/queue" // only those who have it see the files of others
	}
	page.Can = page.Mine && f.open() && v.me.can("submissions:cancel-own")
	page.Withdraw = d.Withdraw && page.Can
	if !v.me.can("submissions:create") {
		page.Upload = nil
	}
	page.Replace = page.Mine && f.State == "REJECTED" && v.me.can("submissions:create")
	page.Release = v.me.canRelease(f, u.Now())
	if v.me.can("audit:read") {
		page.Events = auditLink(nil, "submission", f.ID)
	}
	page.Another = f.undecided() && (page.Mine || f.own()) && v.me.can("submissions:release") && !v.me.covers("submissions:release-own", f)
	if page.Another && v.me.has("submissions:release-own") {
		page.OwnFrom = v.me.from("submissions:release-own").names()
	}
	switch {
	case !page.Mine || page.Another:
	case f.State == "PENDING_RELEASE" && !v.me.has("submissions:release"):
		page.Turn = &condition{"person", "wait", "A releaser has to release your file"}
	case f.State == "INSPECTION_FAILED" && !v.me.covers("submissions:retry", f):
		page.Turn = &condition{"warn", "wait", "A releaser can scan it again"}
		if v.me.has("submissions:release") || v.me.has("submissions:retry") {
			page.Turn.Text = "Someone else has to scan it again"
		}
	}
	page.CanTurn = v.me.canReject(f) && !page.Can // who can withdraw a file does not have to reject it
	if page.CanTurn {
		page.Reject = d.Reject
	}
	if d.Late {
		var mine bool
		last := changes[len(changes)-1]
		if f.State == "RELEASED" { // the server has made the last step, after somebody started the release
			for _, c := range slices.Backward(changes) {
				if c.To == "RELEASING" {
					last = c
					break
				}
			}
		}
		page.Problem, page.Details, mine = v.me.late(f, last, d.Form, u.Now())
		if mine {
			return v.goTo(f.Address())
		}
	}
	if page.Released, err = v.released(f); err != nil {
		return err
	}
	page.InPaused = page.Released != nil && page.Released.Paused && v.me.covers("submissions:release", f)
	if d.Form != nil && page.Release {
		page.Form = d.Form
		if d.Late {
			d.Form.Refused, d.Form.Details, page.Problem, page.Details = page.Problem, page.Details, "", ""
		} else if d.Form.Evaluation == "" {
			start := f.Audience
			if f.AgainUntil != nil && page.Released != nil { // the page has just shown this one
				start = page.Released.Audience
			}
			d.Form.about(f, v.me)
			d.Form.start(start, v.me)
			f.limit(d.Form, start, v.me)
		} else {
			f.limit(d.Form, f.Audience, v.me)
		}
		d.Form.see(f)
		if d.Form.Asked == nil {
			if d.Form.Asked, err = v.asked(approvalForm); err != nil {
				return err
			}
		}
		d.Form.NeedsReason = d.Form.NeedsReason || d.Form.Asked.Reason
		u.ends(d.Form, f)
	}
	if a := f.Authorization; a != nil {
		page.Decided = &authorized{For: a.Audience.names(f, page.Mine), Until: u.until(a.Ends), Wish: v.wish(f, a.Ends)}
		for _, c := range changes {
			if c.To == "RELEASING" && c.By == "policy" {
				page.Decided.By = "Policy"
			} else if c.To == "RELEASING" && c.User != nil {
				page.Decided.By = v.me.call(*c.User)
			}
		}
	}
	if page.Released != nil && page.Released.Revoke {
		page.Revoke = d.Revoke
	}
	if page.Released != nil && page.Released.Confirm {
		page.Released.Confirm = !d.Lost
		page.Confirm = d.Confirm
	}
	page.Next = u.next(f)
	if f.Out() && page.Released == nil {
		page.GoneTo = f.ReleasedTo.names(f, page.Mine)
		page.Others = f.State == "RELEASED" || page.GoneTo != ""
	}
	page.Audience = f.Audience.names(f, page.Mine)
	var places []string
	for _, p := range f.Places {
		places = append(places, place(p))
	}
	page.Places = list(places)
	return v.show(status, "file", visible(f.Name), page)
}

// names lists who is meant, the uploader first.
func (a *audience) names(f file, mine bool) string {
	if a == nil {
		return ""
	}
	var names []string
	if a.Uploader && mine {
		names = append(names, "You")
	} else if a.Uploader {
		names = append(names, visible(f.Uploader.Name)+" (uploader)")
	}
	for _, g := range a.Groups {
		names = append(names, g.title())
	}
	for _, p := range a.Users {
		p.Username = cmp.Or(p.Username, p.Email) // who releases can read the address
		names = append(names, p.Full())
	}
	if a.Others > 0 {
		names = append(names, a.others())
	}
	return list(names)
}

// call names a user the way this person reads it.
func (m *me) call(p person) string {
	if p.ID == m.ID {
		return "You"
	}
	return p.Full()
}

// stops turns the history into the steps that the page shows. A step that only leads to the next one is left out,
// unless the file is there now. The scans have one step, where the last ones ended. Those who release files see more.
func (u *ui) stops(f file, changes []change, scans []scan, who *me) []stop {
	full := who.can("submissions:read")
	ended, asked := -1, -1 // the last scans, and the last request for an approval
	for i, c := range changes {
		switch {
		case c.To == "INSPECTION_FAILED", c.To == "EVALUATING" && c.From != nil && *c.From == "INSPECTING": // not after a change of the policy
			ended = i
		case c.To == "PENDING_RELEASE":
			asked = i
		}
	}
	done, running := splitScans(f, scans)
	policy := func(s *stop) {
		if s.Text = f.Evaluation.because(); full {
			s.Policy = f.Evaluation.Policy
		} else {
			s.Text = ""
		}
	}
	next := nextScan(running)
	pause := "Next scan after " + u.at(next)
	noScanner := func(s *stop, then string) { s.Text, s.Workers = f.noScanner(then), who.can("components:manage") }
	var stops []stop
	var decided change // who started the release
	for i, c := range changes {
		s := stop{Head: stateOf(c.To)}
		if s.Head.Tone == "wait" || s.Head.Tone == "closed" {
			s.Head.Tone = ""
		}
		if c.By == "person" {
			s.Said = c.Reason
		} else {
			s.Text = c.Reason
		}
		switch c.To {
		case "RECEIVING":
			s.Head = condition{"form", "", "Upload started"}
			if len(f.Compliance.Answers) > 0 {
				s.Head.Text = "Declared"
			}
			for _, a := range f.Compliance.Answers {
				s.Answers = append(s.Answers, answered{a.Label, say(a.Value)})
			}
			if f.FileDate != nil {
				s.Rows = append(s.Rows, row{Name: "File date", Value: u.at(*f.FileDate), Small: "From the uploader's computer"})
			}
		case "QUARANTINED":
			if c.From != nil && *c.From == "RECEIVING" {
				s.Head = condition{"box", "", "Received"}
				if f.Object != nil {
					s.Digest = f.Object.Digest.Value
				}
			} else if i < len(changes)-1 {
				continue
			} else {
				s.Head.Text = "Waiting for a new scan"
				s.Rows = u.progress(running, full)
				if full {
					u.showAttempts(&s, running)
				}
				if len(f.Missing) > 0 {
					noScanner(&s, "starts")
				} else if !next.IsZero() {
					s.Text = pause
				}
			}
		case "INSPECTION_FAILED":
			if i != ended {
				continue
			}
			u.showScans(&s, done, false, full, f.undecided())
			if slices.ContainsFunc(done, func(s scan) bool { return s.Status == "failed" && s.CreatedAt.Equal(done[0].CreatedAt) }) {
				s.Text = "" // the rows say it with the reason
			}
		case "EVALUATING":
			if found := f.deciding(done); i == ended && found != nil {
				r := stop{Head: *found, Time: u.at(c.At)}
				scanners := u.showScans(&r, done, true, full, f.undecided())
				if e := f.Evaluation; full && f.State == "PENDING_RELEASE" && e != nil && e.ValidUntil != nil {
					r.Rows = slices.Insert(r.Rows, scanners, row{Name: "Good until", Text: u.at(*e.ValidUntil)})
				}
				stops = append(stops, r)
			}
			if i < len(changes)-1 {
				continue
			}
		case "INSPECTING", "RELEASING":
			if c.To == "RELEASING" {
				decided = c
			}
			if c.To == "INSPECTING" && ended < 0 && i < len(changes)-1 && worst(done) != nil { // withdrawn before all scanners were done
				s.Head = condition{"minus", "", "Scan interrupted"}
				u.showScans(&s, done, false, full, false)
				break
			}
			if i < len(changes)-1 {
				continue
			}
			if c.To == "INSPECTING" {
				s.Rows = u.progress(running, full)
				if full {
					u.showAttempts(&s, running)
				}
				if len(f.Missing) > 0 {
					noScanner(&s, "continues")
				} else if !next.IsZero() {
					s.Text = pause
				}
			} else {
				s.Head.Text, s.Said, s.Text = "Copying and checking the copy", "", ""
			}
		case "PENDING_RELEASE":
			if i != asked {
				continue
			}
			s.Head = condition{"rules", "", "Needs approval"}
			if slices.ContainsFunc(changes[i:], func(c change) bool { return c.To == "EVALUATING" }) {
				s.Text = "" // the file only has the newest evaluation, and that is a later one
			} else if f.Evaluation != nil {
				policy(&s)
			}
		case "RELEASED", "REJECTED", "REVOKED":
			if c.To == "RELEASED" && decided.By != "" {
				c.By, c.User = decided.By, decided.User // the last step, the copy, is done by the system
				if c.By == "person" {
					s.Said = decided.Reason
				}
			}
			if c.User != nil {
				s.Head.Text += " by " + strings.Replace(who.call(*c.User), "You", "you", 1)
			} else {
				s.Head.Text += map[string]string{"person": " by a person", "policy": " by policy"}[c.By]
			}
			if c.By == "policy" && f.Evaluation != nil {
				policy(&s)
				if full && c.To == "REJECTED" && s.Text == "" {
					s.Text = f.Evaluation.setting()
				}
			}
		case "CANCELLED":
			if c.By == "person" {
				s.Head.Text = "Withdrawn"
			}
		}
		s.Time = u.at(c.At)
		stops = append(stops, s)
	}
	if f.State == "QUARANTINED" && f.idle(scans) && len(stops) > 0 && stops[len(stops)-1].Digest != "" { // the first scan has no step yet
		s := stop{Head: stateOf(f.State), Text: pause}
		if len(f.Missing) > 0 {
			noScanner(&s, "starts")
		}
		stops = append(stops, s)
	}
	if (f.State == "REJECTED" || f.State == "CANCELLED") && f.Object != nil && f.Object.DeletedAt != nil { // others can have a copy in the release store
		stops = append(stops, stop{Head: condition{"bin", "", "File deleted"}, Time: u.at(*f.Object.DeletedAt)})
	}
	if f.idle(scans) && len(stops) > 0 {
		stops[len(stops)-1].Head.Icon = "soon"
	}
	return stops
}

// say writes an answer to a question of a form.
func say(value any) string {
	switch v := value.(type) {
	case string:
		return visible(v)
	case bool:
		if v {
			return "Yes"
		}
		return "No"
	}
	return ""
}

func (u *ui) withdrawFile(v *visit) error {
	id := url.PathEscape(v.r.PathValue("id"))
	err := v.call(http.MethodPost, "/api/v1/submissions/"+id+"/cancel", nil, nil)
	if isRefusal(err, "state_conflict") {
		return u.drawFile(v, http.StatusConflict, drawing{Problem: "Not withdrawn, the file is no longer open"})
	}
	if err != nil {
		return err
	}
	return v.goTo("/files/" + id)
}
