package ui

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// scan is one scan by one scanner.
type scan struct {
	ID        string      `json:"id"`
	Scanner   string      `json:"scanner"`
	Status    string      `json:"status"` // waiting, running, finished, failed or cancelled
	Attempts  int         `json:"attempts"`
	Error     string      `json:"error"` // of the last attempt
	Result    *result     `json:"evidence"`
	CreatedAt time.Time   `json:"created_at"`
	Next      *time.Time  `json:"next_attempt_at"` // only while it has to wait
	Worker    *scanWorker `json:"worker"`          // only for those who can read the file, and not just as its uploader
	History   []attempt   `json:"history"`         // the oldest first, without those that ended long ago
}

// scanWorker is the worker that scanned a file last.
type scanWorker struct {
	ID      string `json:"id"` // only for those who can manage workers
	Name    string `json:"name"`
	Removed bool   `json:"removed"`
}

func (w scanWorker) String() string {
	if w.Removed { // a new one can have the same name
		return visible(w.Name) + ", removed"
	}
	return visible(w.Name)
}

// Address is the page of the worker, empty without one or without the right to open it.
func (w scanWorker) Address() string {
	if w.Removed {
		return ""
	}
	return worker{ID: w.ID}.Link()
}

type result struct {
	Verdict  string `json:"verdict"`
	Findings []struct {
		Code string `json:"code"`
		Type string `json:"type"`
	} `json:"findings"`
	Gaps          []string   `json:"coverage_gaps"`
	Engine        string     `json:"engine_version"`
	Signatures    string     `json:"signature_version"`
	SignatureTime *time.Time `json:"signature_time"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    time.Time  `json:"finished_at"`
}

// evaluation is what the policy said.
type evaluation struct {
	ID     string `json:"id"`
	Reason struct {
		Code    string `json:"code"`
		Scanner string `json:"scanner"`
		Rule    string `json:"rule"`
	} `json:"reason"`
	Policy     string     `json:"policy_version"`
	Audience   *struct{}  `json:"audience"`
	ValidUntil *time.Time `json:"valid_until"`
	EndsAfter  int64      `json:"default_expires_after"` // seconds
	LongestEnd *int64     `json:"max_expires_after"`     // seconds, nil: the policy has no limit
}

// setting is the one of a scanner that rejected the file, in the words of the page Policy. It is empty if something else did.
func (e *evaluation) setting() string {
	if e.Reason.Scanner == "" || !slices.Contains([]string{"suspicious", "unknown", "unsupported"}, e.Reason.Code) {
		return ""
	}
	return e.Reason.Scanner + ", " + lowerFirst(verdictOf(strings.ToUpper(e.Reason.Code)).Text) + ": " + outcomes["deny"]
}

// because says what decided. It is empty if the result of the scan did, which is shown above it.
func (e *evaluation) because() string {
	switch {
	case e.Reason.Code == "rule" && e.Reason.Rule != "":
		return "Rule " + e.Reason.Rule
	case e.Reason.Code == "default" && e.Audience == nil:
		return "No audience requested"
	case e.Reason.Code == "default":
		return "No rule matches"
	case e.Reason.Code == "uploader_groups_unknown":
		return "Groups of the uploader unknown"
	case e.Reason.Code == "rule_for_everyone" && e.Reason.Rule != "":
		return "Rule " + e.Reason.Rule + " is for everyone"
	case e.Reason.Code == "rule_for_everyone":
		return "The rule is for everyone"
	case e.Reason.Code == "deny_group_unknown" && e.Reason.Rule != "":
		return "Rule " + e.Reason.Rule + " has an unknown group"
	case e.Reason.Code == "deny_group_unknown":
		return "A rule has an unknown group"
	}
	return ""
}

// Scan is the result of the scans of a file that a person can release. An unknown reason gives none, because
// "Nothing found" has to be certain.
func (f file) Scan() *condition {
	if !f.undecided() || f.Evaluation == nil {
		return nil
	}
	verdict := map[string]string{"suspicious": "SUSPICIOUS", "unknown": "UNKNOWN", "unsupported": "UNSUPPORTED", "rule": "CLEAN", "default": "CLEAN", "uploader_groups_unknown": "CLEAN", "rule_for_everyone": "CLEAN", "deny_group_unknown": "CLEAN"}[f.Evaluation.Reason.Code]
	if verdict == "" {
		return nil
	}
	c := verdictOf(verdict)
	return &c
}

func verdictOf(verdict string) condition {
	switch verdict {
	case "CLEAN":
		return condition{"tick", "ok", "Nothing found"}
	case "SUSPICIOUS":
		return condition{"warn", "wait", "Suspicious"}
	case "MALICIOUS":
		return condition{"cross", "stop", "Malware found"}
	case "UNSUPPORTED":
		return condition{"warn", "wait", "Unsupported format"}
	}
	return condition{"warn", "wait", "Not fully scanned"} // also a verdict that this version does not know
}

// weight orders results by how serious they are. No result is as light as a clean one.
func (s scan) weight() int {
	if s.Result == nil {
		return 0
	}
	switch s.Result.Verdict {
	case "CLEAN":
		return 0
	case "UNSUPPORTED":
		return 1
	case "SUSPICIOUS":
		return 3
	case "MALICIOUS":
		return 4
	}
	return 2
}

func (s scan) condition() condition {
	switch {
	case s.Result != nil:
		return verdictOf(s.Result.Verdict)
	case s.Status == "failed":
		return condition{"warn", "stop", "Failed"}
	case s.Status == "cancelled":
		return condition{"minus", "closed", "Interrupted"}
	case s.Error != "":
		return condition{"search", "", "Trying again"}
	}
	return condition{"search", "", "Scanning"}
}

// findings names what was found, and what it is about unless the page says that it is malware.
func (s scan) findings() (all []string) {
	for _, f := range s.Result.Findings {
		if f.Type != "" && (f.Type != "malware" || s.Result.Verdict != "MALICIOUS") {
			f.Code = f.Type + ": " + f.Code
		}
		all = append(all, visible(f.Code))
	}
	return all
}

func (s scan) gaps() (gaps []string) {
	for _, g := range s.Result.Gaps {
		gaps = append(gaps, visible(g))
	}
	return gaps
}

// few splits a long list into what the page shows at once and the rest, which it folds.
func few(items []string) (first string, rest []string) {
	if len(items) > 4 {
		items, rest = items[:3], items[3:]
	}
	return strings.Join(items, ", "), rest
}

// row says how the scan ended, what was not scanned and what was found, or why there is no result. The time is optional.
func (s scan) row(name, at string) row {
	state := s.condition()
	r := row{ID: s.ID, Name: name, State: &state}
	parts := []string{at}
	if s.Result != nil {
		gaps, moreGaps := few(s.gaps())
		found, moreFound := few(s.findings())
		parts, r.More = append(parts, gaps, found), slices.Concat(moreGaps, moreFound)
	} else if s.Error != "" {
		attempts := strconv.Itoa(s.Attempts) + " attempts"
		switch s.Attempts {
		case 0: // the scanner stopped, which is not an attempt
			attempts = ""
		case 1:
			attempts = "1 attempt"
		}
		parts = append(parts, strings.TrimSuffix(visible(s.Error), "."), attempts)
	}
	r.Small = strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), ", ")
	return r
}

// at is when the scan ended, or when it started if that is not known.
func (s scan) at() time.Time {
	if s.Result != nil {
		return s.Result.FinishedAt
	}
	return s.CreatedAt
}

// splitScans separates the scans of the round that still runs from the ones before. All scans of a round start together.
func splitScans(f file, scans []scan) (done, running []scan) {
	if f.State != "QUARANTINED" && f.State != "INSPECTING" {
		return scans, nil
	}
	i := slices.IndexFunc(scans, func(s scan) bool { return !s.CreatedAt.Equal(scans[0].CreatedAt) })
	if i < 0 {
		return nil, scans
	}
	return scans[i:], scans[:i]
}

// nextScan is when the next scan can start. It is zero if one runs already or can start now.
func nextScan(scans []scan) (next time.Time) {
	for _, s := range scans {
		switch {
		case s.Status == "running", s.Status == "waiting" && s.Next == nil:
			return time.Time{}
		case s.Status == "waiting" && (next.IsZero() || s.Next.Before(next)):
			next = *s.Next
		}
	}
	return next
}

// progress is what is worth showing while a file is scanned: results that are there already, and attempts that failed.
// With full, also since when which worker has been scanning it.
func (u *ui) progress(running []scan, full bool) (rows []row) {
	for _, s := range running {
		var now *attempt
		if n := len(s.History); full && n > 0 && s.History[n-1].EndedAt == nil {
			now = &s.History[n-1]
		}
		if s.Result == nil && s.Error == "" && now == nil {
			continue
		}
		r := s.row(visible(s.Scanner), "")
		if now != nil {
			r.add("since "+u.at(now.StartedAt), now.Worker)
		}
		rows = append(rows, r)
	}
	slices.SortStableFunc(rows, func(a, b row) int { return strings.Compare(a.Name, b.Name) })
	return rows
}

// row is a name with a state, a text or both.
type row struct {
	ID    string // of a scan, for a link to it
	Here  bool   // the link led to it
	Name  string
	State *condition
	Text  string
	Value string // like Text, but something to compare or to copy
	Small string
	On    *scanWorker // follows Small, which ends with "on " then
	After string      // follows On
	More  []string    // the rest of a long list
}

// add puts a text at the end of the small line, and the worker that it is about, if that is known.
func (r *row) add(text string, on *scanWorker) {
	if on != nil {
		text, r.On = strings.TrimLeft(text+" on ", " "), on
	}
	if r.Small != "" && text != "" {
		text = ", " + text
	}
	r.Small += text
}

type folded struct {
	Name string
	Rows []row
	Open bool
}

// showScans adds scans to a step, the newest first in all. Every result of a file counts, also those of earlier scans.
// So an earlier one is folded only if the newest one of the same scanner is not better. named says that the heading of the
// step is the result. waits says that a decision is still to be made. The first rows are about the scanners, and it returns how many.
func (u *ui) showScans(s *stop, all []scan, named, full, waits bool) int {
	byScanner := map[string][]scan{}
	for _, c := range all {
		byScanner[c.Scanner] = append(byScanner[c.Scanner], c)
	}
	line := func(name string, c scan, timed bool) row {
		at := ""
		if timed {
			at = u.at(c.at())
		}
		r := c.row(name, at)
		if full && (timed || c.Result == nil) { // the newest result has this with its versions
			r.add(c.took(), c.Worker)
		}
		return r
	}
	var versions, earlier []row
	for _, scanner := range slices.Sorted(maps.Keys(byScanner)) {
		scans, name := byScanner[scanner], visible(scanner)
		// A cancelled scan says nothing, so it is only shown if there is no other.
		if others := slices.DeleteFunc(slices.Clone(scans), func(c scan) bool { return c.Status == "cancelled" }); len(others) > 0 {
			scans = others
		} else {
			scans = scans[:1]
		}
		newest, counts := scans[0], 0 // counts: an earlier one that is more serious
		for i, c := range scans {
			if c.weight() > scans[counts].weight() {
				counts = i
			}
		}
		s.Rows = append(s.Rows, line(name, newest, counts > 0))
		if counts > 0 {
			r := line(name+", earlier", scans[counts], true)
			if waits {
				r.After = ", still used"
			}
			s.Rows = append(s.Rows, r)
		}
		for i, c := range scans {
			if i != 0 && i != counts {
				earlier = append(earlier, line(name, c, true))
			}
		}
		if v := newest.versions(); v != "" {
			r := row{Name: "Scanner", Text: name, Small: v}
			r.add(newest.took(), newest.Worker)
			versions = append(versions, r)
		}
	}
	if named && len(s.Rows) == 1 && all[0].Result != nil {
		s.Scan, s.Rows = all[0].ID, all[0].details()
	}
	if !full {
		return 0
	}
	s.Rows = append(versions, s.Rows...)
	u.showAttempts(s, all)
	if earlier != nil {
		s.Folded = append(s.Folded, folded{Name: "Earlier scans", Rows: earlier})
	}
	return len(versions)
}

// showHere marks the scan that a link led to, and opens the list that has it.
func showHere(stops []stop, id string) {
	if id == "" {
		return
	}
	for i := range stops {
		s := &stops[i]
		s.Here = s.Scan == id
		for j := range s.Rows {
			s.Rows[j].Here = s.Rows[j].ID == id
		}
		for j := range s.Folded {
			for k := range s.Folded[j].Rows {
				if r := &s.Folded[j].Rows[k]; r.ID == id {
					r.Here, s.Folded[j].Open = true, true
				}
			}
		}
	}
}

// details are the rows for the only scan there is.
func (s scan) details() (rows []row) {
	if gaps, more := few(s.gaps()); gaps != "" {
		rows = append(rows, row{Name: "Not scanned", Text: gaps, More: more})
	}
	if found, more := few(s.findings()); found != "" {
		rows = append(rows, row{Name: "Finding", Value: found, More: more})
	}
	return rows
}

// took is how long the scan took, empty without a result.
func (s scan) took() string {
	if s.Result == nil || s.Result.StartedAt.IsZero() {
		return ""
	}
	return took(s.Result.FinishedAt.Sub(s.Result.StartedAt))
}

// showAttempts adds the attempts that gave no result, the newest first in each scan. A single one says nothing new.
func (u *ui) showAttempts(s *stop, scans []scan) {
	var rows []row
	for _, c := range scans {
		if len(c.History) < 2 {
			continue
		}
		for _, a := range slices.Backward(c.History) {
			if a.EndedAt == nil || a.Outcome == "finished" {
				continue
			}
			state := a.condition()
			r := row{Name: visible(c.Scanner) + ", attempt " + strconv.Itoa(a.Number), State: &state, Small: u.at(*a.EndedAt)}
			if why := a.Why(); why != "" {
				r.add(why, nil)
			}
			r.add(a.Took(), a.Worker)
			rows = append(rows, r)
		}
	}
	if rows != nil {
		s.Folded = append(s.Folded, folded{Name: "Attempts without a result", Rows: rows})
	}
}

// took writes how long a scan took. Most take seconds.
func took(d time.Duration) string {
	switch seconds := int(d.Seconds()); {
	case seconds < 1:
		return "less than 1 s"
	case seconds < 60:
		return strconv.Itoa(seconds) + " s"
	case seconds < 3600 && seconds%60 > 0:
		return strconv.Itoa(seconds/60) + " min " + strconv.Itoa(seconds%60) + " s"
	}
	return lasted(d)
}

// versions says with what a result was made.
func (s scan) versions() string {
	if s.Result == nil {
		return ""
	}
	var parts []string
	if s.Result.Engine != "" {
		parts = append(parts, "Version "+visible(s.Result.Engine))
	}
	if s.Result.Signatures != "" {
		parts = append(parts, "signatures "+visible(s.Result.Signatures))
	}
	if t := s.Result.SignatureTime; t != nil {
		parts = append(parts, lasted(s.Result.FinishedAt.Sub(*t))+" old at the scan")
	}
	return strings.Join(parts, ", ")
}

// deciding is the result that decided about the file, or the most serious one if something else decided, for example a rule.
func (f file) deciding(all []scan) *condition {
	found := worst(all)
	if e := f.Evaluation; found != nil && e != nil && e.Reason.Scanner != "" && slices.Contains([]string{"malicious", "suspicious", "unknown", "unsupported"}, e.Reason.Code) {
		*found = verdictOf(strings.ToUpper(e.Reason.Code))
	}
	return found
}

// worst is the most serious result, or nil if there is none.
func worst(all []scan) *condition {
	var found *scan
	for i, s := range all {
		if s.Result != nil && (found == nil || s.weight() > found.weight()) {
			found = &all[i]
		}
	}
	if found == nil {
		return nil
	}
	c := found.condition()
	return &c
}

// covers reports whether the file is from one of these groups and users, or whether there is no limit.
func (from *uploads) covers(f file) bool {
	return from == nil || slices.ContainsFunc(from.Users, func(p person) bool { return p.ID == f.Uploader.ID }) ||
		slices.ContainsFunc(from.Groups, func(g group) bool {
			return slices.ContainsFunc(f.Groups, func(of group) bool { return of.Name == g.Name })
		})
}

// within reports whether other covers every file that this limit covers.
func (from *uploads) within(other *uploads) bool {
	return other == nil || from != nil &&
		!slices.ContainsFunc(from.Users, func(p person) bool {
			return !slices.ContainsFunc(other.Users, func(o person) bool { return o.ID == p.ID })
		}) &&
		!slices.ContainsFunc(from.Groups, func(g group) bool {
			return !slices.ContainsFunc(other.Groups, func(o group) bool { return o.Name == g.Name })
		})
}

// again names what this person can start again: what has failed, or the scan of an expired file if it is too old for another
// release. It is empty if there is nothing.
func (m *me) again(f file, now time.Time) string {
	if !m.can("submissions:retry") || !m.covers("submissions:retry", f) {
		return ""
	}
	if f.stale(now) {
		return "Scan again"
	}
	return map[string]string{"INSPECTION_FAILED": "Scan again", "RELEASE_FAILED": "Retry"}[f.State]
}

// retryFile starts a scan or a release again.
func (u *ui) retryFile(v *visit) error {
	id := url.PathEscape(v.r.PathValue("id"))
	err := v.call(http.MethodPost, "/api/v1/submissions/"+id+"/retry", nil, nil)
	if isRefusal(err, "file_removed") {
		return u.drawFile(v, http.StatusConflict, drawing{Problem: "Not scanned, " + removed})
	}
	outdated := isRefusal(err, "evaluation_outdated") // the API has started another check instead of the release
	if outdated || isRefusal(err, "state_conflict") {
		var f file
		if err := v.call(http.MethodGet, "/api/v1/submissions/"+id, nil, &f); err != nil {
			return err
		}
		problem := "Not started, the file no longer needs it"
		switch {
		case f.State == "RELEASING" || f.State == "RELEASED":
			problem = "The release has already started again"
		case outdated && f.State == "PENDING_RELEASE":
			problem = "Not released, the file needs a new decision"
		case outdated:
			problem = "Not released, the file is checked again"
		case f.State == "QUARANTINED" || f.State == "INSPECTING":
			problem = "A new scan has already started"
		case f.State == "PENDING_RELEASE": // after a change of the policy or a restore, the server evaluates a failed release on its own
			problem = "Not started, the file waits for a decision"
		}
		return u.drawFile(v, http.StatusConflict, drawing{Problem: problem})
	}
	if err != nil {
		return err
	}
	if back, err := url.Parse(v.r.PostFormValue("back")); err == nil && back.Path == retryPath && back.Host == "" {
		q := back.Query()
		q.Set("again", v.r.PathValue("id")) // the list says what happens to the file
		return v.goTo(back.Path + "?" + q.Encode())
	}
	return v.goTo("/files/" + id)
}
