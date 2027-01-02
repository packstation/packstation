package ui

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// fileStates are all states, in the order of the way through Packstation.
var fileStates = []string{
	"RECEIVING", "QUARANTINED", "INSPECTING", "INSPECTION_FAILED", "EVALUATING", "PENDING_RELEASE", "RELEASING",
	"RELEASE_FAILED", "RELEASED", "REJECTED", "CANCELLED", "REVOKED", "EXPIRED",
}

// queueTab is one of the lists under Shipments.
type queueTab struct {
	link
	Count  string   // of the files in it
	states []string // none: all
	oldest bool     // first
	paused bool     // releases, not files in a state
	scans  bool     // of all files
}

// Waiting reports whether the files wait for a decision.
func (t queueTab) Waiting() bool { return t.oldest }

// All reports whether the tab has files in every state.
func (t queueTab) All() bool { return t.states == nil && !t.paused && !t.scans }

// Paused reports whether the tab has the releases that wait for a confirmation after a restore.
func (t queueTab) Paused() bool { return t.paused }

const pausedPath = "/queue/paused"

func queueTabs() []queueTab {
	return []queueTab{
		{link: link{Name: "Waiting for release", Path: "/queue"}, states: []string{"PENDING_RELEASE"}, oldest: true},
		{link: link{Name: "Needs a retry", Path: retryPath}, states: []string{"INSPECTION_FAILED", "RELEASE_FAILED"}},
		{link: link{Name: "Paused", Path: pausedPath}, paused: true},
		{link: link{Name: "All files", Path: "/queue/all"}},
		{link: link{Name: "Scans", Path: scansPath}, scans: true},
	}
}

type queued struct {
	file
	Since string // how long it has waited
	Again string // the button that starts a scan or a release again
	Soon  string // in how much time the system cancels it, if that is less than a week
	You   bool   // the person who asks has uploaded it
	Why   string // this person cannot release it, although it waits for that
}

// Misleading reports whether the name has characters that change how other programs show it.
func (q queued) Misleading() bool { return visible(q.Name) != q.Name }

// For names whom the uploader wants to give the file.
func (q queued) For() string { return q.Audience.short("Uploader") }

// whyNot says in a few words why this person cannot release this file, or start it again, although they can do that for others.
// The page of the file has a sentence.
func (m *me) whyNot(f file) string {
	const other = "Someone else has to release it"
	noRetry := (m.has("submissions:release") || m.has("submissions:retry")) && !m.covers("submissions:retry", f)
	switch {
	case f.State == "INSPECTION_FAILED" && noRetry:
		return "Someone else has to scan it again"
	case f.State == "RELEASE_FAILED" && noRetry:
		return "Someone else has to retry it"
	case f.State != "PENDING_RELEASE", !m.has("submissions:release"), f.OwnUpload != nil && (!f.own() || m.covers("submissions:release-own", f)):
		return ""
	case f.away(), f.unclear():
		return "Someone with the " + ownUploads + " has to release it"
	case f.shared():
		return other + ", same email address as yours"
	case f.unknown():
		return other + ", an email address is missing"
	}
	return other
}

// some lists names and shortens a long list.
func some(names []string) string {
	if len(names) > 4 {
		names = append(slices.Clone(names[:3]), strconv.Itoa(len(names)-3)+" more")
	}
	return list(names)
}

type queuePage struct {
	Tabs          []queueTab
	Tab           queueTab
	From          string // whose uploads this person sees here, empty for all
	Search        map[string]string
	By            string // the ID, if a user was chosen for the search
	Suggests      bool   // this person can search users now
	Decides       bool   // this person can release files
	OnlyMine      bool   // the list only has the files that they can release
	Searching     bool
	Filters       int    // in use, without the filename
	Limited       string // what this person cannot do with every file: release or see
	States        []action
	Files         []queued
	Releases      []pausedRelease // instead of files
	All           *allPaused      // nil for who cannot confirm them all at once
	Confirmed     *confirmed      // what has just been confirmed
	Problem       string
	Older, Newest string
	Everywhere    string // the same search in all files
	Here          string // this page, to come back to
	Restarted     *restarted
	NoWorker      scanners // only for who can do something about it
}

// restarted is the file that somebody has sent on its way again from this list. It may have arrived already.
type restarted struct {
	Name, Address string
	Problem       string // how it has ended, if that is not good
}

// restarted asks for the file, because the address of the page only has its ID. It is nil if there is nothing to say.
func (v *visit) restarted(id string) *restarted {
	var f file
	if id == "" || v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(id), nil, &f) != nil {
		return nil
	}
	problems := map[string]string{"INSPECTION_FAILED": "Failed again", "RELEASE_FAILED": "Failed again", "REJECTED": "Rejected"}
	return &restarted{f.Name, f.Address(), problems[f.State]}
}

const retryPath = "/queue/retry"

// onlyMine is the name of the check box that leaves out what this person cannot release.
const onlyMine = "releasable"

var queueFields = []string{"file", "by", "state"}

// The numbers on the tabs stop at numbersMax, and the page waits numbersWait for them.
const numbersMax = 1000

var numbersWait = 2 * time.Second

func (u *ui) showQueue(v *visit) error { return u.drawQueue(v, http.StatusOK, queuePage{}) }

// onlyReleases reports whether this person decides about nothing but the files that they can release. Then Shipments leaves out
// the others that they can see.
func (m *me) onlyReleases() bool {
	from := m.from("submissions:release")
	return m.has("submissions:release") && !slices.ContainsFunc([]string{"submissions:reject", "submissions:retry"}, func(p string) bool {
		return m.has(p) && !m.from(p).within(from)
	})
}

func (u *ui) drawQueue(v *visit, status int, page queuePage) error {
	needs := "submissions:read"
	if v.r.URL.Path == pausedPath {
		needs = "submissions:release"
	}
	if !v.me.has(needs) {
		return &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	page.Tabs, page.Search, page.Decides = queueTabs(), map[string]string{}, v.me.has("submissions:release")
	if !page.Decides {
		page.Tabs = slices.DeleteFunc(page.Tabs, queueTab.Paused)
	}
	decides, covers := url.Values{}, "submissions:read"
	page.Limited = "see"
	if v.me.onlyReleases() {
		decides, covers = url.Values{"releasable": {"true"}, "include_own": {"true"}}, "submissions:release"
		page.Limited = "release"
	}
	if from := v.me.from(covers); from == nil {
		page.Limited = ""
	} else {
		page.From = from.names()
		if v.me.has("submissions:read-own") {
			page.From += ", and your own"
		}
	}
	page.Suggests = v.me.can("submissions:release") || v.me.can("access:manage")
	at := slices.IndexFunc(page.Tabs, func(t queueTab) bool { return t.Path == v.r.URL.Path })
	page.Tabs[at].Current = true

	var found struct {
		Counts map[string]int `json:"counts"`
		More   []string       `json:"more"`
		Paused int            `json:"paused_releases"`
		Idle   scanners       `json:"scanners_not_ready"`
	}
	count := maps.Clone(decides) // only what the tabs show, because each file takes time
	count.Set("max", strconv.Itoa(numbersMax))
	for _, t := range page.Tabs {
		count["state"] = append(count["state"], t.states...)
	}
	// The page also works without the numbers. They take longest when most files wait. An error that is not only about them comes
	// back with the list.
	ctx, stop := context.WithTimeout(v.r.Context(), numbersWait)
	numbers := *v
	numbers.r = v.r.WithContext(ctx)
	known := numbers.call(http.MethodGet, "/api/v1/submissions/counts?"+count.Encode(), nil, &found) == nil
	if known && page.Decides && (found.Paused > 0 || v.r.URL.Path == pausedPath) { // the first answer has other files than the list
		found.Paused, known = numbers.pausedReleases()
	}
	stop()
	if v.me.can("components:manage") {
		page.NoWorker = found.Idle
	}
	for i, t := range page.Tabs {
		if t.states == nil && !t.paused || !known {
			continue
		}
		n, more := 0, false
		for _, state := range t.states {
			n, more = n+found.Counts[state], more || slices.Contains(found.More, state)
		}
		switch {
		case t.paused: // always exact
			page.Tabs[i].Count = strconv.Itoa(found.Paused)
		case more || n > numbersMax:
			page.Tabs[i].Count = strconv.Itoa(numbersMax) + "+"
		default:
			page.Tabs[i].Count = strconv.Itoa(n)
		}
	}
	page.Tab, page.Here = page.Tabs[at], v.r.URL.RequestURI()
	page.Tabs = slices.DeleteFunc(page.Tabs, func(t queueTab) bool { return t.paused && !t.Current && known && found.Paused == 0 }) // most sites never see it
	if page.Tab.paused {
		return u.showPaused(v, status, page)
	}
	if page.Tab.scans {
		return u.showScanList(v, page)
	}
	for _, id := range fileStates {
		page.States = append(page.States, action{id, stateOf(id).Text})
	}

	in := v.r.URL.Query()
	q := maps.Clone(decides)
	q["limit"], q["state"] = []string{"50"}, page.Tab.states
	if page.Tab.oldest {
		q.Set("order", "oldest")
	}
	for _, name := range queueFields {
		page.Search[name] = strings.TrimSpace(in.Get(name))
	}
	if !page.Tab.All() {
		page.Search["state"] = ""
	}
	if utf8.RuneCountInString(page.Search["by"]) < 2 { // the API needs two characters
		page.Search["by"] = ""
	}
	kept := url.Values{} // the search, for links
	for name, value := range page.Search {
		if value != "" {
			kept.Set(name, value)
			page.Searching = true
			if name != "file" {
				page.Filters++
			}
		}
	}
	if id := in.Get("by_id"); id != "" && page.Search["by"] != "" && strings.TrimSpace(in.Get("by_name")) == page.Search["by"] {
		page.By = id
		kept.Set("by_id", id)
		kept.Set("by_name", page.Search["by"])
	}
	if s := page.Search["state"]; s != "" {
		q.Set("state", s)
	}
	if s := page.Search["file"]; s != "" {
		q.Set(fileFilter(s))
	}
	if s := page.Search["by"]; page.By != "" {
		q.Set("uploader", page.By)
	} else if strings.EqualFold(s, "you") { // as the list calls this account
		q.Set("uploader", v.me.ID)
	} else if s != "" {
		q.Set("uploaded_by", s)
	}
	if page.Searching && !page.Tab.All() {
		page.Everywhere = "/queue/all?" + kept.Encode()
	}
	for i, t := range page.Tabs {
		if !t.paused && !t.scans { // they have no search for files
			page.Tabs[i].Path = with(t.Path, kept, "state", "") // only one tab can search for a state
		}
	}

	if page.Tab.Waiting() && page.Decides && in.Get(onlyMine) == "true" { // the other tabs don't have it
		page.OnlyMine, page.Limited = true, "release"
		q.Set("releasable", "true")
		q.Del("include_own")
		kept.Set(onlyMine, "true")
	}

	if page.Tab.Path == retryPath {
		page.Restarted = v.restarted(in.Get("again"))
	}
	cursor := in.Get("cursor")
	if cursor != "" {
		q.Set("cursor", cursor)
		page.Newest = with(page.Tab.Path, kept, "cursor", "")
	}
	var files struct {
		Items []queued `json:"items"`
		Next  *string  `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, "/api/v1/submissions?"+q.Encode(), nil, &files); err != nil {
		return err
	}
	for i, f := range files.Items {
		files.Items[i].Since = lasted(u.Now().Sub(f.CreatedAt))
		files.Items[i].Again = v.me.again(f.file, u.Now())
		files.Items[i].You, files.Items[i].Why = f.Uploader.ID == v.me.ID, v.me.whyNot(f.file)
		if f.Cancelled == nil {
			continue
		}
		// One unit fits into the column. The page of the file has the date.
		switch left := f.Cancelled.Sub(u.Now()); {
		case left >= 7*24*time.Hour:
		case left >= 24*time.Hour:
			files.Items[i].Soon = lasted(left.Truncate(24 * time.Hour))
		case left >= time.Hour:
			files.Items[i].Soon = lasted(left.Truncate(time.Hour))
		default:
			files.Items[i].Soon = lasted(left)
		}
	}
	page.Files = files.Items
	if files.Next != nil {
		page.Older = with(page.Tab.Path, kept, "cursor", *files.Next)
	}
	return v.show(http.StatusOK, "queue", "Shipments", page)
}

// with is an address with one value changed. An empty value is left out.
func with(path string, in url.Values, name, value string) string {
	q := url.Values{}
	for k, values := range in {
		if k != name {
			q[k] = values
		}
	}
	if value != "" {
		q.Set(name, value)
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// lasted writes how long something has taken, with two units at most.
func lasted(d time.Duration) string {
	days, hours, minutes := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	parts := func(a int, unitA string, b int, unitB string) string {
		if b == 0 {
			return strconv.Itoa(a) + unitA
		}
		return strconv.Itoa(a) + unitA + " " + strconv.Itoa(b) + unitB
	}
	switch {
	case days > 0:
		return parts(days, " d", hours, " h")
	case hours > 0:
		return parts(hours, " h", minutes, " min")
	}
	return strconv.Itoa(max(minutes, 1)) + " min"
}
