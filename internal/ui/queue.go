package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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
}

// Waiting reports whether the files wait for a decision.
func (t queueTab) Waiting() bool { return t.oldest }

// All reports whether the tab has files in every state.
func (t queueTab) All() bool { return t.states == nil && !t.paused }

// Paused reports whether the tab has the releases that wait for a confirmation after a restore.
func (t queueTab) Paused() bool { return t.paused }

const pausedPath = "/queue/paused"

func queueTabs() []queueTab {
	return []queueTab{
		{link: link{Name: "Waiting for release", Path: "/queue"}, states: []string{"PENDING_RELEASE"}, oldest: true},
		{link: link{Name: "Needs a retry", Path: "/queue/retry"}, states: []string{"INSPECTION_FAILED", "RELEASE_FAILED"}},
		{link: link{Name: "Paused", Path: pausedPath}, paused: true},
		{link: link{Name: "All files", Path: "/queue/all"}},
	}
}

type queued struct {
	file
	Since string // how long it has waited
	Again string // the button that starts a scan or a release again
	Soon  string // in how much time the system cancels it, if that is less than a week
}

// Misleading reports whether the name has characters that change how other programs show it.
func (q queued) Misleading() bool { return visible(q.Name) != q.Name }

// For names whom the uploader wants to give the file.
func (q queued) For() string { return q.Audience.short("Uploader") }

// some lists names and shortens a long list.
func some(names []string) string {
	if len(names) > 4 {
		names = append(slices.Clone(names[:3]), strconv.Itoa(len(names)-3)+" more")
	}
	return list(names)
}

type choice struct{ Name, Value, Link string }

type queuePage struct {
	Tabs          []queueTab
	Tab           queueTab
	From          string // whose uploads this person decides about, empty for all
	Search        map[string]string
	Searching     bool
	Filters       int  // in use, without the filename
	Limited       bool // this person cannot release every file
	States        []action
	Groups        []choice // the search fits several
	Files         []queued
	Releases      []pausedRelease // instead of files
	All           *allPaused      // nil for who cannot confirm them all at once
	Confirmed     *confirmed      // what has just been confirmed
	Problem       string
	Older, Newest string
	Everywhere    string // the same search in all files
	Here          string // this page, to come back to
}

var queueFields = []string{"file", "group", "state"}

func (u *ui) showQueue(v *visit) error { return u.drawQueue(v, http.StatusOK, queuePage{}) }

func (u *ui) drawQueue(v *visit, status int, page queuePage) error {
	if !v.me.has("submissions:release") {
		return &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	page.Tabs, page.Search, page.From = queueTabs(), map[string]string{}, v.me.Uploads.names()
	page.Limited = v.me.Uploads != nil || !v.me.has("submissions:release-own")
	at := slices.IndexFunc(page.Tabs, func(t queueTab) bool { return t.Path == v.r.URL.Path })
	page.Tabs[at].Current = true

	var found struct {
		Counts map[string]int `json:"counts"`
		Paused int            `json:"paused_releases"`
	}
	if err := v.call(http.MethodGet, "/api/v1/submissions/counts?releasable=true", nil, &found); err != nil {
		return err
	}
	for i, t := range page.Tabs {
		if t.All() {
			continue
		}
		n := 0
		for _, state := range t.states {
			n += found.Counts[state]
		}
		if t.paused {
			n = found.Paused
		}
		page.Tabs[i].Count = strconv.Itoa(n)
	}
	page.Tab, page.Here = page.Tabs[at], v.r.URL.RequestURI()
	page.Tabs = slices.DeleteFunc(page.Tabs, func(t queueTab) bool { return t.paused && !t.Current && found.Paused == 0 }) // most sites never see it
	if page.Tab.paused {
		return u.showPaused(v, status, page)
	}
	for _, id := range fileStates {
		page.States = append(page.States, action{id, stateOf(id).Text})
	}

	in := v.r.URL.Query()
	q := url.Values{"limit": {"50"}, "releasable": {"true"}, "state": page.Tab.states}
	if page.Tab.oldest {
		q.Set("order", "oldest")
	}
	for _, name := range queueFields {
		page.Search[name] = strings.TrimSpace(in.Get(name))
	}
	if !page.Tab.All() {
		page.Search["state"] = ""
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
	if s := page.Search["state"]; s != "" {
		q.Set("state", s)
	}
	if s := page.Search["file"]; s != "" {
		q.Set(fileFilter(s))
	}
	if s := page.Search["group"]; s != "" {
		name, err := v.findGroup(&page, s, kept)
		if err != nil {
			return err
		}
		if name == "" {
			return v.show(http.StatusOK, "queue", "Shipments", page)
		}
		q.Set("uploader_group", name)
	}
	if page.Searching && !page.Tab.All() {
		page.Everywhere = "/queue/all?" + kept.Encode()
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

// findGroup returns the name of the group that a search means. If it can mean several, the page asks.
func (v *visit) findGroup(page *queuePage, text string, kept url.Values) (string, error) {
	found, err := v.find("audience", text)
	if err != nil {
		return "", err
	}
	if len(found) == 0 {
		return text, nil // a file can come from a group that Packstation does not list
	}
	if slices.ContainsFunc(found, func(e entry) bool { return e.ID == text }) {
		return text, nil // also if the display name of another group is the same
	}
	if first := found[0]; len(found) == 1 || strings.EqualFold(first.Title, text) {
		return first.ID, nil
	}
	for _, e := range found {
		c := choice{Name: e.Title, Link: with(page.Tab.Path, kept, "group", e.ID)}
		if e.Title != visible(e.ID) {
			c.Value = e.ID
		}
		page.Groups = append(page.Groups, c)
	}
	return "", nil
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
