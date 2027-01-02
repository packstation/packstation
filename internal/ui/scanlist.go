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

const scansPath = "/queue/scans"

// scansFor is how many days the list of all scans goes back if nobody chooses a day.
const scansFor = 30

// verdicts are the results that somebody can look for.
var verdicts = []string{"CLEAN", "SUSPICIOUS", "MALICIOUS", "UNKNOWN", "UNSUPPORTED"}

// listedScan is a scan in the list of all files.
type listedScan struct {
	scan
	File struct {
		ID       string `json:"id"`
		Name     string `json:"filename"`
		Uploader person `json:"uploader"`
	} `json:"submission"`

	You bool `json:"-"` // the person who asks has uploaded the file
}

// Address leads to this scan on the page of its file.
func (s listedScan) Address() string {
	return scanAddress(s.File.ID, s.ID)
}

func scanAddress(fileID, scanID string) string {
	return file{ID: fileID}.Address() + "?" + url.Values{"scan": {scanID}}.Encode() + "#" + url.PathEscape(scanID)
}

func (s listedScan) Condition() condition { return s.condition() }

// Says is what was found and what was not scanned, in one line.
func (s listedScan) Says() string {
	var parts []string
	for _, all := range [][]string{s.findings(), s.gaps()} {
		first, rest := few(all)
		if len(rest) > 0 {
			first += " and " + strconv.Itoa(len(rest)) + " more"
		}
		if first != "" {
			parts = append(parts, first)
		}
	}
	return strings.Join(parts, ", ")
}

type scansPage struct {
	queuePage
	Results  []action
	Scanners []string // empty if there is no choice
	Period   string   // of the list, always shown: without it, an empty list looks as if there had never been a scan
	Slow     bool     // the database needs too long for the period
	Scans    []listedScan
}

// Since is the period at the start of a line.
func (p scansPage) Since() string { return strings.ToUpper(p.Period[:1]) + p.Period[1:] }

// showScanList shows the scans of all files that this person can read, the newest first.
func (u *ui) showScanList(v *visit, tabs queuePage) error {
	page := scansPage{queuePage: tabs}
	page.From = v.me.from("submissions:read").names() // own uploads outside the limit are not in the list
	for _, verdict := range verdicts {
		page.Results = append(page.Results, action{verdict, verdictOf(verdict).Text})
	}
	in, kept := v.r.URL.Query(), url.Values{}
	for _, name := range []string{"verdict", "scanner", "since", "until"} {
		page.Search[name] = strings.TrimSpace(in.Get(name))
	}
	usual := u.daysBefore(page.Search["until"], scansFor)
	if page.Search["since"] == "" {
		page.Search["since"] = usual
	}
	for name, value := range page.Search {
		if value == "" {
			continue
		}
		kept.Set(name, value) // also the first day, or the period moves while somebody goes through the pages
		if name != "since" || value != usual {
			page.Searching = true
			if name != "verdict" {
				page.Filters++
			}
		}
	}
	q := maps.Clone(kept)
	q.Set("limit", "50")
	q.Set("since", u.startOf(page.Search["since"], 0))
	if last := page.Search["until"]; last != "" {
		q.Set("until", u.startOf(last, 1)) // the last day counts as a whole
	}
	if cursor := in.Get("cursor"); cursor != "" {
		q.Set("cursor", cursor)
		page.Newest = scansPath + "?" + kept.Encode()
	}
	page.Period = u.period(page.Search["since"], page.Search["until"])

	var found struct {
		Scanners []string     `json:"scanners"` // of the policy in force
		Items    []listedScan `json:"items"`
		Next     *string      `json:"next_cursor"`
	}
	status := http.StatusOK
	if err := v.call(http.MethodGet, "/api/v1/scans?"+q.Encode(), nil, &found); isRefusal(err, "unavailable") {
		page.Slow, status = true, http.StatusServiceUnavailable
	} else if err != nil {
		return err
	}
	chosen := page.Search["scanner"]
	if chosen != "" && !slices.Contains(found.Scanners, chosen) { // a link to it still shows what it filters by
		found.Scanners = append(found.Scanners, chosen)
	}
	if len(found.Scanners) > 1 || chosen != "" {
		page.Scanners = found.Scanners
	}
	for i, s := range found.Items {
		found.Items[i].You = s.File.Uploader.ID == v.me.ID
	}
	page.Scans = found.Items
	if found.Next != nil {
		page.Older = with(scansPath, kept, "cursor", *found.Next)
	}
	return v.show(status, "scans", "Shipments", page)
}

// daysBefore returns the day that is so many days before another one, or before today. It is for a date field.
func (u *ui) daysBefore(date string, days int) string {
	last, err := time.ParseInLocation(time.DateOnly, date, u.Zone)
	if err != nil {
		last = u.Now().In(u.Zone)
	}
	return last.AddDate(0, 0, -days).Format(time.DateOnly)
}

// period names the days from the first to the last one. Without a last one, the period goes on.
func (u *ui) period(first, last string) string {
	name := func(date string) string {
		t, err := time.ParseInLocation(time.DateOnly, date, u.Zone)
		if err != nil {
			return date
		}
		return u.day(t)
	}
	switch last {
	case "":
		return "since " + name(first)
	case first:
		return "on " + name(first)
	}
	return "from " + name(first) + " to " + name(last)
}
