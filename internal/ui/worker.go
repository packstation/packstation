package ui

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// attempt is one try to scan a file. A scan that fails or is interrupted has several.
type attempt struct {
	Number    int         `json:"attempt"`
	Worker    *scanWorker `json:"worker"`
	StartedAt time.Time   `json:"started_at"`
	EndedAt   *time.Time  `json:"ended_at"` // nil while it runs
	Outcome   string      `json:"outcome"`  // finished, failed, returned, lost or cancelled
	Error     string      `json:"error"`    // from the worker
}

// condition says how the attempt ended, without the result of the scan.
func (a attempt) condition() condition {
	switch a.Outcome {
	case "failed", "lost":
		return condition{"warn", "stop", "Failed"}
	case "returned", "cancelled": // the API does not say why
		return condition{"minus", "closed", "Interrupted"}
	}
	return condition{"tick", "", "Finished"}
}

// Why is the error as a line below the state.
func (a attempt) Why() string { return strings.TrimSuffix(visible(a.Error), ".") }

// Took is how long the attempt took, empty while it runs.
func (a attempt) Took() string {
	if a.EndedAt == nil {
		return ""
	}
	return took(a.EndedAt.Sub(a.StartedAt))
}

// workerScan is an attempt on the page of its worker.
type workerScan struct {
	attempt
	ID      string `json:"inspection_id"`
	Scanner string `json:"scanner"` // the page only has it if the worker has several
	Bytes   int64  `json:"bytes"`
	Verdict string `json:"verdict"` // empty without a result, and for those who cannot read the file
	File    *struct {
		ID       string `json:"id"`
		Name     string `json:"filename"`
		Uploader person `json:"uploader"`
	} `json:"submission"` // nil for those who cannot read the file

	For string `json:"-"` // how long it has been running
	You bool   `json:"-"` // the person who asks has uploaded the file
}

func (s workerScan) Address() string { return scanAddress(s.File.ID, s.ID) }

func (s workerScan) Size() string { return size(s.Bytes) }

func (s workerScan) Condition() condition {
	if s.Verdict != "" {
		return verdictOf(s.Verdict)
	}
	return s.condition()
}

type workerPage struct {
	workerRow
	Off    bool // no worker can join
	Renew  bool // the question before a new join token
	Remove *removal
	Token  *joinToken
	Alone  bool   // nothing but the join token could be read
	Events string // what it did, for people who may see it

	Failed        bool   // only the scans that failed
	Here          string // this page without a question
	Now, Last     []workerScan
	Older, Newest string
}

func (u *ui) showWorker(v *visit) error { return u.drawWorker(v, workerPage{}) }

func (u *ui) drawWorker(v *visit, page workerPage) error {
	path := "/api/v1/components/" + url.PathEscape(v.r.PathValue("id"))
	var w worker
	if err := v.call(http.MethodGet, path, nil, &w); err != nil {
		return err
	}
	q := v.r.URL.Query()
	page.workerRow, page.Off = u.workerRow(w), !u.Workers
	page.Renew = q.Has("token") && !page.Off && page.Token == nil
	if q.Has("remove") {
		workers, err := all[worker](v, "/api/v1/components")
		if err != nil {
			return err
		}
		page.Remove = u.removal(w, workers)
	}
	if v.me.can("audit:read") {
		page.Events = auditBy(w.ID, w.Name)
	}
	page.Here = w.Address()
	if w.Scans() {
		if err := u.readScans(v, path+"/scans", q, &page); err != nil {
			return err
		}
	}
	return v.show(http.StatusOK, "worker", visible(w.Name), page)
}

// readScans adds what the worker scans now, and what it has scanned last.
func (u *ui) readScans(v *visit, path string, q url.Values, page *workerPage) (err error) {
	if page.Now, err = all[workerScan](v, path+"?state=running"); err != nil {
		return err
	}
	kept, ask := url.Values{}, url.Values{"state": {"ended"}, "limit": {"20"}}
	if page.Failed = q.Has("failed"); page.Failed {
		kept.Set("failed", "1")
		ask.Set("state", "failed")
	}
	if cursor := q.Get("cursor"); cursor != "" {
		page.Newest = with(page.Here, kept, "", "") + "#last"
		page.Here = with(page.Here, kept, "cursor", cursor)
		ask.Set("cursor", cursor)
	} else {
		page.Here = with(page.Here, kept, "", "")
	}
	var last struct {
		Items []workerScan `json:"items"`
		Next  *string      `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, path+"?"+ask.Encode(), nil, &last); err != nil {
		return err
	}
	if page.Last = last.Items; last.Next != nil {
		page.Older = with(page.Address(), kept, "cursor", *last.Next) + "#last"
	}
	for _, scans := range [][]workerScan{page.Now, page.Last} {
		for i := range scans {
			s := &scans[i]
			if !page.Several() {
				s.Scanner = ""
			}
			s.You = s.File != nil && s.File.Uploader.ID == v.me.ID
			if s.For = lasted(u.Now().Sub(s.StartedAt)); u.Now().Sub(s.StartedAt) < time.Minute { // without seconds, or the page is new at every look
				s.For = "less than 1 min"
			}
		}
	}
	return nil
}

func (u *ui) renewJoinToken(v *visit) error {
	path := "/api/v1/components/" + url.PathEscape(v.r.PathValue("id"))
	var w worker
	if err := v.call(http.MethodGet, path, nil, &w); err != nil {
		return err
	}
	t := joinToken{Name: w.Name, Back: w.Address(), From: "token"}
	if err := v.call(http.MethodPost, path+"/join-token", nil, &t); err != nil {
		return err
	}
	t.Within = period(t.End.Sub(u.Now()).Round(time.Minute))
	// This is the only page that has the value, so it has to come even if the rest cannot be read.
	if err := u.drawWorker(v, workerPage{Token: &t}); err != nil {
		u.Log.Warn("page after a new join token", "error", err)
		return v.show(http.StatusOK, "worker", visible(w.Name), workerPage{workerRow: workerRow{worker: w}, Token: &t, Alone: true})
	}
	return nil
}

func (u *ui) removeWorker(v *visit) error {
	if err := v.call(http.MethodDelete, "/api/v1/components/"+url.PathEscape(v.r.PathValue("id")), nil, nil); err != nil {
		return err
	}
	return v.goTo(workersPath)
}
