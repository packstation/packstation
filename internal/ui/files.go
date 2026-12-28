package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// file is a submission.
type file struct {
	ID         string      `json:"id"`
	State      string      `json:"state"`
	Reason     string      `json:"state_reason"`
	Name       string      `json:"filename"`
	Uploader   user        `json:"uploader"`
	Groups     []group     `json:"uploader_groups"`
	Places     []string    `json:"requested_destinations"`
	Evaluation *evaluation `json:"evaluation"`
	Object     *struct {
		Bytes  int64 `json:"bytes"`
		Digest struct {
			Value string `json:"value"`
		} `json:"digest"`
	} `json:"object"`
	Audience *struct {
		Uploader bool     `json:"uploader"`
		Users    []person `json:"users"`
		Groups   []group  `json:"groups"`
	} `json:"requested_audience"`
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
	CreatedAt time.Time `json:"created_at"`
}

func (f file) Address() string { return "/files/" + url.PathEscape(f.ID) }

// From names the groups of the uploader at the time of the upload, without the one that every user is in.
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

// Out reports whether people could or can download the file. In a table it stands on the other side of the line then.
func (f file) Out() bool { return slices.Contains([]string{"RELEASED", "REVOKED", "EXPIRED"}, f.State) }

// open reports whether the uploader can still withdraw the file.
func (f file) open() bool {
	return slices.Contains([]string{"RECEIVING", "QUARANTINED", "INSPECTING", "INSPECTION_FAILED", "PENDING_RELEASE"}, f.State)
}

func (f file) Condition() condition { return stateOf(f.State) }

// stateOf names a state. The icon busy is for those in which Packstation itself has to do the next step.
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

// at writes the time of something. The day is left out if it is the same as that of before.
func (u *ui) at(t, before time.Time) string {
	if !before.IsZero() && u.day(t) == u.day(before) {
		return t.In(u.Zone).Format("15:04")
	}
	return t.In(u.Zone).Format(dayFormat + ", 15:04")
}

type filesPage struct {
	Files         []file
	Older, Newest string
	Create        bool
}

func (u *ui) showFiles(v *visit) error {
	q := url.Values{"uploader": {"me"}, "limit": {"50"}}
	cursor := v.r.URL.Query().Get("cursor")
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	var found struct {
		Items []file  `json:"items"`
		Next  *string `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, "/api/v1/submissions?"+q.Encode(), nil, &found); err != nil {
		return err
	}
	page := filesPage{Files: found.Items, Create: v.me.can("submissions:create")}
	if found.Next != nil {
		page.Older = "/files?" + url.Values{"cursor": {*found.Next}}.Encode()
	}
	if cursor != "" {
		page.Newest = "/files"
	}
	return v.show(http.StatusOK, "files", "Your files", page)
}

// change is one entry of the history.
type change struct {
	From   *string   `json:"from"`
	To     string    `json:"to"`
	At     time.Time `json:"at"`
	By     string    `json:"by"` // person, policy or system
	Reason string    `json:"reason"`
}

// stop is one step on the way of a file.
type stop struct {
	Head    condition
	Time    string
	Said    string // the words of a person
	Text    string // the words of Packstation
	Policy  string // the version that decided
	Answers []answered
	Digest  string
	Rows    []row
	Folded  []folded
}

type answered struct{ Label, Value string } // no value: no answer

type filePage struct {
	file
	Mine     bool
	Stops    []stop
	Audience string
	Places   string
	Open     bool // the request is still to be decided
	Can      bool // the file can be withdrawn
	Scan     bool // a new scan can be started
	Replace  bool // the upload form can start with what was asked for
	Withdraw bool // the question
	Problem  string
}

func (u *ui) showFile(v *visit) error {
	return u.drawFile(v, http.StatusOK, v.r.URL.Query().Has("withdraw"), "")
}

func (u *ui) drawFile(v *visit, status int, ask bool, problem string) error {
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
	page := filePage{file: f, Mine: f.Uploader.ID == v.me.ID, Scan: v.me.canScan(f), Problem: problem}
	page.Stops = u.stops(f, changes, scans, v.me.can("submissions:read"))
	if !page.Mine {
		v.in = "/queue" // only those who release files see the files of others
	}
	page.Open = f.open() || f.State == "EVALUATING" || f.State == "RELEASING" || f.State == "RELEASE_FAILED"
	page.Can = page.Mine && f.open() && v.me.can("submissions:cancel-own")
	page.Withdraw = ask && page.Can
	if !v.me.can("submissions:create") {
		page.Upload = nil
	}
	page.Replace = page.Mine && f.State == "REJECTED" && v.me.can("submissions:create") &&
		(f.Audience == nil || len(f.Audience.Users) == 0) // the form offers groups only

	var names []string
	if a := f.Audience; a != nil {
		if a.Uploader && page.Mine {
			names = append(names, "You")
		} else if a.Uploader {
			names = append(names, visible(f.Uploader.Name)+" (uploader)")
		}
		for _, g := range a.Groups {
			names = append(names, g.title())
		}
		for _, p := range a.Users {
			names = append(names, visible(p.Name))
		}
	}
	page.Audience = list(names)
	var places []string
	for _, p := range f.Places {
		places = append(places, place(p))
	}
	page.Places = list(places)
	return v.show(status, "file", visible(f.Name), page)
}

// stops turns the history into the steps that the page shows. A step that only leads to the next one is left out,
// unless the file is there now. The scans have one step, where the last ones ended. full adds what is only for those who
// release files.
func (u *ui) stops(f file, changes []change, scans []scan, full bool) []stop {
	ended, asked := -1, -1 // the last scans, and the last request for an approval
	for i, c := range changes {
		switch c.To {
		case "EVALUATING", "INSPECTION_FAILED":
			ended = i
		case "PENDING_RELEASE":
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
	var stops []stop
	var before time.Time
	var decided string // who started the release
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
				s.Rows = progress(running)
			}
		case "INSPECTION_FAILED":
			if i != ended {
				continue
			}
			u.showScans(&s, c.At, done, false, full)
			if slices.ContainsFunc(done, func(s scan) bool { return s.Status == "failed" && s.CreatedAt.Equal(done[0].CreatedAt) }) {
				s.Text = "" // the rows say it with the reason
			}
		case "EVALUATING":
			if found := worst(done); i == ended && found != nil {
				r := stop{Head: *found, Time: u.at(c.At, before)}
				u.showScans(&r, c.At, done, true, full)
				if e := f.Evaluation; full && f.State == "PENDING_RELEASE" && e != nil && e.ValidUntil != nil && len(r.Folded) > 0 {
					r.Folded[0].Rows = append(r.Folded[0].Rows, row{Name: "Good until", Text: u.at(*e.ValidUntil, time.Time{})})
				}
				stops, before = append(stops, r), c.At
			}
			if i < len(changes)-1 {
				continue
			}
		case "INSPECTING", "RELEASING":
			if c.To == "RELEASING" {
				decided = c.By
			}
			if i < len(changes)-1 {
				continue
			}
			if c.To == "INSPECTING" {
				s.Rows = progress(running)
			}
		case "PENDING_RELEASE":
			if i != asked {
				continue
			}
			s.Head = condition{"rules", "", "Needs approval"}
			if f.Evaluation != nil {
				policy(&s)
			}
		case "RELEASED", "REJECTED":
			if c.To == "RELEASED" && decided != "" {
				c.By = decided // the last step, the copy, is done by the system
			}
			s.Head.Text += map[string]string{"person": " by a person", "policy": " by policy"}[c.By]
			if c.By == "policy" && f.Evaluation != nil {
				policy(&s)
			}
		case "CANCELLED":
			s.Head.Text = "Withdrawn"
			if c.By != "person" {
				s.Head.Text, s.Text = "Upload not completed", "" // the reason says the same
			}
		}
		s.Time, before = u.at(c.At, before), c.At
		stops = append(stops, s)
	}
	return stops
}

// say writes an answer of the compliance form.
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
		return u.drawFile(v, http.StatusConflict, false, "Not withdrawn, the file is no longer open")
	}
	if err != nil {
		return err
	}
	return v.goTo("/files/" + id)
}
