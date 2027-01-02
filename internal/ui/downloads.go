package ui

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// release is a file that its audience can download, or could.
type release struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	Downloadable bool   `json:"downloadable"`
	Confirmable  bool   `json:"confirmable"`
	Name         string `json:"filename"`
	Bytes        int64  `json:"bytes"`
	Digest       struct {
		Value string `json:"value"`
	} `json:"digest"`
	Warned   *string   `json:"scan_warning"`
	Uploader user      `json:"uploader"`
	Since    time.Time `json:"released_at"`
	Ends     time.Time `json:"expires_at"`
	Place    string    `json:"destination"`
	File     string    `json:"submission_id"`

	Revoked *time.Time `json:"revoked_at"`
	Why     string     `json:"revocation_reason"` // only for a single release

	// Only for those who release files.
	Audience *audience `json:"audience"`
	By       *person   `json:"released_by"` // nil: policy
	Reason   string    `json:"reason"`
	Said     *struct {
		Answers []struct {
			Label string `json:"label"`
			Value any    `json:"value"`
		} `json:"answers"`
	} `json:"compliance"`
	Count *int `json:"download_count"`
}

func (r release) Size() string    { return size(r.Bytes) }
func (r release) Address() string { return "/downloads/" + url.PathEscape(r.ID) }
func (r release) Page() string    { return "/received/" + url.PathEscape(r.ID) }
func (r release) Over() bool      { return r.Status == "expired" || r.Status == "revoked" }

// Warning is what a scan said about a file that was not clean when it was released.
func (r release) Warning() *condition {
	if r.Warned == nil {
		return nil
	}
	c := verdictOf(strings.ToUpper(*r.Warned)) // a warning that this version does not know is like UNKNOWN
	return &c
}

func (r release) Condition() condition {
	switch r.Status {
	case "active":
		return stateOf("RELEASED")
	case "paused":
		return pausedState
	}
	return stateOf(strings.ToUpper(r.Status))
}

// ended is the last day on which a file was available.
func (u *ui) ended(r release) string {
	if r.Revoked != nil {
		return u.day(*r.Revoked)
	}
	return u.day(r.Ends.Add(-time.Nanosecond))
}

// Short is enough of the SHA-256 to tell two files apart.
func (r release) Short() string {
	if d := r.Digest.Value; len(d) > 8 {
		return d[:4] + "..." + d[len(d)-4:]
	}
	return r.Digest.Value
}

// sum is a SHA-256 that opens and can be copied. A tablet shows it below the filename, with a label.
type sum struct{ ID, Label, Short, Value string }

func (r release) Sum(label string) sum {
	id := "sha-" + r.ID
	if label != "" {
		id = "sha-row-" + r.ID
	}
	return sum{id, label, r.Short(), r.Digest.Value}
}

type downloadsPage struct {
	parcels
	listing
	Files    []release
	NoGroups bool   // the sign-in named none, so files for a group do not arrive
	Problem  string // with the file somebody wanted
	Refused  string // the ID of its release, if it is on the page
}

func (u *ui) showDownloads(v *visit) error { return u.drawDownloads(v, http.StatusOK, "") }

// drawDownloads also shows why a download was refused, at the row of the file. Its address ends with the query of the list.
func (u *ui) drawDownloads(v *visit, status int, problem string) error {
	page := downloadsPage{parcels: v.parcels(false), listing: v.list("/downloads", "Filename", ""), Problem: problem, NoGroups: v.me.GroupNames() == "" && v.me.OtherGroups == 0 && v.me.Source.ID != "local"}
	var err error
	if page.Files, err = parcelList[release](v, &page.listing, "/api/v1/releases", url.Values{"received": {"true"}}, "status", []choice{{"active", "Available"}, {"expired", "Expired"}, {"revoked", "Revoked"}}); err != nil {
		return err
	}
	if id := v.r.PathValue("id"); problem != "" && slices.ContainsFunc(page.Files, func(r release) bool { return r.ID == id }) {
		page.Refused = id
	}
	return v.show(status, "downloads", parcelsTitle, page)
}

// showReceived is the page of a file for those who only received it. Everybody who can see more gets the usual one.
func (u *ui) showReceived(v *visit) error {
	var r release
	if err := v.call(http.MethodGet, "/api/v1/releases/"+url.PathEscape(v.r.PathValue("id")), nil, &r); err != nil {
		return err
	}
	if r.Uploader.ID == v.me.ID || v.me.can("submissions:read") {
		f := file{ID: r.File}
		err := v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(r.File), nil, &f)
		if err == nil {
			return v.goTo(f.Address() + "?received")
		}
		if !isRefusal(err, "not_found") && !isRefusal(err, "forbidden") {
			return err
		}
	}
	return v.show(http.StatusOK, "received", visible(r.Name), r)
}

// passing sends a file on while the API writes it, with the header of the API and nothing else. An answer without a file
// is kept instead, for a page.
type passing struct {
	answer
	to http.ResponseWriter
}

const maxRefusal = 8 << 10 // bytes kept of an answer without a file

func (p *passing) passes() bool {
	switch p.status {
	case http.StatusOK, http.StatusPartialContent, http.StatusNotModified, http.StatusRequestedRangeNotSatisfiable:
		return true
	}
	return false
}

func (p *passing) WriteHeader(status int) {
	if p.status != 0 {
		return
	}
	p.status = status
	if p.passes() {
		maps.Copy(p.to.Header(), p.header)
		p.to.WriteHeader(status)
	}
}

func (p *passing) Write(b []byte) (int, error) {
	p.WriteHeader(http.StatusOK)
	if p.passes() {
		return p.to.Write(b)
	}
	p.body.Write(b[:min(len(b), maxRefusal-p.body.Len())])
	return len(b), nil
}

// FlushError is here because a flush of the connection itself would send a status before the header is there.
func (p *passing) FlushError() error {
	p.WriteHeader(http.StatusOK)
	if p.passes() {
		return http.NewResponseController(p.to).Flush()
	}
	return nil
}

// Unwrap lets the API set the deadline of the connection, so that a browser that stops reading loses its place.
func (p *passing) Unwrap() http.ResponseWriter { return p.to }

// cutShort asks the API for a file. The API ends the connection if the file is damaged. Before the first byte of a small
// one, there is still time for a page.
func (u *ui) cutShort(p *passing, r *http.Request) (cut bool) {
	defer func() {
		why := recover()
		err, _ := why.(error)
		switch {
		case why == nil:
		case errors.Is(err, http.ErrAbortHandler) && p.status == 0:
			cut = true
		default:
			panic(why)
		}
	}()
	u.api.ServeHTTP(p, r)
	return false
}

// download sends the file. The browser would show a refusal of the API as it is, so that becomes a page.
func (u *ui) download(v *visit) error {
	path := "/api/v1/releases/" + url.PathEscape(v.r.PathValue("id"))
	r := v.r.Clone(v.r.Context())
	var err error
	if r.URL, err = url.Parse(path + "/content"); err != nil {
		return err
	}
	r.RequestURI = path + "/content"
	p := &passing{answer: answer{header: http.Header{}}, to: v.w}
	if u.cutShort(p, r) {
		return u.drawDownloads(v, http.StatusInternalServerError, "Not downloaded, the stored file cannot be read. Tell an administrator.")
	}
	p.WriteHeader(http.StatusOK) // if the API has not set a status
	if p.passes() {
		return nil
	}
	no := p.refusal()
	switch {
	case no.Limit.Name == "running_downloads":
		return u.drawDownloads(v, no.Status, fmt.Sprintf("Not downloaded, %d of your downloads are running", no.Limit.Max))
	case no.Status == http.StatusServiceUnavailable:
		return u.drawDownloads(v, no.Status, "Not downloaded, try again later")
	case no.Status != http.StatusGone && no.Status != http.StatusForbidden && no.Code != "release_paused":
		return no
	}
	var file release
	if err := v.call(http.MethodGet, path, nil, &file); err != nil {
		return err
	}
	if no.Code == "release_paused" {
		return u.drawDownloads(v, no.Status, visible(file.Name)+" is paused. A releaser has to confirm it.")
	}
	if no.Status == http.StatusForbidden {
		return u.drawDownloads(v, no.Status, visible(file.Name)+" was not released to you")
	}
	return u.drawDownloads(v, no.Status, visible(file.Name)+" is no longer available")
}

// released is what the page of a file says about its release.
type released struct {
	release
	For     string
	Until   string     // empty once it is revoked
	Wish    string     // of the uploader, if it does not end then
	Where   []row      // empty unless it is active
	Open    bool       // for a download now
	NotByMe bool       // the person who asks released it to a group of theirs, and cannot download it through that one
	Answers []answered // of the releaser
	Revoke  bool       // it can be revoked

	Paused  bool   // since a restore
	Confirm bool   // the person who asks can end the pause
	Own     bool   // it is their upload: they need a reason, or somebody else
	NotToMe string // it is for them, and they cannot release a file to themselves
	Another bool   // only somebody else can end the pause
}

// released reads the release of a file. It is nil if there is none that this person may see.
func (v *visit) released(f file) (*released, error) {
	if f.ReleaseID == nil {
		return nil, nil
	}
	var r release
	err := v.call(http.MethodGet, "/api/v1/releases/"+url.PathEscape(*f.ReleaseID), nil, &r)
	if isRefusal(err, "not_found") {
		return nil, nil // it went to others
	}
	if err != nil {
		return nil, err
	}
	out := &released{release: r, For: cmp.Or(r.Audience, f.ReleasedTo).names(f, f.Uploader.ID == v.me.ID), Open: r.Downloadable && !v.me.Restoring}
	if r.Said != nil {
		for _, a := range r.Said.Answers {
			out.Answers = append(out.Answers, answered{a.Label, say(a.Value)})
		}
	}
	if r.Status != "revoked" {
		out.Until, out.Wish = v.until(r.Ends), v.wish(f, r.Ends)
	}
	if out.Paused = r.Status == "paused"; out.Paused {
		releaser := v.me.can("submissions:release")
		out.Own = f.own() || f.Uploader.ID == v.me.ID
		switch {
		case f.ToSelf == nil || *f.ToSelf:
		case r.Audience.has(v.me):
			out.NotToMe = "Another releaser has to confirm a release to you"
		case !r.Confirmable && v.me.covers("submissions:release", f): // for example another account of theirs
			out.NotToMe = "The account of a recipient belongs to you, so another releaser has to confirm it"
		}
		if f.own() && !v.me.covers("submissions:release-own", f) {
			out.NotToMe = "" // the upload is what stops them first
		}
		out.Another = releaser && (out.NotToMe != "" || out.Own && !r.Confirmable)
		out.Confirm = releaser && r.Confirmable && !out.Another
	}
	if r.Status == "active" {
		out.Where = []row{{Name: place(r.Place), State: &condition{"tick", "ok", "Since " + v.at(r.Since)}}}
		out.NotByMe = !r.Downloadable && r.Place == "central" && r.By != nil && r.By.ID == v.me.ID && r.Audience != nil &&
			slices.ContainsFunc(r.Audience.Groups, func(g group) bool { return v.me.in(g.Name) })
	}
	out.Revoke = (r.Status == "active" || out.Paused) && v.me.can("releases:revoke") && v.me.covers("releases:revoke", f)
	return out, nil
}

// next says whether an expired file can be released again, for those who can do that.
func (u *ui) next(f file) []row {
	switch {
	case f.State != "EXPIRED" || f.OwnUpload == nil:
		return nil
	case f.AgainUntil == nil:
		return []row{{Name: "File", Text: "Deleted"}}
	}
	until := "until " + u.at(*f.AgainUntil)
	if f.stale(u.Now()) {
		return []row{{Name: "Scan", Text: "Too old for a release"}, {Name: "Can be scanned again", Text: until}}
	}
	return []row{{Name: "Can be released again", Text: until}}
}

// earlierReleases lists the releases of a file, newest first, for those who release files. The page already shows the newest
// one, unless the file waits for the next.
func (v *visit) earlierReleases(f file, waits bool) (rows []row, err error) {
	if f.ReleaseID == nil || !v.me.covers("releases:read", f) {
		return nil, nil
	}
	all, err := all[release](v, "/api/v1/releases?submission_id="+url.QueryEscape(f.ID))
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if r.ID == *f.ReleaseID && !waits {
			continue
		}
		by, until := "policy", "until "+v.at(r.Ends)+", "
		if r.By != nil {
			by = strings.Replace(v.me.call(*r.By), "You", "you", 1)
		}
		if r.Status == "revoked" {
			until = ""
		}
		rows = append(rows, row{
			Name: v.at(r.Since), Text: r.Audience.names(f, f.Uploader.ID == v.me.ID),
			Small: "Released by " + by + ", " + until + r.downloaded(),
		})
		if r.Reason != "" {
			rows[len(rows)-1].Small += `, "` + visible(r.Reason) + `"`
		}
	}
	return rows, nil
}

// withoutEarlier leaves the releases out of a history that the page lists as earlier ones.
func withoutEarlier(changes []change, waits bool) (kept []change) {
	newest := len(changes)
	for i, c := range changes {
		if c.To == "RELEASED" && !waits {
			newest = i
		}
	}
	for i, c := range changes {
		if i >= newest || c.To != "RELEASED" && c.To != "EXPIRED" {
			kept = append(kept, c)
		}
	}
	return kept
}

func (r release) downloaded() string {
	switch {
	case r.Count == nil || *r.Count == 0:
		return "never downloaded"
	case *r.Count == 1:
		return "downloaded once"
	}
	return fmt.Sprintf("downloaded %d times", *r.Count)
}

// Taken says what a revocation does not change.
func (r released) Taken() string {
	switch {
	case r.Count == nil:
		return "It can never be released again. Downloaded copies are not deleted."
	case *r.Count == 0:
		return "It can never be released again"
	case *r.Count == 1:
		return "It can never be released again. Downloaded once. This copy is not deleted."
	}
	return fmt.Sprintf("It can never be released again. Downloaded %d times. These copies are not deleted.", *r.Count)
}

func (u *ui) revokeRelease(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	var f file
	if err := v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(v.r.PathValue("id")), nil, &f); err != nil {
		return err
	}
	const late = "Not revoked, the release has already ended"
	seen := in.Get("release") // the file can have another one by now
	if seen == "" || seen != f.newest() || f.State != "RELEASED" {
		return u.drawFile(v, http.StatusConflict, drawing{Problem: late})
	}
	ask := &reasonForm{Reason: strings.TrimSpace(in.Get("reason"))}
	if ask.Reason == "" {
		ask.Error = "Enter a reason"
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Revoke: ask})
	}
	err = v.call(http.MethodPost, "/api/v1/releases/"+url.PathEscape(seen)+"/revoke", map[string]string{"reason": ask.Reason}, nil)
	if isRefusal(err, "state_conflict") {
		return u.drawFile(v, http.StatusConflict, drawing{Problem: late})
	}
	if text, ok := invalidFields(err)["reason"]; ok {
		ask.Error = text
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Revoke: ask})
	}
	if err != nil {
		return err
	}
	return v.goTo(f.Address())
}
