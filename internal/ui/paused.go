package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// pausedRelease is a release from before a restore. It could have been revoked after the backup, so a person has to look
// at it.
type pausedRelease struct {
	release
	Submission string    `json:"submission_id"`
	By         *person   `json:"released_by"` // nil: policy
	At         time.Time `json:"released_at"`
	For        string    `json:"-"`
}

func (p pausedRelease) File() string { return "/files/" + url.PathEscape(p.Submission) }

// allPaused is the question whether to confirm all paused releases.
type allPaused struct {
	At      string // of the restore whose releases the person has seen
	Asks    bool
	Problem string
	reasonForm
}

// confirmed is what came out of it.
type confirmed struct {
	Confirmed int `json:"confirmed"`
	Missing   int `json:"missing"`
	Own       int `json:"own"`
}

// Left says why some releases are still paused.
func (c confirmed) Left() []string {
	var why []string
	for _, w := range []struct {
		n         int
		one, more string
	}{
		{c.Missing, "its file is missing in the storage", "their files are missing in the storage"},
		{c.Own, "it is your own upload or addressed to you, so another releaser has to confirm it", "they are your own uploads or addressed to you, so another releaser has to confirm them"},
	} {
		if w.n == 1 {
			w.more = w.one
		}
		if w.n > 0 {
			why = append(why, strconv.Itoa(w.n)+" left because "+w.more)
		}
	}
	return why
}

// pausedReleases counts the paused releases that this person can confirm. RECEIVING has nothing to do with it.
func (v *visit) pausedReleases() (n int, ok bool) {
	var found struct {
		Paused int `json:"paused_releases"`
	}
	err := v.call(http.MethodGet, "/api/v1/submissions/counts?max=1&releasable=true&state=RECEIVING", nil, &found)
	return found.Paused, err == nil
}

func (u *ui) showPaused(v *visit, status int, page queuePage) error {
	if page.All == nil && page.Confirmed == nil && v.me.can("releases:confirm-all") {
		in := v.r.URL.Query()
		page.All = &allPaused{At: in.Get("confirm"), Asks: in.Has("confirm")}
		if !page.All.Asks { // before the releases are read, so that it is never the time of a later restore
			var last struct {
				At string `json:"restored_at"`
			}
			if err := v.call(http.MethodGet, "/api/v1/restore", nil, &last); err != nil {
				return err
			}
			page.All.At = last.At
		}
	}
	if page.Tab.Count == "" && page.All != nil && page.All.Asks { // here the number may take longer
		if n, ok := v.pausedReleases(); ok {
			page.Tab.Count = strconv.Itoa(n)
		}
	}
	q := url.Values{"status": {"paused"}, "releasable": {"true"}, "limit": {"50"}}
	if cursor := v.r.URL.Query().Get("cursor"); cursor != "" {
		q.Set("cursor", cursor)
		page.Newest = pausedPath
	}
	var found struct {
		Items []pausedRelease `json:"items"`
		Next  *string         `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, "/api/v1/releases?"+q.Encode(), nil, &found); err != nil {
		return err
	}
	for i, r := range found.Items {
		found.Items[i].For = r.Audience.names(file{Uploader: r.Uploader}, r.Uploader.ID == v.me.ID)
	}
	page.Releases = found.Items
	if found.Next != nil {
		page.Older = with(pausedPath, nil, "cursor", *found.Next)
	}
	return v.show(status, "queue", "Shipments", page)
}

func (u *ui) confirmAll(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	all := &allPaused{At: in.Get("restored_at"), Asks: true, reasonForm: reasonForm{Reason: strings.TrimSpace(in.Get("reason"))}}
	if all.Reason == "" {
		all.Error = "Enter a reason"
		return u.drawQueue(v, http.StatusUnprocessableEntity, queuePage{All: all})
	}
	done := &confirmed{}
	err = v.call(http.MethodPost, "/api/v1/releases/confirm", map[string]string{"reason": all.Reason, "restored_at": all.At}, done)
	if err == nil {
		return u.drawQueue(v, http.StatusOK, queuePage{Confirmed: done})
	}
	if isRefusal(err, "state_conflict") {
		return u.drawQueue(v, http.StatusConflict, queuePage{Problem: "Not confirmed, Packstation was restored again"})
	}
	if text, ok := invalidFields(err)["reason"]; ok {
		all.Error = text
		return u.drawQueue(v, http.StatusUnprocessableEntity, queuePage{All: all})
	}
	var no *refusal
	if errors.As(err, &no) && no.Status >= http.StatusInternalServerError && no.Code != restoreMode {
		all.Problem = "Not finished, try again" // some can be confirmed already
		return u.drawQueue(v, no.Status, queuePage{All: all})
	}
	return err
}

func (u *ui) confirmRelease(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	// The release that the person has seen. The file can have another one by now.
	seen := in.Get("release")
	sure := &reasonForm{Reason: strings.TrimSpace(in.Get("reason"))}
	if in.Has("reason") && sure.Reason == "" {
		sure.Error = "Enter a reason"
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Confirm: sure})
	}
	request := map[string]string{}
	if sure.Reason != "" {
		request["reason"] = sure.Reason
	}
	err = v.call(http.MethodPost, "/api/v1/releases/"+url.PathEscape(seen)+"/confirm", request, nil)
	text, needsReason := invalidFields(err)["reason"]
	switch {
	case err == nil:
		return v.goTo(pausedPath) // to the next one
	case isRefusal(err, "state_conflict"):
		return u.drawFile(v, http.StatusConflict, drawing{Problem: "Not confirmed, the release is not paused any more"})
	case isRefusal(err, "file_missing"):
		return u.drawFile(v, http.StatusConflict, drawing{Lost: true, Problem: "Not confirmed, the file is missing in the storage"})
	case isRefusal(err, "own_upload"):
		return u.drawFile(v, http.StatusForbidden, drawing{Own: true})
	case isRefusal(err, "release_to_self"):
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Problem: "Not confirmed, another releaser has to do this"})
	case needsReason:
		sure.Error = text
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Confirm: sure})
	}
	return err
}
