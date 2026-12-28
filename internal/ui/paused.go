package ui

import (
	"net/http"
	"net/url"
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

func (u *ui) showPaused(v *visit, page queuePage) error {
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
	return v.show(http.StatusOK, "queue", "Shipments", page)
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
		return u.drawFile(v, http.StatusForbidden, drawing{Problem: "Not confirmed, this counts as your own upload"})
	case needsReason:
		sure.Error = text
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Confirm: sure})
	}
	return err
}
