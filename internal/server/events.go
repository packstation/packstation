package server

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/packstation/packstation/internal/audit"
)

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (a *api) listEvents(w http.ResponseWriter, r *http.Request, _ caller) error {
	q := r.URL.Query()
	f := audit.Filter{
		ActorID: q.Get("actor_id"), Action: q.Get("action"), Result: q.Get("result"), SubmissionID: q.Get("submission_id"),
		ReleaseID: q.Get("release_id"), Filename: q.Get("filename"), Digest: q.Get("digest"),
	}
	var err error
	if f.Since, f.Until, err = period(r); err != nil {
		return err
	}
	if f.Result != "" && !slices.Contains([]string{audit.OK, audit.Refused, audit.Failed}, f.Result) {
		return badRequest("result must be ok, refused or failed.")
	}
	if f.Digest != "" && !sha256Pattern.MatchString(f.Digest) {
		return badRequest("digest must be a SHA-256 with 64 hexadecimal digits in lower case.")
	}
	limit, after, err := paging[audit.Position](r)
	if err != nil {
		return err
	}
	events, err := audit.List(r.Context(), a.DB, f, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, events, limit, audit.Event.Position)
	return nil
}

// period reads the parameters since and until. A time that is not there is zero.
func period(r *http.Request) (since, until time.Time, err error) {
	for name, at := range map[string]*time.Time{"since": &since, "until": &until} {
		if s := r.URL.Query().Get(name); s != "" {
			if *at, err = time.Parse(time.RFC3339, s); err != nil {
				return since, until, badRequest(name + " must be a time such as 2026-01-31T12:00:00Z.")
			}
		}
	}
	return since, until, nil
}

func (a *api) readEvent(w http.ResponseWriter, r *http.Request, _ caller) error {
	event, err := audit.Read(r.Context(), a.DB, r.PathValue("id"))
	if errors.Is(err, audit.ErrNoEvent) {
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such event."}
	}
	if err != nil {
		return err
	}
	write(w, http.StatusOK, event)
	return nil
}
