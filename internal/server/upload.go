package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

// How long the rest of a refused upload can take. The HTTP server reads a small rest before it answers.
var restTimeout = 5 * time.Second

// checkContent refuses a body that is not the file itself. It would be stored as it is, and nobody would notice before
// the download.
func checkContent(h http.Header) error {
	for _, name := range []string{"Content-Type", "Content-Encoding", "Content-Range", "X-Checksum-Sha256"} {
		if len(h.Values(name)) > 1 {
			return badRequest("Send the header " + name + " only once.")
		}
	}
	kind, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch {
	case strings.HasPrefix(kind, "multipart/") || kind == "application/x-www-form-urlencoded":
		return badRequest("Send the file itself as the body, not a form. With curl, use -T file instead of -F or -d.")
	case h.Get("Content-Encoding") != "":
		return badRequest("Send the file without a Content-Encoding.")
	case h.Get("Content-Range") != "":
		return badRequest("Send the whole file at once, without a Content-Range.")
	}
	return nil
}

func (a *api) uploadContent(w http.ResponseWriter, r *http.Request, c caller) error {
	if r.ProtoMajor == 1 {
		// A cancel or a time limit can hit the connection after the last byte, when the HTTP server waits for the next
		// request on it. That would fail every later request, also of other users behind the same proxy.
		w.Header().Set("Connection", "close")
	}
	if err := checkContent(r.Header); err != nil {
		return err
	}
	expected := strings.ToLower(r.Header.Get("X-Checksum-Sha256"))
	if len(r.Header.Values("X-Checksum-Sha256")) > 0 && !sha256Pattern.MatchString(expected) {
		return badRequest("X-Checksum-Sha256 must be a SHA-256 with 64 hexadecimal digits.")
	}
	if err := a.mayChange(r, c, func(f access.File) bool { return f.Uploader == c.ID }); err != nil {
		return err
	}
	c.upload = r.PathValue("id")
	content := submission.Content{
		Body: r.Body, Length: r.ContentLength, Digest: expected,
		Deadline: func(t time.Time) { _ = http.NewResponseController(w).SetReadDeadline(t) }, // fails only in tests without a connection
	}
	s, err := a.Submissions.Receive(r.Context(), c.User, c.upload, content, c.source, func(f func(tx pgx.Tx) error) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // everything is there, the client may leave
		defer cancel()
		return a.change(r.WithContext(ctx), c, f)
	})
	if err != nil {
		if !errors.Is(err, submission.ErrSilent) && !errors.Is(err, submission.ErrLate) { // these have waited already
			content.Deadline(time.Now().Add(restTimeout))
		}
		if errors.Is(err, submission.ErrBusy) {
			w.Header().Set("Retry-After", "10")
		}
		return a.uploadProblem(r, err)
	}
	write(w, http.StatusOK, s)
	return nil
}

func (a *api) uploadProblem(r *http.Request, err error) error {
	if full := (*submission.LimitError)(nil); errors.As(err, &full) {
		if full.Name == "running_uploads" {
			return limitReached(full, fmt.Sprintf("You can run %d uploads at the same time.", full.Max))
		}
		return limitReached(full, fmt.Sprintf("You can have %d bytes in quarantine. The bytes of a finished submission count until they are removed.", full.Max))
	}
	is := func(target error) bool { return errors.Is(err, target) }
	switch {
	case is(submission.ErrRunning):
		return &problem{status: http.StatusConflict, code: "upload_in_progress", message: "Another upload for this submission is running."}
	case is(submission.ErrLate):
		return &problem{status: http.StatusConflict, code: "state_conflict", message: "The time for this upload is over. Create a new submission."}
	case is(workflow.ErrNotAllowed):
		return &problem{status: http.StatusConflict, code: "state_conflict", message: "The submission does not take a file any more."}
	case is(submission.ErrTooLarge):
		return &problem{status: http.StatusRequestEntityTooLarge, code: "too_large", message: fmt.Sprintf("The file is larger than %d bytes.", a.Submissions.MaxBytes)}
	case is(submission.ErrDigest):
		return &problem{status: http.StatusUnprocessableEntity, code: "digest_mismatch", message: "The bytes that arrived do not have this SHA-256. Send the file again."}
	case is(submission.ErrSilent), is(submission.ErrBroken):
		return badRequest("The upload broke off, or it stopped for too long. Send the whole file again.")
	case is(submission.ErrFull):
		a.Log.Warn("upload refused", "error", err, "correlation_id", correlationID(r))
		return &problem{status: http.StatusServiceUnavailable, code: "storage_full", message: "There is no space for new uploads. Try again later."}
	case is(submission.ErrBusy):
		a.Log.Warn("upload refused", "error", err, "correlation_id", correlationID(r))
		return &problem{status: http.StatusServiceUnavailable, code: "unavailable", message: "Packstation cannot take another upload right now. Try again later."}
	case is(submission.ErrStore):
		a.Log.Error("upload failed", "error", err, "correlation_id", correlationID(r))
		return unavailable()
	}
	return err
}
