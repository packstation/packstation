package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/release"
)

const (
	downloadPart     = 256 << 10   // each running download keeps one in memory
	downloadStep     = 32 << 10    // is written at once, so that a slow line still counts as progress
	maxDownloadsAll  = 200         // at the same time
	maxUserDownloads = 100         // of one user at the same time
	stallTime        = time.Minute // a client that takes nothing for this long loses its place
	recheckTime      = time.Minute // how often a running download is checked again
	maxUnanswered    = 5           // checks in a row without an answer from the database
	longestDownload  = 12 * time.Hour
)

func (a *api) listReleases(w http.ResponseWriter, r *http.Request, c caller) error {
	f := release.Filter{Submission: r.URL.Query().Get("submission_id"), Filename: r.URL.Query().Get("filename"), Statuses: r.URL.Query()["status"]}
	for _, s := range f.Statuses {
		if !slices.Contains(release.Statuses, s) {
			return badRequest(fmt.Sprintf("There is no status %q.", s))
		}
	}
	limit, after, err := paging[release.Position](r)
	if err != nil {
		return err
	}
	if f.Downloadable, err = flag(r, "downloadable"); err != nil {
		return err
	}
	if f.Releasable, err = flag(r, "releasable"); err != nil {
		return err
	}
	if f.Received, err = flag(r, "received"); err != nil {
		return err
	}
	if f.Current, err = choice(r, "current"); err != nil {
		return err
	}
	all, err := a.Releases.List(r.Context(), c.User, f, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, all, limit, release.Info.Position)
	return nil
}

func (a *api) readRelease(w http.ResponseWriter, r *http.Request, c caller) error {
	i, err := a.Releases.Read(r.Context(), a.DB, c.User, r.PathValue("id"))
	if err != nil {
		return noDownload(err)
	}
	write(w, http.StatusOK, i)
	return nil
}

// noDownload is the answer to an error of the package release.
func noDownload(err error) error {
	switch {
	case errors.Is(err, release.ErrNotFound):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such release."}
	case errors.Is(err, release.ErrNotInAudience):
		return &problem{status: http.StatusForbidden, code: "forbidden", message: "You can't download this release: you aren't in its audience, or you released it yourself and can't download it through your group."}
	case errors.Is(err, release.ErrInactive):
		return &problem{status: http.StatusGone, code: "release_inactive", message: "The release was revoked or has expired."}
	case errors.Is(err, release.ErrPaused):
		return &problem{status: http.StatusConflict, code: "release_paused", message: "Packstation was restored from a backup, so somebody has to confirm this release first."}
	}
	return err
}

// refuseDownload records who tried to get a file that is not for them. A release that does not exist is not recorded, and
// the answer does not tell the two apart.
func (a *api) refuseDownload(r *http.Request, c caller, file release.Content, err error) error {
	if file.Submission != "" && (errors.Is(err, release.ErrNotFound) || errors.Is(err, release.ErrNotInAudience)) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // who hangs up must not get around the record
		defer cancel()
		e := audit.Event{Source: c.source, Action: c.route.action, Result: audit.Refused, SubmissionID: file.Submission, ReleaseID: r.PathValue("id")}
		if err := audit.Record(ctx, a.DB, e); err != nil {
			return err
		}
	}
	return noDownload(err)
}

// findRelease adds the release of the request to the caller, if they have this permission for its file.
func (a *api) findRelease(r *http.Request, c *caller, p access.Permission) (file access.File, err error) {
	id := r.PathValue("id")
	found, submission, err := release.Find(r.Context(), a.DB, id)
	if err == nil && found != id { // the ID of a submission
		err = release.ErrNotFound
	}
	if err != nil {
		return file, noDownload(err)
	}
	if file, err = access.ReadFile(r.Context(), a.DB, submission); err != nil {
		return file, err
	}
	c.upload, c.release = submission, id
	if !c.CanOn(file, p) {
		return file, a.refuse(r.Context(), r, *c)
	}
	return file, nil
}

// confirmRelease makes a release active again that was paused by a restore. The rules are those for a release.
func (a *api) confirmRelease(w http.ResponseWriter, r *http.Request, c caller) error {
	file, err := a.findRelease(r, &c, access.SubmissionsRelease)
	if err != nil {
		return err
	}
	if !c.CanRelease(file) {
		return a.refuseOwnUpload(r, c, file)
	}
	var in struct {
		Reason *string `json:"reason"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	reason := ""
	if in.Reason != nil {
		if wrong := checkReason(in.Reason); wrong != nil {
			return invalid(wrong...)
		}
		reason = *in.Reason
	}
	confirmation := release.Confirmation{Submission: c.upload, Release: c.release, Reason: reason, Looked: a.Releases.Look(r.Context(), c.release)}
	err = a.once(w, r, c, body, http.StatusOK, func(tx pgx.Tx) (any, error) {
		err := a.Releases.Confirm(r.Context(), tx, c.User, confirmation, c.source)
		switch {
		case errors.Is(err, release.ErrNotPaused):
			return nil, stateConflict("The release does not wait for a confirmation.")
		case errors.Is(err, release.ErrFileMissing):
			return nil, &problem{status: http.StatusConflict, code: "file_missing", message: "The file is missing in the release store. Revoke the release."}
		case errors.Is(err, release.ErrOwnReason):
			return nil, invalid(field{"reason", "Required when you confirm the release of your own upload."})
		case err != nil:
			return nil, a.notConfirmed(c.release, err)
		}
		return a.Releases.Read(r.Context(), tx, c.User, c.release)
	})
	if errors.Is(err, release.ErrOwnUpload) { // since the check above
		return a.refuseOwnUpload(r, c, file)
	}
	if self := (*release.SelfError)(nil); errors.As(err, &self) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // who hangs up must not get around the record
		defer cancel()
		if err := a.recordRefusal(ctx, r, c, audit.Event{SubmissionID: c.upload, ReleaseID: c.release, Details: map[string]any{"release_to_self": self.Users}}); err != nil {
			return err
		}
		return &problem{status: http.StatusUnprocessableEntity, code: "release_to_self", message: "The policy doesn't let you confirm the release of a file to yourself. Somebody else has to confirm it."}
	}
	return err
}

// notConfirmed is the answer if a release cannot be confirmed for a reason that is not its own.
func (a *api) notConfirmed(id string, err error) error {
	if errors.Is(err, release.ErrOtherRestore) {
		return stateConflict("The database was restored again. Look at the paused releases again.")
	}
	if noStore := (*release.StoreError)(nil); errors.As(err, &noStore) {
		a.Log.Error("cannot look for a released file", "release_id", id, "error", err)
		return unavailable()
	}
	return err
}

// confirmReleases does the same for all paused releases, each in its own transaction. If it stops, what is done stays done,
// and another request goes on with the rest.
func (a *api) confirmReleases(w http.ResponseWriter, r *http.Request, c caller) error {
	if len(r.Header.Values("Idempotency-Key")) > 0 {
		return badRequest("This request does not take an Idempotency-Key. Repeat it to confirm the releases that are left.")
	}
	var in struct {
		Reason     string    `json:"reason"`
		RestoredAt time.Time `json:"restored_at"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	wrong := checkReason(&in.Reason)
	if in.RestoredAt.IsZero() {
		wrong = append(wrong, field{"restored_at", "This is required."})
	}
	if wrong != nil {
		return invalid(wrong...)
	}
	all, err := a.Releases.Paused(r.Context(), c.User, in.RestoredAt)
	if err != nil {
		return a.notConfirmed("", err)
	}
	var done struct {
		Confirmed int `json:"confirmed"`
		Missing   int `json:"missing"`
		Own       int `json:"own"`
	}
	for _, p := range all {
		confirmation := release.Confirmation{Submission: p.Submission, Release: p.ID, Reason: in.Reason, RestoredAt: &in.RestoredAt, Looked: a.Releases.Look(r.Context(), p.ID)}
		err := a.change(r, c, func(tx pgx.Tx) error { return a.Releases.Confirm(r.Context(), tx, c.User, confirmation, c.source) })
		switch {
		case err == nil:
			done.Confirmed++
		case errors.Is(err, release.ErrFileMissing):
			done.Missing++
		case errors.Is(err, release.ErrOwnUpload), errors.As(err, new(*release.SelfError)):
			done.Own++
		case !errors.Is(err, release.ErrNotPaused): // somebody else was faster, or it has expired
			return a.notConfirmed(p.ID, err)
		}
	}
	write(w, http.StatusOK, done)
	return nil
}

func (a *api) revokeRelease(w http.ResponseWriter, r *http.Request, c caller) error {
	if _, err := a.findRelease(r, &c, access.ReleasesRevoke); err != nil {
		return err
	}
	var in struct {
		Reason string `json:"reason"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	if wrong := checkReason(&in.Reason); wrong != nil {
		return invalid(wrong...)
	}
	return a.once(w, r, c, body, http.StatusOK, func(tx pgx.Tx) (any, error) {
		if err := c.lock(r.Context(), tx, access.ReleasesRevoke); err != nil {
			return nil, err
		}
		err := release.Revoke(r.Context(), tx, c.release, in.Reason, c.source)
		if errors.Is(err, release.ErrInactive) {
			return nil, stateConflict("The release was already revoked or has expired.")
		}
		if err != nil {
			return nil, err
		}
		return a.Releases.Read(r.Context(), tx, c.User, c.release)
	})
}

// Downloads has a place for each download that is running. One user cannot take all of them.
type Downloads struct {
	mu  sync.Mutex
	all int
	of  map[string]int // by user ID
}

// Running returns how many downloads are running.
func (p *Downloads) Running() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.all
}

func (p *Downloads) take(user string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := p.of[user]; n >= maxUserDownloads {
		return &problem{
			status: http.StatusTooManyRequests, code: "limit_reached", limit: &limit{"running_downloads", maxUserDownloads, int64(n)},
			message: fmt.Sprintf("You can run %d downloads at the same time.", maxUserDownloads),
		}
	}
	if p.all >= maxDownloadsAll {
		return &problem{status: http.StatusServiceUnavailable, code: "unavailable", message: "Too many downloads are running. Try again later."}
	}
	p.all++
	if p.of == nil {
		p.of = map[string]int{}
	}
	p.of[user]++
	return nil
}

func (p *Downloads) free(user string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.all--
	if p.of[user]--; p.of[user] == 0 {
		delete(p.of, user)
	}
}

// describe sets the header of a download. The browser saves the file and never shows it.
func describe(w http.ResponseWriter, c release.Content) {
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", attachment(saveAs(c.Filename)))
	h.Set("Content-Length", strconv.FormatInt(c.Bytes, 10))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Checksum-Sha256", c.Digest)
	h.Set("Cache-Control", "no-store") // the next download must ask again
}

// attachment names the file. Not every program reads the form for other letters than ASCII, and curl -J is one of them.
// Such a program gets the name with "_" for each of these letters.
func attachment(name string) string {
	header := func(name string) string {
		return mime.FormatMediaType("attachment", map[string]string{"filename": name})
	}
	plain := strings.Map(func(c rune) rune {
		if c > unicode.MaxASCII {
			return '_'
		}
		return c
	}, name)
	if plain == name {
		return header(name)
	}
	return header(plain) + strings.TrimPrefix(header(name), "attachment")
}

// saveAs returns a name that is the same for every program that reads it: without parts of a path, quotes, and characters
// that nobody sees. It is never a hidden file: some programs read theirs without being asked, for example .curlrc.
func saveAs(name string) string {
	name = strings.Map(func(c rune) rune {
		if strings.ContainsRune(`/\"`, c) || !unicode.IsPrint(c) || c == unicode.ReplacementChar {
			return '_'
		}
		return c
	}, name)
	if strings.Trim(name, ". ") == "" {
		return "file"
	}
	if name[0] == '.' {
		name = "_" + name[1:]
	}
	return name
}

func (a *api) checkDownload(w http.ResponseWriter, r *http.Request, c caller) error {
	file, err := a.Releases.Content(r.Context(), a.DB, c.User, r.PathValue("id"))
	if err != nil {
		return a.refuseDownload(r, c, file, err)
	}
	describe(w, file)
	return nil
}

func (a *api) download(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := a.Downloads.take(c.ID); err != nil {
		w.Header().Set("Retry-After", "10")
		return err
	}
	defer a.Downloads.free(c.ID)
	id := r.PathValue("id")
	var content release.Content
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		content, err = a.Releases.StartDownload(r.Context(), tx, c.User, id, c.source)
		return err
	})
	if err != nil {
		return a.refuseDownload(r, c, content, err)
	}
	end := func(sent int64, problem string) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
		defer cancel()
		if err := a.Releases.EndDownload(ctx, id, content, sent, problem, c.source); err != nil {
			a.Log.Error("cannot record the end of a download", "release_id", id, "bytes", sent, "problem", problem, "correlation_id", c.source.CorrelationID, "error", err)
		}
	}
	// The download ends with the right to it. ctx ends then too, so that nothing waits for the storage any more.
	ctx, stop := context.WithCancelCause(r.Context())
	out := &sending{connection: http.NewResponseController(w), stalled: a.stalled}
	var checks sync.WaitGroup
	checks.Go(func() {
		if err := a.watchDownload(ctx, c, id); err != nil {
			stop(err)
			out.cut()
		}
	})
	defer checks.Wait() // the connection can belong to the next request afterwards
	defer stop(nil)
	about := []any{"release_id", id, "storage_key", content.Key, "correlation_id", c.source.CorrelationID}

	file, err := a.Releases.Store.Open(ctx, content.Key)
	var reason ended
	if err != nil && errors.As(context.Cause(ctx), &reason) {
		end(0, string(reason))
		panic(http.ErrAbortHandler)
	}
	if err != nil {
		end(0, "The storage has failed.")
		if r.Context().Err() == nil {
			a.Log.Error("cannot read a released file", append(about, "error", err)...)
		}
		return unavailable()
	}
	defer file.Close() //nolint:errcheck // it was only read

	describe(w, content)
	sent, err := send(ctx, w, file, content, out)
	switch {
	case err == nil:
		end(sent, "")
		return nil
	case errors.As(context.Cause(ctx), &reason):
		end(sent, string(reason))
	case errors.Is(err, errClient) || r.Context().Err() != nil:
		end(sent, "The client did not read the whole file.")
	case errors.Is(err, errDamaged):
		end(sent, "The stored file has changed.")
		a.Log.Warn("a download was cut, because the stored file is not the one that was released", about...)
		go a.Releases.CheckAgain(context.WithoutCancel(r.Context()), id, content)
	default:
		end(sent, "The storage has failed.")
		a.Log.Error("cannot read a released file", append(about, "error", err)...)
	}
	panic(http.ErrAbortHandler) // the client must not take what it has for the whole file
}

// ended is why a running download was cut, as the audit trail has it.
type ended string

func (e ended) Error() string { return string(e) }

// watchDownload checks a running download again and again. It returns why the download must end, or nil after the end of ctx.
func (a *api) watchDownload(ctx context.Context, c caller, id string) error {
	tick := time.NewTicker(a.recheck)
	defer tick.Stop()
	over := time.NewTimer(a.longest)
	defer over.Stop()
	for unanswered := 0; ; {
		select {
		case <-ctx.Done():
			return nil
		case <-over.C: // for a user who never signs in again, so that the check cannot know their groups
			return ended("The download took longer than 12 hours.")
		case <-tick.C:
		}
		check, cancel := context.WithTimeout(ctx, signInTimeout)
		var err error
		if d := a.Directories.Of(c.Source); d != nil { // before the transaction of the check, because it can take seconds
			err = d.Current(check, c.ID)
		}
		if err == nil {
			err = a.Releases.StillAllowed(check, c.User, id)
		}
		cancel()
		switch {
		case ctx.Err() != nil:
			return nil
		case err == nil:
			unanswered = 0
		case errors.Is(err, release.ErrInactive):
			return ended("The release was revoked or has expired.")
		case errors.Is(err, release.ErrPaused):
			return ended("The release was paused by a restore.")
		case errors.Is(err, release.ErrNotFound) || errors.Is(err, release.ErrNotInAudience):
			return ended("The user is no longer in the audience.")
		case errors.Is(err, access.ErrPasswordChanged):
			return ended("The password was changed.")
		case errors.Is(err, access.ErrBlocked) || errors.Is(err, access.ErrNoSource):
			return ended("The user was blocked, or their sign-in is no longer valid.")
		case errors.Is(err, database.ErrRestoring) || errors.Is(err, database.ErrRestored):
			return ended("Restore mode was turned on.")
		default:
			if unanswered++; unanswered == maxUnanswered {
				a.Log.Error("a download was cut, because it could not be checked for too long", "release_id", id, "correlation_id", c.source.CorrelationID, "error", err)
				if errors.Is(err, lookup.ErrUnavailable) {
					return ended("The directory did not answer.")
				}
				return ended("The database did not answer.")
			}
		}
	}
}

// sending is the time that a client has to take the next part. The download can be cut at any moment, also while a write
// waits for the client.
type sending struct {
	connection *http.ResponseController
	stalled    time.Duration
	mu         sync.Mutex
	extended   time.Time
	over       bool
}

func (s *sending) extend() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now(); !s.over && now.Sub(s.extended) > s.stalled/20 { // not for each step: this is not free with HTTP/2
		_ = s.connection.SetWriteDeadline(now.Add(s.stalled)) // fails only in tests without a connection
		s.extended = now
	}
}

func (s *sending) cut() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.over = true
	_ = s.connection.SetWriteDeadline(time.Now())
}

var (
	errClient  = errors.New("the client does not read any more")
	errDamaged = errors.New("the stored file has changed")
)

// send writes a file and checks it on the way. The last part goes out only if all bytes were right. It ends with ctx, and
// when the client has taken nothing for too long, however long the whole file takes. sent is how much the client
// can have. The system and a reverse proxy keep some of it on the way, so it can have less.
func send(ctx context.Context, w http.ResponseWriter, file io.Reader, c release.Content, out *sending) (sent int64, err error) {
	sum := sha256.New()
	buf := make([]byte, downloadPart)
	for {
		part := buf[:min(c.Bytes-sent, downloadPart)]
		_, err := io.ReadFull(stored{ctx, file}, part)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return sent, errDamaged // too short
		}
		if err != nil {
			return sent, err
		}
		sum.Write(part)
		last := sent+int64(len(part)) == c.Bytes
		if last && (hex.EncodeToString(sum.Sum(nil)) != c.Digest || more(file)) {
			return sent, errDamaged
		}
		for step := range slices.Chunk(part, downloadStep) {
			if err := ctx.Err(); err != nil {
				return sent, err
			}
			out.extend()
			_, err := w.Write(step)
			sent += int64(len(step)) // also with an error, because some of it can have arrived
			if err != nil {
				return sent, fmt.Errorf("%w: %w", errClient, err)
			}
		}
		if last {
			if err := out.connection.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return sent, fmt.Errorf("%w: %w", errClient, err)
			}
			return sent, nil
		}
	}
}
