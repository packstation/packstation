package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

// seeSubmissions are the permissions to see own ones or those of others.
var seeSubmissions = []access.Permission{access.SubmissionsReadOwn, access.SubmissionsRead}

// audience is an audience in a request.
type audience struct {
	Uploader bool     `json:"uploader"`
	Users    []string `json:"users"`
	Groups   []string `json:"groups"`
}

func (a *audience) check(name string) (wrong []field) {
	if !a.Uploader && len(a.Users) == 0 && len(a.Groups) == 0 {
		return []field{{name, "Name at least one group or user, or the uploader."}}
	}
	for _, list := range []struct {
		name   string
		values *[]string
		valid  func(string) bool
	}{{"users", &a.Users, validID}, {"groups", &a.Groups, func(g string) bool { return g != "" && utf8.RuneCountInString(g) <= maxParameter }}} {
		if len(*list.values) > submission.MaxAudience {
			wrong = append(wrong, field{name + "." + list.name, fmt.Sprintf("Name at most %d.", submission.MaxAudience)})
			continue
		}
		var once []string
		for i, value := range *list.values {
			if !list.valid(value) {
				wrong = append(wrong, notThere(name, list.name, i))
			}
			if !slices.Contains(once, value) {
				once = append(once, value)
			}
		}
		if len(wrong) == 0 {
			*list.values = append([]string{}, once...) // not null in the database
		}
	}
	return wrong
}

func notThere(audience, kind string, i int) field {
	what := map[string]string{"users": "user", "groups": "group"}[kind]
	return field{fmt.Sprintf("%s.%s[%d]", audience, kind, i), "There is no such " + what + "."}
}

// unknown names the users or groups that do not exist, by their place in the audience as it was sent.
func (a audience) unknown(name string, no *submission.AudienceError) (wrong []field) {
	for i, value := range map[string][]string{"users": a.Users, "groups": a.Groups}[no.Kind] {
		if value == no.Value {
			wrong = append(wrong, notThere(name, no.Kind, i))
		}
	}
	return wrong
}

// checkFilename accepts what is safe to show and to save. The two joiners are invisible, but Persian and other names,
// and many emoji, need them.
func checkFilename(name string) []field {
	shown := strings.NewReplacer("\u200c", "", "\u200d", "").Replace(name)
	if !visible(shown, maxParameter) || strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > maxParameter || strings.ContainsAny(name, `/\`) || shown == "." || shown == ".." {
		return []field{{"filename", `Use 1 to 255 visible characters without / and \, and no spaces at the start or end.`}}
	}
	return nil
}

// checkFileModifiedAt changes the time to UTC and refuses years that PostgreSQL or JSON cannot keep.
func checkFileModifiedAt(at *time.Time) []field {
	if at == nil {
		return nil
	}
	*at = at.UTC()
	if y := at.Year(); y < 1 || y > 9999 {
		return []field{{"file_modified_at", "Use a year from 0001 to 9999 in UTC."}}
	}
	return nil
}

func (a *api) createSubmission(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Filename     string       `json:"filename"`
		FileDate     *time.Time   `json:"file_modified_at"`
		Audience     *audience    `json:"requested_audience"`
		Destinations []string     `json:"requested_destinations"`
		ExpiresAt    *time.Time   `json:"requested_expires_at"`
		Compliance   *declaration `json:"compliance"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	wrong := checkFilename(in.Filename)
	wrong = append(wrong, checkFileModifiedAt(in.FileDate)...)
	n := submission.New{Filename: in.Filename, FileDate: in.FileDate, Destinations: []string{access.Central}, ExpiresAt: in.ExpiresAt}
	var sent audience // check removes what is there twice
	if in.Audience != nil {
		sent = *in.Audience
		wrong = append(wrong, in.Audience.check("requested_audience")...)
		n.Audience = (*workflow.Audience)(in.Audience)
	}
	var bad []field
	n.Form, n.Answers, bad = in.Compliance.read(formVersion, "form-4")
	wrong = append(wrong, bad...)
	wrong = append(wrong, checkDestinations("requested_destinations", in.Destinations)...)
	wrong = append(wrong, checkEnd("requested_expires_at", in.ExpiresAt)...)
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		if in.ExpiresAt != nil {
			p, err := policy.Readable(r.Context(), tx) // a damaged policy stops no upload, and the release checks it again
			if err != nil {
				return nil, err
			}
			if !p.Permits(time.Now(), *in.ExpiresAt) {
				return nil, invalid(tooLong("requested_expires_at", p.MaxExpireAfter))
			}
		}
		s, err := a.Submissions.Create(r.Context(), tx, c.User, n, c.source)
		if no := (*submission.AudienceError)(nil); errors.As(err, &no) {
			return nil, invalid(sent.unknown("requested_audience", no)...)
		}
		if full := (*submission.LimitError)(nil); errors.As(err, &full) {
			return nil, limitReached(full, fmt.Sprintf("You can have %d open submissions. Wait until some are finished, or cancel one.", full.Max))
		}
		return s, formProblem(err, "compliance.")
	})
}

const noDestination = "There is no such destination."

// checkDestinations accepts nil: then it is Central Packstation.
func checkDestinations(name string, destinations []string) (wrong []field) {
	if destinations != nil && len(destinations) == 0 {
		return []field{{name, "Name at least one destination."}}
	}
	for i, d := range destinations {
		if d != access.Central {
			wrong = append(wrong, field{fmt.Sprintf("%s[%d]", name, i), noDestination})
		} else if i > 0 {
			wrong = append(wrong, field{fmt.Sprintf("%s[%d]", name, i), "This destination is there more than once."})
		}
	}
	return wrong
}

// limitReached answers 429 only for a limit that clears by itself in a moment, because clients send such a request again.
func limitReached(e *submission.LimitError, message string) error {
	status := http.StatusConflict
	if e.Name == "running_uploads" {
		status = http.StatusTooManyRequests
	}
	return &problem{status: status, code: "limit_reached", limit: &limit{e.Name, e.Max, e.Used}, message: message}
}

func (a *api) listSubmissions(w http.ResponseWriter, r *http.Request, c caller) error {
	q := r.URL.Query()
	f := submission.Filter{
		States: q["state"], Uploader: q.Get("uploader"), Filename: q.Get("filename"), Digest: q.Get("digest"),
		UploaderGroup: q.Get("uploader_group"), UploadedBy: q.Get("uploaded_by"), Destination: q.Get("requested_destination"), OldestFirst: q.Get("order") == "oldest",
	}
	if err := knownStates(f.States); err != nil {
		return err
	}
	if f.Uploader == "me" {
		f.Uploader = c.ID
	}
	if f.Digest != "" && !sha256Pattern.MatchString(f.Digest) {
		return badRequest("digest must be a SHA-256 with 64 hexadecimal digits in lower case.")
	}
	if f.UploadedBy != "" && utf8.RuneCountInString(f.UploadedBy) < 2 {
		return badRequest("uploaded_by must have 2 to 255 characters.")
	}
	if !slices.Contains([]string{"", "newest", "oldest"}, q.Get("order")) {
		return badRequest("order must be newest or oldest.")
	}
	limit, after, err := paging[submission.Position](r)
	if err != nil {
		return err
	}
	if f.Releasable, f.IncludeOwn, err = releasable(r); err != nil {
		return err
	}
	if f.Current, err = choice(r, "current"); err != nil {
		return err
	}
	all, err := a.Submissions.List(r.Context(), c.User, f, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, all, limit, submission.Submission.Position)
	return nil
}

// releasable reads the two parameters that lists and counts of submissions have for releasers.
func releasable(r *http.Request) (only, includeOwn bool, err error) {
	if only, err = flag(r, "releasable"); err != nil {
		return false, false, err
	}
	if includeOwn, err = flag(r, "include_own"); err != nil {
		return false, false, err
	}
	if includeOwn && !only {
		return false, false, badRequest("include_own=true needs releasable=true.")
	}
	return only, includeOwn, nil
}

func knownStates(states []string) error {
	for _, s := range states {
		if !slices.Contains(workflow.States, workflow.State(s)) {
			return badRequest(fmt.Sprintf("There is no state %q.", s))
		}
	}
	return nil
}

func flag(r *http.Request, name string) (bool, error) {
	switch value := r.URL.Query().Get(name); value {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, badRequest(name + " must be true or false, not " + strconv.Quote(value) + ".")
	}
}

// choice is a flag that makes a difference if it is false. nil: it is not there.
func choice(r *http.Request, name string) (*bool, error) {
	if r.URL.Query().Get(name) == "" {
		return nil, nil
	}
	value, err := flag(r, name)
	return &value, err
}

// openStates names the states that can be counted.
var openStates = func() string {
	names := make([]string, len(workflow.Open))
	for i, s := range workflow.Open {
		names[i] = string(s)
	}
	return strings.Join(names, ", ")
}()

func (a *api) countSubmissions(w http.ResponseWriter, r *http.Request, c caller) error {
	only, includeOwn, err := releasable(r)
	if err != nil {
		return err
	}
	states := r.URL.Query()["state"]
	if slices.ContainsFunc(states, func(s string) bool { return !slices.Contains(workflow.Open, workflow.State(s)) }) {
		return badRequest(fmt.Sprintf("Only files in these states can be counted: %s.", openStates))
	}
	most := 0
	if value := r.URL.Query().Get("max"); value != "" {
		if most, err = strconv.Atoi(value); err != nil || most < 1 || most > 10000 {
			return badRequest("max must be a number from 1 to 10000.")
		}
	}
	counts, more, err := a.Submissions.Count(r.Context(), c.User, states, only, includeOwn, most)
	if err != nil {
		return err
	}
	paused, err := a.Releases.Count(r.Context(), c.User, release.Filter{Statuses: []string{release.Paused}, Releasable: only})
	if err != nil {
		return err
	}
	found := map[string]any{"counts": counts, "more": more, "paused_releases": paused}
	if c.Can(access.ComponentsManage) {
		if found["scanners_not_ready"], err = policy.NotReady(r.Context(), a.DB); err != nil {
			return err
		}
	}
	write(w, http.StatusOK, found)
	return nil
}

func noSubmission() error {
	return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such submission."}
}

func (a *api) readSubmission(w http.ResponseWriter, r *http.Request, c caller) error {
	s, err := a.Submissions.Read(r.Context(), a.DB, c.User, r.PathValue("id"))
	if errors.Is(err, submission.ErrNotFound) {
		return noSubmission()
	}
	if err != nil {
		return err
	}
	write(w, http.StatusOK, s)
	return nil
}

// visible returns the submission in the path if the caller can see it.
func (a *api) visible(r *http.Request, c caller) (access.File, error) {
	f, err := access.ReadFile(r.Context(), a.DB, r.PathValue("id"))
	if errors.Is(err, access.ErrNoFile) || err == nil && !c.CanOn(f, seeSubmissions...) {
		return f, noSubmission()
	}
	return f, err
}

func (a *api) listInspections(w http.ResponseWriter, r *http.Request, c caller) error {
	limit, after, err := paging[inspection.Position](r)
	if err != nil {
		return err
	}
	f, err := a.visible(r, c)
	if err != nil {
		return err
	}
	all, err := inspection.List(r.Context(), a.DB, c.User, f, r.PathValue("id"), after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, all, limit, inspection.Inspection.Position)
	return nil
}

// scansFor is the period of the list of all scans if the request does not name one.
const scansFor = 30 * 24 * time.Hour

func (a *api) listScans(w http.ResponseWriter, r *http.Request, c caller) error {
	q := r.URL.Query()
	f := inspection.Filter{Verdict: q.Get("verdict"), Scanner: q.Get("scanner")}
	if f.Verdict != "" && !slices.Contains(verdicts, f.Verdict) {
		return badRequest("verdict must be " + verdictNames + ".")
	}
	var err error
	if f.Since, f.Until, err = period(r); err != nil {
		return err
	}
	used := struct {
		Since    time.Time  `json:"since"`
		Until    *time.Time `json:"until"`
		Scanners []string   `json:"scanners"` // for the filter. Only policy:manage can read the policy itself.
	}{}
	end := time.Now()
	if !f.Until.IsZero() {
		used.Until, end = &f.Until, f.Until
	}
	if f.Since.IsZero() {
		f.Since = end.Add(-scansFor).UTC().Truncate(time.Second)
	}
	if f.Since.Year() < 0 { // JSON has no such time
		return badRequest("until is too early.")
	}
	used.Since = f.Since
	limit, after, err := paging[inspection.Position](r)
	if err != nil {
		return err
	}
	all, err := inspection.ListResults(r.Context(), a.DB, c.User, f, after, limit+1)
	if err != nil {
		return err
	}
	p, err := policy.Readable(r.Context(), a.DB)
	if err != nil {
		return err
	}
	used.Scanners = p.Scanners()
	writePageOf(w, used, all, limit, inspection.Result.Position)
	return nil
}

func (a *api) listHistory(w http.ResponseWriter, r *http.Request, c caller) error {
	limit, after, err := paging[submission.HistoryPosition](r)
	if err != nil {
		return err
	}
	f, err := a.visible(r, c)
	if err != nil {
		return err
	}
	changes, err := a.Submissions.History(r.Context(), r.PathValue("id"), c.CanOn(f, access.SubmissionsRead), after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, changes, limit, submission.StateChange.Position)
	return nil
}

// mayChange checks the permission for one submission. A refusal is recorded. The answer to it does not say that there
// is a submission which the caller cannot see.
func (a *api) mayChange(r *http.Request, c caller, may func(access.File) bool) error {
	id := r.PathValue("id")
	f, err := access.ReadFile(r.Context(), a.DB, id)
	if errors.Is(err, access.ErrNoFile) {
		return noSubmission()
	}
	if err != nil || may(f) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // who hangs up must not get around the record
	defer cancel()
	if err := a.recordRefusal(ctx, r, c, audit.Event{SubmissionID: id}); err != nil {
		return err
	}
	if !c.CanOn(f, seeSubmissions...) {
		return noSubmission()
	}
	return &problem{status: http.StatusForbidden, code: "forbidden", message: "You do not have the permission for this submission."}
}

func (a *api) cancelSubmission(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := a.mayChange(r, c, func(f access.File) bool { return c.CanOn(f, access.SubmissionsCancelOwn) }); err != nil {
		return err
	}
	c.upload = r.PathValue("id")
	err := a.once(w, r, c, nil, http.StatusOK, func(tx pgx.Tx) (any, error) {
		s, err := a.Submissions.Cancel(r.Context(), tx, c.User, c.upload, c.source)
		if errors.Is(err, workflow.ErrNotAllowed) {
			return nil, stateConflict("The submission can no longer be cancelled.")
		}
		return s, err
	})
	if err == nil {
		a.Submissions.Stop(c.upload)
	}
	return err
}

// lock locks the submission and checks the permission for it again: it can have ended while the request was sent.
func (c caller) lock(ctx context.Context, tx pgx.Tx, p access.Permission) error {
	user, f, err := access.LockFile(ctx, tx, c.User, c.upload)
	if err == nil && !user.CanOn(f, p) {
		err = access.ErrNotPermitted
	}
	return err
}

func (a *api) retrySubmission(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := a.mayChange(r, c, func(f access.File) bool { return c.CanOn(f, access.SubmissionsRetry) }); err != nil {
		return err
	}
	c.upload = r.PathValue("id")
	return a.once(w, r, c, nil, http.StatusOK, func(tx pgx.Tx) (any, error) {
		if err := c.lock(r.Context(), tx, access.SubmissionsRetry); err != nil {
			return nil, err
		}
		refused, err := a.Releases.Retry(r.Context(), tx, c.upload, c.source)
		if refused != nil && err == nil {
			return outdated(), nil
		}
		var s submission.Submission
		if errors.Is(err, workflow.ErrNotAllowed) { // it is no failed release: scan it again
			s, err = a.Submissions.Retry(r.Context(), tx, c.User, c.upload, c.source)
		} else if err == nil {
			s, err = a.Submissions.Read(r.Context(), tx, c.User, c.upload)
		}
		if errors.Is(err, workflow.ErrNotAllowed) {
			return nil, stateConflict("Only a failed inspection or release, or an expired one, can be retried.")
		}
		if errors.Is(err, release.ErrRemoved) {
			return nil, fileRemoved()
		}
		return s, err
	})
}

func stateConflict(message string) *problem {
	return &problem{status: http.StatusConflict, code: "state_conflict", message: message}
}
