package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

const maxReason = 2000

const maxYears = 10 // until something ends

// checkEnd checks when something ends, the value of this field, and changes it to UTC. A time without a limit can be in a year
// that no answer can contain, and its time zone can move it there.
func checkEnd(name string, end *time.Time) (wrong []field) {
	if end == nil {
		return nil
	}
	*end = end.UTC()
	now := time.Now()
	if !end.After(now) {
		return []field{{name, "This is in the past."}}
	}
	if end.After(now.AddDate(maxYears, 0, 0)) {
		return []field{{name, fmt.Sprintf("Use a time in the next %d years.", maxYears)}}
	}
	return nil
}

// tooLong says that a release would last longer than the policy allows.
func tooLong(name string, limit time.Duration) field {
	return field{name, "The policy allows at most " + policy.Period(limit) + "."}
}

// noLines removes what a longer text can contain although it is not visible: line breaks, and what checkFilename accepts.
var noLines = strings.NewReplacer("\r\n", "", "\n", "", "\u200c", "", "\u200d", "")

func outdated() *problem {
	return &problem{status: http.StatusConflict, code: "evaluation_outdated", message: "The submission is evaluated or scanned again. Read it again before you release it."}
}

// checkReason removes spaces around the text.
func checkReason(reason *string) (wrong []field) {
	if *reason = strings.TrimSpace(*reason); *reason == "" {
		return []field{{"reason", "Enter a reason."}}
	}
	if utf8.RuneCountInString(*reason) > maxReason {
		return []field{{"reason", fmt.Sprintf("Use at most %d characters.", maxReason)}}
	}
	if !legible.All(noLines.Replace(*reason)) {
		return []field{{"reason", "Use only visible characters and line breaks."}}
	}
	return nil
}

func (a *api) releaseSubmission(w http.ResponseWriter, r *http.Request, c caller) error {
	var f access.File
	if err := a.mayChange(r, c, func(file access.File) bool { f = file; return c.CanOn(f, access.SubmissionsRelease) }); err != nil {
		return err
	}
	c.upload = r.PathValue("id")
	if !c.CanRelease(f) {
		return a.refuseOwnUpload(r, c, f)
	}
	var in struct {
		Evaluation  string       `json:"evaluation_id"`
		Audience    audience     `json:"audience"`
		Destination *string      `json:"destination"`
		ExpiresAt   *time.Time   `json:"expires_at"`
		Reason      *string      `json:"reason"`
		After       *string      `json:"after_release_id"`
		Compliance  *declaration `json:"compliance"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	var wrong []field
	if in.Evaluation == "" {
		wrong = append(wrong, field{"evaluation_id", "Name the evaluation that you have seen."})
	}
	sent := in.Audience // check removes what is there twice
	wrong = append(wrong, in.Audience.check("audience")...)
	if in.Destination != nil && *in.Destination != access.Central {
		wrong = append(wrong, field{"destination", noDestination})
	}
	wrong = append(wrong, checkEnd("expires_at", in.ExpiresAt)...)
	request := release.Request{Evaluation: in.Evaluation, Destination: access.Central, ExpiresAt: in.ExpiresAt, After: in.After}
	if in.Reason != nil {
		wrong = append(wrong, checkReason(in.Reason)...)
		request.Reason = *in.Reason
	}
	var bad []field
	request.Form, request.Answers, bad = in.Compliance.read(approvalVersion, "approval-4")
	wrong = append(wrong, bad...)
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	request.Audience = workflow.Audience{Uploader: in.Audience.Uploader, Users: in.Audience.Users, Groups: in.Audience.Groups}

	err = a.once(w, r, c, body, http.StatusAccepted, func(tx pgx.Tx) (any, error) {
		s, refused, err := a.Releases.Release(r.Context(), tx, c.User, c.upload, request, c.source)
		self, denied, unknown, answers := (*release.SelfError)(nil), (*release.DeniedError)(nil), (*submission.AudienceError)(nil), (*compliance.InvalidError)(nil)
		end := (*release.EndError)(nil)
		switch {
		case errors.As(err, &unknown):
			return nil, invalid(sent.unknown("audience", unknown)...)
		case errors.Is(err, workflow.ErrNotAllowed):
			return nil, stateConflict("The submission does not wait for a release.")
		case errors.Is(err, release.ErrRemoved):
			return nil, fileRemoved()
		case errors.Is(err, release.ErrOtherRelease) && in.After == nil:
			return nil, stateConflict("The file was released before. To release it again, send the ID of its newest release as after_release_id.")
		case errors.Is(err, release.ErrOtherRelease):
			return nil, stateConflict("The newest release of the file is not the one in after_release_id. Read the file again before you decide.")
		case errors.Is(err, release.ErrReason) || errors.As(err, &answers):
			var wrong []field
			if errors.Is(err, release.ErrReason) {
				wrong = append(wrong, field{"reason", "Enter a reason."})
			}
			if errors.As(err, &answers) {
				wrong = append(wrong, inRequest(answers, "compliance.")...)
			}
			return nil, invalid(wrong...)
		case errors.Is(err, release.ErrOwnReason):
			return nil, invalid(field{"reason", "Required when you release your own upload."})
		case errors.Is(err, release.ErrScanReason) || errors.As(err, &end):
			var wrong []field
			if errors.Is(err, release.ErrScanReason) {
				wrong = append(wrong, field{"reason", "Required because a scanner did not find the file clean."})
			}
			if errors.As(err, &end) {
				wrong = append(wrong, tooLong("expires_at", end.Limit))
			}
			return nil, invalid(wrong...)
		case err != nil:
			return nil, formProblem(err, "")
		case errors.As(refused, &denied):
			return policyDenied(denied, sent), nil
		case errors.As(refused, &self):
			return toSelf(self, sent), nil
		case refused != nil:
			return outdated(), nil //nolint:nilerr // what the transaction did for the refusal is kept
		}
		return s, nil
	})
	if errors.Is(err, release.ErrOwnUpload) { // the permission for own uploads ended while the request was sent
		return a.refuseOwnUpload(r, c, f)
	}
	return err
}

func (a *api) refuseOwnUpload(r *http.Request, c caller, f access.File) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // who hangs up must not get around the record
	defer cancel()
	err := a.recordRefusal(ctx, r, c, audit.Event{SubmissionID: c.upload, ReleaseID: c.release, Details: map[string]any{"own_upload": true, "own_upload_reason": cmp.Or(c.WhyOwn(f), access.OwnAccount)}})
	if err != nil {
		return err
	}
	switch c.WhyOwn(f) {
	case access.OwnUnknown: // not whose address it is, except the own one
		if c.Source == access.Local && c.NoAddress() {
			return &problem{status: http.StatusForbidden, code: "own_upload", message: "Your user has no email address, so this could be your own upload. Ask an admin to add one, or somebody else to release the file."}
		}
		return &problem{status: http.StatusForbidden, code: "own_upload", message: "One of your accounts, or an account of the uploader or of somebody responsible for the service account, has no email address, so this could be your own upload. Somebody else has to release it, or you need the permission `submissions:release-own`."}
	case access.OwnAddress:
		return &problem{status: http.StatusForbidden, code: "own_upload", message: "The uploader, or somebody responsible for the service account, has the same email address as one of your accounts. This is treated as your own upload, so somebody else has to release it."}
	case access.OwnSource:
		return &problem{status: http.StatusForbidden, code: "own_upload", message: "The uploader, or somebody responsible for the service account, hasn't signed in since the identity provider was removed or changed. Releasing this file requires the permission `submissions:release-own`."}
	case access.OwnUnclear:
		return &problem{status: http.StatusForbidden, code: "own_upload", message: "The service account wasn't confirmed when this file was uploaded. Releasing this file requires the permission `submissions:release-own`."}
	}
	return &problem{status: http.StatusForbidden, code: "own_upload", message: "This is your own upload, so somebody else has to release it."}
}

func fileRemoved() *problem {
	return &problem{status: http.StatusConflict, code: "file_removed", message: "The file is not in quarantine any more. Upload it again."}
}

// toSelf names the recipients that count as the releaser by their place in the request.
func toSelf(no *release.SelfError, sent audience) *problem {
	p := &problem{status: http.StatusUnprocessableEntity, code: "release_to_self", message: "The policy doesn't let you release a file to yourself."}
	for i, u := range sent.Users {
		if slices.Contains(no.Users, u) {
			p.fields = append(p.fields, field{fmt.Sprintf("audience.users[%d]", i), "This is you, another account of yours, or a service account you are responsible for."})
		}
	}
	if no.Uploader {
		p.fields = append(p.fields, field{"audience.uploader", "The uploader is another account of yours, or a service account you are responsible for."})
	}
	return p
}

// policyDenied names what the policy denies by its place in the request.
func policyDenied(no *release.DeniedError, sent audience) *problem {
	p := &problem{status: http.StatusUnprocessableEntity, code: "policy_denied", message: "Policy does not allow this release."}
	rule := &no.Rule
	if no.Rule == "" {
		rule = nil
	}
	p.rule = &rule
	for i, g := range sent.Groups {
		if slices.Contains(no.Blocked.Groups, g) {
			p.fields = append(p.fields, field{fmt.Sprintf("audience.groups[%d]", i), g + " is not allowed."})
		}
	}
	for i, u := range sent.Users {
		if slices.Contains(no.Blocked.Users, u) {
			p.fields = append(p.fields, field{fmt.Sprintf("audience.users[%d]", i), "This user is not allowed."})
		}
	}
	if no.Blocked.Uploader {
		p.fields = append(p.fields, field{"audience.uploader", "The uploader is not allowed."})
	}
	if p.fields == nil {
		p.fields = []field{{"audience", "This combination is not allowed."}}
	}
	return p
}

func (a *api) rejectSubmission(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := a.mayChange(r, c, func(f access.File) bool { return c.CanOn(f, access.SubmissionsReject) }); err != nil {
		return err
	}
	c.upload = r.PathValue("id")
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
		if err := c.lock(r.Context(), tx, access.SubmissionsReject); err != nil {
			return nil, err
		}
		// The end of the release comes first, and only a file that can still be released again can be rejected after it.
		if _, err := a.Releases.Current(r.Context(), tx, c.upload, c.source.CorrelationID); errors.Is(err, release.ErrRemoved) {
			return nil, fileRemoved()
		} else if err != nil {
			return nil, err
		}
		s, err := a.Submissions.Reject(r.Context(), tx, c.User, c.upload, in.Reason, c.source)
		if errors.Is(err, workflow.ErrNotAllowed) {
			return nil, stateConflict("The submission can no longer be rejected.")
		}
		return s, err
	})
}
