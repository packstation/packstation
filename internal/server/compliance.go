package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/compliance"
)

// The versions of the two forms.
var (
	formVersion     = regexp.MustCompile(`\Aform-[0-9]+\z`)
	approvalVersion = regexp.MustCompile(`\Aapproval-[0-9]+\z`)
)

type form struct {
	Version string             `json:"version"`
	Reason  *bool              `json:"reason_required,omitempty"` // only of the form for approvers
	Fields  []compliance.Field `json:"fields"`
	SavedAt time.Time          `json:"saved_at"`
	SavedBy **access.Person    `json:"saved_by,omitempty"` // left out if the caller must not see it, null for the first form
}

func (c caller) form(f compliance.Form) form {
	shown := form{Version: f.Version(), Fields: f.Fields, SavedAt: f.SavedAt}
	if f.Kind == compliance.Approval {
		shown.Reason = &f.ReasonRequired
	}
	if c.Can(access.ComplianceManage) {
		shown.SavedBy = &f.SavedBy
	}
	return shown
}

// readForm returns the handler that shows one of the two forms.
func (a *api) readForm(kind compliance.Kind) handler {
	return func(w http.ResponseWriter, r *http.Request, c caller) error {
		f, err := compliance.Current(r.Context(), a.DB, kind)
		if err != nil {
			return err
		}
		write(w, http.StatusOK, c.form(f))
		return nil
	}
}

type sentField struct {
	compliance.Field
	Required *bool `json:"required"` // to notice when it is missing
}

func (a *api) replaceForm(w http.ResponseWriter, r *http.Request, c caller) error {
	if !formVersion.MatchString(r.URL.Query().Get("replaces")) {
		return badRequest("replaces must name the version you started from, such as form-4.")
	}
	var in struct {
		Fields []sentField `json:"fields"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	return a.saveForm(w, r, c, compliance.Form{Kind: compliance.Upload}, in.Fields, nil)
}

func (a *api) replaceApprovalForm(w http.ResponseWriter, r *http.Request, c caller) error {
	if !approvalVersion.MatchString(r.URL.Query().Get("replaces")) {
		return badRequest("replaces must name the version you started from, such as approval-4.")
	}
	var in struct {
		Reason *bool       `json:"reason_required"`
		Fields []sentField `json:"fields"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Reason == nil { // or somebody could turn it off by leaving it out
		return a.saveForm(w, r, c, compliance.Form{Kind: compliance.Approval}, in.Fields, []field{{"reason_required", "Say whether every release needs a reason."}})
	}
	return a.saveForm(w, r, c, compliance.Form{Kind: compliance.Approval, ReasonRequired: *in.Reason}, in.Fields, nil)
}

// saveForm puts next with these fields in force. wrong is what the caller has found so far.
func (a *api) saveForm(w http.ResponseWriter, r *http.Request, c caller, next compliance.Form, sent []sentField, wrong []field) error {
	if sent == nil {
		wrong = append(wrong, field{"fields", "Send all fields of the form. An empty list asks nothing."})
	}
	for i, f := range sent {
		if f.Required == nil {
			wrong = append(wrong, field{fmt.Sprintf("fields[%d].required", i), "Say whether an answer is required."})
			continue
		}
		f.Field.Required = *f.Required
		next.Fields = append(next.Fields, f.Field)
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	var saved compliance.Form
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		saved, err = compliance.Save(r.Context(), tx, next, r.URL.Query().Get("replaces"), c.source)
		return err
	})
	if err != nil {
		return formProblem(err, "")
	}
	write(w, http.StatusOK, c.form(saved))
	return nil
}

// formProblem turns the errors of the compliance package into answers. prefix is where the form or the answers are in the
// request.
func formProblem(err error, prefix string) error {
	if errors.Is(err, compliance.ErrOutdated) {
		return &problem{status: http.StatusConflict, code: "form_outdated", message: "The form has changed. Read it again."}
	}
	if no := (*compliance.InvalidError)(nil); errors.As(err, &no) {
		return invalid(inRequest(no, prefix)...)
	}
	return err
}

func inRequest(no *compliance.InvalidError, prefix string) (wrong []field) {
	for _, p := range no.Problems {
		wrong = append(wrong, field{prefix + p.Field, p.Message})
	}
	return wrong
}

// declaration is what a request answers to one of the two forms.
type declaration struct {
	Form    *string        `json:"form_version"`
	Answers map[string]any `json:"answers"`
}

// read returns the version and the answers. version is how the versions of this form look, and example is one of them.
func (d *declaration) read(version *regexp.Regexp, example string) (form string, answers map[string]any, wrong []field) {
	if d == nil {
		return "", nil, nil
	}
	if d.Form != nil {
		if form = *d.Form; !version.MatchString(form) {
			wrong = append(wrong, field{"compliance.form_version", "Name a version such as " + example + "."})
		}
	}
	if d.Answers == nil {
		wrong = append(wrong, field{"compliance.answers", "Send the answers."})
	}
	return form, d.Answers, wrong
}
