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

var formVersion = regexp.MustCompile(`\Aform-[0-9]+\z`)

type form struct {
	Version string             `json:"version"`
	Fields  []compliance.Field `json:"fields"`
	SavedAt time.Time          `json:"saved_at"`
	SavedBy **access.Person    `json:"saved_by,omitempty"` // left out if the caller must not see it, null for the first form
}

func (c caller) form(f compliance.Form) form {
	shown := form{Version: f.Version(), Fields: f.Fields, SavedAt: f.SavedAt}
	if c.Can(access.ComplianceManage) {
		shown.SavedBy = &f.SavedBy
	}
	return shown
}

func (a *api) readForm(w http.ResponseWriter, r *http.Request, c caller) error {
	f, err := compliance.Current(r.Context(), a.DB)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, c.form(f))
	return nil
}

func (a *api) replaceForm(w http.ResponseWriter, r *http.Request, c caller) error {
	replaces := r.URL.Query().Get("replaces")
	if !formVersion.MatchString(replaces) {
		return badRequest("replaces must name the version you started from, such as form-4.")
	}
	var in struct {
		Fields []struct {
			compliance.Field
			Required *bool `json:"required"` // to notice when it is missing
		} `json:"fields"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Fields == nil {
		return invalid(field{"fields", "Send all fields of the form. An empty list asks nothing."})
	}
	var fields []compliance.Field
	var wrong []field
	for i, f := range in.Fields {
		if f.Required == nil {
			wrong = append(wrong, field{fmt.Sprintf("fields[%d].required", i), "Say whether an answer is required."})
			continue
		}
		f.Field.Required = *f.Required
		fields = append(fields, f.Field)
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	var saved compliance.Form
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		saved, err = compliance.Save(r.Context(), tx, fields, replaces, c.source)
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
		return &problem{status: http.StatusConflict, code: "form_outdated", message: "The compliance form has changed. Read it again."}
	}
	if no := (*compliance.InvalidError)(nil); errors.As(err, &no) {
		var wrong []field
		for _, p := range no.Problems {
			wrong = append(wrong, field{prefix + p.Field, p.Message})
		}
		return invalid(wrong...)
	}
	return err
}

// declaration is what a request answers to the compliance form.
type declaration struct {
	Form    *string        `json:"form_version"`
	Answers map[string]any `json:"answers"`
}

func (d *declaration) check() (wrong []field) {
	if d.Form != nil && !formVersion.MatchString(*d.Form) {
		wrong = append(wrong, field{"compliance.form_version", "Name a version such as form-4."})
	}
	if d.Answers == nil {
		wrong = append(wrong, field{"compliance.answers", "Send the answers."})
	}
	return wrong
}
