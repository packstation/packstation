package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/policy"
)

func (a *api) readPolicy(w http.ResponseWriter, r *http.Request, _ caller) error {
	v, err := policy.Current(r.Context(), a.DB)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		Version  string         `json:"version"`
		Document string         `json:"document"`
		SavedAt  time.Time      `json:"saved_at"`
		SavedBy  *access.Person `json:"saved_by"`
	}{v.Name(), v.Document, v.SavedAt, v.SavedBy})
	return nil
}

func (a *api) previewPolicy(w http.ResponseWriter, r *http.Request, _ caller) error {
	document, err := readBody(maxBody, w, r)
	if err != nil {
		return err
	}
	p, err := policy.Check(r.Context(), a.DB, string(document))
	if err != nil {
		return policyProblem(err)
	}
	var now time.Time // evaluations use the clock of the database
	if err := a.DB.QueryRow(r.Context(), "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	preview, err := p.Preview(r.Context(), a.DB, now)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, preview)
	return nil
}

func policyProblem(err error) error {
	if wrong := (*policy.InvalidError)(nil); errors.As(err, &wrong) {
		var fields []field
		for _, p := range wrong.Problems {
			fields = append(fields, field(p))
		}
		return invalid(fields...)
	}
	return err
}
