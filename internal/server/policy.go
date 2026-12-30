package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/policy"
)

var policyVersion = regexp.MustCompile(`\Apolicy-([0-9]{1,9})\z`)

type savedPolicy struct {
	Version  string         `json:"version"`
	Document string         `json:"document"`
	SavedAt  time.Time      `json:"saved_at"`
	SavedBy  *access.Person `json:"saved_by"`
	policy.Progress
	scanners
	UnknownGroups []policy.RuleGroup `json:"unknown_groups"`
}

// scanners is what the workers have for a policy.
type scanners struct {
	Scanners      []policy.KnownScanner `json:"scanners"`
	WithoutWorker []string              `json:"scanners_without_worker"`
	NoMalware     bool                  `json:"no_malware_scanner"`
}

func (a *api) scannersFor(ctx context.Context, p *policy.Policy) (scanners, error) {
	all, err := p.KnownScanners(ctx, a.DB)
	if err != nil {
		return scanners{}, err
	}
	return scanners{all, policy.WithoutWorker(all), p.NoMalwareScanner(all)}, nil
}

func (a *api) readPolicy(w http.ResponseWriter, r *http.Request, _ caller) error {
	v, err := policy.Current(r.Context(), a.DB)
	if err != nil {
		return err
	}
	return a.writePolicy(w, r, v)
}

func (a *api) writePolicy(w http.ResponseWriter, r *http.Request, v policy.Version) error {
	progress, err := policy.ReadProgress(r.Context(), a.DB)
	if err != nil {
		return err
	}
	p, err := policy.Parse(v.Document)
	if err != nil {
		return err
	}
	known, err := a.scannersFor(r.Context(), p)
	if err != nil {
		return err
	}
	unknown, err := p.UnknownGroups(r.Context(), a.DB)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, savedPolicy{v.Name(), v.Document, v.SavedAt, v.SavedBy, progress, known, unknown})
	return nil
}

func (a *api) replacePolicy(w http.ResponseWriter, r *http.Request, c caller) error {
	replaces := policyVersion.FindStringSubmatch(r.URL.Query().Get("replaces"))
	if replaces == nil {
		return badRequest("replaces must name the version you started from, such as policy-4.")
	}
	number, _ := strconv.Atoi(replaces[1]) // it has at most 9 digits
	document, err := readDocument(w, r)
	if err != nil {
		return err
	}
	var saved policy.Version
	err = a.change(r, c, func(tx pgx.Tx) (err error) {
		// It counts what is saved, not what has changed: without a deny rule, an old automatic one can release more.
		if p, err := policy.Parse(document); err == nil && p.Automatic() {
			err := access.Recheck(r.Context(), tx, c.User, access.PolicyAutomaticRelease)
			if errors.Is(err, access.ErrNotPermitted) {
				return errAutomatic
			}
			if err != nil {
				return err
			}
		}
		saved, err = policy.Save(r.Context(), tx, document, number, c.source)
		return err
	})
	if errors.Is(err, errAutomatic) {
		return a.refuseAutomatic(r, c)
	}
	if err != nil {
		return policyProblem(err)
	}
	return a.writePolicy(w, r, saved)
}

var errAutomatic = errors.New("the user cannot allow automatic releases")

func (a *api) refuseAutomatic(r *http.Request, c caller) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // who hangs up must not get around the record
	defer cancel()
	if err := a.recordRefusal(ctx, r, c, audit.Event{Details: map[string]any{"automatic_release": true}}); err != nil {
		return err
	}
	return &problem{status: http.StatusForbidden, code: "automatic_release", message: "This policy has a rule with `action: release`. Saving it requires the permission `policy:automatic-release`."}
}

func (a *api) previewPolicy(w http.ResponseWriter, r *http.Request, _ caller) error {
	document, err := readDocument(w, r)
	if err != nil {
		return err
	}
	p, err := policy.Check(r.Context(), a.DB, document)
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
	known, err := a.scannersFor(r.Context(), p)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		*policy.Preview
		scanners
	}{preview, known})
	return nil
}

// readDocument returns the YAML document in the body.
func readDocument(w http.ResponseWriter, r *http.Request) (string, error) {
	kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	kind = strings.ToLower(strings.TrimSpace(kind))
	if strings.HasPrefix(kind, "multipart/") || kind == "application/x-www-form-urlencoded" { // curl -d removes the line breaks
		return "", badRequest("Send the document itself as the body, not a form. With curl, use --data-binary @file and the header Content-Type: application/yaml.")
	}
	document, err := readBody(maxBody, w, r)
	return string(document), err
}

func policyProblem(err error) error {
	if wrong := (*policy.InvalidError)(nil); errors.As(err, &wrong) {
		var fields []field
		for _, p := range wrong.Problems {
			fields = append(fields, field(p))
		}
		return invalid(fields...)
	}
	switch {
	case errors.Is(err, policy.ErrOutdated):
		return &problem{status: http.StatusConflict, code: "policy_outdated", message: "Another version of the policy is in force. Read it again before you save."}
	case errors.Is(err, policy.ErrBusy):
		return unavailable()
	}
	return err
}
