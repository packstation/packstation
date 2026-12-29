package server

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/policy"
)

func (a *api) listComponents(w http.ResponseWriter, r *http.Request, _ caller) error {
	limit, after, err := paging[component.Component](r)
	if err != nil {
		return err
	}
	components, err := component.List(r.Context(), a.DB, after, limit+1)
	if err != nil {
		return err
	}
	if _, err := policy.ShowScanners(r.Context(), a.DB, components); err != nil {
		return err
	}
	writePage(w, components, limit, func(last component.Component) component.Component {
		return component.Component{ID: last.ID, CreatedAt: last.CreatedAt}
	})
	return nil
}

func (a *api) readComponent(w http.ResponseWriter, r *http.Request, _ caller) error {
	c, err := component.Read(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return componentProblem(err)
	}
	shown := []component.Component{c}
	if _, err := policy.ShowScanners(r.Context(), a.DB, shown); err != nil {
		return err
	}
	write(w, http.StatusOK, shown[0])
	return nil
}

func (a *api) createComponent(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := noKey(r, "join token"); err != nil {
		return err
	}
	var in struct {
		Kind     string   `json:"kind"`
		Name     string   `json:"name"`
		Scanners []string `json:"scanners"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	const rule = "Use 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and start with a letter or digit."
	var wrong []field
	if in.Kind != component.Worker {
		wrong = append(wrong, field{"kind", "This must be worker."})
	}
	if !component.ValidName(in.Name) {
		wrong = append(wrong, field{"name", rule})
	}
	if n := len(in.Scanners); n < 1 || n > component.MaxScanners {
		wrong = append(wrong, field{"scanners", fmt.Sprintf("Name 1 to %d scanners.", component.MaxScanners)})
	} else {
		seen := map[string]bool{}
		for i, s := range in.Scanners {
			at := fmt.Sprintf("scanners[%d]", i)
			if !component.ValidName(s) {
				wrong = append(wrong, field{at, rule})
			} else if seen[s] {
				wrong = append(wrong, field{at, "This scanner is there more than once."})
			}
			seen[s] = true
		}
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	if a.CA == nil {
		return portOff()
	}
	var created struct {
		component.Component
		Token component.Token `json:"join_token"`
	}
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		var added [1]component.Component
		added[0], created.Token, err = component.AddWorker(r.Context(), tx, in.Name, in.Scanners, pki.Fingerprint(a.CA.Certificate), c.source)
		if err == nil {
			_, err = policy.ShowScanners(r.Context(), tx, added[:])
		}
		created.Component = added[0]
		return err
	})
	if err != nil {
		return componentProblem(err)
	}
	write(w, http.StatusCreated, created)
	return nil
}

func (a *api) createJoinToken(w http.ResponseWriter, r *http.Request, c caller) error {
	if err := noKey(r, "join token"); err != nil {
		return err
	}
	if a.CA == nil {
		return portOff()
	}
	var token component.Token
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		token, err = component.NewToken(r.Context(), tx, r.PathValue("id"), pki.Fingerprint(a.CA.Certificate), c.source)
		return err
	})
	if err != nil {
		return componentProblem(err)
	}
	write(w, http.StatusCreated, token)
	return nil
}

func (a *api) removeComponent(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error { return component.Remove(r.Context(), tx, r.PathValue("id"), c.source) })
	if err != nil {
		return componentProblem(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func portOff() error {
	return &problem{status: http.StatusConflict, code: "internal_port_off", message: "Workers cannot join, because internal.listen and keysDir are not set in the configuration of the server."}
}

func componentProblem(err error) error {
	switch {
	case errors.Is(err, component.ErrNone):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such component."}
	case errors.Is(err, component.ErrExists):
		return &problem{status: http.StatusConflict, code: "already_exists", message: "A component with this name is registered already."}
	}
	return err
}
