package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/auth"
)

func (a *api) me(w http.ResponseWriter, r *http.Request, c caller) error {
	groups, err := access.Groups(r.Context(), a.DB, c.Groups)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		ID          string              `json:"id"`
		Name        string              `json:"name"`
		Source      string              `json:"source"`
		Groups      []access.Group      `json:"groups"`
		Permissions []access.Permission `json:"permissions"`
	}{c.ID, c.Name, c.Source, append([]access.Group{}, groups...), append([]access.Permission{}, c.Permissions...)})
	return nil
}

func searchText(r *http.Request) (string, error) {
	q := r.URL.Query().Get("q")
	if n := utf8.RuneCountInString(q); n < 2 || n > 255 {
		return "", badRequest("q must have 2 to 255 characters.")
	}
	return q, nil
}

func (a *api) searchUsers(w http.ResponseWriter, r *http.Request, _ caller) error {
	text, err := searchText(r)
	if err != nil {
		return err
	}
	limit, after, err := paging[access.Found](r)
	if err != nil {
		return err
	}
	users, err := access.SearchUsers(r.Context(), a.DB, text, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, users, limit, func(last access.Found) access.Found { return access.Found{ID: last.ID, Name: last.Name} })
	return nil
}

func (a *api) searchGroups(w http.ResponseWriter, r *http.Request, _ caller) error {
	text, err := searchText(r)
	if err != nil {
		return err
	}
	limit, after, err := paging[access.Group](r)
	if err != nil {
		return err
	}
	groups, err := access.SearchGroups(r.Context(), a.DB, text, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, groups, limit, func(last access.Group) access.Group {
		return access.Group{Name: last.Name, DisplayName: last.DisplayName}
	})
	return nil
}

func (a *api) createGroup(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Name        string  `json:"name"`
		DisplayName *string `json:"display_name"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	var wrong []field
	if n := utf8.RuneCountInString(in.Name); n < 1 || n > auth.MaxLength {
		wrong = append(wrong, field{"name", "A group name has 1 to 255 characters."})
	}
	displayName, problem := readDisplayName(in.DisplayName)
	if wrong = append(wrong, problem...); len(wrong) > 0 {
		return invalid(wrong...)
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		g, err := access.RegisterGroup(r.Context(), tx, in.Name, displayName, c.source)
		return g, groupProblem(err, "name")
	})
}

func (a *api) updateGroup(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		DisplayName json.RawMessage `json:"display_name"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.DisplayName == nil {
		return invalid(field{"display_name", "Set a display name, or null to remove it."})
	}
	var value *string
	if err := json.Unmarshal(in.DisplayName, &value); err != nil {
		return invalid(field{"display_name", "This has the wrong type."})
	}
	displayName, problem := readDisplayName(value)
	if len(problem) > 0 {
		return invalid(problem...)
	}
	var g access.Group
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		g, err = access.SetDisplayName(r.Context(), tx, r.PathValue("id"), displayName, c.source)
		return err
	})
	if err != nil {
		return groupProblem(err, "name")
	}
	write(w, http.StatusOK, g)
	return nil
}

func readDisplayName(s *string) (string, []field) {
	if s == nil {
		return "", nil
	}
	if !access.ValidDisplayName(*s) {
		return "", []field{{"display_name", "Use 1 to 255 visible characters, without spaces at the start or end, and not local: or service: at the start."}}
	}
	return *s, nil
}

// groupProblem explains what is wrong with a group. nameField is the field of the request that has the name.
func groupProblem(err error, nameField string) error {
	switch {
	case errors.Is(err, access.ErrNoGroup):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such group."}
	case errors.Is(err, access.ErrGroupExists):
		return &problem{status: http.StatusConflict, code: "already_exists", message: "This group already exists. Search for it to change its display name."}
	case errors.Is(err, access.ErrDisplayNameTaken):
		return invalid(field{"display_name", "Another group has this name or display name."})
	case errors.Is(err, access.ErrIsDisplayName):
		return invalid(field{nameField, "This is the display name of another group. Use the name from the token."})
	case errors.Is(err, access.ErrReserved):
		return invalid(field{nameField, "There is no such group. Names that start with local: or service: belong to Packstation."})
	}
	return err
}
