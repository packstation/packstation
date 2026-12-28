package server

import (
	"net/http"
	"unicode/utf8"

	"github.com/podcd/packstation/internal/access"
)

func (a *api) me(w http.ResponseWriter, r *http.Request, c caller) error {
	groups, err := access.Groups(r.Context(), a.DB, c.Groups)
	if err != nil {
		return err
	}
	var uploads any // left out for a user whose rights do not depend on it
	if c.Can(access.SubmissionsRead) {
		if uploads, err = c.ShowUploads(r.Context(), a.DB); err != nil {
			return err
		}
	}
	write(w, http.StatusOK, struct {
		ID          string              `json:"id"`
		Name        string              `json:"name"`
		Source      string              `json:"source"`
		Groups      []access.Group      `json:"groups"`
		Permissions []access.Permission `json:"permissions"`
		Uploads     any                 `json:"uploads_from,omitempty"`
	}{c.ID, c.Name, c.Source, append([]access.Group{}, groups...), append([]access.Permission{}, c.Permissions...), uploads})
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
