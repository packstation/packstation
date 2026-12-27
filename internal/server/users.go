package server

import (
	"net/http"
	"unicode/utf8"

	"github.com/podcd/packstation/internal/access"
)

func (a *api) me(w http.ResponseWriter, _ *http.Request, c caller) error {
	write(w, http.StatusOK, struct {
		ID          string              `json:"id"`
		Name        string              `json:"name"`
		Groups      []string            `json:"groups"`
		Permissions []access.Permission `json:"permissions"`
	}{c.ID, c.Name, append([]string{}, c.Groups...), append([]access.Permission{}, c.Permissions...)})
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
	limit, after, err := paging[string](r)
	if err != nil {
		return err
	}
	if after == nil {
		after = new(string)
	}
	groups, err := access.SearchGroups(r.Context(), a.DB, text, *after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, groups, limit, func(last string) string { return last })
	return nil
}
