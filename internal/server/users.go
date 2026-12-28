package server

import (
	"errors"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
)

func (a *api) me(w http.ResponseWriter, r *http.Request, c caller) error {
	groups, err := access.Groups(r.Context(), a.DB, c.Groups)
	if err != nil {
		return err
	}
	uploads, err := c.ShowUploads(r.Context(), a.DB)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		ID          string              `json:"id"`
		Name        string              `json:"name"`
		Source      string              `json:"source"`
		Username    string              `json:"username,omitempty"`
		Groups      []access.Group      `json:"groups"`
		Permissions []access.Permission `json:"permissions"`
		Uploads     any                 `json:"uploads_from,omitempty"`
		Restoring   bool                `json:"restoring"`
	}{c.ID, c.Name, c.Source, c.Username, append([]access.Group{}, groups...), append([]access.Permission{}, c.Permissions...), uploadsFrom(c.User, uploads), c.Restoring})
	return nil
}

// uploadsFrom leaves the limit out for a user whose rights do not depend on it. An interface with a nil pointer is
// written as null.
func uploadsFrom(u access.User, uploads *access.Uploads) any {
	if !u.Can(access.SubmissionsRead) {
		return nil
	}
	return uploads
}

func noSuchUser() error {
	return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such user."}
}

func hostBlock() error {
	return &problem{status: http.StatusConflict, code: "state_conflict", message: "The user was blocked on the host. Unblock them there with packstation unblock-user."}
}

func (a *api) updateUser(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Blocked *bool `json:"blocked"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Blocked == nil {
		return invalid(field{"blocked", "Set this to true or false."})
	}
	err := a.change(r, c, func(tx pgx.Tx) error {
		return access.SetBlocked(r.Context(), tx, r.PathValue("id"), *in.Blocked, c.source)
	})
	if errors.Is(err, access.ErrUnknownUser) {
		return noSuchUser()
	}
	if errors.Is(err, access.ErrHostBlock) {
		return hostBlock()
	}
	if err != nil {
		return err
	}
	return a.userAccess(w, r, c)
}

func (a *api) userAccess(w http.ResponseWriter, r *http.Request, _ caller) error {
	o, err := access.ReadOverview(r.Context(), a.DB, r.PathValue("id"))
	if errors.Is(err, access.ErrUnknownUser) {
		return noSuchUser()
	}
	if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		User        access.Person       `json:"user"`
		Blocked     bool                `json:"blocked"`
		BlockedAt   *time.Time          `json:"blocked_at"`
		BlockedBy   *access.Person      `json:"blocked_by"`
		Disabled    bool                `json:"disabled"`
		Groups      []access.Group      `json:"groups"`
		GroupsAt    *time.Time          `json:"groups_as_of"`
		Permissions []access.Permission `json:"permissions"`
		Uploads     any                 `json:"uploads_from,omitempty"`
		Grants      []access.Grant      `json:"grants"`
	}{
		o.User, o.BlockedAt != nil, o.BlockedAt, o.BlockedBy, o.Disabled, append([]access.Group{}, o.Groups...), o.GroupsAt, append([]access.Permission{}, o.Rights.Permissions...),
		uploadsFrom(o.Rights, o.Uploads), append([]access.Grant{}, o.Grants...),
	})
	return nil
}

func listRoles(w http.ResponseWriter, _ *http.Request, _ caller) error {
	write(w, http.StatusOK, map[string][]access.Role{"items": access.Roles()})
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
	source := r.URL.Query().Get("source")
	if !slices.Contains([]string{"", "provider", "local", "service"}, source) {
		return badRequest("source must be provider, local or service.")
	}
	limit, after, err := paging[access.Found](r)
	if err != nil {
		return err
	}
	users, err := access.SearchUsers(r.Context(), a.DB, text, source, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, users, limit, func(last access.Found) access.Found { return access.Found{ID: last.ID, Name: last.Name} })
	return nil
}
