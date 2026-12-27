package server

import (
	"errors"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/auth"
)

func (a *api) listGrants(w http.ResponseWriter, r *http.Request, _ caller) error {
	limit, after, err := paging[access.Grant](r)
	if err != nil {
		return err
	}
	grants, err := access.ListGrants(r.Context(), a.DB, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, grants, limit, func(last access.Grant) access.Grant {
		return access.Grant{ID: last.ID, CreatedAt: last.CreatedAt}
	})
	return nil
}

func (a *api) createGrant(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Role      string     `json:"role"`
		Group     *string    `json:"group"`
		UserID    *string    `json:"user_id"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	var wrong []field
	if !access.IsRole(in.Role) {
		wrong = append(wrong, field{"role", "There is no such role."})
	}
	grant := access.NewGrant{Role: in.Role, ExpiresAt: in.ExpiresAt}
	switch {
	case in.Group != nil && in.UserID != nil:
		wrong = append(wrong, field{"user_id", "Name a group or a user, not both."})
	case in.Group != nil:
		if grant.Group = *in.Group; grant.Group == "" || utf8.RuneCountInString(grant.Group) > auth.MaxLength {
			wrong = append(wrong, field{"group", "A group name has 1 to 255 characters."})
		}
	case in.UserID != nil:
		if grant.UserID = *in.UserID; grant.UserID == "" {
			wrong = append(wrong, field{"user_id", "There is no such user."})
		}
	default:
		wrong = append(wrong, field{"group", "Name a group or a user."})
	}
	switch end := in.ExpiresAt; {
	case end == nil:
	case !end.After(time.Now()):
		wrong = append(wrong, field{"expires_at", "This is in the past."})
	case end.UTC().Year() > 9999: // no answer could contain it
		wrong = append(wrong, field{"expires_at", "This is after the year 9999."})
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		g, err := access.AddGrant(r.Context(), tx, grant, c.source)
		switch {
		case errors.Is(err, access.ErrUnknownUser):
			return nil, invalid(field{"user_id", "There is no such user. A user must have used Packstation once."})
		case errors.Is(err, access.ErrGrantExists):
			return nil, &problem{status: http.StatusConflict, code: "already_exists", message: "This role is already granted. To change when it ends, delete that grant first."}
		}
		return g, groupProblem(err, "group")
	})
}

func (a *api) deleteGrant(w http.ResponseWriter, r *http.Request, c caller) error {
	id := r.PathValue("id")
	err := access.ErrNoGrant
	if validID(id) {
		err = a.change(r, c, func(tx pgx.Tx) error { return access.RemoveGrant(r.Context(), tx, id, c.source) })
	}
	if errors.Is(err, access.ErrNoGrant) {
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such grant."}
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
