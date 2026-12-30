package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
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
		Version   *int       `json:"role_version"`
		Group     *string    `json:"group"`
		UserID    *string    `json:"user_id"`
		ExpiresAt *time.Time `json:"expires_at"`
		Uploads   *struct {
			Groups []string `json:"groups"`
			Users  []string `json:"users"`
		} `json:"uploads_from"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	var wrong []field
	if !access.IsDefaultRole(in.Role) && !strings.HasPrefix(in.Role, "rol_") { // whether there is such a custom role, AddGrant says
		wrong = append(wrong, field{"role", "There is no such role."})
	}
	if in.Version != nil && access.IsDefaultRole(in.Role) {
		wrong = append(wrong, field{"role_version", "Only a custom role has a version."})
	}
	grant := access.NewGrant{Role: in.Role, RoleVersion: in.Version, ExpiresAt: in.ExpiresAt}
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
	if in.Uploads != nil {
		grant.Limit = &access.Limit{Groups: in.Uploads.Groups, Users: in.Uploads.Users}
		for i, g := range in.Uploads.Groups {
			if g == "" || utf8.RuneCountInString(g) > auth.MaxLength {
				wrong = append(wrong, field{fmt.Sprintf("uploads_from.groups[%d]", i), "A group name has 1 to 255 characters."})
			}
		}
	}
	wrong = append(wrong, checkEnd(in.ExpiresAt)...)
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		g, err := access.AddGrant(r.Context(), tx, grant, c.source)
		group, user := "group", "user_id"
		if limit := (*access.LimitError)(nil); errors.As(err, &limit) {
			group, user = "uploads_from."+limit.Field, "uploads_from."+limit.Field
		}
		switch {
		case errors.Is(err, access.ErrNoRole):
			return nil, invalid(field{"role", "There is no such role."})
		case errors.Is(err, access.ErrRoleOutdated):
			return nil, roleProblem(err)
		case errors.Is(err, access.ErrLimitRole):
			return nil, invalid(field{"uploads_from", "This role has no permission that can be limited."})
		case errors.Is(err, access.ErrLimitEmpty):
			return nil, invalid(field{"uploads_from", "Name at least one group or user."})
		case errors.Is(err, access.ErrUnknownUser):
			return nil, invalid(field{user, "There is no such user. A user must have used Packstation once."})
		case errors.Is(err, access.ErrServiceRole):
			return nil, invalid(field{"role", "A service account cannot have the role self_release or automatic_release."})
		case errors.Is(err, access.ErrGrantExists):
			return nil, &problem{status: http.StatusConflict, code: "already_exists", message: "This role is already granted. To change when it ends, delete that grant first."}
		}
		return g, groupProblem(err, group)
	})
}

func (a *api) deleteGrant(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error { return access.RemoveGrant(r.Context(), tx, r.PathValue("id"), c.source) })
	if errors.Is(err, access.ErrNoGrant) {
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such grant."}
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
