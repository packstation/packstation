package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
)

// listRoles shows the custom roles only to those who can assign them: their names and descriptions are for admins.
func (a *api) listRoles(w http.ResponseWriter, r *http.Request, c caller) error {
	all := access.DefaultRoles()
	if c.Can(access.AccessManage) {
		custom, err := access.CustomRoles(r.Context(), a.DB)
		if err != nil {
			return err
		}
		all = append(all, custom...)
	}
	write(w, http.StatusOK, struct {
		Items       []access.Role           `json:"items"`
		Permissions []access.PermissionInfo `json:"permissions"`
	}{all, access.Permissions()})
	return nil
}

func (a *api) readRole(w http.ResponseWriter, r *http.Request, _ caller) error {
	role, err := access.ReadCustomRole(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return roleProblem(err)
	}
	write(w, http.StatusOK, role)
	return nil
}

type newRole struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Permissions []access.Permission `json:"permissions"`
}

func (a *api) createRole(w http.ResponseWriter, r *http.Request, c caller) error {
	var in newRole
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		role, err := access.AddRole(r.Context(), tx, access.NewRole(in), c.source)
		return role, roleProblem(err)
	})
}

var roleVersion = regexp.MustCompile(`\A[0-9]{1,9}\z`)

func (a *api) replaceRole(w http.ResponseWriter, r *http.Request, c caller) error {
	replaces := r.URL.Query().Get("replaces")
	if !roleVersion.MatchString(replaces) {
		return badRequest("replaces must be the version you started from, such as 4.")
	}
	version, _ := strconv.Atoi(replaces) // it has at most 9 digits
	var in newRole
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	var role access.Role
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		role, err = access.ChangeRole(r.Context(), tx, r.PathValue("id"), version, access.NewRole(in), c.source)
		return err
	})
	if err != nil {
		return roleProblem(err)
	}
	write(w, http.StatusOK, role)
	return nil
}

func (a *api) deleteRole(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error { return access.DeleteRole(r.Context(), tx, r.PathValue("id"), c.source) })
	if err != nil {
		return roleProblem(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func roleProblem(err error) error {
	if wrong := (*access.WrongRoleError)(nil); errors.As(err, &wrong) {
		var fields []field
		for _, w := range wrong.Fields {
			fields = append(fields, field(w))
		}
		return invalid(fields...)
	}
	if way := (*access.GrantInTheWayError)(nil); errors.As(err, &way) {
		message := "The role is assigned to the group local:everyone, which can only have permissions for own uploads. Delete that grant first."
		if way.Reason == "limit" {
			message = "The role is assigned only for certain uploads, and none of these permissions can be limited. Delete that grant first."
		}
		return &problem{status: http.StatusConflict, code: "grant_in_the_way", message: message, grant: &way.Grant, reason: way.Reason}
	}
	if assigned := (*access.RoleAssignedError)(nil); errors.As(err, &assigned) {
		return &problem{status: http.StatusConflict, code: "role_assigned", message: fmt.Sprintf("Delete the grants of this role first. It has %d.", assigned.Grants)}
	}
	switch {
	case errors.Is(err, access.ErrNoRole):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such role."}
	case errors.Is(err, access.ErrRoleOutdated):
		return &problem{status: http.StatusConflict, code: "role_outdated", message: "Somebody has changed this role in the meantime. Read it again."}
	case errors.Is(err, access.ErrTooManyRoles):
		return &problem{
			status: http.StatusConflict, code: "limit_reached", limit: &limit{"roles", access.MaxRoles, access.MaxRoles},
			message: fmt.Sprintf("There can be %d custom roles. Delete one that nobody needs.", access.MaxRoles),
		}
	}
	return err
}
