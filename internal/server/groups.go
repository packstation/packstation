package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/signin"
)

func (a *api) searchGroups(w http.ResponseWriter, r *http.Request, c caller) error {
	text, err := a.searchText(r, c)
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
	position := func(last access.Group) access.Group {
		return access.Group{Name: last.Name, DisplayName: last.DisplayName}
	}
	if !c.Can(access.AccessManage) {
		writePage(w, groups, limit, position)
		return nil
	}
	described, err := access.DescribeGroups(r.Context(), a.DB, groups)
	if err != nil {
		return err
	}
	writePage(w, described, limit, func(last access.ListedGroup) access.Group { return position(last.Group) })
	return nil
}

func (a *api) readGroup(w http.ResponseWriter, r *http.Request, _ caller) error {
	g, err := access.ReadGroup(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return groupProblem(err, "name")
	}
	described, err := access.DescribeGroups(r.Context(), a.DB, []access.Group{g})
	if err != nil {
		return err
	}
	answer := struct {
		access.ListedGroup
		UsedBy []string `json:"used_by,omitzero"` // left out for a group that cannot be deleted at all
	}{ListedGroup: described[0]}
	if g.Managed() {
		err := pgx.BeginFunc(r.Context(), a.DB, func(tx pgx.Tx) error {
			inPolicy, err := groupsInPolicy(r.Context(), tx)
			if err != nil {
				return err
			}
			answer.UsedBy, err = access.UsedBy(r.Context(), tx, g, inPolicy)
			return err
		})
		if err != nil {
			return err
		}
	}
	write(w, http.StatusOK, answer)
	return nil
}

func groupsInPolicy(ctx context.Context, tx pgx.Tx) ([]string, error) {
	inForce, err := policy.InForce(ctx, tx) // a save at the same time could name a group that is just deleted
	if err != nil {
		return nil, err
	}
	p, err := policy.Parse(inForce.Document)
	if err != nil {
		return nil, err
	}
	return p.Groups(), nil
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
	if strings.HasPrefix(in.Name, "ldap:") && a.DirectoryUsers != nil {
		return a.addDirectoryGroup(w, r, c, body, in.Name, displayName)
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		g, err := access.RegisterGroup(r.Context(), tx, in.Name, displayName, c.source)
		return g, groupProblem(err, "name")
	})
}

func (a *api) addDirectoryGroup(w http.ResponseWriter, r *http.Request, c caller, body []byte, name, displayName string) error {
	users, err := a.directoryUsers(c.source)
	if err != nil {
		return err
	}
	err = users.AddGroup(r.Context(), name, displayName, c.source, func(add func(pgx.Tx) (access.Group, error)) error {
		return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
			g, err := add(tx)
			return g, groupProblem(err, "name")
		})
	})
	switch {
	case errors.Is(err, directory.ErrNotFound):
		return invalid(field{"name", "The directory has no such group. Use the name from the search in the directory."})
	case errors.Is(err, signin.ErrDisplayName):
		return invalid(field{"display_name", "The name of this group in the directory cannot be used here. Choose a display name."})
	case errors.Is(err, signin.ErrCopy):
		return &problem{status: http.StatusConflict, code: "previous_directory", message: "This directory is a copy of the previous one. Run packstation move-sign-in on the host, then add the group."}
	case errors.Is(err, signin.ErrUnavailable) || errors.Is(err, access.ErrNoSource):
		a.Log.Error("a group of the directory cannot be added", "error", err, "correlation_id", c.source.CorrelationID)
		return unavailable()
	}
	return err
}

// searchDirectoryGroups looks for groups in the LDAP directory, so that an admin can add them.
func (a *api) searchDirectoryGroups(w http.ResponseWriter, r *http.Request, c caller) error {
	if r.URL.Query().Get("source") != directorySource {
		return badRequest("source must be " + directorySource + ".")
	}
	if !r.URL.Query().Has("q") {
		return badRequest("q is missing.")
	}
	text, err := a.searchText(r, c)
	if err != nil {
		return err
	}
	users, err := a.directoryUsers(c.source)
	if err != nil {
		return err
	}
	groups, more, err := users.SearchGroups(r.Context(), text)
	if errors.Is(err, signin.ErrUnavailable) {
		a.Log.Error("the groups of the directory cannot be searched", "error", err, "correlation_id", c.source.CorrelationID)
		return unavailable()
	} else if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		Items []signin.Group `json:"items"`
		More  bool           `json:"more"`
	}{groups, more})
	return nil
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
	displayName := ""
	if value != nil {
		if displayName = *value; displayName == "" { // only null removes it
			return invalid(field{"display_name", wrongDisplayName})
		}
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

func (a *api) deleteGroup(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error {
		inPolicy, err := groupsInPolicy(r.Context(), tx)
		if err != nil {
			return err
		}
		return access.DeleteGroup(r.Context(), tx, r.PathValue("id"), inPolicy, c.source)
	})
	if err != nil {
		return groupProblem(err, "name")
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *api) listMembers(w http.ResponseWriter, r *http.Request, _ caller) error {
	limit, after, err := paging[int64](r)
	if err != nil {
		return err
	}
	if after == nil {
		after = new(int64)
	}
	members, err := access.ListMembers(r.Context(), a.DB, r.PathValue("id"), *after, limit+1)
	if err != nil {
		return groupProblem(err, "name")
	}
	writePage(w, members, limit, func(last access.Member) int64 { return last.Seq })
	return nil
}

func (a *api) addMember(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		UserID *string `json:"user_id"`
		Group  *string `json:"group"`
	}
	body, err := decode(w, r, &in)
	if err != nil {
		return err
	}
	var user, group string
	switch {
	case in.UserID != nil && in.Group != nil:
		return invalid(field{"group", "Name a user or a group, not both."})
	case in.UserID != nil:
		if user = *in.UserID; user == "" {
			return invalid(field{"user_id", "There is no such user."})
		}
	case in.Group != nil:
		if group = *in.Group; group == "" || utf8.RuneCountInString(group) > auth.MaxLength {
			return invalid(field{"group", "A group name has 1 to 255 characters."})
		}
	default:
		return invalid(field{"user_id", "Name a user or a group."})
	}
	return a.once(w, r, c, body, http.StatusCreated, func(tx pgx.Tx) (any, error) {
		m, err := access.AddMember(r.Context(), tx, r.PathValue("id"), user, group, c.source)
		return m, groupProblem(err, "group")
	})
}

func (a *api) removeMember(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error {
		return access.RemoveMember(r.Context(), tx, r.PathValue("id"), r.PathValue("member"), c.source)
	})
	if err != nil {
		return groupProblem(err, "group")
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

const wrongDisplayName = "Use 1 to 255 visible characters, without spaces at the start or end, and not local:, service: or ldap: at the start."

func readDisplayName(s *string) (string, []field) {
	if s == nil {
		return "", nil
	}
	if !access.ValidDisplayName(*s) {
		return "", []field{{"display_name", wrongDisplayName}}
	}
	return *s, nil
}

// groupProblem explains what is wrong with a group. nameField is the field of the request that has the name.
func groupProblem(err error, nameField string) error {
	if used := (*access.InUseError)(nil); errors.As(err, &used) {
		names := map[string]string{"grant": "a grant", "policy": "the policy", "release": "a release", "service_account": "a service account"}
		var by []string
		for _, what := range used.By {
			by = append(by, names[what])
		}
		return &problem{status: http.StatusConflict, code: "in_use", message: "This group is still used by " + strings.Join(by, " and ") + "."}
	}
	switch {
	case errors.Is(err, access.ErrNoGroup):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such group."}
	case errors.Is(err, access.ErrOtherDirectory):
		return &problem{status: http.StatusConflict, code: "previous_directory", message: "This group belongs to the previous directory, so it cannot be added."}
	case errors.Is(err, access.ErrGroupExists):
		return &problem{status: http.StatusConflict, code: "already_exists", message: "This group already exists. Search for it to change its display name."}
	case errors.Is(err, access.ErrDisplayNameTaken):
		return invalid(field{"display_name", "Another group has this name or display name."})
	case errors.Is(err, access.ErrDisplayName):
		return invalid(field{"display_name", wrongDisplayName})
	case errors.Is(err, access.ErrIsDisplayName):
		return invalid(field{nameField, "This is the display name of another group. Use the name from the token."})
	case errors.Is(err, access.ErrIsID):
		return invalid(field{nameField, "This is an ID. Use the name of the group."})
	case errors.Is(err, access.ErrReserved):
		return invalid(field{nameField, "Names that start with service: or ldap: are reserved for Packstation. For a group of Packstation, use local: in lower case."})
	case errors.Is(err, access.ErrLocalName):
		return invalid(field{nameField, "After local: use 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and start with a letter or digit."})
	case errors.Is(err, access.ErrNotAdded):
		return invalid(field{nameField, "Add this group of the directory first."})
	case errors.Is(err, access.ErrNoLocalGroup):
		return invalid(field{nameField, "There is no such group. Create it first."})
	case errors.Is(err, access.ErrNameUsed):
		return invalid(field{nameField, "A deleted group had this name, and it cannot be used again."})
	case errors.Is(err, access.ErrEveryone):
		return invalid(field{"role", "The group local:everyone can only get a role for own uploads, such as submitter."})
	case errors.Is(err, access.ErrNested):
		return invalid(field{nameField, "Only a user or a group of the identity provider can be a member."})
	case errors.Is(err, access.ErrUnknownUser):
		return invalid(field{"user_id", "There is no such user. A user must have used Packstation once."})
	case errors.Is(err, access.ErrMemberExists):
		return &problem{status: http.StatusConflict, code: "already_exists", message: "This is already a member of the group."}
	case errors.Is(err, access.ErrTooManyMembers):
		return &problem{
			status: http.StatusConflict, code: "limit_reached", limit: &limit{"group_members", access.MaxMembers, access.MaxMembers},
			message: fmt.Sprintf("A group can have %d members. Add a group of the identity provider instead of single users.", access.MaxMembers),
		}
	case errors.Is(err, access.ErrNoMember):
		return &problem{status: http.StatusNotFound, code: "not_found", message: "There is no such member."}
	case errors.Is(err, access.ErrNotManaged):
		return &problem{status: http.StatusConflict, code: "not_managed", message: "This group cannot be changed in Packstation."}
	}
	return err
}
