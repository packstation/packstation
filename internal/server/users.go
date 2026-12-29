package server

import (
	"errors"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
)

func (a *api) me(w http.ResponseWriter, r *http.Request, c caller) error {
	groups, others, err := access.ShownGroups(r.Context(), a.DB, c.Groups)
	if err != nil {
		return err
	}
	uploads, err := c.ShowUploads(r.Context(), a.DB)
	if err != nil {
		return err
	}
	var signIn *bool // only for those who can look at the reason
	if c.Can(access.AccessManage) {
		problem := a.signInProblem()
		signIn = &problem
	}
	write(w, http.StatusOK, struct {
		ID          string              `json:"id"`
		Name        string              `json:"name"`
		Source      string              `json:"source"`
		Username    string              `json:"username,omitempty"`
		Groups      []access.Group      `json:"groups"`
		OtherGroups int                 `json:"other_groups"`
		Permissions []access.Permission `json:"permissions"`
		Uploads     any                 `json:"uploads_from,omitempty"`
		Restoring   bool                `json:"restoring"`
		SignIn      *bool               `json:"sign_in_problem,omitempty"`
	}{c.ID, c.Name, c.Source, c.Username, append([]access.Group{}, groups...), others, append([]access.Permission{}, c.Permissions...), uploadsFrom(c.User, uploads), c.Restoring, signIn})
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

func (a *api) resetFailedSignIns(w http.ResponseWriter, r *http.Request, c caller) error {
	err := a.change(r, c, func(tx pgx.Tx) error {
		source, entry, err := attempts.EntryOf(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		return attempts.ResetFailed(r.Context(), tx, source, entry, c.source)
	})
	if err != nil {
		return signInRuns(err)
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
	source, entry, err := attempts.EntryOf(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return err
	}
	failed, err := attempts.ReadFailed(r.Context(), a.DB, source, entry)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, struct {
		User        access.Person       `json:"user"`
		Email       *string             `json:"email"`
		Earlier     []string            `json:"earlier_emails"`
		UsedAt      *time.Time          `json:"last_used_at"`
		Accounts    []access.Person     `json:"other_accounts"`
		Blocked     bool                `json:"blocked"`
		BlockedAt   *time.Time          `json:"blocked_at"`
		BlockedBy   *access.Person      `json:"blocked_by"`
		BlockedFor  *access.Found       `json:"blocked_for"`
		Disabled    bool                `json:"disabled"`
		Groups      []access.Group      `json:"groups"`
		GroupsAt    *time.Time          `json:"groups_as_of"`
		Permissions []access.Permission `json:"permissions"`
		Uploads     any                 `json:"uploads_from,omitempty"`
		Grants      []access.Grant      `json:"grants"`
		Failed      *attempts.Failed    `json:"failed_sign_ins"`
	}{
		o.User, o.Email, o.Earlier, o.UsedAt, o.Accounts, o.BlockedAt != nil, o.BlockedAt, o.BlockedBy, o.BlockedFor, o.Disabled, append([]access.Group{}, o.Groups...), o.GroupsAt, append([]access.Permission{}, o.Rights.Permissions...),
		uploadsFrom(o.Rights, o.Uploads), o.Grants, failed,
	})
	return nil
}

func listRoles(w http.ResponseWriter, _ *http.Request, _ caller) error {
	write(w, http.StatusOK, map[string][]access.Role{"items": access.Roles()})
	return nil
}

// searchText returns the search text, or "" to list everything. Only an admin may do that.
func (a *api) searchText(r *http.Request, c caller) (string, error) {
	if !r.URL.Query().Has("q") {
		if c.Can(access.AccessManage) {
			return "", nil
		}
		return "", a.refuseLater(r, c)
	}
	q := r.URL.Query().Get("q")
	if n := utf8.RuneCountInString(q); n < 2 || n > 255 {
		return "", badRequest("q must have 2 to 255 characters.")
	}
	return q, nil
}

func (a *api) searchUsers(w http.ResponseWriter, r *http.Request, c caller) error {
	query := r.URL.Query()
	text, err := a.searchText(r, c)
	if err != nil {
		return err
	}
	f := access.UserFilter{Text: text, Source: query.Get("source")}
	if !slices.Contains([]string{"", access.SourceProvider, access.SourcePeople, access.Local, access.Service}, f.Source) {
		return badRequest("source must be provider, people, local or service.")
	}
	limit, after, err := paging[access.UserPosition](r)
	if err != nil {
		return err
	}
	if query.Has("group") {
		if !c.Can(access.AccessManage) {
			return a.refuseLater(r, c)
		}
		g, err := access.ReadGroup(r.Context(), a.DB, query.Get("group"))
		if err != nil {
			return groupProblem(err, "group")
		}
		f.Group = g.Name
	}
	if !c.Can(access.AccessManage) {
		users, err := access.SearchUsers(r.Context(), a.DB, f, after, limit+1)
		if err != nil {
			return err
		}
		writePage(w, users, limit, func(last access.Found) access.UserPosition { return access.UserPosition{ID: last.ID, Name: last.Name} })
		return nil
	}
	users, err := access.ListUsers(r.Context(), a.DB, f, after, limit+1)
	if err != nil {
		return err
	}
	writePage(w, users, limit, func(last access.ListedUser) access.UserPosition {
		return access.UserPosition{ID: last.ID, Name: last.Name, UsedAt: last.UsedAt}
	})
	return nil
}
