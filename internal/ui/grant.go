package ui

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// grantForm is the page that gives a role.
type grantForm struct {
	Roles            []role
	User             bool // the role is for a user and not for a group
	Groups, Users    picker
	Role             string
	Of               string // the role whose page has the link to this form
	Own              bool   // can release own uploads too
	Auto             bool   // can allow automatic releases too
	Limited          bool
	From             picker
	Until            string
	Zone             string
	RoleError        string
	UntilError       string
	Problem, Details string // what the API says about the whole form
	Again            bool   // the role is saved and only the rest is missing
}

// Mistake is one line of the summary, with a link to the field.
type Mistake struct{ Field, Text string }

func (f *grantForm) who() *picker {
	if f.User {
		return &f.Users
	}
	return &f.Groups
}

// Mistakes lists what is wrong, in the order of the fields.
func (f *grantForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{f.who().Name, f.who().Error}, {"role", f.RoleError}, {f.From.Name, f.From.Error}, {"until", f.UntilError}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return all
}

func (u *ui) newGrantForm() *grantForm {
	f := &grantForm{
		Groups: picker{Name: "group", Label: "Group", Finds: "groups", One: true},
		Users:  picker{Name: "user", Label: "User", Finds: "users", One: true},
		From:   picker{Name: "from", Label: "Groups or users", Finds: "all"},
		Zone:   u.Zone.String(),
		Roles:  assignable(),
	}
	return f
}

// Back is the page with the link to this form.
func (f *grantForm) Back() string {
	if f.Of == "" {
		return "/access"
	}
	return roleAddress(f.Of)
}

func (f *grantForm) BackName() string {
	if at := slices.IndexFunc(f.Roles, func(r role) bool { return r.ID == f.Of }); at >= 0 {
		return f.Roles[at].Name
	}
	return "Roles"
}

// assignable lists the roles to choose from, those with the fewest rights first. The extra rights are no roles.
func assignable() []role {
	all, some := roles(), []role{}
	for _, id := range []string{"submitter", "releaser", "auditor", "security_officer", "admin"} {
		some = append(some, all[slices.IndexFunc(all, func(r role) bool { return r.ID == id })])
	}
	return some
}

// firstRole is the role that a new user or service account can get at once.
type firstRole struct {
	Roles           []role
	Role, RoleError string
}

func (f *firstRole) read(in url.Values) {
	if f.Role = in.Get("role"); f.Role != "" && !slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == f.Role }) {
		f.RoleError = "Choose a role"
	}
}

// giveFirst gives the role to a user who was just added, and reports whether that worked. The user is there in any case.
func (u *ui) giveFirst(v *visit, f firstRole, id string) bool {
	if f.Role == "" {
		return true
	}
	err := v.call(http.MethodPost, "/api/v1/grants", grantRequest{Role: f.Role, UserID: id}, nil)
	if err != nil {
		u.Log.Warn("role of a new user", "user", id, "role", f.Role, "error", err)
	}
	return err == nil
}

func (u *ui) showGrantForm(v *visit) error {
	if !v.me.can("access:manage") {
		return &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	f := u.newGrantForm()
	if id := v.r.URL.Query().Get("user"); id != "" { // the link on the page of a user
		var access struct {
			User person `json:"user"`
		}
		if err := v.call(http.MethodGet, "/api/v1/users/"+url.PathEscape(id)+"/access", nil, &access); err != nil {
			return err
		}
		grants, err := v.grants()
		if err != nil {
			return err
		}
		e := entry{ID: access.User.ID, Title: visible(access.User.Name), Source: access.User.Source}
		u.markOwn(&e, grants)
		f.User, f.Users.Chosen, f.Own = true, []entry{e}, e.Own != ""
		f.Auto = e.Auto != ""
	}
	if id := v.r.URL.Query().Get("group"); id != "" { // the link on the page of a group
		var g knownGroup
		if err := v.call(http.MethodGet, "/api/v1/groups/"+url.PathEscape(id), nil, &g); err != nil {
			return err
		}
		grants, err := v.grants()
		if err != nil {
			return err
		}
		e := entry{Group: true, ID: g.Name, Title: g.title()}
		u.markOwn(&e, grants)
		f.User, f.Groups.Chosen, f.Own = false, []entry{e}, e.Own != ""
		f.Auto = e.Auto != ""
	}
	if id := v.r.URL.Query().Get("role"); slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == id }) { // the link on the page of a role
		f.Role, f.Of = id, id
	}
	return v.show(http.StatusOK, "grant", "Assign Role", f)
}

type grantRequest struct {
	Role      string         `json:"role"`
	Group     string         `json:"group,omitempty"`
	UserID    string         `json:"user_id,omitempty"`
	ExpiresAt *time.Time     `json:"expires_at"`
	Uploads   *uploadsLimits `json:"uploads_from,omitempty"`
}

type uploadsLimits struct {
	Groups []string `json:"groups"`
	Users  []string `json:"users"`
}

func (u *ui) giveRole(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := u.newGrantForm()
	f.User, f.Role, f.Until = in.Get("kind") == "user", in.Get("role"), in.Get("until")
	if of := in.Get("of"); slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == of }) {
		f.Of = of
	}
	f.Limited = f.Role == "releaser" && in.Get("limit") == "some"
	f.Own = slices.Contains(in["own"], f.Role) && (f.Role == "releaser" || f.Role == "admin")
	f.Auto = in.Get("auto") == f.Role && f.Role == "security_officer"
	for _, p := range []*picker{&f.Groups, &f.Users, &f.From} {
		if p == f.who() || p == &f.From && f.Limited {
			if err := v.readPicker(p); err != nil {
				return err
			}
		}
	}

	who := f.who()
	if len(who.Chosen) == 0 && who.Error == "" {
		who.Error = "Choose a " + strings.ToLower(who.Label)
	}
	if !slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == f.Role }) {
		f.RoleError = "Choose a role"
	}
	if f.Limited && len(f.From.Chosen) == 0 && f.From.Error == "" {
		f.From.Error = "Name a group or a user"
	}
	request := grantRequest{Role: f.Role}
	request.ExpiresAt, f.UntilError = u.lastDay(f.Until)
	if len(f.Mistakes()) > 0 {
		return v.show(http.StatusUnprocessableEntity, "grant", "Assign Role", f)
	}

	holder := who.Chosen[0]
	if holder.Group {
		request.Group = holder.ID
	} else {
		request.UserID = holder.ID
	}
	if f.Limited {
		request.Uploads = &uploadsLimits{Groups: []string{}, Users: []string{}}
		for _, e := range f.From.Chosen {
			if e.Group {
				request.Uploads.Groups = append(request.Uploads.Groups, e.ID)
			} else {
				request.Uploads.Users = append(request.Uploads.Users, e.ID)
			}
		}
	}
	return u.save(v, f, request, holder)
}

// save gives the role, and then gives or revokes the extra right that belongs to it.
func (u *ui) save(v *visit, f *grantForm, request grantRequest, holder entry) error {
	grants, err := v.grants()
	if err != nil {
		return err
	}
	x, given := extraOf(f.Role), ""
	give, revoke := false, false
	if x != nil {
		if g := extraGrant(grants, holder, x.ID); g != nil {
			given = g.ID
		}
		give = (f.Own || f.Auto) && given == "" && holder.Source.ID != service // they cannot have it
		// Only somebody who has seen the tick can take it out.
		revoke = !f.Own && !f.Auto && given != "" && given == holder.has(x.ID)
	}

	var saved struct {
		ID string `json:"id"`
	}
	err = v.call(http.MethodPost, "/api/v1/grants", request, &saved)
	already := isRefusal(err, "already_exists")
	if err != nil && (!already || !give && !revoke) {
		name := roles()[slices.IndexFunc(roles(), func(r role) bool { return r.ID == f.Role })].Name
		return u.notGiven(v, f, err, holder.Source.full(holder.Title)+" already has the role "+name)
	}

	// With the new role, the API deletes an extra right that is left from an expired one.
	give = give || saved.ID != "" && (f.Own || f.Auto) && given != ""
	switch {
	case give:
		request.Role, request.Uploads = x.ID, nil
		err = v.call(http.MethodPost, "/api/v1/grants", request, nil)
		if isRefusal(err, "already_exists") {
			err = nil
		}
	case revoke:
		err = v.call(http.MethodDelete, "/api/v1/grants/"+given, nil, nil)
		if isRefusal(err, "not_found") {
			err = nil
		}
	default:
		err = nil
	}
	if err != nil {
		var no *refusal
		if !errors.As(err, &no) || no.Status == http.StatusUnauthorized {
			return err
		}
		f.Again, f.Problem, f.Details = true, "The role is saved, but the change for "+x.Name+" is not", no.Message
		return v.show(no.Status, "grant", "Assign Role", f)
	}
	if saved.ID == "" { // they had the role, and only the extra right has changed
		had := extraGrant(grants, holder, f.Role)
		if had == nil {
			return v.goTo(roleAddress(f.Role))
		}
		saved.ID = had.ID
	}
	return v.goTo(givenAddress(f.Role, saved.ID))
}

// notGiven shows the form again with what the API has against it.
func (u *ui) notGiven(v *visit, f *grantForm, err error, already string) error {
	var no *refusal
	if !errors.As(err, &no) {
		return err
	}
	switch no.Code {
	case "already_exists":
		f.Problem, f.Details = "Not saved", already
	case "invalid":
		for _, wrong := range no.Fields {
			switch name, _, _ := strings.Cut(wrong.Field, "["); {
			case name == "group" || name == "user_id":
				f.who().Error = wrong.Message
			case strings.HasPrefix(name, "uploads_from"):
				f.From.Error = wrong.Message
			case name == "expires_at":
				f.UntilError = wrong.Message
			case name == "role":
				f.RoleError = wrong.Message
			}
		}
		if len(f.Mistakes()) == 0 {
			f.Problem, f.Details = "Not saved", no.Message
		}
	default:
		return err
	}
	return v.show(no.Status, "grant", "Assign Role", f)
}
