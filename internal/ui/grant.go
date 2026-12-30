package ui

import (
	"cmp"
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
	Of               origin
	Own              bool // can release own uploads too
	Auto             bool // can allow automatic releases too
	Limited          bool
	From             picker
	Until            string
	Zone             string
	RoleError        string
	UntilError       string
	Problem, Details string // what the API says about the whole form
	Again            bool   // the role is saved and only the rest is missing
}

// origin is the page with the link to this form: a role, or a user or group. Without one, it is Roles.
type origin struct{ ID, Name, Address string } // ID is "auditor", "user:ID" or "group:ID"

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

func (v *visit) newGrantForm() (*grantForm, error) {
	roles, err := v.assignable()
	if err != nil {
		return nil, err
	}
	f := &grantForm{
		Groups: picker{Name: "group", Label: "Group", Finds: "groups", One: true, Offers: true},
		Users:  picker{Name: "user", Label: "User", Finds: "users", One: true, Offers: true},
		From:   picker{Name: "from", Label: "Groups or users", Finds: "all", Offers: true},
		Zone:   v.Zone.String(),
		Roles:  roles,
	}
	return f, nil
}

// chosen is the role with all that the API says about it, or one without a permission.
func (f *grantForm) chosen() role {
	if at := slices.IndexFunc(f.Roles, func(r role) bool { return r.ID == f.Role }); at >= 0 {
		return f.Roles[at]
	}
	return role{ID: f.Role}
}

func (f *grantForm) Back() string     { return cmp.Or(f.Of.Address, "/access") }
func (f *grantForm) BackName() string { return cmp.Or(f.Of.Name, "Roles") }

func (f *grantForm) fromRole(id string) {
	if at := slices.IndexFunc(f.Roles, func(r role) bool { return r.ID == id }); at >= 0 {
		f.Of = origin{id, f.Roles[at].Name, f.Roles[at].Address()}
	}
}

func (f *grantForm) fromUser(p person) {
	f.Of = origin{"user:" + p.ID, visible(p.Name), userAddress(p.ID)}
	if p.Source.ID == service {
		f.Of.Address = account{ID: p.ID}.Address()
	}
}

func (f *grantForm) fromGroup(g group) {
	if at := g.Address(); at != "" {
		f.Of = origin{"group:" + g.ID, g.title(), at}
	}
}

// drawGrantForm shows the form. After a mistake, only the ID of the page with the link is known.
func (u *ui) drawGrantForm(v *visit, status int, f *grantForm) error {
	if kind, id, _ := strings.Cut(f.Of.ID, ":"); id != "" && f.Of.Name == "" {
		f.Of = origin{} // the user or group may be gone
		switch kind {
		case "user":
			if p, err := v.userWithAccess(id); err == nil {
				f.fromUser(p)
			}
		case "group":
			if g, err := v.knownGroup(id); err == nil {
				f.fromGroup(g.group)
			}
		}
	}
	return v.show(status, "grant", "Assign Role", f)
}

func (v *visit) userWithAccess(id string) (person, error) {
	var access struct {
		User person `json:"user"`
	}
	err := v.call(http.MethodGet, "/api/v1/users/"+url.PathEscape(id)+"/access", nil, &access)
	return access.User, err
}

func (v *visit) knownGroup(id string) (knownGroup, error) {
	var g knownGroup
	err := v.call(http.MethodGet, "/api/v1/groups/"+url.PathEscape(id), nil, &g)
	return g, err
}

// assignable lists the roles to choose from, those with the fewest rights first. The extra rights are no roles.
func (v *visit) assignable() (some []role, err error) {
	all, err := v.roles()
	if err != nil {
		return nil, err
	}
	for _, id := range []string{"submitter", "releaser", "auditor", "security_officer", "admin"} {
		if at := slices.IndexFunc(all, func(r role) bool { return r.ID == id }); at >= 0 {
			some = append(some, all[at])
		}
	}
	return some, nil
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
	f, err := v.newGrantForm()
	if err != nil {
		return err
	}
	if id := v.r.URL.Query().Get("user"); id != "" { // the link on the page of a user
		p, err := v.userWithAccess(id)
		if err != nil {
			return err
		}
		grants, err := v.grants()
		if err != nil {
			return err
		}
		e := entry{ID: p.ID, Title: visible(p.Name), Source: p.Source}
		f.fromUser(p)
		u.markOwn(&e, grants)
		f.User, f.Users.Chosen, f.Own = true, []entry{e}, e.Own != ""
		f.Auto = e.Auto != ""
	}
	if id := v.r.URL.Query().Get("group"); id != "" { // the link on the page of a group
		g, err := v.knownGroup(id)
		if err != nil {
			return err
		}
		grants, err := v.grants()
		if err != nil {
			return err
		}
		e := entry{Group: true, ID: g.Name, Title: g.title()}
		f.fromGroup(g.group)
		u.markOwn(&e, grants)
		f.User, f.Groups.Chosen, f.Own = false, []entry{e}, e.Own != ""
		f.Auto = e.Auto != ""
	}
	if id := v.r.URL.Query().Get("role"); slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == id }) { // the link on the page of a role
		f.Role = id
		f.fromRole(id)
	}
	return u.drawGrantForm(v, http.StatusOK, f)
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
	f, err := v.newGrantForm()
	if err != nil {
		return err
	}
	f.User, f.Role, f.Until = in.Get("kind") == "user", in.Get("role"), in.Get("until")
	f.Of.ID = in.Get("of")
	f.fromRole(f.Of.ID)
	f.Limited = f.Role == "releaser" && in.Get("limit") == "some"
	if x := f.chosen().extra(); x != nil {
		f.Own = x.ID == "self_release" && slices.Contains(in["own"], f.Role)
		f.Auto = x.ID == "automatic_release" && in.Get("auto") == f.Role
	}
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
		return u.drawGrantForm(v, http.StatusUnprocessableEntity, f)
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
	x, given := f.chosen().extra(), ""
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
		return u.notGiven(v, f, err, holder.Source.full(holder.Title)+" already has the role "+f.chosen().Full())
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
		return u.drawGrantForm(v, no.Status, f)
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
	return u.drawGrantForm(v, no.Status, f)
}
