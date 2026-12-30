package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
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
	Own              bool // Own uploads too
	Auto             bool // Automatic releases too
	Limited          bool
	From             picker
	Until            string
	Zone             string
	RoleError        string
	UntilError       string
	Problem, Details string   // what the API says about the whole form
	Again            bool     // the role is saved and only the rest is missing
	Ends             []grant  // extra rights that the API revokes with the new role
	seen             []string // those that this person was told about, by ID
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

// roleChoice is a role to choose in this form.
type roleChoice struct {
	role
	Of     *grantForm
	Chosen bool
}

func (f *grantForm) choices(custom bool) []roleChoice {
	var all []roleChoice
	for _, r := range f.Roles {
		if r.Custom == custom {
			all = append(all, roleChoice{r, f, r.ID == f.Role})
		}
	}
	return all
}

// Default are the roles that come first.
func (f *grantForm) Default() []roleChoice { return f.choices(false) }

// Custom are the roles that follow the default ones.
func (f *grantForm) Custom() []roleChoice { return f.choices(true) }

// NotLimited is what the limit of this form does not change in the chosen role.
func (f *grantForm) NotLimited() string {
	if !f.Limited {
		return ""
	}
	return f.chosen().NotLimited
}

// Wants reports whether the tick for this extra right is set.
func (f *grantForm) Wants(x extra) bool {
	if x.Box == "own" {
		return f.Own
	}
	return f.Auto
}

// outdated says that the role is not the one that this person has seen. It shows what the role allows now.
func (f *grantForm) outdated() {
	var now []string
	for _, p := range flat(f.chosen().Permissions) {
		now = append(now, p.Text)
	}
	f.Problem, f.Details = "Not saved, "+f.chosen().Name+" has changed", "It now allows: "+strings.Join(now, ", ")
}

// versionOf is the version of a custom role that the form has shown.
func versionOf(in url.Values, role string) *int {
	n, err := strconv.Atoi(in.Get("version." + role))
	if err != nil {
		return nil
	}
	return &n
}

// changedSince reports whether a custom role is another one than the form has shown.
func (r role) changedSince(shown *int) bool {
	return r.Custom && (shown == nil || r.Version == nil || *shown != *r.Version)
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
	for _, r := range all {
		if r.Custom {
			some = append(some, r)
		}
	}
	return some, nil
}

// firstRole is the role that a new user or service account can get at once.
type firstRole struct {
	Roles           []role
	Role, RoleError string
	version         *int // of a custom role
}

// noRole says why there is no role with this ID in the form.
func noRole(id string) string {
	if strings.HasPrefix(id, "rol_") {
		return "This role was deleted"
	}
	return "Choose a role"
}

func (f *firstRole) read(in url.Values) {
	if f.Role = in.Get("role"); f.Role == "" {
		return
	}
	f.version = versionOf(in, f.Role)
	at := slices.IndexFunc(f.Roles, func(r role) bool { return r.ID == f.Role })
	if at < 0 {
		f.RoleError = noRole(f.Role)
	} else if r := f.Roles[at]; r.changedSince(f.version) {
		g := grantForm{Roles: f.Roles, Role: f.Role}
		g.outdated()
		f.RoleError = r.Name + " has changed. " + g.Details + "."
	}
}

// giveFirst gives the role to a user who was just added, and reports whether that worked. The user is there in any case.
func (u *ui) giveFirst(v *visit, f firstRole, id string) bool {
	if f.Role == "" {
		return true
	}
	err := v.call(http.MethodPost, "/api/v1/grants", grantRequest{Role: f.Role, Version: f.version, UserID: id}, nil)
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
	Version   *int           `json:"role_version,omitempty"` // of a custom role
	Group     string         `json:"group,omitempty"`
	UserID    string         `json:"user_id,omitempty"`
	ExpiresAt *time.Time     `json:"expires_at"`
	Uploads   *uploadsLimits `json:"uploads_from,omitempty"`
}

type uploadsLimits struct {
	Groups []string `json:"groups"`
	Users  []string `json:"users"`
}

// same reports whether a grant has this limit, in any order. The API has the same rule.
func (l *uploadsLimits) same(as *uploads) bool {
	if l == nil || as == nil {
		return l == nil && as == nil
	}
	var groups, users []string
	for _, g := range as.Groups {
		groups = append(groups, g.Name)
	}
	for _, p := range as.Users {
		users = append(users, p.ID)
	}
	set := func(names []string) []string { return slices.Compact(slices.Sorted(slices.Values(names))) }
	return slices.Equal(set(l.Groups), set(groups)) && slices.Equal(set(l.Users), set(users))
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
	f.seen = in["ends"]
	f.User, f.Role, f.Until = in.Get("kind") == "user", in.Get("role"), in.Get("until")
	f.Of.ID = in.Get("of")
	f.fromRole(f.Of.ID)
	f.Limited = f.chosen().Limitable && in.Get("limit") == "some"
	for _, x := range f.chosen().Extras() {
		f.Own = f.Own || x.Box == "own" && slices.Contains(in["own"], f.Role)
		f.Auto = f.Auto || x.Box == "auto" && slices.Contains(in["auto"], f.Role)
	}
	for _, p := range []*picker{&f.Groups, &f.Users, &f.From} {
		if p == f.who() || p == &f.From && f.Limited {
			if err := v.readPicker(p); err != nil {
				return err
			}
		}
	}

	version := versionOf(in, f.Role)
	if f.chosen().changedSince(version) {
		f.outdated()
		return u.drawGrantForm(v, http.StatusConflict, f)
	}
	who := f.who()
	if len(who.Chosen) == 0 && who.Error == "" {
		who.Error = "Choose a " + strings.ToLower(who.Label)
	}
	if !slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == f.Role }) {
		f.RoleError = noRole(f.Role)
	}
	if f.Limited && len(f.From.Chosen) == 0 && f.From.Error == "" {
		f.From.Error = "Name a group or a user"
	}
	request := grantRequest{Role: f.Role, Version: version}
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

// extraStep is what a form changes in one extra right.
type extraStep struct {
	extra
	given        string // the grant that exists
	wants        bool
	give, revoke bool
}

// extraSteps are the changes in the extra rights that belong to the role.
func (f *grantForm) extraSteps(grants []grant, holder entry) (all []extraStep, any bool) {
	for _, x := range f.chosen().Extras() {
		s := extraStep{extra: x, wants: f.Wants(x)}
		if g := extraGrant(grants, holder, x.ID); g != nil {
			s.given = g.ID
		}
		s.give = s.wants && s.given == "" && holder.Source.ID != service // they cannot have it
		// Only somebody who has seen the tick can take it out.
		s.revoke = !s.wants && s.given != "" && s.given == holder.has(x.ID)
		all, any = append(all, s), any || s.give || s.revoke
	}
	return all, any
}

// endsWith returns the extra rights of the holder that are only left from another role. The API revokes them with the new one, and the
// form gives one again only if it has the tick. If the holder has the role already, the API changes nothing.
func (f *grantForm) endsWith(grants []grant, holder entry, from *uploadsLimits) (ends []grant) {
	if slices.ContainsFunc(grants, func(g grant) bool { return g.Role == f.Role && !g.Expired && g.of(holder) && from.same(g.Uploads) }) {
		return nil
	}
	for _, x := range extras() {
		e := extraGrant(grants, holder, x.ID)
		if e != nil && f.chosen().shows(x) && (!f.chosen().takes(x) || !f.Wants(x)) && x.left(*e, grants) {
			ends = append(ends, *e)
		}
	}
	return ends
}

// save gives the role, and then gives or revokes the extra rights that belong to it.
func (u *ui) save(v *visit, f *grantForm, request grantRequest, holder entry) error {
	grants, err := v.grants()
	if err != nil {
		return err
	}
	steps, more := f.extraSteps(grants, holder)
	if f.Ends = f.endsWith(grants, holder, request.Uploads); slices.ContainsFunc(f.Ends, func(g grant) bool { return !slices.Contains(f.seen, g.ID) }) {
		return u.drawGrantForm(v, http.StatusConflict, f)
	}

	var saved struct {
		ID string `json:"id"`
	}
	err = v.call(http.MethodPost, "/api/v1/grants", request, &saved)
	if err != nil && (!isRefusal(err, "already_exists") || !more) {
		return u.notGiven(v, f, err, holder.Source.full(holder.Title)+" already has the role "+f.chosen().Full())
	}

	request.Uploads, request.Version = nil, nil
	for _, s := range steps {
		err = nil
		switch {
		// With the new role, the API deletes an extra right that is left from an expired one.
		case s.give || saved.ID != "" && s.wants && s.given != "":
			request.Role = s.ID
			if err = v.call(http.MethodPost, "/api/v1/grants", request, nil); isRefusal(err, "already_exists") {
				err = nil
			}
		case s.revoke:
			if err = v.call(http.MethodDelete, "/api/v1/grants/"+s.given, nil, nil); isRefusal(err, "not_found") {
				err = nil
			}
		}
		if err == nil {
			continue
		}
		var no *refusal
		if !errors.As(err, &no) || no.Status == http.StatusUnauthorized {
			return err
		}
		f.Again, f.Problem, f.Details = true, "The role is saved, but the change for "+s.Name+" is not", no.Message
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
	case "role_outdated": // since this request began
		v.known = nil
		roles, err := v.assignable()
		if err != nil {
			return err
		}
		if f.Roles = roles; f.chosen().Name == "" {
			f.RoleError = "This role was deleted"
		} else {
			f.outdated()
		}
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
