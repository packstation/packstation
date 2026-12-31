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

// grantForm is the page that gives roles to a user or a group.
type grantForm struct {
	Roles         []role
	User          bool // the roles are for a user and not for a group
	Groups, Users picker
	Chosen        []string // roles by ID
	Of            origin
	Limited       bool
	From          picker
	Unlimited     []unlimited // what makes the limit of this form useless
	Until         string
	Zone          string
	Changed       []role // somebody has changed them since the form was opened
	RoleError     string
	UntilError    string
	Problem       string   // what the API says about the whole form
	Done          []grant  // what this form has saved before a mistake in the middle
	there         []grant  // what the user or group had already
	Partly        *several // then the page says what is saved and what is not
	in            url.Values
}

// origin is the page with the link to this form: a role, or a user or group. Without one, it is Roles.
type origin struct{ ID, Name, Address string } // ID is "auditor", "user:ID" or "group:ID"

// Mistake is one line of the summary, with a link to the field.
type Mistake struct{ Field, Text string }

// unlimited is a role that the user or group has already for all uploads. It stays in force next to the same role with a limit.
type unlimited struct {
	ID, Role, Terms, Address string // Address is Edit of the role, where this one is marked to be revoked
	Text                     string // for the summary, empty if this person has seen it
}

func (f *grantForm) who() *picker {
	if f.User {
		return &f.Users
	}
	return &f.Groups
}

// Mistakes lists what is wrong, in the order of the fields.
func (f *grantForm) Mistakes() []Mistake {
	all := []Mistake{{f.who().Name, f.who().Error}}
	for _, r := range f.Changed {
		all = append(all, Mistake{"role", r.nowAllows()})
	}
	all = append(all, Mistake{"role", f.RoleError}, Mistake{f.From.Name, f.From.Error})
	for _, has := range f.Unlimited {
		all = append(all, Mistake{"unlimited", has.Text})
	}
	all = append(all, Mistake{"until", f.UntilError})
	return slices.DeleteFunc(all, func(m Mistake) bool { return m.Text == "" })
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

// chosen are the roles with a tick, in the order of the form.
func (f *grantForm) chosen() []role {
	return slices.DeleteFunc(slices.Clone(f.Roles), func(r role) bool { return !slices.Contains(f.Chosen, r.ID) })
}

// missing are the chosen roles that this form has not saved yet. Those with a limit come first: if the API refuses the limit, nothing is
// saved.
func (f *grantForm) missing() []role {
	all := slices.DeleteFunc(f.chosen(), func(r role) bool {
		return slices.ContainsFunc(f.Done, func(g grant) bool { return g.Role == r.ID })
	})
	if f.Limited {
		slices.SortStableFunc(all, func(a, b role) int {
			switch {
			case a.Limitable == b.Limitable:
				return 0
			case a.Limitable:
				return -1
			}
			return 1
		})
	}
	return all
}

// roleChoice is a role to choose in this form.
type roleChoice struct {
	role
	Chosen bool
}

func (f *grantForm) choices(custom bool) []roleChoice {
	var all []roleChoice
	for _, r := range f.Roles {
		if r.Custom == custom {
			all = append(all, roleChoice{r, slices.Contains(f.Chosen, r.ID)})
		}
	}
	return all
}

// Default are the roles that come first.
func (f *grantForm) Default() []roleChoice { return f.choices(false) }

// Custom are the roles that follow the default ones.
func (f *grantForm) Custom() []roleChoice { return f.choices(true) }

// nowAllows says that the role is not the one that this person has seen.
func (r role) nowAllows() string {
	var now []string
	for _, p := range flat(r.Permissions) {
		now = append(now, p.Text)
	}
	return r.Name + " has changed. It now allows: " + strings.Join(now, ", ") + "."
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

// assignable lists the roles to choose from, those with the fewest rights first.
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
		f.RoleError = r.nowAllows()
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
		e := p.entry()
		f.fromUser(p)
		f.User, f.Users.Chosen = true, []entry{e}
	}
	if id := v.r.URL.Query().Get("group"); id != "" { // the link on the page of a group
		g, err := v.knownGroup(id)
		if err != nil {
			return err
		}
		e := entry{Group: true, ID: g.Name, Title: g.title()}
		f.fromGroup(g.group)
		f.User, f.Groups.Chosen = false, []entry{e}
	}
	if id := v.r.URL.Query().Get("role"); slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == id }) { // the link on the page of a role
		f.Chosen = []string{id}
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
	grants, err := v.grants()
	if err != nil {
		return err
	}
	f.in, f.User, f.Chosen, f.Until = in, in.Get("kind") == "user", in["role"], in.Get("until")
	f.Of.ID = in.Get("of")
	f.fromRole(f.Of.ID)
	f.Limited = in.Get("limit") == "some" && slices.ContainsFunc(f.chosen(), func(r role) bool { return r.Limitable })
	for _, p := range []*picker{&f.Groups, &f.Users, &f.From} {
		if p == f.who() || p == &f.From && f.Limited {
			if err := v.readPicker(p); err != nil {
				return err
			}
		}
	}

	// Everything is checked before the first role is saved.
	who := f.who()
	if len(who.Chosen) == 0 && who.Error == "" {
		who.Error = "Choose a " + strings.ToLower(who.Label)
	}
	var holder entry
	if len(who.Chosen) > 0 {
		holder = who.Chosen[0]
	}
	for _, id := range in["saved"] {
		if at := slices.IndexFunc(grants, func(g grant) bool { return g.ID == id && !g.Expired && g.of(holder) }); at >= 0 {
			f.Done = append(f.Done, grants[at])
		}
	}
	f.checkRoles(holder)
	if f.Limited && len(f.From.Chosen) == 0 && f.From.Error == "" {
		f.From.Error = "Name a group or a user"
	}
	f.checkLimit(u, holder, grants)
	var request grantRequest
	request.ExpiresAt, f.UntilError = u.lastDay(f.Until)
	if len(f.Mistakes()) > 0 {
		status := http.StatusUnprocessableEntity
		if len(f.Changed) > 0 {
			status = http.StatusConflict
		}
		f.saved(u, several{})
		return u.drawGrantForm(v, status, f)
	}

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
	return u.save(v, f, request, holder, grants)
}

// checkRoles finds the chosen roles that are gone, have changed since the form was opened, or are not for everyone.
func (f *grantForm) checkRoles(holder entry) {
	if f.RoleError, f.Changed = "", nil; len(f.Chosen) == 0 {
		f.RoleError = noRole("")
	}
	for _, id := range f.Chosen {
		if slices.ContainsFunc(f.Roles, func(r role) bool { return r.ID == id }) {
			continue
		}
		if f.RoleError = noRole(id); len(f.Chosen) > 1 && strings.HasPrefix(id, "rol_") {
			f.RoleError = "One of these roles was deleted" // only its ID is known
		}
	}
	var not names
	for _, r := range f.missing() {
		if r.changedSince(versionOf(f.in, r.ID)) {
			f.Changed = append(f.Changed, r)
		}
		if holder.Group && holder.ID == everyone && r.notForAll {
			not = append(not, r.Full())
		}
	}
	if len(not) > 0 && f.RoleError == "" {
		f.RoleError = group{Name: everyone}.title() + " cannot get " + not.roles()
	}
}

// checkLimit finds the chosen roles that the user or group has without a limit. The form comes back once for each of these grants: nobody
// can change one, so its ID says whose it is, for which role and until when.
func (f *grantForm) checkLimit(u *ui, holder entry, grants []grant) {
	f.Unlimited = nil
	if !f.Limited {
		return
	}
	for _, r := range f.missing() {
		g := had(grants, holder, r.ID, nil)
		if g == nil || !r.Limitable {
			continue
		}
		has := unlimited{ID: g.ID, Role: r.Name, Terms: u.terms(*g), Address: roleAddress(r.ID) + "/edit?" + url.Values{"revoke": {g.ID}}.Encode() + "#" + url.PathEscape(g.ID)}
		if !slices.Contains(f.in["unlimited"], g.ID) {
			it := "them"
			if holder.Group || holder.Source.ID == service {
				it = "it"
			}
			has.Text = holder.Full() + " already has " + has.Terms + ". That role stays, so this does not limit " + it
		}
		f.Unlimited = append(f.Unlimited, has)
	}
}

// Asks reports whether the next press assigns a role although the limit changes nothing.
func (f *grantForm) Asks() bool {
	return slices.ContainsFunc(f.Unlimited, func(has unlimited) bool { return has.Text != "" })
}

// roles names roles in a sentence.
func (n names) roles() string {
	if len(n) == 1 {
		return "the role " + n[0]
	}
	return "the roles " + n.String()
}

// saved lets the page say what is saved, if anything is. last is what the requests of now have changed.
func (f *grantForm) saved(u *ui, last several) {
	var all names
	for _, g := range f.Done {
		if name := g.Is.Full(); !slices.Contains(last.Saved, name) {
			all = append(all, name)
		}
	}
	if last.Saved = append(all, last.Saved...); len(last.Saved) == 0 {
		return
	}
	var why []string
	for _, m := range f.Mistakes() {
		why = append(why, m.Text)
	}
	last.Why = cmp.Or(strings.Join(why, " "), last.Why)
	last.Saved, last.Had = u.withTerms(last.Saved, f.Done), u.withTerms(last.Had, f.there)
	f.Partly = &last
}

// terms says until when a grant is and whose uploads it covers.
func (u *ui) terms(g grant) string {
	end := "no end"
	if g.ExpiresAt != nil {
		end = "until " + u.until(*g.ExpiresAt)
	}
	if from := g.From(); from != "" {
		end += ", uploads from " + from
	}
	if g.Is.Custom {
		end = custom + ", " + end
	}
	return g.Is.Name + " (" + end + ")"
}

// withTerms adds the terms to the names of these grants. What the form says on the next try does not change them.
func (u *ui) withTerms(all names, grants []grant) (full names) {
	for _, name := range all {
		if at := slices.IndexFunc(grants, func(g grant) bool { return g.RoleName() == name }); at >= 0 {
			name = u.terms(grants[at])
		}
		full = append(full, name)
	}
	return full
}

// had returns the grant in force with this role and limit, or nil.
func had(grants []grant, holder entry, role string, limit *uploadsLimits) *grant {
	at := slices.IndexFunc(grants, func(g grant) bool { return g.Role == role && !g.Expired && g.of(holder) && limit.same(g.Uploads) })
	if at < 0 {
		return nil
	}
	return &grants[at]
}

// save gives the roles that are missing.
func (u *ui) save(v *visit, f *grantForm, request grantRequest, holder entry, grants []grant) error {
	// What was saved before with another limit or last day keeps it, so the page after this must not call it new.
	kept := slices.DeleteFunc(slices.Clone(f.Done), func(g grant) bool {
		limit := request.Uploads
		if !g.Is.Limitable {
			limit = nil
		}
		same := g.ExpiresAt == nil && request.ExpiresAt == nil || g.ExpiresAt != nil && request.ExpiresAt != nil && g.ExpiresAt.Equal(*request.ExpiresAt)
		return same && limit.same(g.Uploads)
	})
	var failed role
	var parts []part
	for _, r := range f.missing() {
		request := request
		if request.Role, request.Version = r.ID, versionOf(f.in, r.ID); !r.Limitable {
			request.Uploads = nil
		}
		parts = append(parts, part{r.Full(), func() error {
			failed = r
			g := grant{}
			err := v.call(http.MethodPost, "/api/v1/grants", request, &g)
			if err == nil {
				g.Role, g.Is = r.ID, r
				f.Done = append(f.Done, g)
			} else if isRefusal(err, "already_exists") {
				if g := had(grants, holder, r.ID, request.Uploads); g != nil {
					f.there = append(f.there, *g)
				}
			}
			return err
		}})
	}
	done, err := saveAll(parts)
	if err != nil {
		return u.notGiven(v, f, failed, holder, done, err)
	}
	if len(f.Done) == 0 {
		f.Problem = holder.Full() + " already has " + done.Had.roles()
		return u.drawGrantForm(v, http.StatusConflict, f)
	}
	return v.goTo(f.after(holder, kept))
}

// after is the page that shows what was saved: the one of the user or group. If the form was opened on the page of a role and gives only
// this one, it is that page, which can only say that it is new. kept is what is saved, but not as the form says now.
func (f *grantForm) after(holder entry, kept []grant) string {
	ids := func(all []grant) (ids []string) {
		for _, g := range all {
			ids = append(ids, g.ID)
		}
		return ids
	}
	var page string
	switch {
	case !holder.Group && holder.Source.ID == service:
		page = account{ID: holder.ID}.Address()
	case !holder.Group:
		page = userAddress(holder.ID)
	default:
		for _, g := range slices.Concat(f.Done, f.there) {
			if g.Group != nil {
				page = cmp.Or(page, g.Group.Address())
			}
		}
	}
	if chosen := f.chosen(); page == "" || len(chosen) == 1 && chosen[0].ID == f.Of.ID && len(kept)+len(f.there) == 0 {
		for _, g := range slices.Concat(f.Done, f.there) {
			if g.Role == chosen[0].ID {
				return givenAddress(g.Role, g.ID)
			}
		}
		return roleAddress(chosen[0].ID)
	}
	given := slices.DeleteFunc(ids(f.Done), func(id string) bool { return slices.Contains(ids(kept), id) })
	if q := (url.Values{"given": given, "had": append(ids(kept), ids(f.there)...)}).Encode(); q != "" {
		page += "?" + q
	}
	return page
}

// justAssigned is the notice on the page of a user or group after this form, or nil. grants are theirs.
func (v *visit) justAssigned(grants []grant) *allSaved {
	find := func(field string, name func(grant) string) (found names) {
		for _, id := range v.r.URL.Query()[field] {
			if at := slices.IndexFunc(grants, func(g grant) bool { return g.ID == id }); at >= 0 {
				found = append(found, name(grants[at]))
			}
		}
		return found
	}
	all := allSaved{What: "Assigned", New: find("given", v.terms), Had: find("had", v.terms)}
	if len(all.New)+len(all.Had) == 0 {
		return nil
	}
	return &all
}

// notGiven shows the form again with what the API has against the role. If something was saved before, the page says that too.
func (u *ui) notGiven(v *visit, f *grantForm, failed role, holder entry, done several, err error) error {
	var no *refusal
	if !errors.As(err, &no) {
		no = &refusal{Status: http.StatusInternalServerError}
		u.Log.Error("assign roles", "role", failed.ID, "error", err)
	}
	known := true
	switch no.Code {
	case "role_outdated": // since this request began
		v.known = nil
		roles, err := v.assignable()
		if err != nil {
			return err
		}
		f.Roles = roles
		f.checkRoles(holder)
		at := slices.IndexFunc(roles, func(r role) bool { return r.ID == failed.ID })
		if at >= 0 && !slices.ContainsFunc(f.Changed, func(r role) bool { return r.ID == failed.ID }) {
			f.Changed = append(f.Changed, roles[at])
		}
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
			f.Problem = no.Message
		}
	default:
		known = false
	}
	// Without a form for it, the whole page says what went wrong. But if something is saved, only the form can say what.
	if f.saved(u, done); f.Partly == nil && !known && f.Problem == "" {
		return err
	}
	return u.drawGrantForm(v, no.Status, f)
}
