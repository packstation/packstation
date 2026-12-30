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
	Own           bool // Own uploads too
	Auto          bool // Automatic releases too
	Limited       bool
	From          picker
	Until         string
	Zone          string
	Changed       []role // somebody has changed them since the form was opened
	RoleError     string
	UntilError    string
	Problem       string   // what the API says about the whole form
	Done          []grant  // what this form has saved before a mistake in the middle
	there         []grant  // what the user or group had already
	gone          []string // extra rights that are revoked
	Partly        *several // then the page says what is saved and what is not
	Ends          []grant  // extra rights that the API revokes with the new roles
	in            url.Values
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
	all := []Mistake{{f.who().Name, f.who().Error}}
	for _, r := range f.Changed {
		all = append(all, Mistake{"role", r.nowAllows()})
	}
	all = append(all, Mistake{"role", f.RoleError}, Mistake{f.From.Name, f.From.Error}, Mistake{"until", f.UntilError})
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

// Extras are the rights that can come on top of the roles. They belong to the user or group, so each is there once.
func (f *grantForm) Extras() []extra {
	return slices.DeleteFunc(extras(), func(x extra) bool {
		return !slices.ContainsFunc(f.chosen(), func(r role) bool { return r.takes(x) })
	})
}

// Given says until when the chosen user or group has the extra right of this box. It is empty without the right.
func (f *grantForm) Given(box string) string {
	chosen := f.who().Chosen
	switch {
	case len(chosen) == 0:
		return ""
	case box == "own":
		return chosen[0].OwnEnd
	}
	return chosen[0].AutoEnd
}

// Wants reports whether the tick for this extra right is set.
func (f *grantForm) Wants(x extra) bool {
	if x.Box == "own" {
		return f.Own
	}
	return f.Auto
}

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
	for _, x := range f.Extras() {
		f.Own = f.Own || x.Box == "own" && in.Get("own") != ""
		f.Auto = f.Auto || x.Box == "auto" && in.Get("auto") != ""
	}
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

// extraStep is what a form changes in one extra right.
type extraStep struct {
	extra
	given        string // the grant that exists
	wants        bool
	give, revoke bool
}

// title is what the page says about the step.
func (s extraStep) title() string {
	if s.revoke {
		return s.Name + " (revoke)"
	}
	return s.Name
}

// extraSteps are the changes in the extra rights that belong to the roles.
func (f *grantForm) extraSteps(grants []grant, holder entry) (all []extraStep) {
	for _, x := range f.Extras() {
		s := extraStep{extra: x, wants: f.Wants(x)}
		if g := extraGrant(grants, holder, x.ID); g != nil {
			s.given = g.ID
		}
		s.give = s.wants && s.given == "" && holder.Source.ID != service // they cannot have it
		// Only somebody who has seen the tick can take it out.
		s.revoke = !s.wants && s.given != "" && s.given == holder.has(x.ID)
		all = append(all, s)
	}
	return all
}

// endsWith returns the extra rights of the holder that are only left from another role. The API revokes them with a new one, and the
// form gives one again only if it has the tick. It goes through the roles as they are sent, because each can decide what the next one
// does. If the holder has a role already, the API changes nothing.
func (f *grantForm) endsWith(grants []grant, holder entry, from *uploadsLimits) (ends []grant) {
	grants = slices.Clone(grants)
	for _, r := range f.missing() {
		limit := from
		if !r.Limitable {
			limit = nil
		}
		if had(grants, holder, r.ID, limit) != nil {
			continue
		}
		for _, x := range extras() {
			if e := extraGrant(grants, holder, x.ID); e != nil && r.shows(x) && x.left(*e, grants) {
				gone := *e
				ends = append(ends, gone)
				grants = slices.DeleteFunc(grants, func(g grant) bool { return g.ID == gone.ID })
			}
		}
		next := grant{Role: r.ID, Is: r, User: &person{ID: holder.ID}}
		if holder.Group {
			next.User, next.Group = nil, &group{Name: holder.ID}
		}
		grants = append(grants, next)
	}
	return ends
}

// had returns the grant in force with this role and limit, or nil.
func had(grants []grant, holder entry, role string, limit *uploadsLimits) *grant {
	at := slices.IndexFunc(grants, func(g grant) bool { return g.Role == role && !g.Expired && g.of(holder) && limit.same(g.Uploads) })
	if at < 0 {
		return nil
	}
	return &grants[at]
}

// save gives the roles, and then gives or revokes the extra rights that belong to them.
func (u *ui) save(v *visit, f *grantForm, request grantRequest, holder entry, grants []grant) error {
	steps, ends := f.extraSteps(grants, holder), f.endsWith(grants, holder, request.Uploads)
	f.Ends = slices.DeleteFunc(slices.Clone(ends), func(g grant) bool { // it is given again, or this person takes it out
		return slices.ContainsFunc(steps, func(s extraStep) bool { return s.ID == g.Role && (s.wants || s.revoke) })
	})
	if slices.ContainsFunc(f.Ends, func(g grant) bool { return !slices.Contains(f.in["ends"], g.ID) }) {
		f.saved(u, several{})
		return u.drawGrantForm(v, http.StatusConflict, f)
	}

	// What was saved before with another limit or last day keeps it, so the page after this must not call it new.
	kept := slices.DeleteFunc(slices.Clone(f.Done), func(g grant) bool {
		limit := request.Uploads
		if !g.Is.Limitable || g.Is.Risk {
			limit = nil
		}
		same := g.ExpiresAt == nil && request.ExpiresAt == nil || g.ExpiresAt != nil && request.ExpiresAt != nil && g.ExpiresAt.Equal(*request.ExpiresAt)
		return same && limit.same(g.Uploads)
	})
	var failed role
	fresh := false
	give := func(r role, request grantRequest) error {
		g := grant{}
		err := v.call(http.MethodPost, "/api/v1/grants", request, &g)
		if err == nil {
			g.Role, g.Is = r.ID, r
			f.Done = append(f.Done, g)
		}
		return err
	}
	var parts []part
	for _, r := range f.missing() {
		request := request
		if request.Role, request.Version = r.ID, versionOf(f.in, r.ID); !r.Limitable {
			request.Uploads = nil
		}
		parts = append(parts, part{r.Full(), func() error {
			err := give(r, request)
			if fresh = fresh || err == nil; isRefusal(err, "already_exists") {
				if g := had(grants, holder, r.ID, request.Uploads); g != nil {
					f.there = append(f.there, *g)
				}
			}
			failed = r
			return err
		}})
	}
	done, err := saveAll(parts)
	if err != nil {
		for _, s := range steps {
			if s.give || s.revoke || slices.ContainsFunc(ends, func(g grant) bool { return g.Role == s.ID && s.wants }) {
				done.Left = append(done.Left, s.title())
			}
		}
		return u.notGiven(v, f, failed, holder, done, err)
	}

	request.Uploads, request.Version, parts = nil, nil, nil
	for _, s := range steps {
		switch {
		// With a new role, the API deletes an extra right that is left from an expired one.
		case s.give || fresh && s.wants && s.given != "":
			request.Role = s.ID
			request := request
			parts = append(parts, part{s.title(), func() error {
				err := give(role{ID: s.ID, Name: s.Name}, request)
				if isRefusal(err, "already_exists") {
					f.stays(s, grants)
				}
				return err
			}})
		case s.wants:
			f.stays(s, grants)
		case s.revoke:
			parts = append(parts, part{s.title(), func() error {
				err := v.call(http.MethodDelete, "/api/v1/grants/"+s.given, nil, nil)
				if isRefusal(err, "not_found") {
					err = nil
				}
				if err == nil {
					f.gone = append(f.gone, s.ID)
				}
				return err
			}})
		}
	}
	if len(f.Done) == 0 && len(parts) == 0 {
		f.Problem = holder.Source.full(holder.Title) + " already has " + done.Had.roles()
		return u.drawGrantForm(v, http.StatusConflict, f)
	}
	more, err := saveAll(parts)
	if err != nil {
		done.Saved, done.Left, done.Why = append(done.Saved, more.Saved...), more.Left, more.Why
		f.Problem = more.Why
		return u.notGiven(v, f, role{}, holder, done, err)
	}
	for _, g := range f.Ends {
		f.gone = append(f.gone, g.Role)
	}
	return v.goTo(f.after(holder, kept))
}

// stays notes that the holder keeps an extra right with its own last day.
func (f *grantForm) stays(s extraStep, grants []grant) {
	if at := slices.IndexFunc(grants, func(g grant) bool { return g.ID == s.given }); at >= 0 {
		f.there = append(f.there, grants[at])
	}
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
	if chosen := f.chosen(); page == "" || len(chosen) == 1 && chosen[0].ID == f.Of.ID && len(kept)+len(f.there)+len(f.gone) == 0 {
		for _, g := range slices.Concat(f.Done, f.there) {
			if g.Role == chosen[0].ID {
				return givenAddress(g.Role, g.ID)
			}
		}
		return roleAddress(chosen[0].ID)
	}
	given := slices.DeleteFunc(ids(f.Done), func(id string) bool { return slices.Contains(ids(kept), id) })
	if q := (url.Values{"given": given, "had": append(ids(kept), ids(f.there)...), "gone": f.gone}).Encode(); q != "" {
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
	for _, x := range extras() {
		has := slices.ContainsFunc(grants, func(g grant) bool { return g.Role == x.ID && !g.Expired })
		if slices.Contains(v.r.URL.Query()["gone"], x.ID) && !has {
			all.Gone = append(all.Gone, x.Name)
		}
	}
	if len(all.New)+len(all.Had)+len(all.Gone) == 0 {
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
