package ui

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// blocking says whether a user is blocked, and who did it.
type blocking struct {
	Blocked   bool       `json:"blocked"`
	BlockedAt *time.Time `json:"blocked_at"`
	BlockedBy *person    `json:"blocked_by"` // nil: a command on the host
}

// localUser is a user who signs in with a password of Packstation.
type localUser struct {
	user
	blocking
	Username   string     `json:"username"`
	SamePerson *person    `json:"same_person"`
	State      string     `json:"state"`
	SetupEnds  *time.Time `json:"setup_code_expires_at"`
	LastUsed   *time.Time `json:"last_used_at"`
}

func userAddress(id string) string { return "/access/users/" + url.PathEscape(id) }

func (l localUser) Address() string { return userAddress(l.ID) }

func (l localUser) Waiting() bool { return l.State == "not_set_up" }

func place(destination string) string {
	if destination == "main" {
		return "Main"
	}
	return visible(destination)
}

func (u *ui) setupEnded(l localUser) bool { return l.SetupEnds != nil && !l.SetupEnds.After(u.Now()) }

func (u *ui) conditionOf(l localUser) *condition {
	switch {
	case l.Blocked:
		return &condition{"slash", "stop", "Blocked"}
	case l.Waiting() && u.setupEnded(l):
		return &condition{"warn", "wait", "Setup code expired"}
	case l.Waiting():
		return &condition{"clock", "", "Not set up yet"}
	}
	return nil
}

type userRow struct {
	localUser
	Condition *condition
}

type usersPage struct {
	Search   string
	Methods  methods
	Local    []userRow
	Provider []user // only those who match, because there can be very many
	More     bool   // and not all of these
	Asked    bool   // the search is long enough for the API
	Add      *userForm
}

func (u *ui) showUsers(v *visit) error {
	return u.drawUsers(v, http.StatusOK, usersPage{Search: strings.TrimSpace(v.r.URL.Query().Get("q"))})
}

func (u *ui) drawUsers(v *visit, status int, page usersPage) error {
	page.Asked = utf8.RuneCountInString(page.Search) >= 2
	locals, err := all[localUser](v, "/api/v1/local-users")
	if err != nil {
		return err
	}
	if page.Methods, err = v.methods(); err != nil {
		return err
	}
	if page.Asked {
		search := func(source string) string {
			return "/api/v1/users?" + url.Values{"q": {page.Search}, "source": {source}}.Encode()
		}
		found, err := all[user](v, search("local"))
		if err != nil {
			return err
		}
		locals = slices.DeleteFunc(locals, func(l localUser) bool {
			return !slices.ContainsFunc(found, func(p user) bool { return p.ID == l.ID })
		})
		var first struct {
			Items []user  `json:"items"`
			Next  *string `json:"next_cursor"`
		}
		if err := v.call(http.MethodGet, search("provider")+"&limit=200", nil, &first); err != nil {
			return err
		}
		page.Provider, page.More = first.Items, first.Next != nil
	}
	slices.SortStableFunc(locals, func(a, b localUser) int { return byName(a.user, b.user) })
	slices.SortStableFunc(page.Provider, byName)
	for _, l := range locals {
		page.Local = append(page.Local, userRow{l, u.conditionOf(l)})
	}
	return v.show(status, "users", "Users", page)
}

func byName(a, b user) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) }

// userForm creates or changes a local user.
type userForm struct {
	Of                      *localUser // the one that changes
	Username, UsernameError string
	Name, NameError         string
	Email, EmailError       string
	AskSame                 bool   // there can be another account
	Same                    string // no or yes
	SameError               string
	Person                  picker
	firstRole
}

func (f *userForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"name", f.NameError}, {"username", f.UsernameError}, {"email", f.EmailError}, {"alone", f.SameError}, {f.Person.Name, f.Person.Error}, {"role", f.RoleError}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return all
}

func (v *visit) newUserForm(of *localUser) (*userForm, error) {
	m, err := v.methods()
	if err != nil {
		return nil, err
	}
	if of == nil && !m.Local {
		return nil, &refusal{Status: http.StatusNotFound, Code: "not_found"}
	}
	return &userForm{
		Of: of, AskSame: m.Provider || of != nil && of.SamePerson != nil,
		Person:    picker{Name: "same_person", Label: "User", Finds: "provider", One: true},
		firstRole: firstRole{Roles: assignable()},
	}, nil
}

func (u *ui) showUserForm(v *visit) error {
	f, err := v.newUserForm(nil)
	if err != nil {
		return err
	}
	return u.drawUsers(v, http.StatusOK, usersPage{Add: f})
}

func (v *visit) readLocalUser() (localUser, error) {
	var l localUser
	err := v.call(http.MethodGet, "/api/v1/local-users/"+url.PathEscape(v.r.PathValue("id")), nil, &l)
	return l, err
}

func (u *ui) showUserChange(v *visit) error {
	l, err := v.readLocalUser()
	if err != nil {
		return err
	}
	f, err := v.newUserForm(&l)
	if err != nil {
		return err
	}
	f.Name, f.Email, f.Same = l.Name, l.Email, "no"
	if p := l.SamePerson; p != nil {
		f.Same, f.Person.Chosen = "yes", []entry{{ID: p.ID, Title: visible(p.Name), Source: p.Source}}
	}
	return u.drawUser(v, http.StatusOK, userPage{localUser: l, Edit: f})
}

func (u *ui) createUser(v *visit) error { return u.saveUser(v, nil) }

func (u *ui) changeUser(v *visit) error {
	l, err := v.readLocalUser()
	if err != nil {
		return err
	}
	return u.saveUser(v, &l)
}

func (u *ui) saveUser(v *visit, of *localUser) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f, err := v.newUserForm(of)
	if err != nil {
		return err
	}
	f.Name, f.Email, f.Same = strings.TrimSpace(in.Get("name")), strings.TrimSpace(in.Get("email")), in.Get("same")
	if err := v.readPicker(&f.Person); err != nil {
		return err
	}
	if of == nil {
		if f.Username = strings.TrimSpace(in.Get("username")); f.Username == "" {
			f.UsernameError = "Enter a username"
		}
		f.read(in)
	}
	if f.Name == "" {
		f.NameError = "Enter a name"
	}
	switch {
	case !f.AskSame, f.Same == "no":
		f.Person.Error = ""
	case f.Same != "yes":
		f.SameError, f.Person.Error = "Choose if there is another account", ""
	case len(f.Person.Chosen) == 0:
		f.Person.Error = cmp.Or(f.Person.Error, "Choose a user")
	}
	again := func(status int) error {
		if of == nil {
			return u.drawUsers(v, status, usersPage{Add: f})
		}
		return u.drawUser(v, status, userPage{localUser: *of, Edit: f})
	}
	if len(f.Mistakes()) > 0 {
		return again(http.StatusUnprocessableEntity)
	}

	request := map[string]any{"name": f.Name}
	method, path := http.MethodPost, "/api/v1/local-users"
	if of == nil {
		request["username"] = f.Username
	} else {
		method, path = http.MethodPatch, path+"/"+url.PathEscape(of.ID)
		request["email"], request["same_person"] = nil, nil // takes them away
	}
	if f.Email != "" {
		request["email"] = f.Email
	}
	if f.AskSame && f.Same == "yes" {
		request["same_person"] = f.Person.Chosen[0].ID
	}
	var saved struct {
		localUser
		SetupCode string `json:"setup_code"`
	}
	err = v.call(method, path, request, &saved)
	switch {
	case err == nil && of == nil:
		return u.showCode(v, userPage{localUser: saved.localUser, Shown: saved.SetupCode, NoRole: !u.giveFirst(v, f.firstRole, saved.ID)})
	case err == nil:
		return v.goTo(saved.Address())
	case isRefusal(err, "already_exists"):
		f.UsernameError = "This username is taken or was used before"
		return again(http.StatusConflict)
	}
	for name, text := range invalidFields(err) {
		switch name {
		case "username":
			f.UsernameError = text
		case "name":
			f.NameError = text
		case "email":
			f.EmailError = text
		case "same_person":
			f.Person.Error = text
		}
	}
	if len(f.Mistakes()) == 0 {
		return err
	}
	return again(http.StatusUnprocessableEntity)
}

type userPage struct {
	localUser
	Expired bool // the setup code
	Access  userAccess
	Codes   bool // setup codes can be created
	Shown   string
	NoRole  bool // the user is there, but the role is not
	Alone   bool // nothing else could be read
	Edit    *userForm
	Renew   bool // the questions
	Block   bool
	Self    bool
}

// userAccess is what a user can do now, and why.
type userAccess struct {
	User person `json:"user"`
	blocking
	Groups   []group    `json:"groups"`
	GroupsAt *time.Time `json:"groups_as_of"` // the groups of single sign-on are only known from a token
	Grants   []grant    `json:"grants"`       // sorted by role, in the order of the page Roles

	Uses   []use       `json:"-"`
	Events string      `json:"-"` // what they did, empty: this person cannot read it
	Revoke *revocation `json:"-"` // the question
}

// Names lists the groups. Everyone is left out, because it says nothing about one user.
func (a userAccess) Names() []string {
	var names []string
	for _, g := range a.Groups {
		if g.Name != everyone {
			names = append(names, g.title())
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return names
}

func (v *visit) accessOf(id string) (userAccess, error) {
	var a userAccess
	if err := v.call(http.MethodGet, "/api/v1/users/"+url.PathEscape(id)+"/access", nil, &a); err != nil {
		return a, err
	}
	var sorted []grant
	for _, r := range roles() {
		for _, g := range a.Grants {
			if g.Role != r.ID {
				continue
			}
			g.RoleName = r.Name
			sorted = append(sorted, g)
			text := r.Name
			if from := g.From(); from != "" {
				text += ", uploads from " + from
			}
			if g.Group != nil {
				text += ", through " + g.Group.title()
			}
			if g.ExpiresAt != nil {
				text += ", until " + v.until(*g.ExpiresAt)
			}
			a.Uses = append(a.Uses, use{text, "/access#" + g.ID})
		}
	}
	a.Grants = sorted
	if v.me.can("audit:read") {
		a.Events = auditLink(url.Values{"actor": {a.User.Name}, "actor_name": {a.User.Name}}, "actor_id", id)
	}
	err := v.askRevoke(&a)
	return a, err
}

// askRevoke puts the question before one of the user's own roles is revoked on their page.
func (v *visit) askRevoke(a *userAccess) error {
	id := v.r.URL.Query().Get("revoke")
	at := slices.IndexFunc(a.Grants, func(g grant) bool { return g.ID == id && g.User != nil })
	if at < 0 {
		return nil
	}
	all, err := v.grants()
	if err != nil {
		return err
	}
	a.Revoke = v.revocation(a.Grants[at], all)
	a.Revoke.Back = userAddress(a.Grants[at].User.ID)
	return nil
}

// otherPage is the page of a user who is not a local user.
type otherPage struct {
	person
	blocking
	Access userAccess
	Block  bool // the question
	Self   bool
}

func (p otherPage) Address() string { return userAddress(p.ID) }

// showOther shows a user who is not a local user.
func (u *ui) showOther(v *visit) error {
	a, err := v.accessOf(v.r.PathValue("id"))
	if err != nil {
		return err
	}
	if a.User.Source == service {
		return v.goTo(account{person: a.User}.Address())
	}
	page := otherPage{person: a.User, blocking: a.blocking, Access: a, Block: v.r.URL.Query().Has("block") && !a.Blocked, Self: a.User.ID == v.me.ID}
	return v.show(http.StatusOK, "access-of", visible(a.User.Name), page)
}

func (u *ui) showUser(v *visit) error {
	l, err := v.readLocalUser()
	if isRefusal(err, "not_found") {
		return u.showOther(v)
	}
	if err != nil {
		return err
	}
	q := v.r.URL.Query()
	return u.drawUser(v, http.StatusOK, userPage{localUser: l, Renew: q.Has("code") && !l.Blocked, Block: q.Has("block") && !l.Blocked})
}

func (u *ui) drawUser(v *visit, status int, page userPage) error {
	m, err := v.methods()
	if err != nil {
		return err
	}
	if page.Access, err = v.accessOf(page.ID); err != nil {
		return err
	}
	page.Codes, page.Renew, page.Self = m.Local, page.Renew && m.Local, page.ID == v.me.ID
	page.Expired = u.setupEnded(page.localUser)
	return v.show(status, "user", visible(page.Name), page)
}

// showCode shows the page of a user with a new setup code.
func (u *ui) showCode(v *visit, page userPage) error {
	// This is the only answer with the code, so it has to come even if the rest of the page does not.
	if err := u.drawUser(v, http.StatusOK, page); err != nil {
		u.Log.Warn("page after a new setup code", "error", err)
		page.Alone = true
		return v.show(http.StatusOK, "user", visible(page.Name), page)
	}
	return nil
}

func (u *ui) renewCode(v *visit) error {
	l, err := v.readLocalUser()
	if err != nil {
		return err
	}
	var created struct {
		SetupCode string     `json:"setup_code"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := v.call(http.MethodPost, "/api/v1/local-users/"+url.PathEscape(l.ID)+"/setup-code", nil, &created); err != nil {
		return err
	}
	l.State, l.SetupEnds = "not_set_up", created.ExpiresAt
	return u.showCode(v, userPage{localUser: l, Shown: created.SetupCode})
}

func (u *ui) blockUser(blocked bool) func(*visit) error {
	return func(v *visit) error {
		id := v.r.PathValue("id")
		if err := v.call(http.MethodPatch, "/api/v1/users/"+url.PathEscape(id), map[string]bool{"blocked": blocked}, nil); err != nil {
			return err
		}
		return v.goTo(userAddress(id))
	}
}
