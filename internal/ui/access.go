package ui

import (
	"cmp"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	everyone = "local:everyone" // see access.Everyone
	service  = "service"        // the source of service accounts
)

type group struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	DisplayName *string `json:"display_name"`
}

func (g group) title() string {
	if g.Name == everyone {
		return "Everyone"
	}
	if g.DisplayName != nil {
		return visible(*g.DisplayName)
	}
	return visible(g.Name)
}

// Title is the name on a page.
func (g group) Title() string { return g.title() }

// Address is its page, empty if there is none.
func (g group) Address() string {
	if g.Name == everyone || g.ID == "" {
		return ""
	}
	return "/access/groups/" + url.PathEscape(g.ID)
}

type person struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Source   source `json:"source"`
	Username string `json:"username"` // if it is known
}

func (p person) Mark() string { return p.Source.Mark }

// Login is the username as the pages show it, next to the name. It is empty if it says nothing new.
func (p person) Login() string {
	if strings.EqualFold(p.Username, p.Name) {
		return ""
	}
	return visible(p.Username)
}

// Full is the name for a sentence.
func (p person) Full() string { return p.Source.full(visible(p.Name), p.Login()) }

// source is where a user signs in.
type source struct {
	ID   string // the issuer, or local, or service
	Mark string // says where a user is from if that is not clear. A name cannot be trusted for that. See ui.read.
}

// full is a name with what tells it from the same name of somebody else.
func (s source) full(name, login string) string {
	tells := slices.DeleteFunc([]string{login, s.Mark}, func(s string) bool { return s == "" })
	if len(tells) == 0 {
		return name
	}
	return name + " (" + strings.Join(tells, ", ") + ")"
}

func (s source) MarshalJSON() ([]byte, error) { return json.Marshal(s.ID) }

// read reads an answer of the API, or an entry that a form has sent back. It adds the marks.
func (u *ui) read(data []byte, out any) error {
	return jsonv2.Unmarshal(data, out, json.DefaultOptionsV1(), jsonv2.WithUnmarshalers(jsonv2.UnmarshalFunc(func(data []byte, s *source) error {
		err := json.Unmarshal(data, &s.ID)
		s.Mark = u.mark(s.ID)
		return err
	})))
}

// mark names the source of a user. That of the only identity provider or directory needs none.
func (u *ui) mark(id string) string {
	switch id {
	case "":
		return ""
	case "local":
		return "Local"
	case service:
		return "Service account"
	}
	name, configured := u.Providers[id]
	sources := len(u.Providers)
	if u.DirectoryName != "" {
		sources++
		if u.IsDirectory(id) {
			name, configured = u.DirectoryName, true
		}
	}
	if configured && sources == 1 {
		return ""
	}
	return visible(cmp.Or(name, id))
}

// uploads limits a releaser to the files of these groups and users.
type uploads struct {
	Groups []group  `json:"groups"`
	Users  []person `json:"users"`
}

// names is empty without a limit.
func (from *uploads) names() string {
	if from == nil {
		return ""
	}
	var names []string
	for _, g := range from.Groups {
		names = append(names, g.title())
	}
	for _, p := range from.Users {
		names = append(names, p.Full())
	}
	return list(names)
}

type grant struct {
	ID        string     `json:"id"`
	Role      string     `json:"role"`
	Group     *group     `json:"group"`
	User      *person    `json:"user"`
	Blocked   bool       `json:"blocked"` // the user is blocked, so this gives no rights
	Uploads   *uploads   `json:"uploads_from"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *person    `json:"created_by"`

	Expired bool `json:"-"`
	Is      role `json:"-"` // see named
}

// RoleName is for a sentence.
func (g grant) RoleName() string { return g.Is.Full() }

// Name is how the page calls the group or user.
func (g grant) Name() string {
	if g.User != nil {
		return visible(g.User.Name)
	}
	return g.Group.title()
}

// Address is the page of the group or user, empty for everyone.
func (g grant) Address() string {
	if g.User != nil {
		return userAddress(g.User.ID)
	}
	return g.Group.Address()
}

// Value is what the token contains, if the page shows another name.
func (g grant) Value() string {
	if g.Group != nil && g.Group.DisplayName != nil && g.Group.Name != everyone {
		return visible(g.Group.Name)
	}
	return ""
}

// From names whose uploads a releaser covers. It is empty for all.
func (g grant) From() string { return g.Uploads.names() }

func list(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func (g grant) sameHolder(other grant) bool {
	if g.User != nil {
		return other.User != nil && g.User.ID == other.User.ID
	}
	return other.Group != nil && g.Group.Name == other.Group.Name
}

func (m *me) holds(g grant) bool {
	if g.User != nil {
		return g.User.ID == m.ID
	}
	return slices.ContainsFunc(m.Groups, func(mine group) bool { return mine.Name == g.Group.Name })
}

// role is what a group or user can have.
type role struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	What        string   `json:"description"` // of a custom role. The others have their text here.
	Custom      bool     `json:"custom"`
	Permissions []string `json:"permissions"`
	Version     *int     `json:"version"` // of a custom role
	UpdatedBy   *person  `json:"updated_by"`

	Grants      []grant `json:"-"`
	ForEveryone bool    `json:"-"` // the group for everyone can get it
	Everyone    *grant  `json:"-"` // nil: they do not have it
	Limitable   bool    `json:"-"` // to the uploads of some groups and users
	NotLimited  string  `json:"-"` // what such a limit does not change
	notForAll   bool    // it contains more than the group for everyone can have
	place       int     // on the page Roles
}

// Unlimited names what a limit does not change if somebody gets the role with others: the whole role, or some of its permissions.
func (r role) Unlimited() string {
	switch {
	case !r.Limitable:
		return r.Full()
	case r.NotLimited != "":
		return r.Full() + ": " + r.NotLimited
	}
	return ""
}

// builtIn reports whether the role comes with Packstation. Its ID says so, never its name: a custom role can have the same one.
func (r role) builtIn() bool {
	return !r.Custom && slices.ContainsFunc(defaultRoles(), func(ours role) bool { return ours.ID == r.ID })
}

// Full is the name for a sentence, with the mark.
func (r role) Full() string {
	if r.builtIn() {
		return r.Name + " (built-in)"
	}
	return r.Name
}

// Mark tells a role that comes with Packstation from one of an admin. A role that the API does not know has none.
func (r role) Mark() string {
	if r.builtIn() {
		return "Built-in"
	}
	return ""
}

func byPlace(a, b role) int {
	return cmp.Or(cmp.Compare(a.place, b.place), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
}

// roles are the default roles in the order of the page, then the custom ones by name.
func (v *visit) roles() ([]role, error) {
	if v.known != nil {
		return slices.Clone(v.known), nil
	}
	var found struct {
		Items       []role  `json:"items"`
		Permissions []offer `json:"permissions"`
	}
	if err := v.call(http.MethodGet, "/api/v1/roles", nil, &found); err != nil {
		return nil, err
	}
	ours := defaultRoles()
	for i := range found.Items {
		r := &found.Items[i]
		r.Name, r.What, r.place = visible(r.Name), visible(r.What), len(ours)
		if at := slices.IndexFunc(ours, func(o role) bool { return o.ID == r.ID }); at >= 0 {
			r.What, r.ForEveryone, r.place = ours[at].What, ours[at].ForEveryone, at
		}
		var always []string
		for _, p := range flat(r.Permissions) {
			of := slices.IndexFunc(found.Permissions, func(o offer) bool { return o.ID == p.ID })
			r.notForAll = r.notForAll || of < 0 || !found.Permissions[of].Everyone
			switch {
			case of < 0 || found.Permissions[of].Everyone: // what everyone can have concerns nobody else
			case found.Permissions[of].Limitable:
				r.Limitable = r.ID != "admin"
			default:
				always = append(always, p.Text)
			}
		}
		r.NotLimited = strings.Join(always, ", ")
	}
	slices.SortStableFunc(found.Items, byPlace)
	v.known, v.offered = found.Items, found.Permissions
	return slices.Clone(v.known), nil
}

// named puts the role into each grant. One that the API does not know, for example because it was deleted since, must not be
// hidden: it comes last, with its ID.
func (v *visit) named(grants []grant) error {
	if len(grants) == 0 {
		return nil
	}
	known, err := v.roles()
	if err != nil {
		return err
	}
	for i := range grants {
		g := &grants[i]
		g.Is = role{ID: g.Role, Name: visible(g.Role), place: len(known) + 1}
		if at := slices.IndexFunc(known, func(r role) bool { return r.ID == g.Role }); at >= 0 {
			g.Is = known[at]
		}
	}
	return nil
}

// byRole sorts grants in the order of the page Roles.
func byRole(grants []grant) {
	slices.SortStableFunc(grants, func(a, b grant) int { return byPlace(a.Is, b.Is) })
}

func defaultRoles() []role {
	return []role{
		{ID: "admin", Name: "Admin", What: "Everything, including releasing files, except own uploads"},
		{ID: "releaser", Name: "Releaser", What: "Sees files, releases, rejects and revokes"},
		{ID: "submitter", Name: "Submitter", What: "Uploads files and sees their own", ForEveryone: true},
		{ID: "auditor", Name: "Auditor", What: "Reads the audit trail"},
		{ID: "security_officer", Name: "Security officer", What: "Everything a releaser can, plus the policy and the forms"},
	}
}

// revocation is the question before a role is revoked.
type revocation struct {
	grant
	Back            string // the page that asks
	LastAdmin, Mine bool
}

func (v *visit) grants() ([]grant, error) {
	grants, err := all[grant](v, "/api/v1/grants")
	if err != nil {
		return nil, err
	}
	for i, g := range grants {
		grants[i].Expired = g.ExpiresAt != nil && !g.ExpiresAt.After(v.Now())
	}
	return grants, v.named(grants)
}

// revocation says what else changes when g is revoked.
func (v *visit) revocation(g grant, grants []grant) *revocation {
	r := &revocation{grant: g, Back: "/access"}
	r.LastAdmin, r.Mine = v.losses([]grant{g}, grants)
	return r
}

// left are the grants that have an effect after some are gone.
func left(gone, grants []grant) []grant {
	return slices.DeleteFunc(slices.Clone(grants), func(o grant) bool {
		return o.Expired || slices.ContainsFunc(gone, func(g grant) bool { return g.ID == o.ID })
	})
}

// losses says whether nobody is an admin when all of gone are revoked, or else whether this person loses a role.
func (v *visit) losses(gone, grants []grant) (lastAdmin, mine bool) {
	rest := left(gone, grants)
	for _, g := range gone {
		if g.Expired {
			continue // it has no effect any more
		}
		// A service account cannot sign in to give the role back, and neither can a blocked user.
		lastAdmin = lastAdmin || g.Role == "admin" && !slices.ContainsFunc(rest, func(o grant) bool {
			return o.Role == "admin" && !o.Blocked && (o.User == nil || o.User.Source.ID != service)
		})
		mine = mine || v.me.holds(g) && !slices.ContainsFunc(rest, func(o grant) bool { return o.Role == g.Role && v.me.holds(o) })
	}
	return lastAdmin, mine && !lastAdmin
}

func (u *ui) revokeRole(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	err = v.call(http.MethodDelete, "/api/v1/grants/"+url.PathEscape(v.r.PathValue("id")), nil, nil)
	if err != nil && !isRefusal(err, "not_found") { // somebody else was faster
		return err
	}
	if id := in.Get("user"); id != "" { // the question was on their page
		return v.goTo(userAddress(id))
	}
	return v.goTo("/access")
}
