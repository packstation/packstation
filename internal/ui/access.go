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
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source source `json:"source"`
}

func (p person) Mark() string { return p.Source.Mark }

// Full is the name for a sentence.
func (p person) Full() string { return p.Source.full(visible(p.Name)) }

// source is where a user signs in.
type source struct {
	ID   string // the issuer, or local, or service
	Mark string // says where a user is from if that is not clear. A name cannot be trusted for that. See ui.read.
}

func (s source) full(name string) string {
	if s.Mark == "" {
		return name
	}
	return name + " (" + s.Mark + ")"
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
	Uploads   *uploads   `json:"uploads_from"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *person    `json:"created_by"`

	Expired  bool   `json:"-"`
	RoleName string `json:"-"`
}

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

// extra is a right that only adds something to the roles in With. In the API, it is a role of its own.
type extra struct {
	ID, Name string
	With     []string
	Ends     string // what the question says before a role is revoked, if this ends too
}

func extras() []extra {
	return []extra{
		{"self_release", "own uploads", []string{"releaser", "admin"}, "Own uploads is revoked too"},
		{"automatic_release", "automatic releases", []string{"security_officer"}, "Automatic releases is revoked too"},
	}
}

// extraOf returns the right that can come on top of a role, or nil.
func extraOf(role string) *extra {
	for _, x := range extras() {
		if slices.Contains(x.With, role) {
			return &x
		}
	}
	return nil
}

func (m *me) holds(g grant) bool {
	if g.User != nil {
		return g.User.ID == m.ID
	}
	return slices.ContainsFunc(m.Groups, func(mine group) bool { return mine.Name == g.Group.Name })
}

// role is one part of the page.
type role struct {
	ID, Name, What string
	Risk           bool
	Grants         []grant
	ForEveryone    bool   // the group for everyone can get it
	Everyone       *grant // nil: they do not have it
}

func roles() []role {
	return []role{
		{ID: "self_release", Name: "Own uploads", What: "Releases own uploads without a second review", Risk: true},
		{ID: "automatic_release", Name: "Automatic releases", What: "Decides which files are released without a person. Admins can do that too.", Risk: true},
		{ID: "admin", Name: "Admin", What: "Everything, including releasing files, except own uploads"},
		{ID: "releaser", Name: "Releaser", What: "Sees files, releases, rejects and revokes"},
		{ID: "submitter", Name: "Submitter", What: "Uploads files and sees their own", ForEveryone: true},
		{ID: "auditor", Name: "Auditor", What: "Reads the audit trail"},
		{ID: "security_officer", Name: "Security officer", What: "Changes the policy and the forms"},
	}
}

// revocation is the question before a role is revoked.
type revocation struct {
	grant
	Back            string // the page that asks
	LastAdmin, Mine bool
	Also            string // what is revoked too
}

type accessPage struct {
	Roles  []role
	Revoke *revocation
}

func (v *visit) grants() ([]grant, error) {
	grants, err := all[grant](v, "/api/v1/grants")
	for i, g := range grants {
		grants[i].Expired = g.ExpiresAt != nil && !g.ExpiresAt.After(v.Now())
	}
	return grants, err
}

func (u *ui) showAccess(v *visit) error {
	grants, err := v.grants()
	if err != nil {
		return err
	}
	page := accessPage{Roles: roles()}
	for i := range grants {
		g := &grants[i]
		at := slices.IndexFunc(page.Roles, func(r role) bool { return r.ID == g.Role })
		if at < 0 { // a role that this page does not know yet must not be hidden
			page.Roles = append(page.Roles, role{ID: g.Role, Name: g.Role})
			at = len(page.Roles) - 1
		}
		r := &page.Roles[at]
		g.RoleName = r.Name
		if r.ForEveryone && g.Group != nil && g.Group.Name == everyone && !g.Expired {
			r.Everyone = g
		} else {
			r.Grants = append(r.Grants, *g)
		}
	}
	// These parts warn. They say nothing while nobody has the right.
	page.Roles = slices.DeleteFunc(page.Roles, func(r role) bool { return r.Risk && len(r.Grants) == 0 })
	for i := range page.Roles {
		slices.SortStableFunc(page.Roles[i].Grants, func(a, b grant) int { return strings.Compare(strings.ToLower(a.Name()), strings.ToLower(b.Name())) })
	}
	if id := v.r.URL.Query().Get("revoke"); id != "" {
		if at := slices.IndexFunc(grants, func(g grant) bool { return g.ID == id }); at >= 0 {
			page.Revoke = v.revocation(grants[at], grants)
		}
	}
	return v.show(http.StatusOK, "access", "Roles", page)
}

// revocation says what else changes when g is revoked.
func (v *visit) revocation(g grant, grants []grant) *revocation {
	r := &revocation{grant: g, Back: "/access"}
	if g.Expired {
		return r // it has no effect any more
	}
	others := func(also func(grant) bool) bool {
		return slices.ContainsFunc(grants, func(o grant) bool { return o.ID != g.ID && !o.Expired && also(o) })
	}
	if x := extraOf(g.Role); x != nil && others(func(o grant) bool { return o.Role == x.ID && o.sameHolder(g) }) &&
		!others(func(o grant) bool { return slices.Contains(x.With, o.Role) && o.sameHolder(g) }) {
		r.Also = x.Ends
	}
	// A service account cannot sign in to give the role back.
	r.LastAdmin = g.Role == "admin" && !others(func(o grant) bool { return o.Role == "admin" && (o.User == nil || o.User.Source.ID != service) })
	r.Mine = !r.LastAdmin && v.me.holds(g) && !others(func(o grant) bool { return o.Role == g.Role && v.me.holds(o) })
	return r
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

// allowEveryone lets the group for everyone upload files.
func (u *ui) allowEveryone(v *visit) error {
	err := v.call(http.MethodPost, "/api/v1/grants", map[string]string{"role": "submitter", "group": everyone}, nil)
	if err != nil && !isRefusal(err, "already_exists") {
		return err
	}
	return v.goTo("/access")
}
