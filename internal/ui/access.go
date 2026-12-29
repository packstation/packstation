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
	Blocked   bool       `json:"blocked"` // the user is blocked, so this gives no rights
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

// role is what a group or user can have. Own uploads and automatic releases are shown like one.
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

func (v *visit) grants() ([]grant, error) {
	grants, err := all[grant](v, "/api/v1/grants")
	for i, g := range grants {
		grants[i].Expired = g.ExpiresAt != nil && !g.ExpiresAt.After(v.Now())
	}
	return grants, err
}

// revocation says what else changes when g is revoked.
func (v *visit) revocation(g grant, grants []grant) *revocation {
	r := &revocation{grant: g, Back: "/access"}
	r.Also = alsoLost(g, []grant{g}, grants)
	r.LastAdmin, r.Mine = v.losses([]grant{g}, grants)
	return r
}

// left are the grants that have an effect after some are gone.
func left(gone, grants []grant) []grant {
	return slices.DeleteFunc(slices.Clone(grants), func(o grant) bool {
		return o.Expired || slices.ContainsFunc(gone, func(g grant) bool { return g.ID == o.ID })
	})
}

// alsoLost names the right that ends for the holder of g when all of gone are revoked, and is empty without one.
func alsoLost(g grant, gone, grants []grant) string {
	x, rest := extraOf(g.Role), left(gone, grants)
	if g.Expired || x == nil || !slices.ContainsFunc(rest, func(o grant) bool { return o.Role == x.ID && o.sameHolder(g) }) ||
		slices.ContainsFunc(rest, func(o grant) bool { return slices.Contains(x.With, o.Role) && o.sameHolder(g) }) {
		return ""
	}
	return x.Ends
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
