package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const localGroup = "local:" // what the names of the groups of Packstation start with

// knownGroup is a group on its own pages.
type knownGroup struct {
	ID string `json:"id"`
	group
	Kind   string   `json:"kind"`
	Seen   bool     `json:"seen"`
	UsedBy []string `json:"used_by"`
}

// Local reports whether the members are chosen in Packstation.
func (g knownGroup) Local() bool { return g.Kind == "packstation" }

func (g knownGroup) Everyone() bool { return g.Name == everyone }

// Named reports whether the title is not the name in tokens.
func (g knownGroup) Named() bool { return g.Everyone() || g.DisplayName != nil }

func (g knownGroup) Title() string { return g.title() }

// groupForm adds a group.
type groupForm struct {
	Directory                 bool
	Name, NameError           string
	DisplayName, DisplayError string
}

// nameForm changes the display name of a group.
type nameForm struct {
	knownGroup
	Search, Back      string
	Text, Error, Lead string
}

const mostGroups = 200 // on one page

type groupsPage struct {
	Search  string
	Parts   []groupPart
	More    bool
	Add     *groupForm
	Naming  *nameForm
	AddLink string
}

type groupPart struct {
	Name, What string
	Groups     []knownGroup
}

func groupsAddress(search string, more ...string) string {
	q := url.Values{}
	if search != "" {
		q.Set("q", search)
	}
	for pair := range slices.Chunk(more, 2) {
		q.Set(pair[0], pair[1])
	}
	if len(q) == 0 {
		return "/access/groups"
	}
	return "/access/groups?" + q.Encode()
}

// NameLink opens the question for a new display name.
func (p groupsPage) NameLink(g knownGroup) string { return groupsAddress(p.Search, "name", g.ID) }

// Back is the page without a question.
func (p groupsPage) Back() string { return groupsAddress(p.Search) }

func (u *ui) showGroups(v *visit) error {
	q := v.r.URL.Query()
	page := groupsPage{Search: strings.TrimSpace(q.Get("q"))}
	if q.Has("add") {
		page.Add = &groupForm{}
	}
	return u.drawGroups(v, http.StatusOK, page, q.Get("name"))
}

// drawGroups shows the list. naming is the ID of a group whose display name is asked for.
func (u *ui) drawGroups(v *visit, status int, page groupsPage, naming string) error {
	path := "/api/v1/groups"
	if utf8.RuneCountInString(page.Search) >= 2 { // the API needs two characters
		path += "?" + url.Values{"q": {page.Search}}.Encode()
	}
	groups, err := all[knownGroup](v, path)
	if err != nil {
		return err
	}
	slices.SortStableFunc(groups, func(a, b knownGroup) int {
		first := func(g knownGroup) int {
			if g.Everyone() {
				return 0
			}
			return 1
		}
		return cmp.Or(first(a)-first(b), strings.Compare(strings.ToLower(a.Title()), strings.ToLower(b.Title())))
	})
	page.AddLink = groupsAddress(page.Search, "add", "")
	local, directory := groupPart{Name: "Packstation groups", What: "You choose the members"}, groupPart{Name: "Directory groups", What: "Single sign-on decides who is in them"}
	for _, g := range groups {
		if naming != "" && g.ID == naming && page.Naming == nil && !g.Everyone() {
			page.Naming = u.newNameForm(g, page.Back()+"#"+g.ID, page.Search)
		}
		part := &directory
		if g.Local() {
			part = &local
		}
		if len(part.Groups) == mostGroups {
			page.More = true
			continue
		}
		part.Groups = append(part.Groups, g)
	}
	for _, part := range []groupPart{local, directory} {
		if len(part.Groups) > 0 {
			page.Parts = append(page.Parts, part)
		}
	}
	return v.show(status, "groups", "Groups", page)
}

func (u *ui) newNameForm(g knownGroup, back, search string) *nameForm {
	f := &nameForm{knownGroup: g, Back: back, Search: search, Lead: "Name this group"}
	if g.DisplayName != nil {
		f.Text, f.Lead = *g.DisplayName, "Rename this group"
	}
	return f
}

func (v *visit) form() (url.Values, error) {
	if err := v.r.ParseForm(); err != nil {
		return nil, &refusal{Status: http.StatusBadRequest, Code: "bad_request", Message: "The form is too large or cannot be read."}
	}
	_ = http.NewResponseController(v.w).SetReadDeadline(time.Time{}) // the answer may take longer, and the connection goes on
	return v.r.PostForm, nil
}

func (u *ui) addGroup(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := &groupForm{Directory: in.Get("kind") == "directory", Name: strings.TrimSpace(in.Get("name")), DisplayName: strings.TrimSpace(in.Get("display_name"))}
	name := f.Name
	switch isLocal := strings.HasPrefix(strings.ToLower(name), localGroup); {
	case f.Directory && isLocal:
		f.NameError = "Only names of Packstation groups start with local:"
	case !f.Directory:
		if isLocal {
			name = name[len(localGroup):]
		}
		f.Name, name = name, localGroup+name
	}
	if f.Name == "" {
		f.NameError = "Enter the name"
	}
	var made knownGroup
	if f.NameError == "" {
		request := map[string]string{"name": name}
		if f.DisplayName != "" {
			request["display_name"] = f.DisplayName
		}
		err = v.call(http.MethodPost, "/api/v1/groups", request, &made)
		if err == nil {
			if made.Local() {
				return v.goTo("/access/groups/" + url.PathEscape(made.ID))
			}
			return v.goTo("/access/groups#" + made.ID)
		}
		if isRefusal(err, "already_exists") {
			f.NameError = "This group exists already"
		} else if no := invalidFields(err); no != nil {
			f.NameError, f.DisplayError = no["name"], no["display_name"]
		}
		if f.NameError == "" && f.DisplayError == "" {
			return err
		}
	}
	return u.drawGroups(v, http.StatusUnprocessableEntity, groupsPage{Add: f}, "")
}

// invalidFields returns what the API has against each field, or nil if err is something else.
func invalidFields(err error) map[string]string {
	var no *refusal
	if !errors.As(err, &no) || no.Code != "invalid" {
		return nil
	}
	wrong := map[string]string{}
	for _, f := range no.Fields {
		wrong[f.Field] = f.Message
	}
	return wrong
}

func (v *visit) readGroup() (knownGroup, error) {
	var g knownGroup
	err := v.call(http.MethodGet, "/api/v1/groups/"+url.PathEscape(v.r.PathValue("id")), nil, &g)
	return g, err
}

func (u *ui) nameGroup(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	g, err := v.readGroup()
	if err != nil {
		return err
	}
	text, search := strings.TrimSpace(in.Get("display_name")), in.Get("q")
	back := groupsAddress(search) + "#" + g.ID
	if g.Local() {
		back = "/access/groups/" + url.PathEscape(g.ID)
	}
	request := map[string]*string{"display_name": nil} // removes it
	if text != "" {
		request["display_name"] = &text
	}
	err = v.call(http.MethodPatch, "/api/v1/groups/"+url.PathEscape(g.ID), request, nil)
	if err == nil {
		return v.goTo(back)
	}
	wrong := invalidFields(err)["display_name"]
	if wrong == "" {
		return err
	}
	f := u.newNameForm(g, back, search)
	f.Text, f.Error = text, wrong
	if g.Local() {
		return u.drawGroup(v, http.StatusUnprocessableEntity, groupPage{knownGroup: g, Naming: f})
	}
	return u.drawGroups(v, http.StatusUnprocessableEntity, groupsPage{Search: search, Naming: f}, "")
}

type member struct {
	ID    string      `json:"id"`
	User  *user       `json:"user"`
	Group *knownGroup `json:"group"`

	Own bool `json:"-"` // removing it takes the admin role from the person who looks at the page
}

// Name is what the page calls the member.
func (m member) Name() string {
	if m.User != nil {
		return visible(m.User.Name)
	}
	return m.Group.Title()
}

// is reports whether m belongs to this group through the member.
func (m *me) is(one member) bool {
	if one.User != nil {
		return one.User.ID == m.ID
	}
	return slices.ContainsFunc(m.Groups, func(mine group) bool { return mine.Name == one.Group.Name })
}

// use is a place that names a group.
type use struct{ Text, Link string }

type groupPage struct {
	knownGroup
	Members []member
	Uses    []use
	Add     picker
	Naming  *nameForm
	Remove  *member // the question before it is removed
	Delete  bool
	InUse   string // why it cannot be deleted
}

func (g groupPage) Address() string { return "/access/groups/" + url.PathEscape(g.ID) }

func newMember() picker {
	return picker{Name: "who", Label: "Add a user or a directory group", Finds: "members", One: true}
}

func (u *ui) showGroup(v *visit) error {
	g, err := v.readGroup()
	if err != nil {
		return err
	}
	if !g.Local() || g.Everyone() { // the members of these are not chosen here
		return v.goTo("/access/groups#" + g.ID)
	}
	page := groupPage{knownGroup: g, Add: newMember(), Delete: v.r.URL.Query().Has("delete")}
	if v.r.URL.Query().Has("rename") {
		page.Naming = u.newNameForm(g, page.Address(), "")
	}
	return u.drawGroup(v, http.StatusOK, page)
}

func (u *ui) drawGroup(v *visit, status int, page groupPage) error {
	if page.Add.Name == "" {
		page.Add = newMember()
	}
	members, err := all[member](v, "/api/v1/groups/"+url.PathEscape(page.ID)+"/members")
	if err != nil {
		return err
	}
	page.Members = members
	grants, err := v.grants()
	if err != nil {
		return err
	}
	v.markOwn(&page, grants)
	if at := slices.IndexFunc(page.Members, func(m member) bool { return m.ID == v.r.URL.Query().Get("remove") }); at >= 0 {
		page.Remove = &page.Members[at]
	}
	for _, g := range grants {
		at := slices.IndexFunc(roles(), func(r role) bool { return r.ID == g.Role })
		if at < 0 || g.Expired {
			continue
		}
		name := roles()[at].Name
		if g.Group != nil && g.Group.Name == page.Name {
			if from := g.From(); from != "" {
				name += ", uploads from " + from
			}
			page.Uses = append(page.Uses, use{name, "/access#" + g.ID})
		} else if g.Uploads != nil && slices.ContainsFunc(g.Uploads.Groups, func(from group) bool { return from.Name == page.Name }) {
			page.Uses = append(page.Uses, use{name + " of " + g.Name() + ", for uploads from this group", "/access#" + g.ID})
		}
	}
	for _, by := range page.UsedBy {
		if text := map[string]string{"policy": "Policy", "release": "Active releases", "service_account": "Service accounts, as responsible"}[by]; text != "" {
			page.Uses = append(page.Uses, use{Text: text})
		}
	}
	return v.show(status, "group", page.Title(), page)
}

// markOwn finds the member through which this person is an admin, if there is no other way in which they are one.
func (v *visit) markOwn(page *groupPage, grants []grant) {
	here := false
	for _, g := range grants {
		if g.Role != "admin" || g.Expired || !v.me.holds(g) {
			continue
		}
		if g.Group == nil || g.Group.Name != page.Name {
			return
		}
		here = true
	}
	own := -1
	for i, m := range page.Members {
		if v.me.is(m) {
			if own >= 0 {
				return // the other one stays
			}
			own = i
		}
	}
	if !here || own < 0 {
		return
	}
	page.Members[own].Own = true
}

func (u *ui) addMember(v *visit) error {
	if _, err := v.form(); err != nil {
		return err
	}
	g, err := v.readGroup()
	if err != nil {
		return err
	}
	page := groupPage{knownGroup: g, Add: newMember()}
	p := &page.Add
	if err := v.readPicker(p); err != nil {
		return err
	}
	if len(p.Chosen) == 0 {
		if p.Error == "" {
			p.Error = "Choose a user or a group"
		}
		return u.drawGroup(v, http.StatusUnprocessableEntity, page)
	}
	who, request := p.Chosen[0], map[string]string{}
	if who.Group {
		request["group"] = who.ID
	} else {
		request["user_id"] = who.ID
	}
	err = v.call(http.MethodPost, "/api/v1/groups/"+url.PathEscape(g.ID)+"/members", request, nil)
	if err == nil {
		return v.goTo(page.Address() + "#who") // for the next one
	}
	var no *refusal
	if !errors.As(err, &no) {
		return err
	}
	switch wrong := invalidFields(err); {
	case no.Code == "already_exists":
		p.Error = who.Title + " is a member already"
	case no.Code == "limit_reached":
		p.Error = no.Message
	case wrong != nil:
		p.Error = cmp.Or(wrong["user_id"], wrong["group"], no.Message)
	default:
		return err
	}
	p.Chosen = nil
	return u.drawGroup(v, no.Status, page)
}

func (u *ui) removeMember(v *visit) error {
	address := "/groups/" + url.PathEscape(v.r.PathValue("id"))
	err := v.call(http.MethodDelete, "/api/v1"+address+"/members/"+url.PathEscape(v.r.PathValue("member")), nil, nil)
	if err != nil && !isRefusal(err, "not_found") { // somebody else was faster
		return err
	}
	return v.goTo("/access" + address + "#who")
}

func (u *ui) deleteGroup(v *visit) error {
	err := v.call(http.MethodDelete, "/api/v1/groups/"+url.PathEscape(v.r.PathValue("id")), nil, nil)
	if err == nil || isRefusal(err, "not_found") {
		return v.goTo("/access/groups")
	}
	if !isRefusal(err, "in_use") {
		return err
	}
	var no *refusal
	errors.As(err, &no)
	g, err := v.readGroup()
	if err != nil {
		return err
	}
	return u.drawGroup(v, http.StatusConflict, groupPage{knownGroup: g, Delete: true, InUse: no.Message})
}
