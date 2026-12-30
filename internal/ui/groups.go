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

const localGroup = "local:" // what the names of the groups of Packstation start with

// knownGroup is a group on its own pages.
type knownGroup struct {
	group
	Kind   string   `json:"kind"`
	Seen   bool     `json:"seen"`
	UsedBy []string `json:"used_by"`
	Count  *int     `json:"member_count"` // nil: Packstation does not know all of them
	Grants []grant  `json:"grants"`

	Roles []held `json:"-"`
}

// Local reports whether the members are chosen in Packstation.
func (g knownGroup) Local() bool { return g.Kind == "packstation" }

func (g knownGroup) Everyone() bool { return g.Name == everyone }

// Named reports whether the title is not the name in tokens.
func (g knownGroup) Named() bool { return g.Everyone() || g.DisplayName != nil }

// groupForm adds a group.
type groupForm struct {
	Directory                 bool
	Name, NameError           string
	DisplayName, DisplayError string
}

// nameForm changes the display name of a group.
type nameForm struct {
	knownGroup
	Text, Error, Lead string
}

type groupsPage struct {
	listing
	Groups    []knownGroup
	Add       *groupForm
	Directory string       // the name of the LDAP directory, empty: there is none
	Added     []knownGroup // from the directory, just now
	Rest      int          // added groups that are not in Added
}

func (u *ui) showGroups(v *visit) error {
	var page groupsPage
	if v.r.URL.Query().Has("add") {
		page.Add = &groupForm{}
	}
	return u.drawGroups(v, http.StatusOK, page)
}

func (u *ui) drawGroups(v *visit, status int, page groupsPage) error {
	groups, err := all[knownGroup](v, "/api/v1/groups")
	if err != nil {
		return err
	}
	slices.SortStableFunc(groups, func(a, b knownGroup) int {
		first := func(g knownGroup) int {
			switch {
			case g.Everyone():
				return 0
			case g.Local():
				return 1
			}
			return 2
		}
		return cmp.Or(first(a)-first(b), strings.Compare(strings.ToLower(a.Title()), strings.ToLower(b.Title())))
	})
	if page.Directory, err = v.directory(); err != nil {
		return err
	}
	q := v.r.URL.Query()
	for _, g := range groups {
		if slices.Contains(q["added"], g.Name) {
			page.Added = append(page.Added, g)
		}
	}
	page.Rest, _ = strconv.Atoi(q.Get("more"))
	page.listing = v.list("/access/groups", "Name", "groups")
	groups = cut(&page.listing, groups, func(g knownGroup) []string { return []string{g.Title(), g.Name} })
	for i, g := range groups {
		if err := v.named(g.Grants); err != nil {
			return err
		}
		groups[i].Roles = u.held(g.Grants, func(one grant) bool { return one.Group != nil && one.Group.Name == g.Name })
	}
	page.Groups = groups
	return v.show(status, "groups", "Groups", page)
}

func newNameForm(g knownGroup) *nameForm {
	f := &nameForm{knownGroup: g, Lead: "Name this group"}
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
			return v.goTo("/access/groups/" + url.PathEscape(made.ID))
		}
		var no *refusal
		if isRefusal(err, "already_exists") {
			f.NameError = "This group exists already"
		} else if isRefusal(err, "previous_directory") && errors.As(err, &no) {
			f.NameError = no.Message
		} else if no := invalidFields(err); no != nil {
			f.NameError, f.DisplayError = no["name"], no["display_name"]
		}
		if f.NameError == "" && f.DisplayError == "" {
			return err
		}
	}
	return u.drawGroups(v, http.StatusUnprocessableEntity, groupsPage{Add: f})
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
	if g.Everyone() { // it has no page
		return v.goTo("/access/groups")
	}
	text := strings.TrimSpace(in.Get("display_name"))
	request := map[string]*string{"display_name": nil} // removes it
	if text != "" {
		request["display_name"] = &text
	}
	err = v.call(http.MethodPatch, "/api/v1/groups/"+url.PathEscape(g.ID), request, nil)
	if err == nil {
		return v.goTo(g.Address())
	}
	wrong := invalidFields(err)["display_name"]
	if wrong == "" {
		return err
	}
	f := newNameForm(g)
	f.Text, f.Error = text, wrong
	return u.drawGroup(v, http.StatusUnprocessableEntity, groupPage{knownGroup: g, Naming: f})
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
		return m.User.Full()
	}
	return m.Group.Title()
}

// who is the ID of the user, or the name of the group.
func (m member) who() string {
	if m.User != nil {
		return m.User.ID
	}
	return m.Group.Name
}

// Marked reports whether this member was just added.
func (p groupPage) Marked(m member) bool { return slices.Contains(p.Added, m.ID) }

// is reports whether m belongs to this group through the member.
func (m *me) is(one member) bool {
	if one.User != nil {
		return one.User.ID == m.ID
	}
	return slices.ContainsFunc(m.Groups, func(mine group) bool { return mine.Name == one.Group.Name })
}

// use is a place that names a group.
type use struct {
	Text, Link string
	Risks      []permission // of the role that the members get
}

type groupPage struct {
	knownGroup
	listing // of the members
	Members []member
	Added   []string  // the IDs of the members that were just added
	Done    *allSaved // the same in words
	Partly  *several
	People  []listedUser // who was in this directory group at their last sign-in
	Uses    []use
	Add     picker
	Naming  *nameForm
	From    string  // the name of the LDAP directory, if the group is from there
	Remove  *member // the question before it is removed
	Delete  bool
	InUse   string // why it cannot be deleted
	Given   *allSaved
}

func newMember() picker {
	return picker{Name: "who", Label: "Add users or directory groups", Finds: "members", Offers: true}
}

func (u *ui) showGroup(v *visit) error {
	g, err := v.readGroup()
	if err != nil {
		return err
	}
	if g.Everyone() { // there is nothing to say about it
		return v.goTo("/access/groups")
	}
	page := groupPage{knownGroup: g, Delete: v.r.URL.Query().Has("delete") && g.Local()}
	if v.r.URL.Query().Has("rename") {
		page.Naming = newNameForm(g)
	}
	return u.drawGroup(v, http.StatusOK, page)
}

func (u *ui) drawGroup(v *visit, status int, page groupPage) error {
	if page.Add.Name == "" {
		page.Add = newMember()
	}
	var err error
	if page.FromDirectory() {
		if page.From, err = v.directory(); err != nil {
			return err
		}
		page.From = cmp.Or(page.From, "the directory") // it may be turned off
	}
	if page.Local() {
		page.Members, err = all[member](v, "/api/v1/groups/"+url.PathEscape(page.ID)+"/members")
	} else {
		page.listing = v.list(page.Address(), "Name, username or email", "members")
		var next *string
		page.People, next, err = u.listUsers(v, page.ask(url.Values{"group": {page.ID}}, "q", 2))
		page.answered(len(page.People), next)
	}
	if err != nil {
		return err
	}
	grants, err := v.grants()
	if err != nil {
		return err
	}
	v.markOwn(&page, grants)
	page.Given = v.justAssigned(slices.DeleteFunc(slices.Clone(grants), func(g grant) bool { return g.Group == nil || g.Group.Name != page.Name }))
	if at := slices.IndexFunc(page.Members, func(m member) bool { return m.ID == v.r.URL.Query().Get("remove") }); at >= 0 {
		page.Remove = &page.Members[at]
	}
	if page.Local() {
		u.cutMembers(v, &page)
	}
	for _, g := range grants {
		if g.Expired {
			continue
		}
		name := g.RoleName()
		if g.Group != nil && g.Group.Name == page.Name {
			if from := g.From(); from != "" {
				name += ", uploads from " + from
			}
			page.Uses = append(page.Uses, use{name, g.Entry(), g.Is.Risks()})
		} else if g.Uploads != nil && slices.ContainsFunc(g.Uploads.Groups, func(from group) bool { return from.Name == page.Name }) {
			page.Uses = append(page.Uses, use{Text: name + " of " + g.Name() + ", for uploads from this group", Link: g.Entry()})
		}
	}
	if err := v.named(page.Grants); err != nil {
		return err
	}
	for _, g := range page.Grants {
		if g.Group == nil || g.Group.Name == page.Name {
			continue
		}
		for _, h := range u.held([]grant{g}, func(grant) bool { return false }) {
			page.Uses = append(page.Uses, use{h.Name + ", " + strings.ToLower(h.Small[:1]) + h.Small[1:], g.Group.Address(), h.Risks})
		}
	}
	for _, by := range page.UsedBy {
		if text := map[string]string{"policy": "Policy", "release": "Active releases", "service_account": "Service accounts, as responsible"}[by]; text != "" {
			page.Uses = append(page.Uses, use{Text: text})
		}
	}
	return v.show(status, "group", page.Title(), page)
}

// cutMembers leaves one page of the members: groups first, because one can stand for many people, then users.
func (u *ui) cutMembers(v *visit, page *groupPage) {
	page.listing = v.list(page.Address(), "Name or email", "members")
	members := slices.Clone(page.Members)
	slices.SortStableFunc(members, func(a, b member) int {
		if (a.Group == nil) != (b.Group == nil) {
			if a.Group != nil {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name()), strings.ToLower(b.Name()))
	})
	q, done := v.r.URL.Query(), allSaved{What: "Added"}
	for i, m := range members {
		if slices.Contains(q["added"], m.who()) {
			if len(done.New) == 0 {
				page.page = i/onPage + 1 // it may not be on the first one
			}
			page.Added, done.New = append(page.Added, m.ID), append(done.New, m.Name())
		} else if slices.Contains(q["had"], m.who()) {
			done.Had = append(done.Had, m.Name())
		}
	}
	if more, _ := strconv.Atoi(q.Get("more")); more > 0 && len(done.New) > 0 {
		done.New = append(done.New, strconv.Itoa(more)+" more")
	}
	if len(done.New) > 0 {
		page.Done = &done
	}
	page.Members = cut(&page.listing, members, func(m member) []string {
		if m.User != nil {
			return []string{m.User.Name, m.User.Email}
		}
		return []string{m.Name(), m.Group.Name}
	})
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
	if len(p.Chosen) == 0 && p.Error == "" {
		p.Error = "Choose a user or a group"
	}
	if p.Error != "" { // also for a text next to what is chosen, or it would be left out without a word
		return u.drawGroup(v, http.StatusUnprocessableEntity, page)
	}
	var parts []part
	for _, who := range p.Chosen {
		kind := "user_id"
		if who.Group {
			kind = "group"
		}
		parts = append(parts, part{who.Source.full(who.Title), func() error { return v.addTo(g, map[string]string{kind: who.ID}) }})
	}
	saved, err := saveAll(parts)
	if err == nil && len(saved.Saved) > 0 {
		return v.goTo(page.Address() + "?" + added(p.Chosen, saved).Encode() + "#who") // for the next one
	}
	status := http.StatusConflict
	if err == nil {
		p.Error = saved.Had.String() + " is a member already"
		if len(saved.Had) > 1 {
			p.Error = saved.Had.String() + " are members already"
		}
		p.Chosen = nil
		return u.drawGroup(v, status, page)
	}
	if no := (*refusal)(nil); errors.As(err, &no) {
		status = no.Status
	} else if status = http.StatusBadGateway; len(saved.Saved) == 0 {
		return err
	}
	switch {
	case len(saved.Saved) > 0:
		page.Partly = &saved
	case isRefusal(err, "limit_reached") || invalidFields(err) != nil:
		p.Error = saved.Why
	default:
		return err
	}
	p.Chosen = p.Chosen[len(p.Chosen)-len(saved.Left):]
	return u.drawGroup(v, status, page)
}

// added is the address that says who is new. A proxy may refuse a long one, so the rest is only a number.
func added(chosen []entry, saved several) url.Values {
	const most = 20
	q, more := url.Values{}, 0
	for i, who := range chosen {
		key := "added"
		if saved.There[i] {
			key = "had"
		}
		if len(q[key]) < most {
			q.Add(key, who.ID)
		} else if key == "added" {
			more++
		}
	}
	if more > 0 {
		q.Set("more", strconv.Itoa(more))
	}
	return q
}

func (u *ui) removeMember(v *visit) error {
	address := "/groups/" + url.PathEscape(v.r.PathValue("id"))
	err := v.call(http.MethodDelete, "/api/v1"+address+"/members/"+url.PathEscape(v.r.PathValue("member")), nil, nil)
	if err != nil && !isRefusal(err, "not_found") { // somebody else was faster
		return err
	}
	return v.goTo(v.list("/access"+address, "", "").Back() + "#who")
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
