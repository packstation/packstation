package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// offer is a permission as the API describes it.
type offer struct {
	ID        string   `json:"id"`
	Needs     []string `json:"needs"` // only the direct ones
	Limitable bool     `json:"limitable"`
	Everyone  bool     `json:"everyone"` // the group for everyone can have it
}

// offers are the permissions that a custom role can have. Only an admin can manage access.
func (v *visit) offers() ([]offer, error) {
	if _, err := v.roles(); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(v.offered), func(o offer) bool { return o.ID == "access:manage" }), nil
}

// roleForm is what an admin writes about a custom role.
type roleForm struct {
	Name, What string
	Can        []string // with everything that these need
	Version    string   // of the role that was edited
	offers     []offer

	From   string // to add one: the role to start from
	Starts []role

	Was *roleForm // the role when the form was opened. The browser sends it, so it only serves to compare.
	// What somebody else has saved in the meantime, where this person has another text.
	NameNow, WhatNow string
	Back             bool // something that this person has taken out is in it again, because something new needs it

	NameError, WhatError, CanError string
	Problem, Details               string // what the API says about the whole form
}

// Mistakes lists what is wrong, in the order of the fields.
func (f *roleForm) Mistakes() []Mistake {
	return slices.DeleteFunc([]Mistake{{"name", f.NameError}, {"what", f.WhatError}, {"can", f.CanError}}, func(m Mistake) bool { return m.Text == "" })
}

// tick selects the permissions that can be chosen, and what they need. The scripts do that on the page already.
func (f *roleForm) tick(ids []string) {
	f.Can = nil
	var add func(id string)
	add = func(id string) {
		at := slices.IndexFunc(f.offers, func(o offer) bool { return o.ID == id })
		if at < 0 || slices.Contains(f.Can, id) {
			return
		}
		f.Can = append(f.Can, id)
		for _, need := range f.offers[at].Needs {
			add(need)
		}
	}
	for _, id := range ids {
		add(id)
	}
}

// Offered are all permissions to choose from.
func (f *roleForm) Offered() []permissions {
	ids, words := []string{}, map[string]string{}
	for _, o := range f.offers {
		ids = append(ids, o.ID)
	}
	all := grouped(ids)
	for _, of := range all {
		for _, p := range of.All {
			words[p.ID] = p.Text
		}
	}
	for _, of := range all {
		for i := range of.All {
			p := &of.All[i]
			p.Ticked = slices.Contains(f.Can, p.ID)
			var by []string
			for _, o := range f.offers {
				if o.ID == p.ID {
					p.Needs = strings.Join(o.Needs, " ")
				}
				if slices.Contains(o.Needs, p.ID) && slices.Contains(f.Can, o.ID) {
					by = append(by, words[o.ID])
				}
			}
			p.For = strings.Join(by, ", ")
		}
	}
	return all
}

func (f *roleForm) read(in url.Values) {
	f.Name, f.What, f.Version = strings.TrimSpace(in.Get("name")), strings.TrimSpace(in.Get("what")), in.Get("version")
	f.tick(in["can"])
}

// check finds what needs no request to the API. id is the role that is edited.
func (f *roleForm) check(known []role, id string) {
	if f.Name == "" {
		f.NameError = "Enter a name"
	} else if slices.ContainsFunc(known, func(r role) bool { return r.ID != id && strings.EqualFold(r.Name, f.Name) }) {
		f.NameError = "There is a role with this name"
	}
	if len(f.Can) == 0 {
		f.CanError = "Choose at least one permission"
	}
}

// refused puts what the API has against the role next to the fields, and reports whether it is about them.
func (f *roleForm) refused(err error) bool {
	var no *refusal
	if !errors.As(err, &no) || no.Code != "invalid" && no.Code != "limit_reached" {
		return false
	}
	wrong := invalidFields(err)
	f.NameError, f.WhatError, f.CanError = wrong["name"], wrong["description"], wrong["permissions"]
	if len(f.Mistakes()) == 0 {
		f.Problem, f.Details = "Not saved", no.Message
	}
	return true
}

type roleRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

func (f *roleForm) request() roleRequest {
	return roleRequest{f.Name, f.What, f.Can}
}

// newRoleForm is the empty form, or a copy of the role with the ID from.
func (v *visit) newRoleForm(from string) (*roleForm, error) {
	offers, err := v.offers()
	if err != nil {
		return nil, err
	}
	starts, err := v.assignable()
	if err != nil {
		return nil, err
	}
	f := &roleForm{offers: offers, Starts: starts}
	if at := slices.IndexFunc(starts, func(r role) bool { return r.ID == from }); at >= 0 {
		f.From = from
		f.tick(starts[at].Permissions)
	}
	return f, nil
}

func (u *ui) showRoleForm(v *visit) error {
	if !v.me.can("access:manage") {
		return &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	f, err := v.newRoleForm(v.r.URL.Query().Get("from"))
	if err != nil {
		return err
	}
	return v.show(http.StatusOK, "role-new", "Add a role", f)
}

func (u *ui) addRole(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	// Without scripts, the role to start from is the only choice that was made. With scripts, it is not sent.
	f, err := v.newRoleForm(in.Get("from"))
	if err != nil {
		return err
	}
	start := f.Can
	if f.read(in); len(in["can"]) == 0 {
		f.Can = start
	}
	known, err := v.roles()
	if err != nil {
		return err
	}
	if f.check(known, ""); len(f.Mistakes()) > 0 {
		return v.show(http.StatusUnprocessableEntity, "role-new", "Add a role", f)
	}
	var added role
	if err := v.call(http.MethodPost, "/api/v1/roles", f.request(), &added); err != nil {
		if !f.refused(err) {
			return err
		}
		var no *refusal
		errors.As(err, &no)
		return v.show(no.Status, "role-new", "Add a role", f)
	}
	return v.goTo(added.Address() + "?added=yes")
}

func (u *ui) deleteRole(v *visit) error {
	err := v.call(http.MethodDelete, "/api/v1/roles/"+url.PathEscape(v.r.PathValue("role")), nil, nil)
	if err == nil || isRefusal(err, "not_found") {
		return v.goTo("/access?done=yes")
	}
	if !isRefusal(err, "role_assigned") {
		return err
	}
	p, grants, err := v.rolePage()
	if err != nil {
		return err
	}
	p.ask(grants)
	p.cut()
	return v.show(http.StatusConflict, "role", p.Name, p)
}

// ask shows the question before the role is deleted, with the extra rights that were only left from its expired entries.
func (p *rolePage) ask(grants []grant) {
	p.Delete = true
	for _, x := range extras() {
		var from, seen []string
		for _, g := range p.Grants {
			if e := x.of(g, grants); e != nil && p.shows(x) && x.left(*e, grants) && !slices.Contains(seen, e.ID) {
				from, seen = append(from, g.Name()), append(seen, e.ID)
			}
		}
		if from != nil {
			p.Ends = append(p.Ends, endedRight{x.Name, from})
		}
	}
}

// toDeleted leads to Roles, which says that somebody has deleted the role.
const toDeleted = "/access?deleted=yes"

// edited puts the draft of a custom role on top of the role. Without a draft, they are the same.
func (d *roleDraft) edited(v *visit, in url.Values) error {
	if !d.Custom {
		return nil
	}
	offers, err := v.offers()
	if err != nil {
		return err
	}
	now := &roleForm{Name: d.Name, What: d.What, Version: d.version(), offers: offers}
	now.tick(d.Permissions)
	form := *now
	d.Form = &form
	d.Form.Was = now
	if !in.Has("draft") || !in.Has("name") {
		return nil
	}
	d.Form.read(in)
	if d.differs() == 0 && d.UpdatedBy != nil && d.UpdatedBy.ID == v.me.ID {
		d.Form.Version = d.version() // Back in the browser after Save: this is what the person has saved
	}
	if d.Form.Version != d.version() {
		var merged bool
		d.News, merged = d.Form.merge(in, now)
		d.outdated(merged)
		if d.differs() == 0 && len(in["revoke"]) == 0 {
			d.Why = "Nothing left to save"
		}
	}
	return nil
}

// merge takes over what somebody else has saved, except where this person has changed the form, and tells what that was. It reports
// whether it could: without the values that the form was opened with, everything in it counts as changed. The question compares with
// the role as it is now, so wrong values can hide nothing.
func (f *roleForm) merge(in url.Values, now *roleForm) (news []string, ok bool) {
	if !in.Has("was.name") {
		return nil, false
	}
	was := &roleForm{Name: strings.TrimSpace(in.Get("was.name")), What: strings.TrimSpace(in.Get("was.what")), offers: f.offers}
	was.tick(in["was.can"])
	text := func(of string, mine *string, was, now string) (theirs string) {
		if *mine == was {
			if *mine = now; now != was {
				news = append(news, of+": "+cmp.Or(visible(now), "None"))
			}
		} else if now != was && now != *mine {
			return cmp.Or(now, "None")
		}
		return ""
	}
	f.NameNow, f.WhatNow = text("New name", &f.Name, was.Name, now.Name), text("New description", &f.What, was.What, now.What)
	var can []string
	for _, o := range f.offers {
		from := f
		if slices.Contains(f.Can, o.ID) == slices.Contains(was.Can, o.ID) {
			from = now
		}
		if slices.Contains(from.Can, o.ID) {
			can = append(can, o.ID)
		}
	}
	mine := f.Can
	f.tick(can)
	tell := func(what string, ids []string) {
		var names []string
		for _, p := range flat(ids) {
			names = append(names, p.Text)
		}
		if len(names) > 0 {
			news = append(news, what+": "+strings.Join(names, ", "))
		}
	}
	tell("Added", without(now.Can, was.Can))
	tell("Removed", without(without(was.Can, now.Can), f.Can))
	// What one of the two has taken out stays if the other one has added something that needs it.
	for _, of := range f.Offered() {
		for _, p := range of.All {
			out := !slices.Contains(mine, p.ID)
			if p.Ticked && slices.Contains(was.Can, p.ID) && (out || !slices.Contains(now.Can, p.ID)) {
				news = append(news, "Not removed: "+p.Text+". Needed for: "+p.For)
				f.Back = f.Back || out
			}
		}
	}
	return news, true
}

func (r role) version() string {
	if r.Version == nil {
		return ""
	}
	return strconv.Itoa(*r.Version)
}

// outdated says that somebody else has changed the role. The next question then compares with the new version.
func (d *roleDraft) outdated(merged bool) {
	d.Outdated, d.Form.Version = true, d.version()
	d.Failed, d.Why = "Not saved, "+d.Name+" has changed", "The question before saving shows the difference to the new version"
	if merged {
		if d.Why = "Your changes are kept"; d.Form.Back {
			d.Why = "Your other changes are kept"
		}
	}
	if d.UpdatedBy != nil {
		d.Failed = "Not saved, " + d.Name + " was changed by " + visible(d.UpdatedBy.Name)
	}
}

// AsksNobody reports whether Save needs no question: nobody has the role, so nobody is affected.
func (d *roleDraft) AsksNobody() bool {
	return d.Form != nil && len(d.Grants) == 0 && !d.Outdated
}

// changes compares the draft with the role: the permissions that are new, and those that are gone.
func (d *roleDraft) changes() (added, removed []string) {
	return without(d.Form.Can, d.Permissions), without(d.Permissions, d.Form.Can)
}

func without(ids, some []string) []string {
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return slices.Contains(some, id) })
}

// differs counts what is different from the role as it is now.
func (d *roleDraft) differs() int {
	if d.Form == nil {
		return 0
	}
	added, removed := d.changes()
	n := len(added) + len(removed)
	if d.Form.Name != d.Name {
		n++
	}
	if d.Form.What != d.What {
		n++
	}
	return n
}

// stays are the permissions that one of removed needed, and that nothing in the draft needs any more. The form had ticked them by itself.
func (f *roleForm) stays(removed []string) []string {
	needed := func(by []string, id string) bool {
		return slices.ContainsFunc(f.offers, func(o offer) bool { return slices.Contains(by, o.ID) && slices.Contains(o.Needs, id) })
	}
	return slices.DeleteFunc(slices.Clone(f.Can), func(id string) bool { return !needed(removed, id) || needed(f.Can, id) })
}

// endedRight is an extra right that these groups and users lose, because the role no longer has the permission that it belongs to.
type endedRight struct {
	Name string
	From []string
}

// ids is one text for all of them: thousands can have a role, and a form has a limit.
func ids(grants []grant) string {
	var all []string
	for _, g := range grants {
		all = append(all, g.ID)
	}
	slices.Sort(all)
	return strings.Join(all, " ")
}

// tell adds to the question what changes in the role. gone are the grants that end anyway.
func (q *roleQuestion) tell(d *roleDraft, gone, grants []grant) {
	if d.differs() == 0 {
		return
	}
	added, removed := d.changes()
	q.Added, q.Removed, q.Stays = flat(added), flat(removed), flat(d.Form.stays(removed))
	if d.Form.Name != d.Name {
		q.Name = d.Form.Name
	}
	if d.Form.What != d.What {
		q.What = cmp.Or(d.Form.What, "None")
	}
	for sign, some := range map[string][]permission{"added ": q.Added, "removed ": q.Removed} {
		for _, p := range some {
			q.says = append(q.says, sign+p.ID)
		}
	}
	if q.Name != "" || q.What != "" {
		q.says = append(q.says, "name "+q.Name, "what "+q.What)
	}
	kept := left(gone, d.Grants)
	q.holders = "has it " + ids(kept)
	q.says = append(q.says, q.holders)
	if q.Holders = (role{Grants: kept}).Holders(); len(kept) > 0 && !slices.ContainsFunc(kept, func(g grant) bool { return !g.sameHolder(kept[0]) }) {
		q.Holders += " has this role"
	} else if len(kept) > 1 {
		q.Holders += " have this role"
	}

	limited := 0
	for _, g := range kept {
		if g.From() != "" {
			limited++
		}
	}
	if slices.ContainsFunc(kept, func(g grant) bool { return g.User != nil && g.User.Source.ID == service }) {
		q.NotForService = role{Custom: true, Permissions: added}.NotForService()
	}
	for _, p := range q.Added {
		at := slices.IndexFunc(d.Form.offers, func(o offer) bool { return o.ID == p.ID })
		if limited > 0 && at >= 0 && !d.Form.offers[at].Limitable && !d.Form.offers[at].Everyone { // what everyone can have concerns nobody else
			q.NotLimited = append(q.NotLimited, p.Text)
		}
	}
	if q.Limits = strconv.Itoa(limited) + " assignments of this role are only for certain uploads"; limited == 1 {
		q.Limits = "1 assignment of this role is only for certain uploads"
	}
	if len(q.NotLimited) > 0 {
		q.says = append(q.says, q.Limits)
	}

	for _, x := range extras() {
		ends, starts := d.extraAfter(x, gone, grants)
		if len(ends) > 0 {
			var from []string
			for _, g := range ends {
				from = append(from, g.Name())
			}
			q.says = append(q.says, "ends "+x.ID+" "+ids(ends))
			q.Ends = append(q.Ends, endedRight{x.Name, from})
		}
		if len(starts) > 0 {
			q.says = append(q.says, "starts "+x.ID+" "+ids(starts))
			q.Starts = append(q.Starts, x.Name+" starts to work for "+role{Grants: starts}.Holders())
		}
	}
}

// extraAfter names one grant for each group and user that loses the extra right with the new permissions, and for each one that has it
// already but can only use it from then on. Other permissions change nothing here. The API has the same rule.
func (d *roleDraft) extraAfter(x extra, gone, grants []grant) (ends, starts []grant) {
	next := role{Custom: true, Permissions: d.Form.Can}
	if d.can(x.To) == next.can(x.To) && d.can(x.Adds) == next.can(x.Adds) {
		return nil, nil
	}
	rest := slices.DeleteFunc(slices.Clone(grants), func(o grant) bool {
		return slices.ContainsFunc(gone, func(g grant) bool { return g.ID == o.ID })
	})
	// The role that changes only counts if x belongs to it before and after.
	keeps := func(o grant) bool { return o.Is.takes(x) && (o.Role != d.ID || next.takes(x)) }
	var seen []grant
	for _, g := range rest {
		if g.Role != d.ID || slices.ContainsFunc(seen, g.sameHolder) {
			continue
		}
		seen = append(seen, g)
		e := x.of(g, rest)
		if e == nil || slices.ContainsFunc(gone, func(o grant) bool { return o.sameHolder(g) && x.lost(o, gone, grants) }) { // the entry that is revoked says so
			continue
		}
		works := func(changed role) bool {
			return slices.ContainsFunc(rest, func(o grant) bool {
				return !o.Expired && o.sameHolder(g) && (o.Role == d.ID && changed.takes(x) || o.Role != d.ID && o.Is.takes(x))
			})
		}
		switch {
		case x.leftover(*e, rest, func(o grant) bool { return o.Is.shows(x) }, keeps):
			ends = append(ends, g)
		case !works(d.role) && works(next):
			starts = append(starts, g)
		}
	}
	return ends, starts
}

// flat are the permissions with these IDs in the order of the pages.
func flat(ids []string) []permission {
	var all []permission
	for _, of := range grouped(ids) {
		all = append(all, of.All...)
	}
	return all
}

// inTheWay says which entry does not allow the change of the role.
func (d *roleDraft) inTheWay(no *refusal) string {
	at := slices.IndexFunc(d.Grants, func(g grant) bool { return g.ID == no.Grant.ID })
	switch {
	case no.Reason == "everyone":
		var can []string
		for _, o := range d.Form.offers {
			if o.Everyone {
				can = append(can, o.ID)
			}
		}
		var words []string
		for _, p := range flat(can) {
			words = append(words, p.Text)
		}
		return "Everyone has this role. It can only contain: " + strings.Join(words, ", ") + "."
	case no.Reason == "limit" && at >= 0:
		g := d.Grants[at]
		return g.Name() + " has this role only for uploads from " + g.From() + ". Keep at least one permission for files, or change that assignment first."
	}
	return no.Message
}
