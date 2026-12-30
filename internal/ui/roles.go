package ui

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func roleAddress(id string) string { return "/access/roles/" + url.PathEscape(id) }

// Entry is the address of the row on the page of the role, also if it is not on the first page of the list.
func (g grant) Entry() string {
	return roleAddress(g.Role) + "?" + url.Values{"entry": {g.ID}}.Encode() + "#" + url.PathEscape(g.ID)
}

// givenAddress is the page of the role that says that the entry is new. It starts at the top, where it says so.
func givenAddress(role, id string) string {
	return roleAddress(role) + "?" + url.Values{"given": {id}}.Encode()
}

// Assignable reports whether Assign Role offers it.
func (r role) Assignable() bool { return r.Kind() != "" }

// Address is the page of the role.
func (r role) Address() string { return roleAddress(r.ID) }

// AssignedTo counts who has the role now, for the page of all roles. It is empty if nobody has it.
func (r role) AssignedTo() string {
	r.Grants = slices.DeleteFunc(slices.Clone(r.Grants), func(g grant) bool { return g.Expired })
	who := r.counts()
	if r.Everyone != nil {
		who = slices.Insert(who, 0, "Everyone")
	}
	return list(who)
}

// Holders counts who has the role, for a long list.
func (r role) Holders() string { return list(r.counts()) }

func (r role) counts() []string {
	groups, accounts, seen := 0, 0, map[entry]bool{} // somebody can have a role twice, for example with a limit and without
	for _, g := range r.Grants {
		if seen[g.holder()] {
			continue
		}
		seen[g.holder()] = true
		if g.User == nil {
			groups++
		} else if g.User.Source.ID == service {
			accounts++
		}
	}
	var parts []string
	for _, n := range []struct {
		of   int
		what string
	}{{groups, "group"}, {len(seen) - groups - accounts, "user"}, {accounts, "service account"}} {
		if n.of > 0 {
			parts = append(parts, plural(n.of, n.what))
		}
	}
	return parts
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// assigned are all roles with their entries, groups first.
func (v *visit) assigned() ([]role, []grant, error) {
	grants, err := v.grants()
	if err != nil {
		return nil, nil, err
	}
	all, err := v.roles()
	if err != nil {
		return nil, nil, err
	}
	for i := range grants {
		g := &grants[i]
		at := slices.IndexFunc(all, func(r role) bool { return r.ID == g.Role })
		if at < 0 {
			all = append(all, g.Is)
			at = len(all) - 1
		}
		r := &all[at]
		if r.ForEveryone && g.Group != nil && g.Group.Name == everyone && !g.Expired {
			r.Everyone = g
		} else {
			r.Grants = append(r.Grants, *g)
		}
	}
	for i := range all {
		slices.SortStableFunc(all[i].Grants, func(a, b grant) int {
			if (a.User == nil) != (b.User == nil) {
				if a.User == nil {
					return -1
				}
				return 1
			}
			return cmp.Compare(strings.ToLower(a.Name()), strings.ToLower(b.Name()))
		})
	}
	return all, grants, nil
}

func (u *ui) showAccess(v *visit) error {
	all, _, err := v.assigned()
	if err != nil {
		return err
	}
	// These parts warn. They say nothing while nobody has the right.
	all = slices.DeleteFunc(all, func(r role) bool { return r.Risk && len(r.Grants) == 0 })
	return v.show(http.StatusOK, "access", "Roles", accessPage{all, v.r.URL.Query().Has("deleted"), v.r.URL.Query().Has("done")})
}

type accessPage struct {
	Roles   []role
	Deleted bool // somebody has deleted the role that this person wanted to change
	Done    bool // this person has just deleted a role
}

// rolePage is one role and who has it.
type rolePage struct {
	role
	listing
	Rows  []grant // of Grants, those on this page
	Given *grant  // the entry that was just saved
	Extra string  // the extra rights that its holder has with it
	Saved int     // changes that were just saved
	Gone  int     // entries that somebody else has revoked before this person did

	Added, Delete bool         // a custom role that was just added, and the question before it is deleted
	Ends          []endedRight // what else ends when it is deleted
}

// Free reports whether nobody has the role, so that it can be deleted. Its expired entries go with it.
func (p rolePage) Free() bool {
	return p.Everyone == nil && !slices.ContainsFunc(p.Grants, func(g grant) bool { return !g.Expired })
}

// Start reports whether this is the start of the whole list, where Everyone stands.
func (p rolePage) Start() bool { return p.Search == "" && p.page == 1 }

// rolePage reads the role in the address, and all grants.
func (v *visit) rolePage() (rolePage, []grant, error) {
	all, grants, err := v.assigned()
	if err != nil {
		return rolePage{}, nil, err
	}
	at := slices.IndexFunc(all, func(r role) bool { return r.ID == v.r.PathValue("role") })
	if at < 0 {
		return rolePage{}, nil, &refusal{Status: http.StatusNotFound, Code: "not_found"}
	}
	return rolePage{role: all[at], listing: v.list(all[at].Address(), "Name", "entries")}, grants, nil
}

func (p *rolePage) cut() {
	p.Rows = cut(&p.listing, p.Grants, func(g grant) []string { return []string{g.Name(), g.Value()} })
}

func (u *ui) showRole(v *visit) error {
	p, grants, err := v.rolePage()
	if err != nil {
		return err
	}
	q := v.r.URL.Query()
	id := cmp.Or(q.Get("given"), q.Get("entry"))
	if at := slices.IndexFunc(p.Grants, func(g grant) bool { return g.ID == id }); at >= 0 && p.Search == "" {
		p.page = at/onPage + 1
		if q.Has("given") {
			p.Given = &p.Grants[at]
			var too []string
			for _, x := range p.Extras() {
				if g := extraGrant(grants, p.Given.holder(), x.ID); g != nil {
					too = append(too, g.Is.Name)
				}
			}
			p.Extra = list(too)
		}
	} else if q.Has("given") && p.Everyone != nil && p.Everyone.ID == id {
		p.Given = p.Everyone
	}
	p.cut()
	if p.Added = p.Custom && q.Has("added"); p.Custom && q.Has("delete") {
		p.ask(grants)
	}
	p.Saved, _ = strconv.Atoi(q.Get("saved"))
	p.Gone, _ = strconv.Atoi(q.Get("gone"))
	return v.show(http.StatusOK, "role", p.Name, p)
}

// roleDraft is a role while it is edited. The address of the page holds everything that is not saved yet, so that a search, another
// page of the list and the way back from the question keep it.
type roleDraft struct {
	rolePage
	ToEveryone bool     // Everyone has the role after Save
	Except     []string // the sources whose users are not in Everyone
	Marked     map[string]bool
	Away       []grant // marked, but not on this page of the list
	Searched   bool    // the person has just used the search
	Next       int     // 0: there is no next page
	Question   *roleQuestion
	Failed     string // the last Save did not do everything
	Why        string
	Form       *roleForm // of a custom role
	Outdated   bool      // somebody else has changed the role in the meantime
	News       []string  // what that was
}

// Changed reports whether something is not saved yet.
func (d *roleDraft) Changed() bool {
	return len(d.Marked) > 0 || d.ToEveryone != (d.Everyone != nil) || d.differs() > 0
}

// Others names those in Away. A long list is cut.
func (d *roleDraft) Others() string {
	var names []string
	for i, g := range d.Away {
		if i == shortList && len(d.Away) > shortList+1 {
			names = append(names, strconv.Itoa(len(d.Away)-i)+" more")
			break
		}
		names = append(names, g.Name())
	}
	return list(names)
}

// Page is the number of this part of the list.
func (d *roleDraft) Page() int { return d.page }

// Here is the address of the draft, without the question.
func (d *roleDraft) Here() string {
	q := url.Values{"draft": {"yes"}}
	if d.ToEveryone {
		q.Set("everyone", "yes")
	}
	if d.Search != "" {
		q.Set("q", d.Search)
	}
	if d.page > 1 {
		q.Set("page", strconv.Itoa(d.page))
	}
	for _, g := range d.Grants {
		if d.Marked[g.ID] {
			q.Add("revoke", g.ID)
		}
	}
	if f := d.Form; f != nil {
		q.Set("name", f.Name)
		q.Set("what", f.What)
		q.Set("version", f.Version)
		q["can"] = f.Can
	}
	return d.Address() + "/edit?" + q.Encode()
}

// roleQuestion lists what Save does.
type roleQuestion struct {
	Give            bool // to everyone
	Revoke          []lostGrant
	LastAdmin, Mine bool
	Again           string   // why it is asked again: it says more than the one that this person has seen
	says            []string // everything in it that matters
	holders         string   // the one of them about the people who have the role

	// Of a custom role.
	Name, What     string // the new ones, empty without a change
	Added, Removed []permission
	Stays          []permission // came with one of Removed, and nothing else needs it
	Holders        string
	NotForService  string   // what service accounts with this role still cannot do
	NotLimited     []string // new permissions that a limit does not change
	Limits         string
	Ends           []endedRight
	Starts         []string // extra rights that some have already, and that work from then on
}

type lostGrant struct {
	grant
	Also string // what ends too
}

func (d *roleDraft) read(in url.Values) {
	if d.ToEveryone = d.Everyone != nil; in.Get("draft") != "" {
		d.ToEveryone = d.ForEveryone && in.Get("everyone") != ""
	}
	d.Marked = map[string]bool{}
	for _, g := range d.Grants {
		if slices.Contains(in["revoke"], g.ID) {
			d.Marked[g.ID] = true
		}
	}
	d.Gone = len(in["revoke"]) - len(d.Marked)
	if d.Everyone != nil && slices.Contains(in["revoke"], d.Everyone.ID) { // it is not in Grants
		d.Gone--
	}
	d.Searched = in.Has("at") && !in.Has("page") && !in.Has("ask")
	if in.Has("clear") {
		d.Search = ""
	}
	if at, _ := strconv.Atoi(in.Get("at")); at > 0 && in.Get("page") == "" && in.Has("ask") {
		d.page = at
	}
}

func (d *roleDraft) draw(v *visit, status int) error {
	if d.ForEveryone {
		var sources struct {
			Items []struct {
				Name, Source *string
				Settings     *struct{ Everyone *bool } // nil: not set, so they are in it
			} `json:"items"`
		}
		if err := v.call(http.MethodGet, "/api/v1/sign-in-sources", nil, &sources); err != nil {
			return err
		}
		for _, s := range sources.Items {
			if name := cmp.Or(s.Name, s.Source); s.Settings != nil && s.Settings.Everyone != nil && !*s.Settings.Everyone && name != nil {
				d.Except = append(d.Except, visible(*name))
			}
		}
	}
	d.cut()
	if d.ToMore != "" {
		d.Next = d.page + 1
	}
	for _, g := range d.Grants {
		if d.Marked[g.ID] && !slices.ContainsFunc(d.Rows, func(o grant) bool { return o.ID == g.ID }) {
			d.Away = append(d.Away, g)
		}
	}
	return v.show(status, "role-edit", "Edit "+d.Name, d)
}

func (u *ui) showRoleEdit(v *visit) error {
	in := v.r.URL.Query()
	p, grants, err := v.rolePage()
	if in.Has("draft") && isRefusal(err, "not_found") {
		return v.goTo(toDeleted)
	}
	if err != nil {
		return err
	}
	d := &roleDraft{rolePage: p}
	d.read(in)
	if err := d.edited(v, in); err != nil {
		return err
	}
	if !in.Has("ask") || d.Outdated {
		return d.draw(v, http.StatusOK)
	}
	if d.Form != nil && d.differs() > 0 {
		if d.Form.check(v.known, d.ID); len(d.Form.Mistakes()) > 0 {
			return d.draw(v, http.StatusOK)
		}
	}
	if !d.Changed() {
		return v.goTo(d.Address() + outcome(0, d.Gone))
	}
	v.question(d, grants)
	return d.draw(v, http.StatusOK)
}

// question asks before the draft is saved.
func (v *visit) question(d *roleDraft, grants []grant) {
	var gone []grant
	if d.Everyone != nil && !d.ToEveryone {
		gone = append(gone, *d.Everyone)
	}
	for _, g := range d.Grants {
		if d.Marked[g.ID] {
			gone = append(gone, g)
		}
	}
	q := &roleQuestion{Give: d.Everyone == nil && d.ToEveryone}
	for i, g := range gone {
		lost := lostGrant{grant: g}
		if !slices.ContainsFunc(gone[:i], g.sameHolder) { // once is enough
			lost.Also = alsoLost(g, gone, grants)
		}
		q.Revoke = append(q.Revoke, lost)
		q.says = append(q.says, "revoke "+g.ID+" "+lost.Also)
	}
	q.LastAdmin, q.Mine = v.losses(gone, grants)
	for what, is := range map[string]bool{"give": q.Give, "last admin": q.LastAdmin, "mine": q.Mine} {
		if is {
			q.says = append(q.says, what)
		}
	}
	q.tell(d, gone, grants)
	d.Question = q
}

// Seen is what the question says, for the form. Save asks again if it says something else by then.
func (q *roleQuestion) Seen() string {
	var all []string
	for _, s := range q.says {
		all = append(all, hashed(s))
	}
	return strings.Join(all, " ")
}

func hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:9])
}

// more reports whether the question says something that is not in seen.
func (q *roleQuestion) more(seen string) bool {
	known := map[string]bool{}
	for _, s := range strings.Fields(seen) {
		known[s] = true
	}
	return slices.ContainsFunc(strings.Fields(q.Seen()), func(s string) bool { return !known[s] })
}

// outcome tells the page of the role what Save did.
func outcome(saved, gone int) string {
	q := url.Values{}
	if saved > 0 {
		q.Set("saved", strconv.Itoa(saved))
	}
	if gone > 0 {
		q.Set("gone", strconv.Itoa(gone))
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// saveRole does what the question has listed, and nothing else: one request for each change, those that take a right away first.
func (u *ui) saveRole(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	p, grants, err := v.rolePage()
	if isRefusal(err, "not_found") {
		return v.goTo(toDeleted)
	}
	if err != nil {
		return err
	}
	in.Set("draft", "yes") // what the form says, also if everything was taken out
	d := &roleDraft{rolePage: p}
	if err := d.edited(v, in); err != nil {
		return err
	}
	if d.Form != nil { // nothing is revoked if the role cannot be saved
		if !d.Outdated && d.differs() > 0 {
			d.Form.check(v.known, d.ID)
		}
		if d.Outdated || len(d.Form.Mistakes()) > 0 {
			d.read(url.Values{"revoke": in["revoke"]})
			status := http.StatusUnprocessableEntity
			if d.Outdated {
				status = http.StatusConflict
			}
			return d.draw(v, status)
		}
	}
	if len(d.Grants) > 0 || d.Everyone != nil || d.Form == nil { // otherwise nobody is affected, and nothing was asked
		d.read(url.Values{"revoke": in["revoke"]})
		if d.ToEveryone = p.ForEveryone && in.Get("everyone") != ""; d.Everyone != nil {
			d.ToEveryone = !slices.Contains(in["revoke"], d.Everyone.ID)
		}
		if v.question(d, grants); d.Question.more(in.Get("seen")) {
			d.Question.Again = "Not saved, this has changed in the meantime"
			if in.Get("seen") != "" && d.Question.holders != "" && !strings.Contains(in.Get("seen"), hashed(d.Question.holders)) {
				d.Question.Again = "Not saved, the role was assigned or revoked in the meantime"
			}
			return d.draw(v, http.StatusConflict)
		}
		d.Question = nil
	}
	var revoke []grant
	for _, g := range grants {
		if g.Role == p.ID && slices.Contains(in["revoke"], g.ID) {
			revoke = append(revoke, g)
		}
	}
	// This person may lose the right to go on.
	slices.SortStableFunc(revoke, func(a, b grant) int {
		if v.me.holds(a) == v.me.holds(b) {
			return 0
		}
		if v.me.holds(b) {
			return -1
		}
		return 1
	})
	give, gone, done := in.Get("everyone") != "" && p.ForEveryone, len(in["revoke"])-len(revoke), 0
	for _, g := range revoke {
		err = v.call(http.MethodDelete, "/api/v1/grants/"+url.PathEscape(g.ID), nil, nil)
		if isRefusal(err, "not_found") { // somebody else was faster
			gone++
			err = nil
			continue
		}
		if err != nil {
			break
		}
		done++
	}
	if err == nil && give {
		err = v.call(http.MethodPost, "/api/v1/grants", grantRequest{Role: p.ID, Group: everyone}, nil)
		if err == nil {
			done++
		} else if isRefusal(err, "already_exists") {
			err = nil
		}
	}
	if n := d.differs(); err == nil && n > 0 {
		if err = v.call(http.MethodPut, "/api/v1/roles/"+url.PathEscape(p.ID)+"?replaces="+url.QueryEscape(d.Form.Version), d.Form.request(), nil); err == nil {
			done += n
		} else if isRefusal(err, "not_found") {
			return v.goTo(toDeleted)
		}
	}
	if err != nil {
		return u.roleNotSaved(v, err, in, done, gone)
	}
	if last, mine := v.losses(revoke, grants); p.ID == "admin" && (last || mine) && slices.ContainsFunc(revoke, v.me.holds) {
		return v.goTo("/")
	}
	return v.goTo(p.Address() + outcome(done, gone))
}

// roleNotSaved shows the draft again with what is left to do. gone is how many entries somebody else has revoked.
func (u *ui) roleNotSaved(v *visit, err error, in url.Values, done, gone int) error {
	var no *refusal
	if !errors.As(err, &no) || no.Status == http.StatusUnauthorized || no.Status == http.StatusForbidden {
		return err
	}
	v.known = nil // it may have changed since
	p, _, again := v.rolePage()
	if again != nil {
		return again
	}
	d := &roleDraft{rolePage: p}
	d.read(url.Values{"revoke": in["revoke"]})
	d.Gone = gone // the others that are missing were revoked by this Save
	switch {
	case in.Get("everyone") != "":
		d.ToEveryone = true
	case p.Everyone != nil && slices.Contains(in["revoke"], p.Everyone.ID):
		d.ToEveryone = false
	}
	if d.Why = "Try again"; no.Status < http.StatusInternalServerError && no.Message != "" {
		d.Why = no.Message
	}
	if d.Failed = "Nothing was saved"; done > 0 {
		d.Failed = "Only " + plural(done, "change") + " saved"
	}
	if d.Custom {
		failed, why := d.Failed, d.Why
		if err := d.edited(v, in); err != nil {
			return err
		}
		switch {
		case d.Outdated && done > 0:
			d.Failed, d.Why = failed, d.Name+" has changed. "+d.Why
		case d.Outdated:
		case no.Code == "grant_in_the_way":
			d.Why = d.inTheWay(no)
		case d.Form.refused(err) && len(d.Form.Mistakes()) > 0 && done == 0:
			d.Failed = ""
		case len(d.Form.Mistakes()) > 0:
			d.Why = "See the fields below"
		default:
			d.Failed, d.Why = failed, why
		}
	}
	return d.draw(v, no.Status)
}
