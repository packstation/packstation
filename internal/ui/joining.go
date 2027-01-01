package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// joining is the form that adds a user to groups of Packstation. Nobody can be added to the other groups here.
type joining struct {
	User    person
	Email   string
	Groups  []joinable
	Several bool // a search box makes sense
	Search  string
	Found   bool // a group matches the search
	Hidden  int  // groups that match and are not shown
	Error   string
	Partly  *several
	Any     bool // there are groups of Packstation
	Free    bool // the user is not in all of them
	Others  bool // there are groups that nobody can be added to here
}

// joinable is a group in the form, with the roles that its members get.
type joinable struct {
	knownGroup
	Chosen, Member bool
}

func (j joining) Address() string { return userAddress(j.User.ID) }

func (j joining) Mistakes() []Mistake {
	if j.Error == "" {
		return nil
	}
	return []Mistake{{"groups", j.Error}}
}

func (u *ui) showJoining(v *visit) error { return u.drawJoining(v, http.StatusOK, joining{}, nil) }

func (u *ui) drawJoining(v *visit, status int, page joining, chosen []string) error {
	a, err := v.accessOf(v.r.PathValue("id"))
	if err != nil {
		return err
	}
	if page.User, page.Email = a.User, a.Email; a.User.Source.ID == service {
		return v.goTo(account{person: a.User}.Address())
	}
	groups, others, err := v.localGroups()
	if err != nil {
		return err
	}
	page.Others, page.Any, page.Several = others, len(groups) > 0, len(groups) > 20
	for _, g := range groups {
		one := joinable{g, slices.Contains(chosen, g.ID), slices.ContainsFunc(a.Groups, func(in group) bool { return in.Name == g.Name })}
		page.Free = page.Free || !one.Member
		text := strings.ToLower(page.Search)
		found := strings.Contains(strings.ToLower(one.Title()), text) || strings.Contains(strings.ToLower(one.Name), text)
		if page.Found = page.Found || found; !found && !one.Chosen {
			continue // what is chosen stays, or a search would drop it without a word
		}
		page.Groups = append(page.Groups, one)
	}
	mixed := page.Search == "" && len(page.Groups) <= onPage // or what is chosen comes first, so that it is never cut off
	slices.SortStableFunc(page.Groups, func(a, b joinable) int {
		last := func(g joinable) int {
			switch {
			case g.Member:
				return 2
			case !mixed && !g.Chosen:
				return 1
			}
			return 0
		}
		return cmp.Or(last(a)-last(b), strings.Compare(strings.ToLower(a.Title()), strings.ToLower(b.Title())))
	})
	if most := max(onPage, len(chosen)); len(page.Groups) > most {
		page.Hidden, page.Groups = len(page.Groups)-most, page.Groups[:most]
	}
	for i := range page.Groups {
		g := &page.Groups[i]
		if err := v.named(g.Grants); err != nil {
			return err
		}
		g.Roles = u.held(g.Grants, grant.RoleName, func(one grant) bool { return one.Group != nil && one.Group.Name == g.Name })
	}
	return v.show(status, "joining", "Add to Group", page)
}

// localGroups are the groups whose members are chosen in Packstation, without the one for everyone. It also reports whether there are others.
func (v *visit) localGroups() (local []knownGroup, others bool, err error) {
	groups, err := all[knownGroup](v, "/api/v1/groups")
	for _, g := range groups {
		if !g.Local() {
			others = true
		} else if !g.Everyone() {
			local = append(local, g)
		}
	}
	return local, others, err
}

func (u *ui) join(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	chosen, id := in["group"], v.r.PathValue("id")
	page := joining{Search: strings.TrimSpace(in.Get("q"))}
	if in.Has("search") {
		return u.drawJoining(v, http.StatusOK, page, chosen)
	}
	groups, _, err := v.localGroups()
	if err != nil {
		return err
	}
	groups = slices.DeleteFunc(groups, func(g knownGroup) bool { return !slices.Contains(chosen, g.ID) })
	if len(chosen) == 0 {
		page.Error = "Choose a group"
	} else if slices.ContainsFunc(chosen, func(id string) bool {
		return !slices.ContainsFunc(groups, func(g knownGroup) bool { return g.ID == id })
	}) {
		page.Error = "One of these groups was deleted" // only its ID is known
	}
	if page.Error != "" {
		return u.drawJoining(v, http.StatusUnprocessableEntity, page, chosen)
	}
	var parts []part
	for _, g := range groups {
		parts = append(parts, part{g.Title(), func() error { return v.addTo(g, map[string]string{"user_id": id}) }})
	}
	saved, err := saveAll(parts)
	if err == nil {
		q := url.Values{}
		for i, g := range groups {
			if saved.There[i] {
				q.Add("had", g.ID)
			} else {
				q.Add("added", g.ID)
			}
		}
		return v.goTo(userAddress(id) + "?" + q.Encode())
	}
	var no *refusal
	if !errors.As(err, &no) || no.Status == http.StatusUnauthorized {
		if len(saved.Saved) == 0 {
			return err
		}
		no = &refusal{Status: http.StatusBadGateway}
	}
	left := groups[len(groups)-len(saved.Left):]
	chosen = nil
	for _, g := range left {
		chosen = append(chosen, g.ID)
	}
	if len(saved.Saved) > 0 {
		page.Partly = &saved
	} else {
		page.Error = saved.Why
	}
	return u.drawJoining(v, no.Status, page, chosen)
}

// addTo adds a member to a group of Packstation. The message of a full group names it, because a form can have several.
func (v *visit) addTo(g knownGroup, member map[string]string) error {
	err := v.call(http.MethodPost, "/api/v1/groups/"+url.PathEscape(g.ID)+"/members", member, nil)
	if no := (*refusal)(nil); errors.As(err, &no) {
		if wrong := invalidFields(err); wrong != nil {
			no.Message = cmp.Or(wrong["user_id"], wrong["group"], no.Message)
		}
		if no.Code == "limit_reached" {
			no.Message = g.Title() + " is full. " + no.Message
		}
	}
	return err
}

// joined says which groups were just added. It only names groups that the user is in, whatever the address says.
func (v *visit) joined(groups []group) *allSaved {
	done, q := allSaved{What: "Added to"}, v.r.URL.Query()
	for _, g := range groups {
		if slices.Contains(q["added"], g.ID) {
			done.New = append(done.New, g.Title())
		} else if slices.Contains(q["had"], g.ID) {
			done.Had = append(done.Had, g.Title())
		}
	}
	if len(done.New)+len(done.Had) == 0 {
		return nil
	}
	return &done
}
