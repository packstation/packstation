package ui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// entry is a group or user in a search box: one that was found, or one that was chosen. Chosen ones travel with the
// form, so that it looks the same after a mistake.
type entry struct {
	Group   bool   `json:"group"`
	ID      string `json:"id"` // of a group: the name in tokens
	Title   string `json:"title"`
	Email   string `json:"email,omitempty"`
	Source  source `json:"source,omitzero"`
	Unseen  bool   `json:"unseen,omitempty"`
	Own     string `json:"own,omitempty"`     // the grant for own uploads, if there is one
	OwnEnd  string `json:"own_end,omitempty"` // until when
	Auto    string `json:"auto,omitempty"`    // the grant for automatic releases, if there is one
	AutoEnd string `json:"auto_end,omitempty"`
	Exact   bool   `json:"exact,omitempty"` // it was typed and is not known
	Kind    string `json:"kind,omitempty"`  // where groups and users are mixed, and of the own groups
}

// Value is the entry as the form sends it.
func (e entry) Value() (string, error) {
	data, err := json.Marshal(e)
	return string(data), err
}

func (e entry) Mark() string { return e.Source.Mark }

// Name is the value of a group that is called something else.
func (e entry) Name() string {
	if e.Group && e.ID != e.Title {
		return visible(e.ID)
	}
	return ""
}

// picker is a search box for groups or users. Its options come from the page /access/find.
type picker struct {
	Name   string // of the text field. What was chosen is sent as <Name>_chosen.
	Label  string
	Finds  string // groups, audience: the person who asks, and groups that can get a file, users, actors: users in a filter, all, people: all without service accounts, readers: whoever can get a file, or members: whoever can be in a group of Packstation
	One    bool
	Hint   string // in the empty field
	Help   string
	Text   string
	Chosen []entry
	Offers bool // shows entries before something is typed
	Error  string
}

func (p *picker) mixed() bool {
	return !slices.Contains([]string{"groups", "audience", "users", "actors"}, p.Finds)
}

// readPicker reads what was chosen. Text that was typed but not chosen counts if it names exactly one entry.
func (v *visit) readPicker(p *picker) error {
	p.Text = strings.TrimSpace(v.r.PostForm.Get(p.Name))
	for _, s := range v.r.PostForm[p.Name+"_chosen"] {
		var e entry
		if err := v.read([]byte(s), &e); err == nil && e.ID != "" && (p.mixed() || e.Group == (p.Finds == "groups" || p.Finds == "audience") || p.Finds == "audience" && e.ID == v.me.ID) {
			p.Chosen = append(p.Chosen, e)
		}
	}
	if p.Finds == "audience" { // as in the list, so that nothing that is chosen is offered again
		mine := v.audienceOfMine()
		var once []entry
		for _, e := range p.Chosen {
			if !slices.ContainsFunc(once, e.same) {
				once = append(once, known(mine, e))
			}
		}
		p.Chosen = once
	}
	if p.One && len(p.Chosen) > 1 {
		p.Chosen = p.Chosen[:1]
	}
	if p.Text == "" || p.One && len(p.Chosen) > 0 {
		return nil
	}
	found, _, err := v.find(p.Finds, p.Text)
	if err != nil {
		return err
	}
	same := slices.DeleteFunc(slices.Clone(found), func(e entry) bool {
		if e.ID == v.me.ID && strings.EqualFold(v.me.Name, p.Text) { // it can be called "Me"
			return false
		}
		return e.Exact || e.ID != p.Text && !strings.EqualFold(e.Title, p.Text) && !strings.EqualFold(e.Email, p.Text)
	})
	if exact := slices.IndexFunc(same, func(e entry) bool { return e.ID == p.Text }); exact >= 0 {
		same = same[exact : exact+1]
	}
	switch {
	case len(same) == 1:
		if !slices.ContainsFunc(p.Chosen, same[0].same) {
			p.Chosen = append(p.Chosen, same[0])
		}
		p.Text = ""
	case slices.ContainsFunc(found, func(e entry) bool { return !e.Exact }):
		p.Error = `Choose one from the list, or enter the full name: "` + visible(p.Text) + `"` // without scripts there is no list
	default:
		p.Error = `Not found: "` + visible(p.Text) + `"`
		if p.Finds == "groups" || p.Finds == "audience" {
			p.Error = `There is no group "` + visible(p.Text) + `"`
		}
	}
	return nil
}

// ownGroups are the groups of this person, without the one for everyone.
func (v *visit) ownGroups() (own []entry) {
	for _, g := range v.me.Groups {
		if g.Name != everyone {
			own = append(own, entry{Group: true, ID: g.Name, Title: g.title(), Kind: "Your group"})
		}
	}
	slices.SortStableFunc(own, func(a, b entry) int { return strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)) })
	return own
}

// audienceOfMine is the person who asks, and then the own groups.
func (v *visit) audienceOfMine() []entry {
	return append([]entry{{ID: v.me.ID, Title: "Me"}}, v.ownGroups()...)
}

// same says whether both are the same group or user.
func (e entry) same(o entry) bool { return e.Group == o.Group && e.ID == o.ID }

// known is e as it is in the list, if it is there.
func known(list []entry, e entry) entry {
	if i := slices.IndexFunc(list, e.same); i >= 0 {
		return list[i]
	}
	return e
}

// find searches groups and users, and reports whether the API has more. For groups alone, it also offers a name that is not known yet.
// Without a text, groups come by name, and users by when they were here last.
func (v *visit) find(what, text string) (found []entry, more bool, err error) {
	var mine []entry
	if what == "audience" {
		mine = v.audienceOfMine()
		if text == "" {
			return mine, true, nil // the other groups come with a search
		}
		low := strings.ToLower(text)
		if len([]rune(text)) >= 2 && (low == "me" || strings.Contains(strings.ToLower(v.me.Name), low)) {
			found = append(found, mine[0])
		}
	}
	if len([]rune(text)) >= 2 || text == "" && v.me.can("access:manage") { // the API searches for two characters, and lists everybody for admins only
		ask := url.Values{"limit": {"200"}}
		if text != "" {
			ask.Set("q", text)
		} else if what != "members" { // the API cannot leave out the groups of Packstation, so more are needed there
			ask.Set("limit", "50")
		}
		if what != "users" && what != "actors" {
			var groups struct {
				Items []struct {
					group
					Seen bool `json:"seen"`
				} `json:"items"`
				Next *string `json:"next_cursor"`
			}
			if err := v.call(http.MethodGet, "/api/v1/groups?"+ask.Encode(), nil, &groups); err != nil {
				return nil, false, err
			}
			more = groups.Next != nil
			for _, g := range groups.Items {
				// Everyone has a row of their own on the page of the roles, and groups of Packstation cannot be members.
				if g.Name == everyone && what != "audience" && what != "readers" || what == "members" && strings.HasPrefix(g.Name, localGroup) {
					continue
				}
				e := entry{Group: true, ID: g.Name, Title: g.title(), Unseen: !g.Seen}
				switch what {
				case "all", "people", "readers":
					e.Kind = "Group"
				case "audience":
					e = known(mine, e)
				case "members":
					e.Kind = "Directory group"
				}
				found = append(found, e)
			}
		}
		if what != "groups" && what != "audience" {
			var users struct {
				Items []user  `json:"items"`
				Next  *string `json:"next_cursor"`
			}
			if what == "people" {
				ask.Set("source", "people")
			}
			if err := v.call(http.MethodGet, "/api/v1/users?"+ask.Encode(), nil, &users); err != nil {
				return nil, false, err
			}
			more = more || users.Next != nil
			for _, p := range users.Items {
				found = append(found, entry{ID: p.ID, Title: visible(p.Name), Email: visible(p.Email), Source: p.Source})
			}
		}
	}
	slices.SortStableFunc(found, func(a, b entry) int { // the full name first, then the person who asks and the own groups
		same := func(e entry) int {
			if e.ID == text || strings.EqualFold(e.Title, text) {
				return 0
			}
			if what == "audience" && (!e.Group || e.Kind != "") {
				return 1
			}
			return 2
		}
		return same(a) - same(b)
	})
	if what == "groups" && text != "" && text != everyone && !slices.ContainsFunc(found, func(e entry) bool { return e.ID == text }) {
		found = append(found, entry{Group: true, ID: text, Title: visible(text), Unseen: true, Exact: true})
	}
	return found, more, nil
}

// showFound answers a search box with the entries that match.
func (u *ui) showFound(v *visit) error {
	q := v.r.URL.Query()
	what := q.Get("in")
	if !slices.Contains([]string{"groups", "audience", "users", "actors", "all", "people", "members", "readers"}, what) {
		what = "all"
	}
	found, more, err := v.find(what, strings.TrimSpace(q.Get("q")))
	if err != nil {
		return err
	}
	most, shown := 50, map[bool]int{}
	if (&picker{Finds: what}).mixed() {
		most = 25 // of each, so that many groups do not hide the users
	}
	found = slices.DeleteFunc(found, func(e entry) bool {
		if e.Exact { // it always stays
			return false
		}
		shown[e.Group]++
		return shown[e.Group] > most
	})
	more = more || shown[true] > most || shown[false] > most
	if what != "audience" && what != "readers" && what != "actors" { // who uploads, releases or reads the audit cannot read the grants, and does not need them
		grants, err := v.grants()
		if err != nil {
			return err
		}
		for i := range found {
			u.markOwn(&found[i], grants)
		}
	}
	return v.write(http.StatusOK, "grant", "options", struct {
		Found []entry
		More  bool
	}{found, more})
}

// markOwn notes which extra rights e has already, for the ticks in the form. It leaves out a leftover, which the API deletes with the
// next role: a tick would give it again without anybody asking for it.
func (u *ui) markOwn(e *entry, grants []grant) {
	for _, x := range extras() {
		g := extraGrant(grants, *e, x.ID)
		if g == nil || x.left(*g, grants) {
			continue
		}
		end := "no end"
		if g.ExpiresAt != nil {
			end = "until " + u.until(*g.ExpiresAt)
		}
		if x.ID == "self_release" {
			e.Own, e.OwnEnd = g.ID, end
		} else {
			e.Auto, e.AutoEnd = g.ID, end
		}
	}
}

// has returns the grant of this extra right that the page has shown, or "".
func (e entry) has(right string) string {
	if right == "self_release" {
		return e.Own
	}
	return e.Auto
}

// extraGrant returns the grant with which e has this extra right, or this role.
func extraGrant(grants []grant, e entry, right string) *grant {
	for i, g := range grants {
		if g.Role == right && !g.Expired && g.of(e) {
			return &grants[i]
		}
	}
	return nil
}

// of reports whether it is a grant to this group or user.
func (g grant) of(e entry) bool {
	return e.Group && g.Group != nil && g.Group.Name == e.ID || !e.Group && g.User != nil && g.User.ID == e.ID
}

// holder is who has the role.
func (g grant) holder() entry {
	if g.User != nil {
		return entry{ID: g.User.ID}
	}
	return entry{Group: true, ID: g.Group.Name}
}
