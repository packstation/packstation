package ui

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// entry is a group or user in a search box: one that was found, or one that was chosen. Chosen ones travel with the
// form, so that it looks the same after a mistake.
type entry struct {
	Group  bool   `json:"group"`
	ID     string `json:"id"` // of a group: the name in tokens
	Title  string `json:"title"`
	Email  string `json:"email,omitempty"`
	Source source `json:"source,omitzero"`
	Unseen bool   `json:"unseen,omitempty"`
	Exact  bool   `json:"exact,omitempty"` // it was typed and is not known
	Kind   string `json:"kind,omitempty"`  // where groups and users are mixed, and of the own groups

	Username string `json:"username,omitempty"`
	Mine     bool   `json:"mine,omitempty"`     // a group with the person who asks, where releasers choose
	Uploader bool   `json:"uploader,omitempty"` // of the file that a releaser decides about

	// Only where uploaders choose. They get no email addresses.
	Raw    string `json:"raw,omitempty"` // the name, if the title shows hidden characters of it
	Called string `json:"-"`             // the name of the person who asks, whose title is "Me"
	Login  string `json:"-"`             // the username of the person who asks, which is not shown
	Twin   bool   `json:"-"`             // nothing tells this user from another one, so nobody can choose them
}

// Value is the entry as the form sends it.
func (e entry) Value() (string, error) {
	data, err := json.Marshal(e)
	return string(data), err
}

func (e entry) Mark() string { return e.Source.Mark }

// Name is the value of a group that is called something else, or the username.
func (e entry) Name() string {
	if e.Group && e.ID != e.Title {
		return visible(e.ID)
	}
	return person{Name: e.Title, Username: e.Username}.Login()
}

// Full is the name for a sentence.
func (e entry) Full() string {
	if e.Group {
		return e.Title
	}
	return e.Source.full(e.Title, e.Name())
}

// picker is a search box for groups or users. Its options come from the page /access/find.
type picker struct {
	Name   string // of the text field. What was chosen is sent as <Name>_chosen.
	Label  string
	Finds  string // groups, audience: the person who asks, and whoever an uploader can name, users, actors: users in a filter, all, people: all without service accounts, readers: whoever can get a file, others: the same without the person who asks, or members: whoever can be in a group of Packstation
	One    bool
	Hint   string // in the empty field
	Help   string
	Text   string
	Chosen []entry
	Offers bool // shows entries before something is typed

	File       string // the ID of the file that a releaser decides about
	Uploader   *entry // of this file, also if the search does not find them
	NotByGroup bool   // the person who asks cannot download what they release to a group of theirs
	Error      string
}

func (p *picker) mixed() bool {
	return !slices.Contains([]string{"groups", "users", "actors"}, p.Finds)
}

// readPicker reads what was chosen. Text that was typed but not chosen counts if it names exactly one entry. Many providers let people
// change their display name, so a user who fits only by that is chosen, but the form comes back once and shows the username.
func (v *visit) readPicker(p *picker) error {
	p.Text = strings.TrimSpace(v.r.PostForm.Get(p.Name))
	for _, s := range v.r.PostForm[p.Name+"_chosen"] {
		var e entry
		if err := v.read([]byte(s), &e); err == nil && e.ID != "" && (p.mixed() || e.Group == (p.Finds == "groups")) {
			p.Chosen = append(p.Chosen, e)
		}
	}
	if p.Finds == "audience" {
		if err := v.checkAudience(p); err != nil {
			return err
		}
	}
	if p.Uploader != nil {
		p.Chosen = p.Uploader.in(p.Chosen)
	}
	if p.One && len(p.Chosen) > 1 {
		p.Chosen = p.Chosen[:1]
	}
	if p.Text == "" || p.One && len(p.Chosen) > 0 {
		return nil
	}
	finds := p.Finds
	if finds == "others" { // their own name must not become somebody else of that name
		finds = "readers"
	}
	found, _, err := v.findWith(p.Uploader, finds, p.Text)
	if err != nil {
		return err
	}
	same := slices.DeleteFunc(slices.Clone(found), func(e entry) bool {
		return e.Exact || e.ID != p.Text && !e.called(p.Text) && !strings.EqualFold(e.Email, p.Text)
	})
	if exact := slices.IndexFunc(same, func(e entry) bool { return e.ID == p.Text }); exact >= 0 && !(same[exact].Group && slices.ContainsFunc(same, func(e entry) bool { return !e.Group })) { // the ID of a group is its name, which a user can have too
		same = same[exact : exact+1]
	}
	switch {
	case slices.ContainsFunc(same, func(e entry) bool { return e.Twin }):
		p.wrong(namesakes(visible(p.Text)))
	case len(same) == 1 && p.Finds == "others" && same[0].ID == v.me.ID && !same[0].Group:
		p.wrong("You cannot release a file to yourself")
	case len(same) == 1:
		if !slices.ContainsFunc(p.Chosen, same[0].same) {
			p.Chosen = append(p.Chosen, same[0])
			if same[0].ID != v.me.ID && !same[0].surely(p.Text) {
				p.wrong(same[0].check())
			}
		}
		p.Text = ""
	case len(same) > 1: // also if it is the username of one and the name of another
		p.wrong(`Choose one from the list: "` + visible(p.Text) + `"`)
	case slices.ContainsFunc(found, func(e entry) bool { return !e.Exact }):
		p.wrong(`Choose one from the list, or enter the full name: "` + visible(p.Text) + `"`) // without scripts there is no list
	case p.Finds == "groups":
		p.wrong(`There is no group "` + visible(p.Text) + `"`)
	case len([]rune(p.Text)) < 2:
		p.wrong(`Enter at least 2 characters: "` + visible(p.Text) + `"`)
	default:
		p.wrong(`Not found: "` + visible(p.Text) + `"`)
	}
	return nil
}

// wrong adds a mistake to those that are known.
func (p *picker) wrong(text string) {
	if p.Error != "" {
		text = p.Error + ". " + text
	}
	p.Error = text
}

func namesakes(name string) string {
	return `Several people have the name "` + name + `"`
}

// called reports whether text is the whole name.
func (e entry) called(text string) bool {
	return strings.EqualFold(e.Title, text) || e.Called != "" && strings.EqualFold(e.Called, text) || e.signsInAs(text)
}

// surely reports whether text, which fits e, is more than the display name of a user.
func (e entry) surely(text string) bool {
	return e.Group || e.ID == text || e.signsInAs(text) || strings.EqualFold(e.Email, text)
}

func (e entry) check() string {
	if e.Signs() == "" {
		return `Check the person, then continue: "` + e.Title + `"`
	}
	return `Check the username, then continue: "` + e.Title + `"`
}

// Signs is the username, also if it is not shown.
func (e entry) Signs() string { return visible(cmp.Or(e.Login, e.Username)) }

func (e entry) signsInAs(text string) bool {
	return e.Signs() != "" && strings.EqualFold(e.Signs(), text)
}

const mostPeople = 100 // that the API takes for a file

// checkAudience brings what was chosen in line with the search: once, called as in the list, and only people who can be found. The
// form could name anybody. Whoever is taken out is in the mistake.
func (v *visit) checkAudience(p *picker) error {
	mine, people := v.audienceOfMine(), 0
	var checked []entry
	for _, e := range p.Chosen {
		if slices.ContainsFunc(checked, e.same) {
			continue
		}
		if e = known(mine, e); !e.Group && e.ID != v.me.ID {
			if people++; people > mostPeople {
				p.wrong("Choose at most " + strconv.Itoa(mostPeople) + " people")
				break
			}
			now, err := v.findAgain(e)
			if err != nil {
				return err
			}
			if now == nil {
				p.wrong(`Not found: "` + visible(e.Title) + `"`)
				continue
			}
			if e = *now; e.Twin {
				p.wrong(namesakes(e.Title))
				continue
			}
		}
		checked = append(checked, e)
	}
	p.Chosen = checked
	return nil
}

// findAgain searches for somebody who was chosen, or returns nil. The username comes first: a name can be too short for a search, or
// more people can have it than the API returns. The name finds whoever has another username since.
func (v *visit) findAgain(e entry) (*entry, error) {
	for _, text := range []string{e.Username, cmp.Or(e.Raw, e.Title)} {
		found, _, err := v.findPeople(text)
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(found, e.same); i >= 0 {
			return &found[i], nil
		}
	}
	return nil, nil
}

// entry is p in a search box. Only who can read the address adds it.
func (p person) entry() entry {
	e := entry{ID: p.ID, Title: visible(p.Name), Source: p.Source, Username: p.Username}
	if e.Title != p.Name {
		e.Raw = p.Name
	}
	return e
}

const mostFound = 10 // users that the API returns to somebody who can only upload

// findPeople searches users for an uploader, by name and username. It never reads an email address, so none can get into the page.
func (v *visit) findPeople(text string) (found []entry, more bool, err error) {
	if n := len([]rune(text)); n < 2 || n > 255 { // the API takes no other
		return nil, false, nil
	}
	var users struct {
		Items []struct {
			person
			SameName bool `json:"same_name"` // also of a user who is not in the answer. Only for somebody who can only upload.
		} `json:"items"`
		Next *string `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, "/api/v1/users?"+url.Values{"limit": {"200"}, "q": {text}, "source": {"people"}}.Encode(), nil, &users); err != nil {
		return nil, false, err
	}
	low := strings.ToLower(text)
	for i, p := range users.Items {
		if !strings.Contains(strings.ToLower(p.Name), low) && !strings.Contains(strings.ToLower(p.Username), low) {
			continue // somebody who can search email addresses would not see why this one is here
		}
		e := p.entry()
		e.Twin = p.SameName
		for j, o := range users.Items {
			e.Twin = e.Twin || p.Username == "" && i != j && p.Source.ID == o.Source.ID && strings.EqualFold(p.Name, o.Name)
		}
		found = append(found, e)
	}
	searches := v.me.can("submissions:release") || v.me.can("audit:read") || v.me.can("access:manage")
	return found, users.Next != nil || !searches && len(users.Items) >= mostFound, nil
}

const yourGroup = "Your group"

// ownGroups are the groups of this person, without the one for everyone.
func (v *visit) ownGroups() (own []entry) {
	for _, g := range v.me.Groups {
		if g.Name != everyone {
			own = append(own, entry{Group: true, ID: g.Name, Title: g.title(), Kind: yourGroup})
		}
	}
	slices.SortStableFunc(own, func(a, b entry) int { return strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)) })
	return own
}

// audienceOfMine is the person who asks, and then the own groups.
func (v *visit) audienceOfMine() []entry {
	return append([]entry{{ID: v.me.ID, Title: "Me", Called: v.me.Name}}, v.ownGroups()...)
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
	notMe := what == "others"
	if notMe {
		what = "readers"
	}
	var mine []entry
	if what == "audience" {
		mine = v.audienceOfMine()
		if text == "" {
			return mine, true, nil // the others come with a search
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
					Seen *bool `json:"seen"` // nil: the person cannot see that
				} `json:"items"`
				Next *string `json:"next_cursor"`
			}
			if err := v.call(http.MethodGet, "/api/v1/groups?"+ask.Encode(), nil, &groups); err != nil {
				return nil, false, err
			}
			more = groups.Next != nil
			var directory string
			if what == "members" {
				if directory, err = v.directory(); err != nil {
					return nil, false, err
				}
			}
			for _, g := range groups.Items {
				// Everyone has a row of their own on the page of the roles, and groups of Packstation cannot be members.
				if g.Name == everyone && what != "audience" && what != "readers" || what == "members" && strings.HasPrefix(g.Name, localGroup) {
					continue
				}
				e := entry{Group: true, ID: g.Name, Title: g.title(), Unseen: g.Seen != nil && !*g.Seen && what != "audience"}
				switch what {
				case "all", "people":
					e.Kind = "Group"
				case "readers":
					e.Kind, e.Mine = "Group", v.me.in(g.Name)
				case "audience":
					e.Kind = "Group"
					e = known(mine, e)
				case "members":
					e.Kind = groupSource(g.Name, directory)
				}
				found = append(found, e)
			}
		}
		if what == "audience" {
			people, others, err := v.findPeople(text)
			if err != nil {
				return nil, false, err
			}
			more = more || others
			for _, p := range people {
				if p.ID == v.me.ID {
					mine[0].Login = p.Username
					found = slices.DeleteFunc(found, p.same) // it was added without the username
				}
				if p = known(mine, p); !slices.ContainsFunc(found, p.same) {
					found = append(found, p)
				}
			}
		} else if what != "groups" {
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
				if notMe && p.ID == v.me.ID {
					continue
				}
				e := p.entry()
				e.Email = visible(p.Email)
				found = append(found, e)
			}
		}
	}
	slices.SortStableFunc(found, func(a, b entry) int { // the username first, then the full name, the person who asks and the own groups
		same := func(e entry) int {
			if e.signsInAs(text) {
				return -1
			}
			if e.ID == text || e.called(text) {
				return 0
			}
			if what == "audience" && (e.ID == v.me.ID || e.Kind == yourGroup) {
				return 1
			}
			return 2
		}
		return same(a) - same(b)
	})
	if what == "groups" && text != "" && text != everyone && !slices.ContainsFunc(found, func(e entry) bool { return e.ID == text }) {
		found = append(found, entry{Group: true, ID: text, Title: visible(text), Unseen: v.me.can("access:manage"), Exact: true})
	}
	return found, more, nil
}

// uploaderEntry is the uploader where a releaser chooses. Only the ID says that somebody is the uploader.
func (f file) uploaderEntry(m *me) *entry {
	e := f.Uploader.entry()
	e.Email, e.Kind, e.Uploader = visible(f.Uploader.Email), "Uploader", true
	if e.ID == m.ID {
		e = entry{ID: e.ID, Title: "Me", Called: e.Title, Login: m.Username, Email: e.Email, Kind: e.Kind, Uploader: true} // as on Upload
	}
	return &e
}

// in returns the list with the uploader once, and with nobody else called the uploader.
func (e entry) in(list []entry) (all []entry) {
	for _, o := range list {
		if o.Uploader = false; o.same(e) {
			o = e
		}
		if !o.Uploader || !slices.ContainsFunc(all, e.same) {
			all = append(all, o)
		}
	}
	return all
}

// findWith is find with the uploader of a file, who comes first: always if nothing was typed, and also if the API does not find them.
func (v *visit) findWith(uploader *entry, what, text string) (found []entry, more bool, err error) {
	if found, more, err = v.find(what, text); err != nil || uploader == nil {
		return found, more, err
	}
	low := strings.ToLower(text)
	named := len([]rune(text)) >= 2 && slices.ContainsFunc([]string{uploader.Title, uploader.Called, uploader.Signs()}, func(s string) bool { return strings.Contains(strings.ToLower(s), low) })
	if text != "" && !named && !slices.ContainsFunc(found, uploader.same) && !strings.EqualFold(text, uploader.Email) && text != uploader.ID {
		return found, more, nil
	}
	found = append([]entry{*uploader}, slices.DeleteFunc(found, uploader.same)...)
	return found, more || text == "" && !v.me.can("access:manage"), nil // the others come with a search
}

// showFound answers a search box with the entries that match.
func (u *ui) showFound(v *visit) error {
	q := v.r.URL.Query()
	what := q.Get("in")
	if !slices.Contains([]string{"groups", "audience", "users", "actors", "all", "people", "members", "readers", "others"}, what) {
		what = "all"
	}
	var uploader *entry
	if id := q.Get("file"); id != "" && (what == "readers" || what == "others") {
		var f file
		if err := v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(id), nil, &f); err != nil {
			return err
		}
		uploader = f.uploaderEntry(v.me)
	}
	found, more, err := v.findWith(uploader, what, strings.TrimSpace(q.Get("q")))
	if err != nil {
		return err
	}
	// Of users that nothing tells apart, the list has one entry, which says so.
	var twins []entry
	found = slices.DeleteFunc(found, func(e entry) bool {
		if !e.Twin {
			return false
		}
		again := slices.ContainsFunc(twins, func(t entry) bool { return t.Source.ID == e.Source.ID && strings.EqualFold(t.Title, e.Title) })
		twins = append(twins, e)
		return again
	})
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
	return v.write(http.StatusOK, "grant", "options", struct {
		Found []entry
		More  bool
	}{found, more})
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
