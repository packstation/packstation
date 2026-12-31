package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

const (
	fromDirectory = "ldap:" // what the names of the groups of the LDAP directory start with
	namedAtOnce   = 20      // added groups that the list of groups names. More make its address too long for some proxies.
)

// FromDirectory reports whether the group is from the LDAP directory, and not from an identity provider.
func (g knownGroup) FromDirectory() bool { return strings.HasPrefix(g.Name, fromDirectory) }

// directory returns the name of the LDAP directory, or "" if there is none.
func (v *visit) directory() (string, error) {
	m, err := v.methods()
	if err != nil || len(m.Directories) == 0 {
		return "", err
	}
	return visible(m.Directories[0].Name), nil
}

// groupSource says where a group is from that is not one of Packstation. directory is the name of the LDAP directory.
func groupSource(group, directory string) string {
	if !strings.HasPrefix(group, fromDirectory) {
		return "From single sign-on"
	}
	return "From " + cmp.Or(directory, "the directory") // it may be turned off
}

// directoryGroup is a group that a search in the directory has found.
type directoryGroup struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Place       string `json:"place"`
	Added       bool   `json:"added"`

	// For the question for another display name.
	Text, Error string `json:"-"`
	Taken       bool   `json:"-"` // the name in the directory, and Text is a suggestion
}

func (g directoryGroup) Title() string { return visible(g.DisplayName) }

// suggestion is the name with the nearest part of the place, because names can only exist once in Packstation.
func (g directoryGroup) suggestion() string {
	place, err := ldap.ParseDN(g.Place)
	if err != nil || len(place.RDNs) == 0 {
		return g.DisplayName
	}
	return g.DisplayName + " (" + place.RDNs[0].Attributes[0].Value + ")"
}

// notAdded are groups that the API refuses for the same reason.
type notAdded struct {
	Titles []string
	Why    string
}

type directoryPage struct {
	listing
	From   string // the name of the directory
	Found  []directoryGroup
	More   bool // there are more than Found
	Down   bool // the directory does not answer
	None   bool // no group was chosen
	Done   []directoryGroup
	Not    []notAdded
	Rename []directoryGroup
}

// ToGroups is the list of groups, which says what was added.
func (p directoryPage) ToGroups() string {
	if len(p.Done) == 0 {
		return "/access/groups"
	}
	q := url.Values{}
	for _, g := range p.Done[:min(len(p.Done), namedAtOnce)] {
		q.Add("added", g.Name)
	}
	if more := len(p.Done) - namedAtOnce; more > 0 {
		q.Set("more", strconv.Itoa(more))
	}
	return "/access/groups?" + q.Encode()
}

// Focus is the field with the cursor: the first one with an error, or the first one.
func (p directoryPage) Focus() int {
	return max(slices.IndexFunc(p.Rename, func(g directoryGroup) bool { return g.Error != "" }), 0)
}

func (p *directoryPage) refuse(title, why string) {
	at := slices.IndexFunc(p.Not, func(n notAdded) bool { return n.Why == why })
	if at < 0 {
		at, p.Not = len(p.Not), append(p.Not, notAdded{Why: why})
	}
	p.Not[at].Titles = append(p.Not[at].Titles, title)
}

// searchDirectory reads the groups with this text in their name.
func (v *visit) searchDirectory(text string) (page directoryPage, err error) {
	if page.From, err = v.directory(); err != nil {
		return page, err
	}
	page.listing = listing{Path: "/access/groups/directory", Label: "Name", Search: strings.TrimSpace(text), Find: true, Least: 2}
	if page.From != "" && (page.Search == "" || page.TooShort()) {
		return page, nil
	}
	var found struct {
		Items []directoryGroup `json:"items"`
		More  bool             `json:"more"`
	}
	// Without a directory, the API answers that there is no such page.
	err = v.call(http.MethodGet, "/api/v1/directory-groups?"+url.Values{"source": {"default"}, "q": {page.Search}}.Encode(), nil, &found)
	if isRefusal(err, "unavailable") {
		page.Down, err = true, nil
	}
	page.Found, page.More = found.Items, found.More
	return page, err
}

func (v *visit) drawDirectory(status int, page directoryPage) error {
	if page.Down {
		status = http.StatusServiceUnavailable
	}
	return v.show(status, "directory", "Add groups from "+page.From, page)
}

func (u *ui) showDirectory(v *visit) error {
	page, err := v.searchDirectory(v.r.URL.Query().Get("q"))
	if err != nil {
		return err
	}
	return v.drawDirectory(http.StatusOK, page)
}

// addFromDirectory adds the chosen groups one by one. Those with a name that is taken come back with a field for another one.
func (u *ui) addFromDirectory(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	page, err := v.searchDirectory(in.Get("q"))
	if err != nil {
		return err
	}
	find := func(name string) int {
		return slices.IndexFunc(page.Found, func(g directoryGroup) bool { return g.Name == name })
	}
	for _, name := range in["added"] { // before the question for other names
		if at := find(name); at >= 0 {
			page.Done = append(page.Done, page.Found[at])
		}
	}
	page.None = len(in["group"]) == 0
	const gone = "The directory no longer has this group"
	texts := in["display_name"] // one for each group, or none in the first step
	for i, name := range in["group"] {
		if page.Down {
			break
		}
		at := find(name)
		if at < 0 {
			page.refuse(visible(name), gone)
			continue
		}
		g, request := page.Found[at], map[string]string{"name": name}
		if i < len(texts) {
			if g.Text = strings.TrimSpace(texts[i]); g.Text == "" {
				g.Error = "Enter the name"
				page.Rename = append(page.Rename, g)
				continue
			}
			request["display_name"] = g.Text
		}
		err := v.call(http.MethodPost, "/api/v1/groups", request, nil)
		switch wrong := invalidFields(err); {
		case err == nil || isRefusal(err, "already_exists"):
			page.Found[at].Added = true
			page.Done = append(page.Done, g)
		case isRefusal(err, "unavailable"):
			page.Down = true
		case isRefusal(err, "previous_directory"):
			var no *refusal
			errors.As(err, &no)
			page.refuse(g.Title(), no.Message)
		case wrong["name"] != "":
			page.refuse(g.Title(), gone)
		case wrong["display_name"] != "":
			taken, err := v.isTaken(cmp.Or(g.Text, g.DisplayName))
			if err != nil {
				return err
			}
			switch {
			case taken && g.Text == "":
				g.Text, g.Taken = g.suggestion(), true
			case taken:
				g.Error = "This name is taken"
			default:
				g.Text, g.Error = cmp.Or(g.Text, g.DisplayName), wrong["display_name"]
			}
			page.Rename = append(page.Rename, g)
		default:
			return err
		}
	}
	if page.None || page.Down || len(page.Not) > 0 || len(page.Rename) > 0 {
		return v.drawDirectory(http.StatusUnprocessableEntity, page)
	}
	return v.goTo(page.ToGroups())
}

// isTaken reports whether a group is called like this. The API refuses such a name as it refuses one that cannot be used.
func (v *visit) isTaken(name string) (bool, error) {
	groups, err := all[knownGroup](v, "/api/v1/groups")
	return slices.ContainsFunc(groups, func(g knownGroup) bool {
		return strings.EqualFold(g.Name, name) || g.DisplayName != nil && strings.EqualFold(*g.DisplayName, name)
	}), err
}
