package ui

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	sourcesPath = "/sources"
	ofDirectory = "directory" // the kind of the LDAP directory

	unnamed = "single sign-on" // what the API calls an identity provider without a name
)

// signInSource is where users come from: an identity provider, the LDAP directory or Packstation itself.
type signInSource struct {
	ID       *string    `json:"id"` // nil: not in the configuration
	Kind     string     `json:"kind"`
	Name     *string    `json:"name"`
	Source   *string    `json:"source"` // nil: the directory has never answered
	Users    int        `json:"users"`
	State    string     `json:"state"`
	Reason   string     `json:"reason"`
	Prefix   string     `json:"previous_prefix"`
	Since    *time.Time `json:"since"`
	NextTry  *time.Time `json:"next_try_at"`
	Sessions *time.Time `json:"sessions_end_at"`
	Previous *string    `json:"previous_source"`
	NoEmail  bool       `json:"without_email"`
	Settings *struct {
		Issuer        string   `json:"issuer"`
		Addresses     []string `json:"addresses"`
		Prefix        string   `json:"group_prefix"`
		Everyone      *bool    `json:"everyone"` // nil: not set, so its users are in it
		Client        *string  `json:"client_id"`
		UserClaim     string   `json:"user_id_claim"`
		GroupsClaim   string   `json:"groups_claim"`
		SearchAccount string   `json:"search_account"`
		Users         string   `json:"base_dn"`
		Groups        string   `json:"group_base_dn"`
		Username      string   `json:"username_attribute"`
		Email         string   `json:"email_attribute"`
		Failed        struct {
			Max   int   `json:"max"`
			Reset int64 `json:"reset_after_seconds"`
		} `json:"failed_sign_ins"`
		Lockout *struct {
			Threshold int    `json:"threshold"`      // 0: never
			Window    *int64 `json:"window_seconds"` // nil: it never forgets a wrong password
		} `json:"lockout"`
	} `json:"settings"` // nil: local users, or not in the configuration
}

// ForEveryone reports whether its users are in Everyone.
func (s signInSource) ForEveryone() bool {
	return s.Settings.Everyone == nil || *s.Settings.Everyone
}

// Directory reports whether it is the LDAP directory, and not an identity provider.
func (s signInSource) Directory() bool { return s.Kind == ofDirectory }

func (s signInSource) named() bool { return s.Name != nil && *s.Name != "" && *s.Name != unnamed }

func (s signInSource) Title() string {
	switch {
	case s.Kind == "local":
		return "Local users"
	case s.named():
		return visible(*s.Name)
	case s.Directory():
		return "Directory"
	}
	return "Single sign-on"
}

// What says how its users sign in, or which provider it is if the title does not.
func (s signInSource) What() string {
	switch {
	case s.Kind == "local":
		return "Password and authenticator app"
	case s.Directory():
		return "LDAP directory"
	case !s.named() && s.Source != nil:
		return visible(*s.Source)
	}
	return "Single sign-on"
}

// Address is its page, empty without one: there is nothing more to say about a source without settings.
func (s signInSource) Address() string {
	if s.ID == nil || s.Settings == nil {
		return ""
	}
	return sourcesPath + "/" + url.PathEscape(s.Kind) + "/" + url.PathEscape(*s.ID)
}

func (s signInSource) Condition() *condition {
	switch s.State {
	case "in_use":
		return &condition{"tick", "ok", "In use"}
	case "unreachable":
		return &condition{"warn", "wait", "Unavailable"}
	}
	return &condition{"slash", "stop", "Not in use"}
}

func (s signInSource) InUse() bool { return s.State == "in_use" }

// CanTest reports whether a username can be looked up. Nobody signs in with a directory that is not in use.
func (s signInSource) CanTest() bool { return s.Directory() && s.State != "not_in_use" }

// Why is the reason in a few words, empty while everything works.
func (s signInSource) Why() string {
	return map[string]string{
		"prefix_changed":         "Group prefix changed",
		"prefix_of_other_source": "Group prefix of another source",
		"search_account":         "Search account rejected",
		"mixed_directories":      "Addresses of different directories",
		"copy":                   "Copy of the previous directory",
		"not_configured":         "Not in the configuration file",
	}[s.Reason]
}

// NeedsPrefix reports whether its groups had no prefix, although only the provider in auth.oidc can be without one.
func (s signInSource) NeedsPrefix() bool {
	return !s.Directory() && s.Prefix == "" && s.ID != nil && *s.ID != "default"
}

// CanLock reports whether the directory locks accounts, as far as it says so.
func (s signInSource) CanLock() bool {
	return s.Settings == nil || s.Settings.Lockout == nil || s.Settings.Lockout.Threshold > 0
}

// Move is the command that keeps the users of the previous directory, empty if one of the IDs is not known.
func (s signInSource) Move() string {
	if !s.Directory() || s.Previous == nil || s.Source == nil {
		return ""
	}
	return "packstation move-sign-in " + visible(*s.Previous) + " " + visible(*s.Source)
}

func (v *visit) sources() ([]signInSource, error) {
	var found struct {
		Items []signInSource `json:"items"`
	}
	err := v.call(http.MethodGet, "/api/v1/sign-in-sources", nil, &found)
	return found.Items, err
}

func (u *ui) showSources(v *visit) error {
	all, err := v.sources()
	if err != nil {
		return err
	}
	return v.show(http.StatusOK, "sources", "Sign-in", all)
}

// sourcePage is the page of an identity provider or the directory. For the directory, it can look somebody up.
type sourcePage struct {
	signInSource
	Over            bool   // the last session has ended, because the directory did not answer for too long
	Username, Error string // what was typed. It can be a password in the wrong field, so it is never in an address.
	Down            bool   // the directory did not answer
	Found           *tested
	Out             *lockedOut
	Ask             bool // the question, for browsers without scripts and after a mistake
	Running         bool // not reset, because a sign-in is running
	Reset           bool // it was
}

// Replaced reports whether the page explains what has changed with a new directory. For a copy, that would be wrong: its users and
// groups can stay.
func (p sourcePage) Replaced() bool {
	return p.Previous != nil && (p.Found == nil || !slices.Contains(p.Found.Problems, "directory_copy"))
}

// Who is the user in the answer. An entry can be without a name.
func (p sourcePage) Who() person { return person{Name: cmp.Or(p.Found.Name, p.Username)} }

// Question is the one before the reset.
func (p sourcePage) Question() resetQuestion { return resetQuestion{p.Who(), p.CanLock()} }

// resetQuestion asks before failed sign-ins are reset.
type resetQuestion struct {
	person
	CanLock bool // the directory can lock the account
}

// tested is what a sign-in with this username would find.
type tested struct {
	Name      string        `json:"name"`
	ID        string        `json:"id"`
	Entry     string        `json:"entry"`
	Emails    []string      `json:"emails"`
	Problems  []string      `json:"problems"`
	BlockedBy *person       `json:"blocked_by"` // nil: the user is blocked, or nobody is
	Previous  string        `json:"previous_group"`
	UserID    *string       `json:"user_id"` // nil: has never signed in
	OwnPolicy bool          `json:"own_policy"`
	Failed    *attempts     `json:"failed_sign_ins"`
	Groups    []testedGroup `json:"groups"`
	More      bool          `json:"more_groups"`
}

// User is their page, empty if they have never signed in.
func (t tested) User() string {
	if t.UserID == nil {
		return ""
	}
	return userAddress(*t.UserID)
}

// testedGroup is a group of the user in the directory.
type testedGroup struct {
	directoryGroup
	ID    *string  `json:"id"` // nil: not added
	Roles []string `json:"roles"`
	Held  string   `json:"-"` // the names of the roles, empty without one
}

// Title is its ID if the search account cannot see the group.
func (g testedGroup) Title() string {
	if g.DisplayName == "" {
		return visible(g.Name)
	}
	return g.directoryGroup.Title()
}

func (g testedGroup) Address() string {
	if g.ID == nil {
		return ""
	}
	return group{ID: *g.ID}.Address()
}

// roleNames names roles in the order of the page Roles.
func (v *visit) roleNames(ids []string) (string, error) {
	var held []grant
	for _, id := range ids {
		held = append(held, grant{Role: id})
	}
	if err := v.named(held); err != nil {
		return "", err
	}
	byRole(held)
	var names []string
	for _, g := range held {
		names = append(names, g.RoleName())
	}
	return strings.Join(names, ", "), nil
}

// source reads the source of this page.
func (v *visit) source() (page sourcePage, err error) {
	all, err := v.sources()
	if err != nil {
		return page, err
	}
	at := slices.IndexFunc(all, func(s signInSource) bool {
		return s.Address() != "" && s.Kind == v.r.PathValue("kind") && *s.ID == v.r.PathValue("id")
	})
	if at < 0 {
		return page, &refusal{Status: http.StatusNotFound, Code: "not_found"}
	}
	s := all[at]
	return sourcePage{signInSource: s, Over: s.Sessions != nil && !s.Sessions.After(v.Now())}, nil
}

func (u *ui) showSource(v *visit) error {
	page, err := v.source()
	if err != nil {
		return err
	}
	return v.show(http.StatusOK, "source", page.Title(), page)
}

// testSource looks somebody up in the directory. The answer is the page itself, because the username must not be in an address.
func (u *ui) testSource(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	page, err := v.source()
	if err != nil {
		return err
	}
	page.Ask = in.Has("ask")
	return u.drawTest(v, page, in.Get("username"))
}

// resetTested resets the failed sign-ins of somebody who may have never signed in, and looks them up again.
func (u *ui) resetTested(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	page, err := v.source()
	if err != nil {
		return err
	}
	if !page.Directory() {
		return &refusal{Status: http.StatusNotFound, Code: "not_found"}
	}
	err = v.call(http.MethodPost, "/api/v1/directory-test/reset-failed-sign-ins", map[string]string{"source": *page.ID, "id": in.Get("id")}, nil)
	page.Running = isRefusal(err, "sign_in_running")
	page.Ask, page.Reset = page.Running, err == nil
	if err != nil && !page.Running {
		return err
	}
	return u.drawTest(v, page, in.Get("username"))
}

func (u *ui) drawTest(v *visit, page sourcePage, username string) error {
	if !page.Directory() {
		return &refusal{Status: http.StatusNotFound, Code: "not_found"}
	}
	status := http.StatusOK
	if page.Username = strings.TrimSpace(username); page.Username == "" {
		page.Error, status = "Enter a username", http.StatusUnprocessableEntity
		return v.show(status, "source", page.Title(), page)
	}
	var found tested
	err := v.call(http.MethodPost, "/api/v1/directory-test", map[string]string{"source": *page.ID, "username": page.Username}, &found)
	var no *refusal
	switch wrong := invalidFields(err)["username"]; {
	case err == nil:
		page.Found, page.Out = &found, u.lockedOut(found.Failed)
		for i, g := range found.Groups {
			if found.Groups[i].Held, err = v.roleNames(g.Roles); err != nil {
				return err
			}
		}
		if page.Out != nil && found.UserID == nil {
			page.Out.Never = true // there is no browser that they have used before
		}
		page.Ask = page.Ask && page.Out != nil
		if page.Running && page.Ask {
			status = http.StatusConflict
		}
	case wrong != "":
		page.Error, status = wrong, http.StatusUnprocessableEntity
	case isRefusal(err, "limit_reached"):
		errors.As(err, &no)
		page.Error, status = no.Message, no.Status
	case isRefusal(err, "unavailable"):
		page.Down, status = true, http.StatusServiceUnavailable
	default:
		return err
	}
	return v.show(status, "source", page.Title(), page)
}

// lockedOut says where failed sign-ins still let a user sign in.
type lockedOut struct {
	Count  int
	Never  bool   // nowhere, not even in a browser that they have used before
	Until  string // with the zone
	OnADay bool   // Until is not today
}

// lockedOut is nil if the user can sign in everywhere.
func (u *ui) lockedOut(f *attempts) *lockedOut {
	if f == nil || f.SignIn == "possible" {
		return nil
	}
	return &lockedOut{f.Count, f.SignIn == "impossible", u.stamp(f.Until), u.day(f.Until) != u.day(u.Now())}
}

// stamp writes a time for a sentence, with the day if it is not today.
func (u *ui) stamp(t time.Time) string { return u.at(t, u.Now()) + t.In(u.Zone).Format(" MST") }
