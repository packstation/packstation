package ui

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// account is a service account.
type account struct {
	person
	Description string `json:"description"`
	Responsible struct {
		Groups []group  `json:"groups"`
		Users  []person `json:"users"`
	} `json:"responsible"`
	Disabled   bool       `json:"disabled"`
	Blocked    bool       `json:"blocked"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsed   *time.Time `json:"last_used_at"`
	NextExpiry *time.Time `json:"next_expiry"`
}

func (a account) Address() string { return "/access/accounts/" + url.PathEscape(a.ID) }

// ResponsibleNames lists who looks after the account.
func (a account) ResponsibleNames() string {
	var names []string
	for _, g := range a.Responsible.Groups {
		names = append(names, g.title())
	}
	for _, p := range a.Responsible.Users {
		names = append(names, visible(p.Name))
	}
	return list(names)
}

const (
	soon   = 14 // days before the end of a token at which the pages point to it
	unused = 90 // days after which an account may not be needed any more
)

// condition is what an admin should know about an account.
type condition struct{ Icon, Tone, Text string }

func (u *ui) condition(a account) *condition {
	switch {
	case a.Blocked:
		return &condition{"slash", "stop", "Blocked on the host"}
	case a.Disabled:
		return &condition{"minus", "closed", "Turned off"}
	case a.NextExpiry == nil:
		return &condition{"minus", "closed", "No token"}
	}
	switch days := u.daysTo(*a.NextExpiry); {
	case days < 1:
		return &condition{"clock", "wait", "Token ends today"}
	case days == 1:
		return &condition{"clock", "wait", "Token ends tomorrow"}
	case days <= soon:
		return &condition{"clock", "wait", fmt.Sprintf("Token ends in %d days", days)}
	}
	if text := u.unused(a); text != "" {
		return &condition{"warn", "wait", text}
	}
	return nil
}

// daysTo counts the days from today to the last day before t.
func (u *ui) daysTo(t time.Time) int {
	date := func(t time.Time) time.Time {
		y, m, d := t.In(u.Zone).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	return int(date(t.Add(-time.Nanosecond)).Sub(date(u.Now())).Hours() / 24)
}

// unused says since when nobody has used the account, if that is long ago.
func (u *ui) unused(a account) string {
	last := a.CreatedAt
	if a.LastUsed != nil {
		last = *a.LastUsed
	}
	if days := int(u.Now().Sub(last).Hours() / 24); days >= unused {
		return fmt.Sprintf("Not used for %d days", days)
	}
	return ""
}

// moment writes when something was used: the time today, and the day before that.
func (u *ui) moment(t time.Time) string {
	if u.day(t) == u.day(u.Now()) {
		return t.In(u.Zone).Format("15:04")
	}
	return u.day(t)
}

type accountRow struct {
	account
	Roles     string
	Condition *condition
}

func (u *ui) showAccounts(v *visit) error {
	accounts, err := all[account](v, "/api/v1/service-accounts")
	if err != nil {
		return err
	}
	held := map[string][]string{}
	if len(accounts) > 0 {
		if held, err = v.rolesOfUsers(); err != nil {
			return err
		}
	}
	rows := make([]accountRow, 0, len(accounts))
	for _, a := range accounts {
		rows = append(rows, accountRow{a, list(held[a.ID]), u.condition(a)})
	}
	return v.show(http.StatusOK, "accounts", "Service accounts", rows)
}

// rolesOfUsers returns the names of the roles that users have of their own or through a group of Packstation, by ID.
func (v *visit) rolesOfUsers() (map[string][]string, error) {
	grants, err := v.grants()
	if err != nil {
		return nil, err
	}
	members := map[string][]member{} // by the ID of the group
	held := map[string][]string{}
	for _, r := range roles() { // in the order of the page
		add := func(user string) {
			if !slices.Contains(held[user], r.Name) {
				held[user] = append(held[user], r.Name)
			}
		}
		for _, g := range grants {
			switch {
			case g.Role != r.ID || g.Expired:
			case g.User != nil:
				add(g.User.ID)
			case g.Group.Name != everyone && strings.HasPrefix(g.Group.Name, localGroup):
				in, ok := members[g.Group.ID]
				if !ok {
					in, err = all[member](v, "/api/v1/groups/"+url.PathEscape(g.Group.ID)+"/members")
					if err != nil && !isRefusal(err, "not_found") { // deleted since the grants were read
						return nil, err
					}
					members[g.Group.ID] = in
				}
				for _, m := range in {
					if m.User != nil {
						add(m.User.ID)
					}
				}
			}
		}
	}
	return held, nil
}

// accountForm creates or changes a service account.
type accountForm struct {
	Of                            *account // the one that changes
	Name, NameError               string
	Description, DescriptionError string
	Responsible                   picker
}

// Mistakes lists what is wrong, in the order of the fields.
func (f *accountForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"name", f.NameError}, {"description", f.DescriptionError}, {f.Responsible.Name, f.Responsible.Error}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return all
}

func newAccountForm() *accountForm {
	return &accountForm{Responsible: picker{
		Name: "responsible", Label: "Responsible", Finds: "people",
		Help: "Users or groups. They cannot release what this account uploads, as with their own uploads.",
	}}
}

func (u *ui) showAccountForm(v *visit) error {
	if !v.me.can("rbac:manage") {
		return &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	return v.show(http.StatusOK, "account-form", "Create a service account", newAccountForm())
}

func changeAccountForm(a *account) *accountForm {
	f := newAccountForm()
	f.Of, f.Name, f.Description = a, a.Name, a.Description
	f.Responsible.Help = "Users or groups. They cannot release what this account uploads. If you change them, replace the tokens too."
	return f
}

func (u *ui) showAccountChange(v *visit) error {
	a, err := v.readAccount()
	if err != nil {
		return err
	}
	f := changeAccountForm(&a)
	for _, g := range a.Responsible.Groups {
		f.Responsible.Chosen = append(f.Responsible.Chosen, entry{Group: true, ID: g.Name, Title: g.title(), Kind: "Group"})
	}
	for _, p := range a.Responsible.Users {
		f.Responsible.Chosen = append(f.Responsible.Chosen, entry{ID: p.ID, Title: visible(p.Name), Source: p.Source})
	}
	return v.show(http.StatusOK, "account-form", "Edit "+visible(a.Name), f)
}

func (u *ui) createAccount(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f := newAccountForm()
	f.Name = strings.TrimSpace(in.Get("name"))
	return v.saveAccount(f, "Create a service account")
}

func (u *ui) changeAccount(v *visit) error {
	if _, err := v.form(); err != nil {
		return err
	}
	a, err := v.readAccount()
	if err != nil {
		return err
	}
	return v.saveAccount(changeAccountForm(&a), "Edit "+visible(a.Name))
}

func (v *visit) saveAccount(f *accountForm, title string) error {
	f.Description = strings.TrimSpace(v.r.PostForm.Get("description"))
	if err := v.readPicker(&f.Responsible); err != nil {
		return err
	}
	if f.Name == "" {
		f.NameError = "Enter a name"
	}
	if len(f.Responsible.Chosen) == 0 && f.Responsible.Error == "" {
		f.Responsible.Error = "Name a user or a group"
	}
	again := func(status int) error { return v.show(status, "account-form", title, f) }
	if len(f.Mistakes()) > 0 {
		return again(http.StatusUnprocessableEntity)
	}

	responsible := uploadsLimits{Groups: []string{}, Users: []string{}}
	for _, e := range f.Responsible.Chosen {
		if e.Group {
			responsible.Groups = append(responsible.Groups, e.ID)
		} else {
			responsible.Users = append(responsible.Users, e.ID)
		}
	}
	request := map[string]any{"responsible": responsible}
	method, path := http.MethodPost, "/api/v1/service-accounts"
	if f.Of == nil {
		request["name"] = f.Name
	} else {
		method, path = http.MethodPatch, path+"/"+url.PathEscape(f.Of.ID)
		request["description"] = nil // takes it away
	}
	if f.Description != "" {
		request["description"] = f.Description
	}
	var saved account
	err := v.call(method, path, request, &saved)
	if err == nil {
		return v.goTo(saved.Address())
	}
	if isRefusal(err, "already_exists") {
		f.NameError = "This name is taken"
		return again(http.StatusConflict)
	}
	for name, text := range invalidFields(err) {
		switch {
		case name == "name":
			f.NameError = text
		case name == "description":
			f.DescriptionError = text
		case strings.HasPrefix(name, "responsible"):
			f.Responsible.Error = text
		}
	}
	if len(f.Mistakes()) == 0 {
		return err
	}
	return again(http.StatusUnprocessableEntity)
}

// token is a token of a service account, without its value.
type token struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	State       string     `json:"state"`
	Destination string     `json:"destination"`
	Networks    []string   `json:"networks"`
	ExpiresAt   time.Time  `json:"expires_at"`
	LastUsed    *time.Time `json:"last_used_at"`

	Soon bool `json:"-"`
}

func (t token) Active() bool { return t.State == "active" }

// Place is where the token works.
func (t token) Place() string { return place(t.Destination) }

func (t token) From() string { return strings.Join(t.Networks, ", ") }

type tokenForm struct {
	Name, NameError         string
	Until, UntilError       string
	Networks, NetworksError string
	Problem                 string
	First, Last             string // the days that can be chosen
}

const (
	tokenDays    = 90
	maxTokenDays = 364 // and the rest of the day
)

func (u *ui) newTokenForm() *tokenForm {
	in := func(days int) string { return u.Now().In(u.Zone).AddDate(0, 0, days).Format(time.DateOnly) }
	return &tokenForm{Until: in(tokenDays), First: in(0), Last: in(maxTokenDays)}
}

// secret is shown once.
type secret struct{ Name, Value string }

type accountPage struct {
	account
	Unused string
	Tokens []token
	Uses   []use // the roles
	New    *tokenForm
	Shown  *secret
	Alone  bool // nothing else could be read
	Revoke *token
	Off    bool // the question before the account is turned off
	Zone   string
}

func (v *visit) readAccount() (account, error) {
	var a account
	err := v.call(http.MethodGet, "/api/v1/service-accounts/"+url.PathEscape(v.r.PathValue("id")), nil, &a)
	return a, err
}

func (u *ui) showAccount(v *visit) error {
	a, err := v.readAccount()
	if err != nil {
		return err
	}
	q := v.r.URL.Query()
	page := accountPage{account: a, Off: q.Has("off") && !a.Disabled}
	if q.Has("new") && !a.Disabled {
		page.New = u.newTokenForm()
	}
	return u.drawAccount(v, http.StatusOK, page)
}

func (u *ui) drawAccount(v *visit, status int, page accountPage) error {
	tokens, err := all[token](v, "/api/v1/service-accounts/"+url.PathEscape(page.ID)+"/tokens")
	if err != nil {
		return err
	}
	revoke := v.r.URL.Query().Get("revoke")
	for _, t := range tokens {
		// One that has ended can be why a job fails. Later it is only in the audit trail.
		if t.State == "revoked" || t.State == "expired" && u.daysTo(t.ExpiresAt) < -unused {
			continue
		}
		t.Soon = t.Active() && u.daysTo(t.ExpiresAt) <= soon
		page.Tokens = append(page.Tokens, t)
		if t.Active() && t.ID == revoke {
			page.Revoke = &t
		}
	}
	if page.Uses, err = v.usesOf(page.ID); err != nil {
		return err
	}
	if !page.Disabled && !page.Blocked {
		page.Unused = u.unused(page.account)
	}
	page.Zone = u.Zone.String()
	return v.show(status, "account", visible(page.Name), page)
}

// usesOf lists the roles that a user has now, with the group they come from.
func (v *visit) usesOf(id string) ([]use, error) {
	var access struct {
		Grants []grant `json:"grants"`
	}
	if err := v.call(http.MethodGet, "/api/v1/users/"+url.PathEscape(id)+"/access", nil, &access); err != nil {
		return nil, err
	}
	var uses []use
	for _, r := range roles() {
		for _, g := range access.Grants {
			if g.Role != r.ID {
				continue
			}
			text := r.Name
			if g.Group != nil {
				text += ", through " + g.Group.title()
			}
			uses = append(uses, use{text, "/access#" + g.ID})
		}
	}
	return uses, nil
}

func (u *ui) createToken(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	a, err := v.readAccount()
	if err != nil {
		return err
	}
	f := u.newTokenForm()
	f.Name, f.Until, f.Networks = strings.TrimSpace(in.Get("name")), in.Get("until"), strings.TrimSpace(in.Get("networks"))
	page := accountPage{account: a, New: f}
	if f.Name == "" {
		f.NameError = "Enter a name"
	}
	day, err := time.ParseInLocation(time.DateOnly, f.Until, u.Zone)
	switch end := day.AddDate(0, 0, 1); { // the last day counts as a whole
	case f.Until == "":
		f.UntilError = "Choose a day"
	case err != nil:
		f.UntilError = "Enter a day such as 2026-12-31"
	case !end.After(u.Now()):
		f.UntilError = "This day has passed"
	}
	if f.NameError != "" || f.UntilError != "" {
		return u.drawAccount(v, http.StatusUnprocessableEntity, page)
	}

	request := map[string]any{"name": f.Name, "expires_at": day.AddDate(0, 0, 1)}
	networks := strings.FieldsFunc(f.Networks, func(r rune) bool { return strings.ContainsRune(" ,;\t", r) })
	if len(networks) > 0 {
		request["networks"] = networks
	}
	var created secret
	err = v.call(http.MethodPost, "/api/v1/service-accounts/"+url.PathEscape(a.ID)+"/tokens", request, &created)
	if err == nil {
		page.New, page.Shown = nil, &created
		// This is the only answer with the value, so it has to come even if the rest of the page does not.
		if err := u.drawAccount(v, http.StatusOK, page); err != nil {
			u.Log.Warn("page after a new token", "error", err)
			page.Alone = true
			return v.show(http.StatusOK, "account", visible(a.Name), page)
		}
		return nil
	}
	var no *refusal
	if !errors.As(err, &no) {
		return err
	}
	if no.Code == "limit_reached" {
		f.Problem = no.Message
	}
	for name, text := range invalidFields(err) {
		switch field, rest, _ := strings.Cut(name, "["); field {
		case "name":
			f.NameError = text
		case "expires_at":
			f.UntilError = text
		case "networks":
			f.NetworksError = cmp.Or(f.NetworksError, text)
			if i, err := strconv.Atoi(strings.TrimSuffix(rest, "]")); err == nil && i < len(networks) {
				f.NetworksError = visible(networks[i]) + " is not an address or a network"
			}
		}
	}
	if f.Problem == "" && f.NameError == "" && f.UntilError == "" && f.NetworksError == "" {
		return err
	}
	return u.drawAccount(v, no.Status, page)
}

func (u *ui) revokeToken(v *visit) error {
	address := "/" + url.PathEscape(v.r.PathValue("id"))
	err := v.call(http.MethodDelete, "/api/v1/service-accounts"+address+"/tokens/"+url.PathEscape(v.r.PathValue("token")), nil, nil)
	if err != nil {
		return err
	}
	return v.goTo("/access/accounts" + address)
}

// turnAccount turns the account off or on.
func (u *ui) turnAccount(off bool) func(*visit) error {
	return func(v *visit) error {
		address := "/" + url.PathEscape(v.r.PathValue("id"))
		if err := v.call(http.MethodPatch, "/api/v1/service-accounts"+address, map[string]bool{"disabled": off}, nil); err != nil {
			return err
		}
		return v.goTo("/access/accounts" + address)
	}
}
