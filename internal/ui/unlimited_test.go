package ui

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// shownUnlimited are the grants without a limit that the page has told about.
var shownUnlimited = regexp.MustCompile(`name="unlimited" value="([^"]*)"`)

func nextTry(page string) (form string) {
	for _, id := range shownUnlimited.FindAllStringSubmatch(page, -1) {
		form += "&unlimited=" + html.UnescapeString(id[1])
	}
	return form
}

// A role with a limit changes nothing for somebody who has the same role without one. The form says so once, from each page that leads
// to it, and saves nothing until the next press.
func TestLimitWithoutEffect(t *testing.T) {
	const until, limit = `,"expires_at":"2027-01-31T23:00:00Z"`, "&role=releaser&limit=some&from_chosen=" + opsEntry
	account := strings.Replace(aUserGrant("g-1", "releaser", "u-5", "CI", ""), "https://sso", "service", 1)
	for name, tt := range map[string]struct{ held, who, want string }{
		"a group":                {g("g-1", "releaser", "ops", until), "kind=group&of=group:grp_1&group_chosen=" + opsEntry, "Ops already has Releaser (built-in, until 31 Jan 2027). That role stays, so this does not limit it"},
		"a user, from the role":  {aUserGrant("g-1", "releaser", "u-1", "Ada", ""), toAda + "&of=releaser", "Ada already has Releaser (built-in, no end). That role stays, so this does not limit them"},
		"a user, from their own": {aUserGrant("g-1", "releaser", "u-1", "Ada", ""), toAda + "&of=user:u-1", "Ada already has Releaser (built-in, no end). That role stays, so this does not limit them"},
		"a service account":      {account, `kind=user&of=user:u-5&user_chosen={"id":"u-5","title":"CI","source":"service"}`, "CI (Service account) already has Releaser (built-in, no end). That role stays, so this does not limit it"},
	} {
		h, f := assignUI(t, grants(tt.held))
		w := send(h, "/access/new", values(t, tt.who+limit))
		page := w.Body.String()
		if w.Code != http.StatusUnprocessableEntity || f.changes() != "" {
			t.Errorf("%s: %d, sent %q", name, w.Code, f.changes())
		}
		has(t, name, text(w), "Not saved "+tt.want, "Already assigned without a limit Releaser (built-in, ", "Assign Anyway")
		has(t, name, page, `<a href="#unlimited">`, `id="unlimited"`, `<a href="/access/roles/releaser/edit?revoke=g-1#g-1" target="_blank">Revoke<span class="vh"> Releaser</span> in a new tab</a>`, `value="releaser" checked`, `value="some" checked`)
		if next := nextTry(page); next != "&unlimited=g-1" {
			t.Errorf("%s: the form keeps %q", name, next)
		}
		w = send(h, "/access/new", values(t, tt.who+limit+nextTry(page)))
		if w.Code != http.StatusSeeOther || strings.Count(f.changes(), "POST") != 1 || !strings.Contains(f.changes(), `"uploads_from":{"groups":["ops"],"users":[]}`) {
			t.Errorf("%s, the next press: %d, sent %q", name, w.Code, f.changes())
		}
	}
}

// Where a limit works, or there is none, the form asks nothing.
func TestLimitWithEffect(t *testing.T) {
	const some = `,"uploads_from":{"groups":[{"name":"finance"}],"users":[]}`
	const limit = "&limit=some&from_chosen=" + opsEntry
	for name, tt := range map[string]struct{ held, form string }{
		"another limit":            {aUserGrant("g-1", "releaser", "u-1", "Ada", some), "role=releaser" + limit},
		"it has expired":           {aUserGrant("g-1", "releaser", "u-1", "Ada", `,"expires_at":"2026-12-20T00:00:00Z"`), "role=releaser" + limit},
		"another role":             {aUserGrant("g-1", "auditor", "u-1", "Ada", ""), "role=releaser" + limit},
		"somebody else":            {aUserGrant("g-1", "releaser", "u-2", "Uma", ""), "role=releaser" + limit},
		"a group of that name":     {g("g-1", "releaser", "u-1", ""), "role=releaser" + limit},
		"no limit":                 {aUserGrant("g-1", "releaser", "u-1", "Ada", ""), "role=releaser&limit=all"},
		"a role that has no limit": {aUserGrant("g-1", "auditor", "u-1", "Ada", ""), "role=auditor&role=releaser" + limit},
	} {
		h, f := assignUI(t, grants(tt.held))
		if w := assigned(t, h, tt.form); w.Code != http.StatusSeeOther || !strings.Contains(f.changes(), "POST") {
			t.Errorf("%s: %d %s", name, w.Code, text(w))
		}
	}
}

// The next press only skips what the page has shown.
func TestLimitWithoutEffectChanges(t *testing.T) {
	const limit = "role=releaser&role=security_officer&role=rol_1&version.rol_1=3&role=submitter&limit=some&from_chosen=" + opsEntry
	releaser, officer, night := aUserGrant("g-1", "releaser", "u-1", "Ada", ""), aUserGrant("g-2", "security_officer", "u-1", "Ada", ""), aUserGrant("g-3", "rol_1", "u-1", "Ada", "")
	const saysReleaser, saysOfficer, saysNight = "Ada already has Releaser (built-in, no end)", "Ada already has Security officer (built-in, no end)", "Ada already has Night shift (no end)"
	for name, tt := range map[string]struct {
		held, form string
		says, not  []string
	}{
		"nothing shown":             {grants(releaser, officer, night), limit, []string{saysReleaser, saysOfficer, saysNight}, nil},
		"one of them shown":         {grants(releaser, officer), limit + "&unlimited=g-1", []string{saysOfficer}, []string{saysReleaser}},
		"another one in the place":  {grants(aUserGrant("g-4", "releaser", "u-1", "Ada", `,"expires_at":"2027-01-31T23:00:00Z"`)), limit + "&unlimited=g-1", []string{"Ada already has Releaser (built-in, until 31 Jan 2027)"}, nil},
		"shown for somebody else":   {grants(releaser, aUserGrant("g-5", "releaser", "u-2", "Uma", "")), limit + "&unlimited=g-5", []string{saysReleaser}, nil},
		"with another mistake":      {grants(releaser), limit + "&until=2026-12-01", []string{saysReleaser, "This day has passed"}, nil},
		"nobody for the limit":      {grants(releaser), "role=releaser&limit=some", []string{"Name a group or a user", saysReleaser}, nil},
		"shown, but with a mistake": {grants(releaser), limit + "&unlimited=g-1&until=2026-12-01", []string{"This day has passed", "Assign Role Back"}, []string{saysReleaser}},
	} {
		h, f := assignUI(t, tt.held)
		w := assigned(t, h, tt.form)
		if w.Code < 400 || f.changes() != "" {
			t.Errorf("%s: %d, sent %q", name, w.Code, f.changes())
		}
		has(t, name, text(w), tt.says...)
		hasNot(t, name, text(w), tt.not...)
	}
	h, f := assignUI(t, grants(releaser, officer))
	if w := assigned(t, h, limit+"&unlimited=g-1&unlimited=g-2"); w.Code != http.StatusSeeOther || strings.Count(f.changes(), "POST") != 4 {
		t.Errorf("both shown: %d, sent %q", w.Code, f.changes())
	}
	if w := assigned(t, h, "role=releaser&limit=some&unlimited=g-1&unlimited=g-2&from_chosen="+opsEntry); w.Code != http.StatusSeeOther {
		t.Errorf("one role less: %d", w.Code)
	}
}

// If the API refuses one of several roles after the second press, Retry does not ask again, unless there is something new.
func TestLimitWithoutEffectHalfWay(t *testing.T) {
	const form = "role=releaser&role=rol_1&version.rol_1=3&limit=some&from_chosen=" + opsEntry
	held := []string{aUserGrant("g-3", "rol_1", "u-1", "Ada", "")}
	h, f := assignUI(t, grants(held...))
	f.each[give+`{"role":"releaser","user_id":"u-1","expires_at":null,"uploads_from":{"groups":["ops"],"users":[]}}`] = "201 " + aUserGrant("g-7", "releaser", "u-1", "Ada", `,"uploads_from":{"groups":[{"name":"ops"}],"users":[]}`)
	f.answers[give] = broken
	w := assigned(t, h, form+"&unlimited=g-3")
	has(t, "a part", text(w), "Only a part is saved Saved Releaser (built-in, no end, uploads from ops) Not saved Night shift", "Retry")
	if next := nextTry(w.Body.String()); next != "&unlimited=g-3" {
		t.Fatalf("the form keeps %q", next)
	}
	held = append(held, aUserGrant("g-7", "releaser", "u-1", "Ada", `,"uploads_from":{"groups":[{"name":"ops"}],"users":[]}`))
	f.answers[listGrants], f.answers[give], f.got, f.bodies = grants(held...), `201 {"id":"g-8"}`, nil, nil
	retry := func(form string) *httptest.ResponseRecorder { return assigned(t, h, form+"&saved=g-7") }
	has(t, "new", text(retry(form)), "Only a part is saved Saved Releaser (built-in, no end, uploads from ops) Ada already has Night shift (no end). That role stays, so this does not limit them", "Retry")
	if f.changes() != "" {
		t.Errorf("new: sent %q", f.changes())
	}
	if w := retry(form + "&unlimited=g-3"); w.Code != http.StatusSeeOther || strings.Count(f.changes(), "POST") != 1 {
		t.Errorf("retry: %d, sent %q", w.Code, f.changes())
	}

	// What this form has saved without a limit before stays as it is, so the next press has nothing to ask about it.
	h, f = assignUI(t, grants(aUserGrant("g-2", "releaser", "u-1", "Ada", "")))
	if w := assigned(t, h, "role=releaser&role=auditor&limit=some&saved=g-2&from_chosen="+opsEntry); w.Code != http.StatusSeeOther || strings.Contains(f.changes(), "releaser") {
		t.Errorf("saved by this form: %d, sent %q", w.Code, f.changes())
	}
}
