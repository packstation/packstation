package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The names of the roles come from the API. A custom role has a mark everywhere, because a default one can have the same name, and
// a role that the API does not know is never hidden from an admin.
func TestNamesOfRoles(t *testing.T) {
	const (
		person = `"user":{"id":"u-9","name":"Uma","source":"local"},"created_at":"2026-12-01T10:00:00Z"`
		entry  = `"user":{"id":"u-9","name":"Uma","source":"local"}`
	)
	to := func(id, role string) string { return `{"id":"` + id + `","role":"` + role + `",` + person + `}` }
	held := []string{to("g-1", "rol_gone"), to("g-2", "rol_2"), to("g-3", "rol_1"), to("g-4", "auditor")}
	answers := map[string]string{
		"GET /api/v1/me": anAdmin,
		"GET /api/v1/roles": roles(
			aRole("rol_1", "night <b>", "submissions:read", "submissions:release"),
			aRole("rol_2", "Auditor", "policy:manage", "submissions:release")),
		listGrants: grants(append(held, g("g-5", "rol_1", "local:team", ""))...),
		signInWays: bothWays, listLocal: noGrants,
		listUsers:                          grants(`{"id":"u-9","name":"Uma","source":"local","grants":[` + strings.Join(held, ",") + `]}`),
		"GET /api/v1/users/u-9/access":     `200 {` + entry + `,"groups":[],"grants":[` + strings.Join(held, ",") + `]}`,
		listGroups:                         grants(teamGroup + `,"member_count":0,"grants":[` + g("g-5", "rol_1", "local:team", "") + `]}`),
		"GET /api/v1/groups/grp_1":         "200 " + teamGroup + `,"used_by":["grant"]}`,
		listAccounts:                       grants(acc("u-9", "ci", "")),
		sources:                            grants(lab("in_use", "")),
		testIt:                             anEntry(`,"groups":[{"name":"ldap:1","display_name":"Lab ops","place":"","added":true,"id":"grp_1","roles":["rol_gone","rol_1","auditor"]}]`),
		events:                             grants(ev("e-1", "2026-12-27T10:00:00Z", "grant.create", "ok", `,"details":{"role":"rol_1","role_name":"night <b>","group":"ops"}`)),
		"GET /api/v1/groups/grp_1/members": noGrants,
	}
	h, _, _ := newUI(t, answers)
	const night = "night &lt;b&gt;"
	for path, want := range map[string][]string{
		"/access":                      {"Auditor Default Reads the audit trail 1 user", "Security officer Default Changes the policy and the forms Nobody Auditor Custom Release files, Change the policy 1 user", night + " Custom See all files, Release files 1 group and 1 user", "rol_gone 1 user"},
		"/access/roles/rol_1":          {"Roles " + night + " Custom Edit Assign Role Create a copy Permissions Submissions See all files Release files Assigned to"},
		"/access/roles/auditor":        {"Roles Auditor Default Reads the audit trail Edit Assign Role Create a copy Permissions Audit Read the audit events Assigned to"},
		"/access/roles/rol_gone":       {"Roles rol_gone Edit Assigned to"},
		"/access/users":                {"Auditor Auditor (Custom) " + night + " (Custom) rol_gone"},
		"/access/users/u-9":            {"Auditor Given to this user No end Auditor Custom Given to this user No end " + night + " Custom Given to this user No end rol_gone"},
		"/access/users/u-9?revoke=g-2": {"Revoke this role? Uma Local Auditor Custom"},
		"/access/groups":               {"local:team " + night + " (Custom)"},
		"/access/groups/grp_1":         {night + " (Custom)"},
		"/access/accounts":             {"Auditor, Auditor (Custom), " + night + " (Custom) and rol_gone"},
		"/audit":                       {night + " (Custom) to ops"},
	} {
		w := ask(h, "GET", path)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", path, w.Code)
		}
		has(t, path, text(w), want...)
		hasNot(t, path, w.Body.String(), "<b>")
	}
	has(t, "label", ask(h, "GET", "/access/users/u-9").Body.String(), `aria-label="Revoke Auditor (Custom) from Uma (Local)"`)
	has(t, "test of the directory", text(send(h, labPath, url.Values{"username": {"tom"}})), "Lab ops Auditor, "+night+" (Custom), rol_gone")
	answers["GET /api/v1/roles"] = "500 {}"
	h, _, _ = newUI(t, answers)
	for _, path := range []string{"/access", "/access/users", "/access/users/u-9", "/access/groups", "/access/accounts"} {
		if w := ask(h, "GET", path); w.Code != http.StatusInternalServerError {
			t.Errorf("%s without the roles: %d", path, w.Code)
		}
	}
}

// Which extra right ends with a role depends on its permissions and not on its name.
func TestExtraRightsOfCustomRoles(t *testing.T) {
	const own, auto = "Own uploads is revoked too", "Automatic releases is revoked too"
	known := roles(
		aRole("rol_release", "A", "submissions:read", "submissions:release"),
		aRole("rol_own", "B", "submissions:read", "submissions:release", "submissions:release-own"),
		aRole("rol_policy", "C", "policy:manage"),
		aRole("rol_auto", "D", "policy:manage", "policy:automatic-release"),
		aRole("rol_both", "E", "submissions:read", "submissions:release", "policy:manage"),
		aRole("rol_read", "F", "submissions:read"))
	for name, tt := range map[string]struct {
		roles []string // of the same group. The first one is revoked.
		want  []string
	}{
		"can release":                          {[]string{"rol_release", "self_release"}, []string{own}},
		"has the right itself":                 {[]string{"rol_own", "self_release"}, []string{own}},
		"has it itself, another one is left":   {[]string{"rol_own", "self_release", "releaser"}, nil},
		"only reads":                           {[]string{"rol_read", "self_release"}, nil},
		"can still release":                    {[]string{"rol_release", "self_release", "releaser"}, nil},
		"default role, the custom one is left": {[]string{"releaser", "self_release", "rol_release"}, nil},
		"the one left has the right itself":    {[]string{"releaser", "self_release", "rol_own"}, []string{own}},
		"changes the policy":                   {[]string{"rol_policy", "automatic_release"}, []string{auto}},
		"can allow automatic releases":         {[]string{"rol_auto", "automatic_release"}, []string{auto}},
		"both":                                 {[]string{"rol_both", "self_release", "automatic_release"}, []string{own + ". " + auto}},
		"one of both is left":                  {[]string{"rol_both", "self_release", "automatic_release", "releaser"}, []string{auto}},
	} {
		var all []string
		for i, role := range tt.roles {
			all = append(all, g(string(rune('a'+i)), role, "ops", ""))
		}
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": known, listGrants: grants(all...)})
		_, page, ok := strings.Cut(ask(h, "GET", "/access/roles/"+tt.roles[0]+"/edit?draft=yes&revoke=a&ask=yes").Body.String(), "<dialog open")
		if !ok {
			t.Errorf("%s: no question", name)
		}
		has(t, name, page, tt.want...)
		for _, s := range []string{own, auto} {
			if strings.Contains(page, s) && !strings.Contains(strings.Join(tt.want, ""), s) {
				t.Errorf("%s: says %q", name, s)
			}
		}
	}
}
