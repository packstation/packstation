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
		"/access":                      {"Auditor Default Reads the audit trail 1 user", "Security officer Default Everything a releaser can, plus the policy and the forms Nobody Auditor Custom Release files, Change the policy 1 user", night + " Custom See all files, Release files 1 group and 1 user", "rol_gone 1 user"},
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

// A name such as "Night shift" does not say that the role allows something dangerous. So these pages say it, as Roles does.
func TestRisksOfRoles(t *testing.T) {
	night := g("g-1", "rol_1", "local:team", "")
	of := `"kind":"packstation","seen":true,"grants":[` + night + `]}`
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listAccounts: noGrants, "GET /api/v1/groups/grp_1/members": noGrants,
		"GET /api/v1/roles":                roles(aRole("rol_1", "Night shift", "submissions:read", "submissions:release", "submissions:release-own")),
		"GET /api/v1/users/u-3/access":     `200 {"user":{"id":"u-3","name":"Jade","source":"https://sso"},"groups":[],"grants":[` + night + `,` + aUserGrant("g-2", "releaser", "u-3", "Jade", "") + `]}`,
		"GET /api/v1/groups/grp_1":         `200 {"id":"grp_1","name":"local:team","display_name":"Team",` + of,
		"GET /api/v1/groups/grp_2":         `200 {"id":"grp_2","name":"local:desk","display_name":"Desk",` + of,
		"GET /api/v1/groups/grp_2/members": noGrants,
		listGroups:                         grants(`{"id":"grp_1","name":"local:team","display_name":"Team",` + of),
		listGrants:                         grants(night, g("g-3", "rol_1", "ops", `,"uploads_from":{"groups":[{"name":"local:desk"}],"users":[]}`)),
	})
	for path, want := range map[string]string{
		"/access/users/u-3":        "Night shift Custom Release own uploads",
		"/access/groups/grp_1":     "Used in Night shift (Custom) Release own uploads",
		"/access/groups/grp_2":     "Night shift (Custom) of ops, for uploads from this group Night shift (Custom), through local:team Release own uploads",
		"/access/users/u-3/groups": "Team Night shift (Custom) Release own uploads",
	} {
		page := text(ask(h, "GET", path))
		has(t, path, page, want)
		if n := strings.Count(page, "Release own uploads"); n != 1 {
			t.Errorf("%s: the warning is there %d times", path, n)
		}
	}
}
