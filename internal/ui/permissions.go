package ui

import (
	"cmp"
	"slices"
	"strings"
)

// permission is one thing that a role allows, in the words of the pages.
type permission struct {
	ID, Text string
	Why      string // the danger, if there is one

	// In a form.
	Ticked bool
	Needs  string // IDs
	For    string // the ticked permissions that need this one
}

// API is the name for automation. It is empty if the page shows nothing else.
func (p permission) API() string {
	if p.Text == visible(p.ID) {
		return ""
	}
	return p.ID
}

type permissions struct {
	Of  string
	All []permission
}

// allPermissions are in the order of the pages. A permission that is not here is shown with its ID, see grouped.
func allPermissions() []permissions {
	return []permissions{
		{"Submissions", []permission{
			{ID: "submissions:create", Text: "Upload files"},
			{ID: "submissions:read-own", Text: "See own uploads"},
			{ID: "submissions:cancel-own", Text: "Withdraw own uploads"},
			{ID: "submissions:read", Text: "See all files"},
			{ID: "submissions:release", Text: "Release files"},
			{ID: "submissions:release-own", Text: "Release own uploads", Why: "No second review"},
			{ID: "submissions:reject", Text: "Reject files"},
			{ID: "submissions:retry", Text: "Scan again"},
		}},
		{"Releases", []permission{
			{ID: "releases:read", Text: "See all releases"},
			{ID: "releases:revoke", Text: "Revoke releases"},
			{ID: "releases:confirm-all", Text: "Confirm all releases after a restore"},
		}},
		{"Policy", []permission{
			{ID: "policy:manage", Text: "Change the policy"},
			{ID: "policy:automatic-release", Text: "Allow automatic releases", Why: "Can decide which files are released without a person, own uploads included"},
		}},
		{"Forms", []permission{{ID: "forms:manage", Text: "Change the " + parcelForm.Title + " and the " + approvalForm.Title}}},
		{"Components", []permission{{ID: "components:manage", Text: "Manage workers", Why: "With a worker, somebody can read every file that waits for a scan, and report it as clean"}}},
		{"Statistics", []permission{{ID: "statistics:read", Text: "See the statistics"}}},
		{"Audit", []permission{{ID: "audit:read", Text: "Read the audit events"}}},
		{"Access", []permission{{ID: "access:manage", Text: "Manage users, groups, service accounts and roles"}}},
	}
}

// grouped are the permissions with these IDs. One that the pages do not know, from a newer API, must not be hidden.
func grouped(ids []string) []permissions {
	var found []permissions
	rest := slices.Clone(ids)
	for _, of := range allPermissions() {
		of.All = slices.DeleteFunc(of.All, func(p permission) bool { return !slices.Contains(ids, p.ID) })
		for _, p := range of.All {
			rest = slices.DeleteFunc(rest, func(id string) bool { return id == p.ID })
		}
		if len(of.All) > 0 {
			found = append(found, of)
		}
	}
	if len(rest) > 0 {
		other := permissions{Of: "Other"}
		for _, id := range rest {
			other.All = append(other.All, permission{ID: id, Text: visible(id)})
		}
		found = append(found, other)
	}
	return found
}

// Can is what the role allows. The page of a default role does not warn: everybody knows what an admin can do.
func (r role) Can() []permissions {
	all := grouped(r.Permissions)
	if !r.Custom {
		for _, of := range all {
			for i := range of.All {
				of.All[i].Why = ""
			}
		}
	}
	return all
}

// Does is what the role says about itself. Without a description, a custom one names its permissions, except those in Risks.
func (r role) Does() string {
	return cmp.Or(r.What, r.words())
}

// Allows names the permissions of a custom role with a description, which may not say everything. Does names them without one.
func (r role) Allows() string {
	if !r.Custom || r.What == "" {
		return ""
	}
	return r.words()
}

func (r role) words() string {
	var words []string
	for _, p := range flat(r.Permissions) {
		if p.Why == "" {
			words = append(words, p.Text)
		}
	}
	return strings.Join(words, ", ")
}

// NotForService is what a service account cannot do, whatever its role is. The API takes it away.
func (r role) NotForService() string {
	var no []string
	if slices.Contains(r.Permissions, "submissions:release") {
		no = append(no, "release files")
	}
	if r.Custom && slices.Contains(r.Permissions, "policy:automatic-release") {
		no = append(no, "allow automatic releases")
	}
	return strings.Join(no, " or ")
}

// Risks are the dangerous permissions of a custom role.
func (r role) Risks() []permission {
	var found []permission
	for _, of := range r.Can() {
		for _, p := range of.All {
			if r.Custom && p.Why != "" {
				found = append(found, p)
			}
		}
	}
	return found
}
