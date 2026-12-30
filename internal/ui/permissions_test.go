package ui

import (
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/access"
)

func TestPermissionsOfRoles(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": anAdmin,
		"GET /api/v1/roles": roles(
			aRole("rol_1", "Night shift", "submissions:read", "submissions:release", "submissions:release-own", "components:manage", "parcels:<b>"),
			aRole("rol_2", "Desk", "submissions:create")),
		listGrants: noGrants,
	}
	h, _, _ := newUI(t, answers)
	for role, want := range map[string]string{
		"rol_1": "Night shift Custom Edit Assign Role Create a copy Delete Permissions Submissions See all files Release files Release own uploads No second review " +
			"Components Manage workers With a worker, somebody can read every file that waits for a scan, and report it as clean Other parcels:&lt;b&gt; Assigned to",
		"rol_2":        "Desk Custom Edit Assign Role Create a copy Delete Permissions Submissions Upload files Assigned to",
		"admin":        "Access Manage users, groups, service accounts and roles",
		"self_release": "Permissions Submissions Release own uploads No second review Assigned to",
	} {
		has(t, role, text(ask(h, "GET", "/access/roles/"+role)), want)
	}
	// A default role is known. Only the extra rights and custom roles warn.
	admin := ask(h, "GET", "/access/roles/admin").Body.String()
	_, admin, _ = strings.Cut(admin, `id="can"`)
	hasNot(t, "admin", admin, "t-wait")
	has(t, "list", text(ask(h, "GET", "/access")), "Desk Custom Upload files Nobody Night shift Custom See all files, Release files, parcels:&lt;b&gt; Release own uploads Manage workers Nobody")
}

// The name in the API follows the text wherever permissions are a list. Of a permission that the pages do not know, the name is the text.
func TestNamesOfPermissions(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(`{"id":"g-1","role":"rol_1","group":{"id":"grp_1","name":"desk"},"created_at":"2026-12-01T10:00:00Z"}`),
		"GET /api/v1/roles": roles(aRole("rol_1", "Night shift", "submissions:read", "submissions:reject", "components:manage", "parcels:<b>")),
	})
	name := func(id string) string { return `<code class="value api">` + id + `</code>` }
	const warned = `Release own uploads</span>`
	form := ask(h, "GET", "/access/roles/new").Body.String()
	has(t, "form", form, "<span>Withdraw own uploads</span>"+name("submissions:cancel-own"), warned+name("submissions:release-own")+`<span class="help">No second review`)
	page := ask(h, "GET", "/access/roles/rol_1").Body.String()
	has(t, "page", page, "<span>See all files</span>"+name("submissions:read"), "Manage workers</span>"+name("components:manage")+"<small>", "parcels:&lt;b&gt;")
	hasNot(t, "page", page, name("parcels:&lt;b&gt;"))
	question := ask(h, "GET", "/access/roles/rol_1/edit?"+night("version", "1", "can", "submissions:read,submissions:release-own,components:manage,parcels:<b>", "ask", "yes").Encode()).Body.String()
	_, question, _ = strings.Cut(question, `id="question"`)
	has(t, "question", question, warned+name("submissions:release-own")+"<small>", "<span>Reject files</span>"+name("submissions:reject"))
}

// Every permission of the API has words on the pages.
func TestWordsForPermissions(t *testing.T) {
	for _, p := range []access.Permission{
		access.SubmissionsCreate, access.SubmissionsReadOwn, access.SubmissionsCancelOwn, access.SubmissionsRead, access.SubmissionsRelease,
		access.SubmissionsReleaseOwn, access.SubmissionsReject, access.SubmissionsRetry, access.ReleasesRead, access.ReleasesRevoke,
		access.ReleasesConfirmAll, access.AuditRead, access.AccessManage, access.PolicyManage, access.PolicyAutomaticRelease,
		access.ComponentsManage, access.FormsManage,
	} {
		if of := grouped([]string{string(p)}); len(of) != 1 || of[0].Of == "Other" || of[0].All[0].Text == string(p) {
			t.Errorf("%s: %v", p, of)
		}
	}
}
