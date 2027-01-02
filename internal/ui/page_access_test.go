package ui_test

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/ui"
)

type route struct{ method, path string }

// routes reads all pages from the source, so that a new one cannot be forgotten.
func routes(t *testing.T) []route {
	t.Helper()
	source, err := os.ReadFile("ui.go")
	if err != nil {
		t.Fatal(err)
	}
	paths := ui.Paths()
	var all []route
	line := regexp.MustCompile(`mux\.Handle(?:Func)?\("(?:(GET|POST) )?([^"]*)"(?:\+([\w.]+)(?:\+"([^"]*)")?)?, `)
	for _, l := range strings.Split(string(source), "\n") {
		if !strings.Contains(l, "mux.Handle") {
			continue
		}
		m := line.FindStringSubmatch(l)
		if m == nil || m[3] != "" && paths[m[3]] == nil {
			t.Fatalf("this test cannot read the path of %s", strings.TrimSpace(l))
		}
		middle := []string{""}
		if m[3] != "" {
			middle = paths[m[3]]
		}
		methods := []string{m[1]}
		if m[1] == "" { // the page answers every method
			methods = []string{http.MethodGet, http.MethodPost}
		}
		for _, p := range middle {
			for _, method := range methods {
				all = append(all, route{method, m[2] + p + m[4]})
			}
		}
	}
	return all
}

// needs returns the permissions of which one is enough for a page. A page for everybody has none: it shows only what
// belongs to this person, or the API decides for each file.
func needs(t *testing.T, path string) []access.Permission {
	t.Helper()
	if slices.Contains([]string{
		"/", "/{$}", "/assets/", "/assets/app.js", "/parcels", "/downloads", "/downloads/{id}", "/received/{id}",
		"/files", "/files/new", "/files/{id}", "/files/{id}/upload", "/files/{id}/withdraw", "/files/{id}/retry",
		"/files/{id}/release", "/files/{id}/reject", "/files/{id}/revoke", "/files/{id}/confirm",
		"/sign-in/local", "/setup", "/setup/finish", "/setup/done", "/sign-out",
	}, path) {
		return nil
	}
	if path == "/access/find" { // finds something else for each of them
		return []access.Permission{access.SubmissionsCreate, access.SubmissionsRelease, access.AuditRead, access.AccessManage}
	}
	if path == "/queue/paused" {
		return []access.Permission{access.SubmissionsRelease}
	}
	first, _, _ := strings.Cut(path[1:], "/")
	p, ok := map[string]access.Permission{
		"access": access.AccessManage, "sources": access.AccessManage, "restore": access.AccessManage, "policy": access.PolicyManage,
		"compliance": access.FormsManage, "approval": access.FormsManage, "workers": access.ComponentsManage, "audit": access.AuditRead,
		"queue": access.SubmissionsRead, "statistics": access.StatisticsRead,
	}[first]
	if !ok {
		t.Fatalf("%s is new: add the permission that it needs", path)
	}
	return []access.Permission{p}
}

// contents returns a hash of every table, without those that change with a visit.
func contents(t *testing.T, db *pgxpool.Pool) map[string]string {
	t.Helper()
	rows, err := db.Query(t.Context(), "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename NOT IN ('audit_events', 'audit_export', 'sessions') ORDER BY 1")
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) == 0 {
		t.Fatalf("tables: %v, %v", tables, err)
	}
	all := map[string]string{}
	for _, table := range tables {
		var hash string
		if err := db.QueryRow(t.Context(), "SELECT md5(coalesce(string_agg(r::text, ',' ORDER BY r::text), '')) FROM "+pgx.Identifier{table}.Sanitize()+" r").Scan(&hash); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		all[table] = hash
	}
	return all
}

// Nobody opens or changes anything in the administration without the permission for it.
func TestPagesNeedPermissions(t *testing.T) {
	db, do := asAdmin(t)
	if status, _, page := do("POST", "/access/groups", "same-origin", url.Values{"name": {"lab"}}); status != http.StatusSeeOther {
		t.Fatalf("add a group: %d %s", status, page)
	}
	var user, group string
	if err := db.QueryRow(t.Context(), "SELECT (SELECT id FROM users), (SELECT id FROM groups WHERE name = 'local:lab')").Scan(&user, &group); err != nil {
		t.Fatal(err)
	}
	address := func(path string) string {
		id := "x_1"
		if strings.Contains(path, "/groups/{id}") {
			id = group
		} else if strings.Contains(path, "/users/{id}") {
			id = user
		}
		return strings.NewReplacer("{id}", id, "{role}", "submitter", "{member}", user, "{token}", "tok_1", "{kind}", "directory", "/find", "/find?in=users&q=ab").Replace(path)
	}
	visit := func(r route) []int {
		if r.method == http.MethodGet {
			status, _, _ := do(r.method, address(r.path), "")
			return []int{status}
		}
		var all []int
		for _, form := range []url.Values{{}, {"name": {"zz"}}} { // with mistakes, and with fewer of them
			status, _, _ := do(r.method, address(r.path), "same-origin", form)
			all = append(all, status)
		}
		return all
	}

	var guarded []route
	for _, r := range routes(t) {
		if needs(t, r.path) != nil {
			guarded = append(guarded, r)
		}
	}
	if len(guarded) < 60 {
		t.Fatalf("only %d pages found", len(guarded))
	}
	for _, role := range append(access.DefaultRoles(), access.Role{ID: "nobody"}) {
		if _, err := db.Exec(t.Context(), "DELETE FROM grants"); err != nil {
			t.Fatal(err)
		}
		if role.ID != "nobody" {
			if _, err := db.Exec(t.Context(), "INSERT INTO grants (id, role, group_name) VALUES ('grt_1', $1, 'admins')", role.ID); err != nil {
				t.Fatal(err)
			}
		}
		before := contents(t, db)
		for _, r := range guarded {
			if slices.ContainsFunc(needs(t, r.path), func(p access.Permission) bool { return slices.Contains(role.Permissions, p) }) {
				if r.method == http.MethodGet && !strings.HasPrefix(r.path, "/queue") { // no storage here, so there are no files
					if status := visit(r); status[0] == http.StatusForbidden {
						t.Errorf("%s cannot open %s", role.ID, r.path)
					}
				}
				continue
			}
			for _, status := range visit(r) {
				if status != http.StatusForbidden {
					t.Errorf("%s: %s %s has status %d", role.ID, r.method, r.path, status)
				}
			}
		}
		for table, hash := range contents(t, db) {
			if before[table] != hash {
				t.Errorf("%s has changed %s", role.ID, table)
			}
		}
	}

	if status, _, _ := do("POST", "/sign-out", "same-origin"); status != http.StatusOK {
		t.Fatalf("sign out: %d", status)
	}
	for _, r := range guarded {
		status, to, _ := do(r.method, address(r.path), "same-origin")
		if status != http.StatusUnauthorized && (status != http.StatusSeeOther || !strings.HasPrefix(to, "/sign-in")) {
			t.Errorf("not signed in: %s %s has status %d and leads to %q", r.method, r.path, status, to)
		}
	}
}
