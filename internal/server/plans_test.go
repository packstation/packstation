package server

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

// PostgreSQL can use one plan for all values from the sixth execution of a named statement on, and that plan is slow for a rare
// value. So a list with optional filters must not have one. Add each new list of this kind here.
func TestListsHaveAPlanForEachValue(t *testing.T) {
	s := newScanning(t)
	s.stored()
	// The named statements of lists and counts, by what they end or start with.
	named := func() (all []string) {
		for _, c := range s.db.AcquireAllIdle(t.Context()) {
			rows, _ := c.Query(t.Context(), `SELECT statement FROM pg_prepared_statements
				WHERE statement ~ '(LIMIT (\$\d+|\d\d+)|GROUP BY [a-z.]+)\s*$' OR statement ~ '^\s*SELECT count\(\*\)'`)
			some, err := pgx.CollectRows(rows, pgx.RowTo[string])
			c.Release()
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, some...)
		}
		return all
	}
	s.worker("cmp_1", "scan-1")
	upload := named()
	for _, path := range []string{
		submissions,
		submissions + "?releasable=true&state=PENDING_RELEASE&order=oldest",
		submissions + "?filename=a&uploader=me&current=true",
		submissions + "?uploaded_by=ada",
		submissions + "/counts",
		submissions + "/counts?releasable=true&state=PENDING_RELEASE",
		releases,
		releases + "?status=revoked",
		releases + "?releasable=true",
		releases + "?received=true&filename=a",
		releases + "?received=true&current=false",
		scans,
		scans + "?verdict=CLEAN&scanner=clamav&since=2026-01-31T12:00:00Z",
		ofWorker + "failed",
		"/api/v1/events?result=refused",
		"/api/v1/events?filename=a",
	} {
		answers := 0
		for _, who := range []string{"bob:leads", admin, "ada:staff"} { // can see all files, all events, and only own files
			for range 8 {
				switch a := call(t, s, who, "GET", path, ""); a.Code {
				case 200:
					answers++
				case 403:
				default:
					t.Fatalf("%s, %s: %d %s", who, path, a.Code, a.Body)
				}
			}
		}
		if answers < 8 {
			t.Errorf("%s: nobody got the list", path)
		}
		for _, sql := range named() {
			if !slices.Contains(upload, sql) {
				t.Fatalf("%s has a named statement, see database.OwnPlan: %s", path, sql)
			}
		}
	}
}
