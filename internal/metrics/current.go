package metrics

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/workflow"
)

// Current is the state of Central Packstation at one moment, for Prometheus and for the page with the statistics.
type Current struct {
	At                 time.Time // of the database
	Jobs               []Jobs
	Submissions        map[workflow.State]int // the open ones
	OldestDecision     *time.Time             // since when the file waits that has waited longest for a releaser
	Workers            []component.Component
	Stores             map[string]Stored
	NotCounted         error // why Files and Bytes of the Stores are missing
	DatabaseBytes      int64
	Certificates       map[string]time.Time // when they end. One that is not known is missing.
	Uploads, Downloads int                  // that are running

	export                        *time.Time // the oldest event that is not exported
	selfRelease, automaticRelease float64
}

// Jobs are the open jobs of one kind, for a scan of one scanner.
type Jobs struct {
	Kind, Scanner    string
	Waiting, Running int
	Oldest           *time.Time // that is waiting
}

// Stored is what a store has. Files and Bytes are from the database, and up to a minute old.
type Stored struct {
	Available    bool
	Files, Bytes int64
}

// countAgain is how long the numbers of stored files are kept. Counting reads every file that is stored, so it takes longer than the rest.
const countAgain = time.Minute

// stored counts the files in the stores. It is a question of its own, so that the other values are there if it takes too long.
func (m *Central) stored(ctx context.Context) (map[string]Stored, error) {
	m.counting.Lock() // the others wait for the result
	defer m.counting.Unlock()
	if m.counted != nil && time.Since(m.countedAt) < countAgain {
		return m.counted, nil
	}
	rows, _ := m.DB.Query(ctx, `SELECT 'quarantine', count(*), coalesce(sum(bytes), 0)::bigint FROM objects WHERE removed_at IS NULL
		UNION ALL SELECT 'release', count(*), coalesce(sum(o.bytes), 0)::bigint FROM releases r JOIN objects o ON o.submission_id = r.submission_id WHERE r.removed_at IS NULL`)
	all, name, s := map[string]Stored{}, "", Stored{}
	if _, err := pgx.ForEachRow(rows, []any{&name, &s.Files, &s.Bytes}, func() error { all[name] = s; return nil }); err != nil {
		return nil, err
	}
	m.counted, m.countedAt = all, time.Now()
	return all, nil
}

// age is in full seconds, 0 without a time.
func (c Current) age(t *time.Time) float64 {
	if t == nil {
		return 0
	}
	return max(Seconds(c.At.Sub(*t)), 0)
}

// Current reads all values. After an error, those from the database are missing.
func (m *Central) Current(ctx context.Context) (c Current, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeLimit)
	defer cancel()
	up := map[string]bool{}
	var mu sync.Mutex
	var all sync.WaitGroup
	warn := func(name string, err error) { m.Log.Warn("cannot read all metrics", "dependency", name, "error", err) }
	for name, check := range m.Stores {
		all.Go(func() {
			err := check(ctx)
			if err != nil {
				warn(name, err)
			}
			mu.Lock()
			up[name] = err == nil
			mu.Unlock()
		})
	}
	var stored map[string]Stored
	var notCounted error
	all.Go(func() { stored, notCounted = m.stored(ctx) })
	if c, err = read(ctx, m.DB); err != nil {
		warn("database", err)
		c = Current{}
	}
	all.Wait()
	if notCounted != nil && err == nil {
		m.Log.Warn("cannot count the stored files", "error", notCounted)
	}
	c.Stores, c.NotCounted = map[string]Stored{}, notCounted
	for name, ok := range up {
		s := stored[name]
		s.Available = ok
		c.Stores[name] = s
	}

	c.Certificates = map[string]time.Time{}
	for name, end := range m.Certificates {
		if t := end(); !t.IsZero() {
			c.Certificates[name] = t
		}
	}
	for _, w := range c.Workers {
		if first := c.Certificates["worker"]; w.CertificateEnd != nil && (first.IsZero() || w.CertificateEnd.Before(first)) {
			c.Certificates["worker"] = *w.CertificateEnd
		}
	}
	if m.Uploads != nil {
		c.Uploads = m.Uploads()
	}
	if m.Downloads != nil {
		c.Downloads = m.Downloads()
	}
	return c, err
}

// read asks the database for everything in one go.
func read(ctx context.Context, db *pgxpool.Pool) (c Current, err error) {
	c.Submissions = map[workflow.State]int{}
	var b pgx.Batch
	b.Queue("SELECT clock_timestamp()").QueryRow(func(row pgx.Row) error { return row.Scan(&c.At) })
	// A scanner of a worker is there without a job too, and one that no worker has as soon as a job waits for it.
	b.Queue(`
		WITH open AS (
			SELECT kind, scanner, count(*) FILTER (WHERE status = 'waiting') AS waiting, count(*) FILTER (WHERE status = 'running') AS running,
				min(created_at) FILTER (WHERE status = 'waiting') AS oldest
			FROM jobs WHERE status IN ('waiting', 'running') GROUP BY kind, scanner
		), known AS (
			SELECT DISTINCT 'scan' AS kind, unnest(scanners) AS scanner FROM components WHERE removed_at IS NULL
		)
		SELECT kind, coalesce(scanner, ''), coalesce(waiting, 0), coalesce(running, 0), oldest
		FROM open FULL JOIN known USING (kind, scanner) ORDER BY kind, scanner`).Query(func(rows pgx.Rows) error {
		c.Jobs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Jobs])
		return err
	})
	b.Queue("SELECT state, count(*), min(state_changed_at) FROM submissions WHERE " + workflow.WhereOpen + " GROUP BY state").Query(func(rows pgx.Rows) error {
		var state workflow.State
		var n int
		var oldest time.Time
		_, err := pgx.ForEachRow(rows, []any{&state, &n, &oldest}, func() error {
			if c.Submissions[state] = n; state == workflow.PendingRelease {
				c.OldestDecision = new(oldest)
			}
			return nil
		})
		return err
	})
	b.Queue("SELECT time FROM audit_events WHERE seq = (SELECT min(seq) FROM audit_export)").Query(func(rows pgx.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&c.export); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	b.Queue(`SELECT count(*) FILTER (WHERE 'submissions:release-own' = ANY (r.permissions))::float8,
		count(*) FILTER (WHERE 'policy:automatic-release' = ANY (r.permissions))::float8
		FROM grants g JOIN roles r ON r.id = g.custom_role WHERE g.expires_at IS NULL OR g.expires_at > clock_timestamp()`).
		QueryRow(func(row pgx.Row) error { return row.Scan(&c.selfRelease, &c.automaticRelease) })
	b.Queue("SELECT pg_database_size(current_database())").QueryRow(func(row pgx.Row) error { return row.Scan(&c.DatabaseBytes) })
	if err := db.SendBatch(ctx, &b).Close(); err != nil { // it fills c
		return c, err
	}
	if c.Workers, err = component.All(ctx, db); err != nil {
		return c, err
	}
	c.Workers = slices.DeleteFunc(c.Workers, func(w component.Component) bool { return w.Kind != component.Worker })
	if err := component.CountScans(ctx, db, c.Workers); err != nil {
		return c, err
	}
	return c, policy.ShowScanners(ctx, db, c.Workers)
}
