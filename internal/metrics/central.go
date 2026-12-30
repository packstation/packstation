package metrics

import (
	"context"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/workflow"
)

// Check reports whether something can be reached.
type Check func(context.Context) error

// Central has the values of Central Packstation.
type Central struct {
	DB           *pgxpool.Pool
	Stores       map[string]Check
	Certificates map[string]func() time.Time // when they end. The ones of workers are in the database.
	Failed       *Counter                    // attempts, with the labels kind and scanner
	Providers    map[string]bool             // by the ID of each identity provider, whether it is in use
	Outdated     func() map[string]float64   // by the name of each LDAP directory, see lookup.Lookups
	Lookups      *Counter                    // failed ones, with the labels source and reason
	Passwords    *Counter                    // those that a directory did not check, with the labels source and reason
	Log          *slog.Logger

	cleaned map[string]*atomic.Pointer[time.Time] // by store
}

// Cleaned returns what to call each time that the cleanup of a store has worked. Until then, the time since the start counts,
// because the first cleanup can fail too. Call it for each store before Write.
func (m *Central) Cleaned(store string) func() {
	last := &atomic.Pointer[time.Time]{}
	last.Store(new(time.Now()))
	if m.cleaned == nil {
		m.cleaned = map[string]*atomic.Pointer[time.Time]{}
	}
	m.cleaned[store] = last
	return func() { last.Store(new(time.Now())) }
}

// Write puts all values on a page. If the database cannot be reached, those from the database are left out.
func (m *Central) Write(ctx context.Context, p *Page) {
	up := map[string]bool{}
	var mu sync.Mutex
	var all sync.WaitGroup
	check := func(name string, f Check) {
		all.Go(func() {
			err := f(ctx)
			if err != nil {
				m.Log.Warn("cannot read all metrics", "dependency", name, "error", err)
			}
			mu.Lock()
			up[name] = err == nil
			mu.Unlock()
		})
	}
	var v values
	check("database", func(ctx context.Context) (err error) { v, err = read(ctx, m.DB); return err })
	for name, f := range m.Stores {
		check(name, f)
	}
	all.Wait()

	certificates := map[string]time.Time{}
	for name, end := range m.Certificates {
		certificates[name] = end()
	}
	if v.workersEnd != nil {
		certificates["worker"] = *v.workersEnd
	}
	Certificates(p, certificates)
	p.Gauge("packstation_dependency_up", "Whether the database and the stores can be reached.", by("dependency", ones(up))...)
	if up["database"] {
		p.Gauge("packstation_jobs", "Jobs that are waiting or running.", v.jobs...)
		p.Gauge("packstation_job_oldest_waiting_seconds", "Age of the oldest job that is waiting.", v.oldest...)
		p.Gauge("packstation_submissions", "Open submissions.", v.submissions...)
		p.Gauge("packstation_workers", "Registered workers.", v.workers...)
		p.Gauge("packstation_audit_export_oldest_seconds", "Age of the oldest audit event that is not exported.", Sample{Value: v.export})
		p.Gauge("packstation_self_release_grants", "Grants of self_release or of a custom role with submissions:release-own, which allow the release of own uploads.", Sample{Value: v.selfRelease})
		p.Gauge("packstation_automatic_release_grants", "Grants of automatic_release or of a custom role with policy:automatic-release, which allow a policy that releases files without a person.", Sample{Value: v.automaticRelease})
	}
	cleaned := map[string]float64{}
	for name, last := range m.cleaned {
		cleaned[name] = Seconds(time.Since(*last.Load()))
	}
	p.Gauge("packstation_cleanup_age_seconds", "Time since the last cleanup that worked, or since the start.", by("store", cleaned)...)
	for _, labels := range v.kinds {
		m.Failed.Add(labels, 0)
	}
	if len(m.Providers) > 0 {
		p.Gauge("packstation_identity_provider_up", "Whether the identity provider is in use. It is not if it does not fit to the database, and the log says why.", by("provider", ones(m.Providers))...)
	}
	if m.Outdated != nil {
		if values := m.Outdated(); len(values) > 0 {
			p.Gauge("packstation_directory_users_outdated", "Users with a request in the last 5 minutes whose last answer from the LDAP directory is older than 5 minutes.", by("source", values)...)
		}
	}
	if m.Lookups != nil {
		p.Counter("packstation_directory_lookup_errors_total", "Lookups of users in the LDAP directory that have failed.", m.Lookups)
	}
	if m.Passwords != nil {
		p.Counter("packstation_directory_password_errors_total", "Sign-ins that failed because the LDAP directory did not check the password.", m.Passwords)
	}
	p.Counter("packstation_job_failed_attempts_total", "Attempts of jobs that have failed.", m.Failed)
}

// Certificates adds the time that is left on each certificate.
func Certificates(p *Page, ends map[string]time.Time) {
	left := map[string]float64{}
	for name, end := range ends {
		left[name] = Seconds(time.Until(end))
	}
	p.Gauge("packstation_certificate_remaining_seconds", "Time until a certificate expires. For the workers of Central Packstation, the first one.", by("certificate", left)...)
}

// Seconds is a time in full seconds.
func Seconds(d time.Duration) float64 { return math.Round(d.Seconds()) }

// ones has 1 for true.
func ones(all map[string]bool) map[string]float64 {
	values := map[string]float64{}
	for name, ok := range all {
		if values[name] = 0; ok {
			values[name] = 1
		}
	}
	return values
}

func by(label string, values map[string]float64) (all []Sample) {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		all = append(all, Sample{Labels(label, name), values[name]})
	}
	return all
}

type values struct {
	workersEnd       *time.Time // when the first certificate of a worker expires
	jobs, oldest     []Sample
	kinds            []string // labels of the jobs, without the status
	submissions      []Sample
	workers          []Sample
	export           float64
	selfRelease      float64
	automaticRelease float64
}

// read asks for everything in one go.
func read(ctx context.Context, db *pgxpool.Pool) (v values, err error) {
	var b pgx.Batch
	// A scanner of a worker is there without a job too, and one that no worker has as soon as a job waits for it.
	b.Queue(`
		WITH open AS (
			SELECT kind, scanner, count(*) FILTER (WHERE status = 'waiting') AS waiting, count(*) FILTER (WHERE status = 'running') AS running,
				min(created_at) FILTER (WHERE status = 'waiting') AS oldest
			FROM jobs WHERE status IN ('waiting', 'running') GROUP BY kind, scanner
		), known AS (
			SELECT DISTINCT 'scan' AS kind, unnest(scanners) AS scanner FROM components WHERE removed_at IS NULL
		)
		SELECT kind, coalesce(scanner, ''), coalesce(waiting, 0)::float8, coalesce(running, 0)::float8, ` + age("oldest") + `
		FROM open FULL JOIN known USING (kind, scanner) ORDER BY kind, scanner`).Query(func(rows pgx.Rows) error {
		var kind, scanner string
		var waiting, running, oldest float64
		_, err := pgx.ForEachRow(rows, []any{&kind, &scanner, &waiting, &running, &oldest}, func() error {
			labels := Labels("kind", kind, "scanner", scanner)
			v.jobs = append(v.jobs, Sample{Labels("kind", kind, "scanner", scanner, "status", "waiting"), waiting}, Sample{Labels("kind", kind, "scanner", scanner, "status", "running"), running})
			v.oldest = append(v.oldest, Sample{labels, oldest})
			v.kinds = append(v.kinds, labels)
			return nil
		})
		return err
	})
	b.Queue("SELECT state, count(*)::float8 FROM submissions WHERE " + workflow.WhereOpen + " GROUP BY state").Query(func(rows pgx.Rows) error {
		count, err := counts(rows)
		for _, s := range workflow.States[:slices.Index(workflow.States, workflow.Released)] { // the open ones
			v.submissions = append(v.submissions, Sample{Labels("state", string(s)), count[string(s)]})
		}
		return err
	})
	b.Queue("SELECT min(certificate_expires_at) FROM components WHERE kind = 'worker' AND removed_at IS NULL").QueryRow(func(row pgx.Row) error { return row.Scan(&v.workersEnd) })
	b.Queue("SELECT " + age("(SELECT time FROM audit_events WHERE seq = (SELECT min(seq) FROM audit_export))")).QueryRow(func(row pgx.Row) error { return row.Scan(&v.export) })
	b.Queue(`SELECT count(*) FILTER (WHERE g.role = 'self_release' OR 'submissions:release-own' = ANY (r.permissions))::float8,
		count(*) FILTER (WHERE g.role = 'automatic_release' OR 'policy:automatic-release' = ANY (r.permissions))::float8
		FROM grants g LEFT JOIN roles r ON r.id = g.custom_role WHERE g.expires_at IS NULL OR g.expires_at > clock_timestamp()`).
		QueryRow(func(row pgx.Row) error { return row.Scan(&v.selfRelease, &v.automaticRelease) })
	if err := db.SendBatch(ctx, &b).Close(); err != nil { // it fills v
		return v, err
	}
	v.workers, err = workers(ctx, db)
	return v, err
}

// workers counts the workers. Each one is counted once, with the first state that applies: it is only ready if all its scanners are.
func workers(ctx context.Context, db *pgxpool.Pool) (all []Sample, err error) {
	found, err := component.All(ctx, db)
	if err != nil {
		return nil, err
	}
	if err := policy.ShowScanners(ctx, db, found); err != nil {
		return nil, err
	}
	states := []string{"waiting", "expired", "no_contact", string(policy.ScannerNotReady), string(policy.SignaturesUndated), string(policy.SignaturesTooOld), string(policy.ScannerReady)}
	count := map[string]float64{}
	for _, w := range found {
		if w.Kind != component.Worker {
			continue
		}
		has := map[string]bool{string(policy.ScannerReady): true, "no_contact": !w.InContact, w.State: true}
		for _, s := range w.Shown {
			has[s.State] = true
		}
		count[states[slices.IndexFunc(states, func(s string) bool { return has[s] })]]++
	}
	for _, s := range states {
		all = append(all, Sample{Labels("state", s), count[s]})
	}
	return all, nil
}

// age is SQL for the age of a time in full seconds, 0 without one.
func age(time string) string {
	return strings.ReplaceAll("coalesce(greatest(round(extract(epoch FROM clock_timestamp() - AT)), 0), 0)::float8", "AT", time)
}

func counts(rows pgx.Rows) (map[string]float64, error) {
	all := map[string]float64{}
	var name string
	var n float64
	_, err := pgx.ForEachRow(rows, []any{&name, &n}, func() error { all[name] = n; return nil })
	return all, err
}
