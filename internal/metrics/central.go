package metrics

import (
	"context"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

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
	Certificates map[string]func() time.Time // when they end, zero if it is not known. The ones of workers are in the database.
	Buckets      map[string]string           // by store. Empty: it is a directory.
	PublicHost   string                      // of the certificate "public". Empty: there is none.
	Uploads      func() int                  // that are running, as Downloads
	Downloads    func() int
	Failed       *Counter                  // attempts, with the labels kind and scanner
	Providers    map[string]bool           // by the ID of each identity provider, whether it is in use
	Outdated     func() map[string]float64 // by the name of each LDAP directory, see lookup.Lookups
	Lookups      *Counter                  // failed ones, with the labels source and reason
	Passwords    *Counter                  // those that a directory did not check, with the labels source and reason
	Log          *slog.Logger

	// Transferred has the bytes of complete uploads and downloads, with the label direction.
	Transferred Counter

	cleaned map[string]*atomic.Pointer[time.Time] // by store

	counting  sync.Mutex // for the two below
	counted   map[string]Stored
	countedAt time.Time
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
	c, err := m.Current(ctx)
	Certificates(p, c.Certificates)
	up := map[string]bool{"database": err == nil}
	for name, s := range c.Stores {
		up[name] = s.Available
	}
	p.Gauge("packstation_dependency_up", "Whether the database and the stores can be reached.", by("dependency", ones(up))...)
	if err == nil {
		var jobs, oldest, submissions []Sample
		for _, j := range c.Jobs {
			labels := Labels("kind", j.Kind, "scanner", j.Scanner)
			m.Failed.Add(labels, 0)
			jobs = append(jobs, Sample{Labels("kind", j.Kind, "scanner", j.Scanner, "status", "waiting"), float64(j.Waiting)}, Sample{Labels("kind", j.Kind, "scanner", j.Scanner, "status", "running"), float64(j.Running)})
			oldest = append(oldest, Sample{labels, c.age(j.Oldest)})
		}
		for _, s := range workflow.Open {
			submissions = append(submissions, Sample{Labels("state", string(s)), float64(c.Submissions[s])})
		}
		p.Gauge("packstation_jobs", "Jobs that are waiting or running.", jobs...)
		p.Gauge("packstation_job_oldest_waiting_seconds", "Age of the oldest job that is waiting.", oldest...)
		p.Gauge("packstation_submissions", "Open submissions.", submissions...)
		p.Gauge("packstation_workers", "Registered workers.", workers(c.Workers)...)
		p.Gauge("packstation_audit_export_oldest_seconds", "Age of the oldest audit event that is not exported.", Sample{Value: c.age(c.export)})
		p.Gauge("packstation_self_release_grants", "Grants of a custom role with submissions:release-own, which allow the release of own uploads.", Sample{Value: c.selfRelease})
		p.Gauge("packstation_automatic_release_grants", "Grants of a custom role with policy:automatic-release, which allow a policy that releases files without a person. Admins are not counted.", Sample{Value: c.automaticRelease})
		if c.NotCounted == nil {
			files, size := map[string]float64{}, map[string]float64{}
			for name, s := range c.Stores {
				files[name], size[name] = float64(s.Files), float64(s.Bytes)
			}
			p.Gauge("packstation_stored_files", "Files in quarantine, and released files.", by("store", files)...)
			p.Gauge("packstation_stored_bytes", "Size of the files in quarantine, and of the released files.", by("store", size)...)
		}
		p.Gauge("packstation_database_bytes", "Size of the database.", Sample{Value: float64(c.DatabaseBytes)})
	}
	p.Gauge("packstation_running_transfers", "Uploads and downloads that are running.", by("direction", map[string]float64{"upload": float64(c.Uploads), "download": float64(c.Downloads)})...)
	for _, direction := range []string{"upload", "download"} {
		m.Transferred.Add(Labels("direction", direction), 0)
	}
	p.Counter("packstation_transferred_bytes_total", "Size of the uploads and downloads that are complete.", &m.Transferred)
	cleaned := map[string]float64{}
	for name, last := range m.cleaned {
		cleaned[name] = Seconds(time.Since(*last.Load()))
	}
	p.Gauge("packstation_cleanup_age_seconds", "Time since the last cleanup that worked, or since the start.", by("store", cleaned)...)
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

// workers counts the workers. Each one is counted once, with the first state that applies: it is only ready if all its scanners are.
func workers(found []component.Component) (all []Sample) {
	states := []string{"waiting", "expired", "no_contact", string(policy.ScannerNotReady), string(policy.SignaturesUndated), string(policy.SignaturesTooOld), string(policy.ScannerReady)}
	count := map[string]float64{}
	for _, w := range found {
		has := map[string]bool{string(policy.ScannerReady): true, "no_contact": !w.InContact, w.State: true}
		for _, s := range w.Shown {
			has[s.State] = true
		}
		count[states[slices.IndexFunc(states, func(s string) bool { return has[s] })]]++
	}
	for _, s := range states {
		all = append(all, Sample{Labels("state", s), count[s]})
	}
	return all
}
