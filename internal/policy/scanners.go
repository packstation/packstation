package policy

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/component"
)

// Now returns the policy in force and the time. The time is that of the database, as for every evaluation.
func Now(ctx context.Context, db Reader) (p *Policy, now time.Time, err error) {
	v, err := Current(ctx, db)
	if err != nil {
		return nil, now, err
	}
	if p, err = Parse(v.Document); err != nil {
		return nil, now, err
	}
	if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return nil, now, fmt.Errorf("read the time: %w", err)
	}
	return p, now, nil
}

// ShowScanners fills in whether workers are in contact and the states of their scanners, for the policy in force.
func ShowScanners(ctx context.Context, db Reader, workers []component.Component) error {
	if len(workers) == 0 {
		return nil
	}
	p, now, err := Now(ctx, db)
	if err != nil {
		return err
	}
	for i := range workers {
		w := &workers[i]
		w.InContact = w.Heard(now)
		w.Shown = make([]component.Scanner, len(w.Scanners))
		for j, name := range w.Scanners {
			said := w.Said[name] // without a word about it, it is not ready
			w.Shown[j] = component.Scanner{Name: name, State: string(p.ScannerState(name, said.Works, said.Signatures, now)), Signatures: said.Signatures}
		}
	}
	return nil
}

// States of a scanner that no worker in contact has. ScannerState has the others.
const (
	scannerNoContact ScannerState = "no_contact" // its workers are not in contact, or have not joined yet
	scannerNoWorker  ScannerState = "no_worker"  // the policy requires it, and no worker has it
)

// bestFirst are all states. If several workers have a scanner, the best one counts, because a file only needs one of them.
var bestFirst = []ScannerState{ScannerReady, SignaturesTooOld, SignaturesUndated, ScannerNotReady, scannerNoContact, scannerNoWorker}

// KnownScanner is a scanner that a policy requires or a worker has.
type KnownScanner struct {
	Name         string       `json:"name"`
	InPolicy     bool         `json:"in_policy"`
	State        ScannerState `json:"state"`
	Signatures   *time.Time   `json:"signature_time"` // the newest ones of the workers in this state
	Workers      int          `json:"workers"`
	WorkersReady int          `json:"workers_ready"`
	Malware      *bool        `json:"finds_malware"` // see findsMalware
}

// KnownScanners returns the scanners that the policy requires and those that a worker has, by name. The policy does not have to be
// the one in force.
func (p *Policy) KnownScanners(ctx context.Context, db interface {
	Reader
	component.Reader
},
) ([]KnownScanner, error) {
	workers, err := component.All(ctx, db)
	if err != nil {
		return nil, err
	}
	var now time.Time
	if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return nil, fmt.Errorf("read the time: %w", err)
	}
	return p.knownScanners(workers, now), nil
}

func (p *Policy) knownScanners(workers []component.Component, now time.Time) []KnownScanner {
	required := p.Scanners()
	names := slices.Clone(required)
	for _, w := range workers {
		names = append(names, w.Scanners...)
	}
	slices.Sort(names)
	all := []KnownScanner{}
	for _, name := range slices.Compact(names) {
		k := KnownScanner{Name: name, InPolicy: slices.Contains(required, name), State: scannerNoWorker, Malware: findsMalware(name, workers, now)}
		for _, w := range workers {
			if !slices.Contains(w.Scanners, name) {
				continue
			}
			k.Workers++
			said, state := w.Said[name], scannerNoContact // without a word about it, it is not ready
			if w.Heard(now) {
				state = p.ScannerState(name, said.Works, said.Signatures, now)
			}
			if state == ScannerReady {
				k.WorkersReady++
			}
			switch better := slices.Index(bestFirst, k.State) - slices.Index(bestFirst, state); {
			case better > 0:
				k.State, k.Signatures = state, said.Signatures
			case better == 0 && said.Signatures != nil && (k.Signatures == nil || said.Signatures.After(*k.Signatures)):
				k.Signatures = said.Signatures
			}
		}
		all = append(all, k)
	}
	return all
}

// WithoutWorker returns the required scanners that no registered worker has. Files wait for them.
func WithoutWorker(all []KnownScanner) []string {
	missing := []string{}
	for _, k := range all {
		if k.State == scannerNoWorker {
			missing = append(missing, k.Name)
		}
	}
	return missing
}

// NoMalwareScanner reports whether nobody may be looking for malware: no required scanner has shown that it finds any, and one has
// shown that it does not, or a rule releases files without a person.
func (p *Policy) NoMalwareScanner(all []KnownScanner) bool {
	missing := p.Automatic()
	for _, k := range all {
		if k.InPolicy && k.Malware != nil {
			if *k.Malware {
				return false
			}
			missing = true
		}
	}
	return missing
}

// findsMalware says what the workers in contact have said about a scanner, or all workers if none of them is. Any of them can get a
// file, so one no is a no. Nil: nobody has said anything yet.
func findsMalware(scanner string, workers []component.Component, now time.Time) (finds *bool) {
	workers = slices.DeleteFunc(slices.Clone(workers), func(w component.Component) bool { return !slices.Contains(w.Scanners, scanner) })
	if slices.ContainsFunc(workers, func(w component.Component) bool { return w.Heard(now) }) {
		workers = slices.DeleteFunc(workers, func(w component.Component) bool { return !w.Heard(now) })
	}
	for _, w := range workers {
		if said := w.Said[scanner].Malware; said != nil && (finds == nil || *finds) {
			finds = said
		}
	}
	return finds
}

// readyScanners returns the policy in force, and the scanners that at least one worker in contact has ready.
func readyScanners(ctx context.Context, db interface {
	Reader
	component.Reader
}) (p *Policy, ready map[string]bool, err error) {
	p, now, err := Now(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	workers, err := component.All(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	ready = map[string]bool{}
	for _, w := range workers {
		for _, name := range w.Scanners {
			if said := w.Said[name]; w.Heard(now) && p.ScannerState(name, said.Works, said.Signatures, now) == ScannerReady {
				ready[name] = true
			}
		}
	}
	return p, ready, nil
}

// NotReady returns the names of the required scanners that no worker has ready. New files wait for them.
func NotReady(ctx context.Context, db interface {
	Reader
	component.Reader
},
) ([]string, error) {
	p, ready, err := readyScanners(ctx, db)
	if err != nil {
		return nil, err
	}
	missing := []string{}
	for _, name := range p.Scanners() {
		if !ready[name] {
			missing = append(missing, name)
		}
	}
	return missing, nil
}

// MissingScanners returns the names of the scanners that a scan of a submission waits for, and that no worker has ready. One that is
// only busy is not missing.
func MissingScanners(ctx context.Context, db interface {
	Reader
	component.Reader
}, submission string,
) ([]string, error) {
	rows, err := db.Query(ctx, "SELECT DISTINCT scanner FROM jobs WHERE submission_id = $1 AND kind = 'scan' AND status = 'waiting'", submission)
	if err != nil {
		return nil, fmt.Errorf("read waiting scans: %w", err)
	}
	waiting, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read waiting scans: %w", err)
	}
	missing := []string{}
	if len(waiting) == 0 {
		return missing, nil
	}
	_, ready, err := readyScanners(ctx, db)
	if err != nil {
		return nil, err
	}
	for _, s := range waiting {
		if !ready[s] {
			missing = append(missing, s)
		}
	}
	slices.Sort(missing)
	return missing, nil
}
