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

// readyScanners returns the scanners that at least one worker in contact has ready.
func readyScanners(ctx context.Context, db interface {
	Reader
	component.Reader
}) (map[string]bool, error) {
	workers, err := component.All(ctx, db)
	if err != nil {
		return nil, err
	}
	if err := ShowScanners(ctx, db, workers); err != nil {
		return nil, err
	}
	ready := map[string]bool{}
	for _, w := range workers {
		for _, s := range w.Shown {
			if w.InContact && s.State == string(ScannerReady) {
				ready[s.Name] = true
			}
		}
	}
	return ready, nil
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
	ready, err := readyScanners(ctx, db)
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
