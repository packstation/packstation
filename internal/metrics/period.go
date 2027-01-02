package metrics

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Step is an hour or a day in a Period.
type Step struct {
	Start      time.Time `json:"start"`
	Uploaded   int64     `json:"uploaded_bytes"`
	Downloaded int64     `json:"downloaded_bytes"` // of complete downloads
	Scans      int       `json:"scans"`            // with a result
}

// Period is what has happened since the start of the first step.
type Period struct {
	Steps     []Step         `json:"steps"`
	Results   map[string]int `json:"results"` // by verdict. One that never came is missing.
	ByPolicy  int            `json:"released_by_policy"`
	ByPerson  int            `json:"released_by_person"`
	Rejected  int            `json:"rejected"`
	ScanTimes *float64       `json:"median_scan_seconds"` // nil without a scan
}

// Starts returns when the steps of a period begin, the oldest first: 24 hours, or 7 or 30 days of this time zone. The last one is the
// current one. ok is false for any other period.
func Starts(period string, now time.Time, zone *time.Location) (starts []time.Time, ok bool) {
	now = now.In(zone)
	days := map[string]int{"7d": 7, "30d": 30}[period]
	if period == "24h" {
		hour := now.Add(-time.Duration(now.Minute())*time.Minute - time.Duration(now.Second())*time.Second - time.Duration(now.Nanosecond()))
		for i := range 24 {
			starts = append(starts, hour.Add(time.Duration(i-23)*time.Hour))
		}
	}
	for i := range days { // one can have 23 or 25 hours
		starts = append(starts, time.Date(now.Year(), now.Month(), now.Day()+i-days+1, 0, 0, 0, 0, zone))
	}
	return starts, starts != nil
}

// ReadPeriod counts what has happened since the first of these times. Each step lasts until the next one begins.
func ReadPeriod(ctx context.Context, db *pgxpool.Pool, starts []time.Time) (p Period, err error) {
	p.Results = map[string]int{}
	for _, s := range starts {
		p.Steps = append(p.Steps, Step{Start: s.UTC()})
	}
	var b pgx.Batch
	// sum adds up the bytes of each step.
	sum := func(query string, to func(s *Step) *int64) {
		b.Queue(query, starts, starts[0]).Query(func(rows pgx.Rows) error {
			var step int
			var bytes int64
			_, err := pgx.ForEachRow(rows, []any{&step, &bytes}, func() error { *to(&p.Steps[step-1]) = bytes; return nil })
			return err
		})
	}
	sum("SELECT width_bucket(created_at, $1::timestamptz[]), sum(bytes)::bigint FROM objects WHERE created_at >= $2 GROUP BY 1", func(s *Step) *int64 { return &s.Uploaded })
	sum(`SELECT width_bucket(time, $1::timestamptz[]), coalesce(sum((details->>'bytes')::bigint), 0)::bigint FROM audit_events
		WHERE action = 'release.download' AND result = 'ok' AND details->>'step' = 'end' AND time >= $2 GROUP BY 1`, func(s *Step) *int64 { return &s.Downloaded })
	b.Queue("SELECT width_bucket(finished_at, $1::timestamptz[]), verdict, count(*) FROM evidence WHERE finished_at >= $2 GROUP BY 1, 2", starts, starts[0]).Query(func(rows pgx.Rows) error {
		var step, n int
		var verdict string
		_, err := pgx.ForEachRow(rows, []any{&step, &verdict, &n}, func() error {
			p.Steps[step-1].Scans += n
			p.Results[verdict] += n
			return nil
		})
		return err
	})
	b.Queue("SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM finished_at - started_at)::float8) FROM evidence WHERE finished_at >= $1", starts[0]).
		QueryRow(func(row pgx.Row) error { return row.Scan(&p.ScanTimes) })
	b.Queue(`SELECT count(*) FILTER (WHERE a.releaser IS NULL), count(a.releaser) FROM releases r JOIN authorizations a ON a.id = r.authorization_id
		WHERE r.released_at >= $1`, starts[0]).QueryRow(func(row pgx.Row) error { return row.Scan(&p.ByPolicy, &p.ByPerson) })
	b.Queue("SELECT count(*) FROM submissions WHERE state = 'REJECTED' AND state_changed_at >= $1", starts[0]).QueryRow(func(row pgx.Row) error { return row.Scan(&p.Rejected) })
	if err := db.SendBatch(ctx, &b).Close(); err != nil { // it fills p
		return Period{}, fmt.Errorf("read the statistics: %w", err)
	}
	return p, nil
}
