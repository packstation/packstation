package submission

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

var spaceTimeout = 5 * time.Second // for the query before an upload can begin

// space counts the uploads that are running and their bytes. Bytes that are stored are counted in the database.
type space struct {
	mu     sync.Mutex
	runs   map[string]*run  // by submission, also those that wait for the query
	stored map[string]int64 // bytes in quarantine by user, from the last query
	total  int64            // of all users
	query  *query           // the one that runs now, or nil
}

type run struct {
	submission, user string
	claimed          int64 // counts for the limits: what the client has announced, or has sent if it did not
	arrived          int64
	done             bool // stored, and only kept until the query is over
	cancel           func()
}

// query counts the bytes in quarantine. All uploads that begin while it runs use its result, so that each waits
// for one query at most, however many there are.
type query struct {
	over chan struct{}
	err  error // read it when over is closed
}

// begin counts an upload, or refuses it. The error can be ErrRunning, ErrBusy, ErrFull, a *LimitError, or that of ctx.
// cancel is what Stop calls, also while the upload waits here.
func (m *Submissions) begin(ctx context.Context, user, submission string, length int64, cancel func()) (*run, error) {
	r := &run{submission: submission, user: user, cancel: cancel}
	q, err := m.admit(r)
	if err != nil {
		return nil, err
	}
	select {
	case <-q.over:
		err = q.err
	case <-ctx.Done():
		err = ctx.Err()
	}
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	if err == nil {
		err = m.claim(r, max(length, 0))
	}
	if err != nil {
		m.drop(r)
		return nil, err
	}
	return r, nil
}

// Running returns how many uploads are running.
func (m *Submissions) Running() (n int) {
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	for _, r := range m.space.runs {
		if !r.done {
			n++
		}
	}
	return n
}

// Limit returns how many bytes can be in quarantine before uploads are refused, if this many are there now. Nil: nobody knows, or
// there is no limit.
func (m *Submissions) Limit(used int64) *int64 {
	var limit *int64
	if m.MaxTotalBytes > 0 {
		limit = new(m.MaxTotalBytes)
	}
	if m.Free != nil {
		if free, err := m.Free(); err == nil {
			if disk := max(used+free-m.MinFreeBytes, 0); limit == nil || disk < *limit {
				limit = &disk
			}
		}
	}
	return limit
}

// admit checks how many uploads are running and adds this one. It returns the query to wait for.
func (m *Submissions) admit(r *run) (*query, error) {
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	all, own := int64(0), int64(0)
	for _, other := range m.space.runs {
		if other.done {
			continue
		}
		if all++; other.user == r.user {
			own++
		}
	}
	switch {
	case m.space.runs[r.submission] != nil:
		return nil, ErrRunning
	case own >= m.MaxRunningPerUser:
		return nil, &LimitError{"running_uploads", m.MaxRunningPerUser, own}
	case all >= m.MaxRunning:
		return nil, fmt.Errorf("%w: uploads.maxRunning is reached", ErrBusy)
	}
	if m.space.query == nil {
		m.space.query = &query{over: make(chan struct{})}
		go m.count(m.space.query, slices.AppendSeq([]string{}, maps.Keys(m.space.runs)))
	}
	if m.space.runs == nil {
		m.space.runs = map[string]*run{}
	}
	// If the query runs already, this upload is not on its list. That does no harm: it has nothing in the database
	// before the query is over.
	m.space.runs[r.submission] = r
	return m.space.query, nil
}

// count runs the query. It leaves out the uploads that were running when it began: whether it sees one that ends
// meanwhile is not certain. Those are added here.
func (m *Submissions) count(q *query, running []string) {
	ctx, cancel := context.WithTimeout(context.Background(), spaceTimeout)
	defer cancel()
	stored, total := map[string]int64{}, int64(0)
	rows, err := m.DB.Query(ctx, `
		SELECT s.uploader, sum(o.bytes)::bigint FROM objects o JOIN submissions s ON s.id = o.submission_id
		WHERE o.removed_at IS NULL AND s.id <> ALL ($1) GROUP BY s.uploader`, running)
	if err == nil {
		var user string
		var bytes int64
		_, err = pgx.ForEachRow(rows, []any{&user, &bytes}, func() error {
			stored[user] = bytes
			total += bytes
			return nil
		})
	}

	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	if err != nil {
		q.err = fmt.Errorf("%w: count bytes in quarantine: %w", ErrBusy, err)
	} else {
		m.space.stored, m.space.total = stored, total
	}
	m.space.query = nil
	m.space.tidy()
	for _, r := range m.space.runs {
		if r.done {
			m.settle(r)
		}
	}
	close(q.over)
}

// Stop ends the upload for a submission, if this process receives one.
func (m *Submissions) Stop(submission string) {
	m.space.mu.Lock()
	r := m.space.runs[submission]
	m.space.mu.Unlock()
	if r != nil {
		r.cancel()
	}
}

// arrived says how many bytes have come so far. A client that did not announce its length can reach a limit now.
func (m *Submissions) arrived(r *run, n int64) error {
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	if n > r.claimed {
		if err := m.claim(r, n-r.claimed); err != nil {
			return err
		}
	}
	r.arrived = n
	return nil
}

// claim needs the lock.
func (m *Submissions) claim(r *run, n int64) error {
	used, total, coming := m.space.stored[r.user], m.space.total, int64(0)
	for _, other := range m.space.runs {
		if other == r {
			continue
		}
		total += other.claimed
		coming += other.claimed - other.arrived
		if other.user == r.user {
			used += other.claimed
		}
	}
	if used+r.claimed+n > m.MaxUserBytes {
		return &LimitError{"quarantine_bytes", m.MaxUserBytes, used}
	}
	if m.MaxTotalBytes > 0 && total+r.claimed+n > m.MaxTotalBytes {
		return fmt.Errorf("%w: uploads.maxTotalBytes is reached", ErrFull)
	}
	if m.Free != nil {
		free, err := m.Free()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrStore, err)
		}
		if free-coming-(r.claimed-r.arrived)-n < m.MinFreeBytes {
			return fmt.Errorf("%w: only uploads.minFreeBytes are left on the disk", ErrFull)
		}
	}
	r.claimed += n
	return nil
}

// end stops counting an upload. If its file was stored, it is in the database now.
func (m *Submissions) end(r *run, stored bool) {
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	switch {
	case stored && m.space.query != nil:
		r.done = true
	case stored:
		m.settle(r)
	default:
		m.drop(r)
	}
}

// settle needs the lock. The bytes of a stored file do not count for a running upload any more, but as stored.
func (m *Submissions) settle(r *run) {
	if m.space.stored == nil {
		m.space.stored = map[string]int64{}
	}
	m.space.stored[r.user] += r.claimed
	m.space.total += r.claimed
	m.drop(r)
}

// drop needs the lock.
func (m *Submissions) drop(r *run) {
	delete(m.space.runs, r.submission)
	m.space.tidy()
}

// tidy needs the lock. Without uploads, the result of the last query is not needed any more.
func (s *space) tidy() {
	if len(s.runs) == 0 {
		s.stored, s.total = nil, 0
	}
}
