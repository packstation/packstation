package submission

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"
)

var spaceTimeout = 5 * time.Second // to begin an upload, including the wait for others

// space counts the uploads that are running and their bytes. Bytes that are stored are counted in the database.
type space struct {
	once sync.Once
	turn chan struct{} // holds one element while an upload begins, also during the query

	mu       sync.Mutex
	counting bool             // the query runs: it leaves out all runs, so none that is stored meanwhile may be lost
	runs     map[string]*run  // by submission
	stored   map[string]int64 // bytes in quarantine of the users who are uploading
	total    int64            // of all users
}

type run struct {
	submission, user string
	claimed          int64 // counts for the limits: what the client has announced, or has sent if it did not
	arrived          int64
	done             bool // stored, and only kept until the query is over
	cancel           func()
}

// begin counts an upload, or refuses it. The error can be ErrRunning, ErrBusy, ErrFull or a *LimitError. cancel is
// what Stop calls.
func (m *Submissions) begin(ctx context.Context, user, submission string, length int64, cancel func()) (*run, error) {
	ctx, stop := context.WithTimeout(ctx, spaceTimeout)
	defer stop()
	m.space.once.Do(func() { m.space.turn = make(chan struct{}, 1) })
	select {
	case m.space.turn <- struct{}{}:
		defer func() { <-m.space.turn }()
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: others are still waiting for the database", ErrBusy)
	}
	running, err := m.admit(user, submission)
	if err != nil {
		return nil, err
	}
	var stored, total int64
	err = m.DB.QueryRow(ctx, `
		SELECT coalesce(sum(o.bytes) FILTER (WHERE s.uploader = $1), 0)::bigint, coalesce(sum(o.bytes), 0)::bigint
		FROM objects o JOIN submissions s ON s.id = o.submission_id WHERE o.removed_at IS NULL AND s.id <> ALL ($2)`, user, running).Scan(&stored, &total)

	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	if err == nil {
		m.space.stored[user], m.space.total = stored, total
	}
	m.space.counting = false
	for _, r := range m.space.runs {
		if r.done {
			m.settle(r)
			defer m.forget(r.user) // not before the claim below
		}
	}
	defer m.forget(user)
	if err != nil {
		return nil, fmt.Errorf("%w: count bytes in quarantine: %w", ErrBusy, err)
	}
	r := &run{submission: submission, user: user, cancel: cancel}
	if err := m.claim(r, max(length, 0)); err != nil {
		return nil, err
	}
	m.space.runs[submission] = r
	return r, nil
}

// admit checks how many uploads are running, and returns their submissions. After that, the query has to follow.
func (m *Submissions) admit(user, submission string) (running []string, err error) {
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	if m.space.runs == nil {
		m.space.runs, m.space.stored = map[string]*run{}, map[string]int64{}
	}
	running, own := []string{}, int64(0)
	for id, r := range m.space.runs {
		running = append(running, id)
		if r.user == user {
			own++
		}
	}
	switch {
	case slices.Contains(running, submission):
		return nil, ErrRunning
	case own >= m.MaxRunningPerUser:
		return nil, &LimitError{"running_uploads", m.MaxRunningPerUser, own}
	case int64(len(running)) >= m.MaxRunning:
		return nil, fmt.Errorf("%w: uploads.maxRunning is reached", ErrBusy)
	}
	m.space.counting = true
	return running, nil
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
	case stored && m.space.counting:
		r.done = true
	case stored:
		m.settle(r)
		m.forget(r.user)
	default:
		delete(m.space.runs, r.submission)
		m.forget(r.user)
	}
}

// settle needs the lock. The bytes of a stored file do not count for a running upload any more, but as stored.
func (m *Submissions) settle(r *run) {
	delete(m.space.runs, r.submission)
	m.space.stored[r.user] += r.claimed
	m.space.total += r.claimed
}

// forget needs the lock. It drops what is only needed while the user has a running upload.
func (m *Submissions) forget(user string) {
	for _, r := range m.space.runs {
		if r.user == user {
			return
		}
	}
	delete(m.space.stored, user)
}
