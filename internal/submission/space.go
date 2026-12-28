package submission

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"
)

const spaceTimeout = 5 * time.Second

// space counts the bytes of uploads that are running. Those that are stored are counted in the database, and so are
// not both at the same time.
type space struct {
	begin sync.Mutex // held while an upload begins or ends, also during the query

	mu     sync.Mutex
	runs   map[string]*run  // by submission
	stored map[string]int64 // bytes in quarantine of the users who are uploading
	total  int64            // of all users
}

type run struct {
	submission, user string
	claimed          int64 // counts for the limits: what the client has announced, or has sent if it did not
	arrived          int64
}

// begin counts an upload, or refuses it. The error can be ErrRunning, ErrFull or a *LimitError.
func (m *Submissions) begin(ctx context.Context, user, submission string, length int64) (*run, error) {
	m.space.begin.Lock()
	defer m.space.begin.Unlock()
	m.space.mu.Lock()
	running := []string{}
	for id := range m.space.runs {
		running = append(running, id)
	}
	m.space.mu.Unlock()
	if slices.Contains(running, submission) {
		return nil, ErrRunning
	}
	ctx, cancel := context.WithTimeout(ctx, spaceTimeout)
	defer cancel()
	var stored, total int64
	err := m.DB.QueryRow(ctx, `
		SELECT coalesce(sum(o.bytes) FILTER (WHERE s.uploader = $1), 0)::bigint, coalesce(sum(o.bytes), 0)::bigint
		FROM objects o JOIN submissions s ON s.id = o.submission_id WHERE o.removed_at IS NULL AND s.id <> ALL ($2)`, user, running).Scan(&stored, &total)
	if err != nil {
		return nil, fmt.Errorf("count bytes in quarantine: %w", err)
	}

	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	if m.space.runs == nil {
		m.space.runs, m.space.stored = map[string]*run{}, map[string]int64{}
	}
	m.space.stored[user], m.space.total = stored, total
	r := &run{submission: submission, user: user}
	if err := m.claim(r, max(length, 0)); err != nil {
		m.forget(user)
		return nil, err
	}
	m.space.runs[submission] = r
	return r, nil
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
	m.space.begin.Lock()
	defer m.space.begin.Unlock()
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	delete(m.space.runs, r.submission)
	if stored {
		m.space.stored[r.user] += r.claimed
		m.space.total += r.claimed
	}
	m.forget(r.user)
}

// forget needs the lock.
func (m *Submissions) forget(user string) {
	for _, r := range m.space.runs {
		if r.user == user {
			return
		}
	}
	delete(m.space.stored, user)
}
