package lookup

import "sync"

// Sources has the Lookups of each directory that is in use. A directory that does not answer at the start comes later.
// The zero value is ready, and nil has none.
type Sources struct {
	mu  sync.Mutex
	all map[string]*Lookups
}

// Add adds a directory.
func (s *Sources) Add(m *Lookups) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.all == nil {
		s.all = map[string]*Lookups{}
	}
	s.all[m.ID] = m
}

// Remove closes a directory that is not in use any more, because another one has answered.
func (s *Sources) Remove(id string) {
	s.mu.Lock()
	m := s.all[id]
	delete(s.all, id)
	s.mu.Unlock()
	if m != nil {
		m.Close()
	}
}

// Of returns the Lookups for the users of a source, or nil if it is not a directory.
func (s *Sources) Of(source string) *Lookups {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.all[source]
}

// Has reports whether a source is one of the directories.
func (s *Sources) Has(source string) bool { return s.Of(source) != nil }

// Outdated returns the value of Lookups.Outdated by the name of each directory.
func (s *Sources) Outdated() map[string]float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	values := map[string]float64{}
	for _, m := range s.all {
		values[m.Name] = float64(m.Outdated())
	}
	return values
}

// Close closes all.
func (s *Sources) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.all {
		m.Close()
	}
}
