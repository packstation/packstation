package local

import (
	"context"
	"sync"
)

// places are the few for work with a password. One network cannot have all of them.
type places struct {
	all chan struct{}

	mu       sync.Mutex
	networks map[string]*share
}

type share struct {
	places chan struct{}
	users  int // who have or want one
}

func newPlaces() places {
	return places{all: make(chan struct{}, maxHashing), networks: map[string]*share{}}
}

// enter waits for a place. The caller gives it back with done.
func (p *places) enter(ctx context.Context, network string) (done func(), err error) {
	ctx, cancel := context.WithTimeoutCause(ctx, hashWait, ErrBusy)
	defer cancel()
	p.mu.Lock()
	s := p.networks[network]
	if s == nil {
		s = &share{places: make(chan struct{}, maxHashingFrom)}
		p.networks[network] = s
	}
	s.users++
	p.mu.Unlock()
	forget := func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if s.users--; s.users == 0 {
			delete(p.networks, network)
		}
	}
	// First the one of the network: who waits for it takes nothing from the others.
	select {
	case s.places <- struct{}{}:
	case <-ctx.Done():
		forget()
		return nil, context.Cause(ctx)
	}
	select {
	case p.all <- struct{}{}:
	case <-ctx.Done():
		<-s.places
		forget()
		return nil, context.Cause(ctx)
	}
	return func() { <-p.all; <-s.places; forget() }, nil
}
