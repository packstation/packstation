package attempts

import (
	"context"
	"sync"
)

// Turns lets somebody who presses the button twice wait for the answer to the first request. It knows nothing about the
// directory, so it is the same for names that are not in there. Only attempts with the same first limit wait for each other:
// from the same browser if it is known, or else for the same username from the same network. If all attempts for a username
// did, a stranger could keep somebody out who has nothing to do with them.
type Turns struct {
	mu      sync.Mutex
	running map[key]*turn
}

type turn struct {
	ended   chan struct{}
	refused error
}

// Enter starts an attempt, which has to call end. If another one is running, it waits a short time. If that one was refused,
// so is this one, with the same error, and it must not be counted or sent. If it takes too long, the error is ErrAnother. end
// takes the refusal for a wrong name or password, and nil for everything else.
func (t *Turns) Enter(ctx context.Context, all []Limit) (end func(refused error), err error) {
	ctx, cancel := context.WithTimeoutCause(ctx, waitFor, ErrAnother)
	defer cancel()
	k := all[0].key
	for {
		t.mu.Lock()
		other := t.running[k]
		if other == nil {
			own := &turn{ended: make(chan struct{})}
			if t.running == nil {
				t.running = map[key]*turn{}
			}
			t.running[k] = own
			t.mu.Unlock()
			return func(refused error) {
				t.mu.Lock()
				defer t.mu.Unlock()
				own.refused = refused
				delete(t.running, k)
				close(own.ended)
			}, nil
		}
		t.mu.Unlock()
		select {
		case <-other.ended:
			if other.refused != nil {
				return nil, other.refused
			}
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}
