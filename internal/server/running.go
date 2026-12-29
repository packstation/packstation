package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	maxUserRequests = 10  // that run at the same time
	maxUserWaiting  = 100 // more than that are refused at once
)

// running counts the requests of each user that run at the same time. Those above the limit wait.
type running struct {
	mu   sync.Mutex
	of   map[string]*slots // by user ID
	wait time.Duration
}

type slots struct {
	taken chan struct{}
	users int // requests that have a slot or wait for one
}

// place is the slot of one request from outside. A page calls the API several times within its request and needs only one.
type place struct {
	running *running
	user    string // empty: it has none
}

type placeKey struct{}

func withPlace(r *running, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p := &place{running: r}
		defer p.free()
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), placeKey{}, p)))
	})
}

// take gets a slot for the user. waited reports that it was not free at once.
func (p *place) take(ctx context.Context, user string) (waited bool, err error) {
	if p.user != "" {
		return false, nil
	}
	s := p.running.enter(user)
	if s == nil {
		return false, tooManyRequests()
	}
	select {
	case s.taken <- struct{}{}:
		p.user = user
		return false, nil
	default:
	}
	timer := time.NewTimer(p.running.wait)
	defer timer.Stop()
	select {
	case s.taken <- struct{}{}:
		p.user = user
		return true, nil
	case <-timer.C:
		err = tooManyRequests()
	case <-ctx.Done():
		err = ctx.Err()
	}
	p.running.leave(user)
	return true, err
}

// free gives the slot back. Uploads and downloads do this early, because they have limits of their own.
func (p *place) free() {
	if p.user != "" {
		<-p.running.leave(p.user).taken
		p.user = ""
	}
}

func (r *running) enter(user string) *slots {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.of[user]
	if s == nil {
		s = &slots{taken: make(chan struct{}, maxUserRequests)}
		r.of[user] = s
	}
	if s.users >= maxUserRequests+maxUserWaiting {
		return nil
	}
	s.users++
	return s
}

func (r *running) leave(user string) *slots {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.of[user]
	if s.users--; s.users == 0 {
		delete(r.of, user)
	}
	return s
}

func tooManyRequests() error {
	return &problem{
		status: http.StatusTooManyRequests, code: "limit_reached", limit: &limit{"running_requests", maxUserRequests, maxUserRequests},
		message: fmt.Sprintf("You can run %d requests at the same time.", maxUserRequests),
	}
}
