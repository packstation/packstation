package server

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/signin"
)

const (
	maxTests    = 30 // of one admin in testsWithin
	testsWithin = time.Minute
	maxEntry    = 255 // characters of an ID in the directory
)

// directoryTests limits how often each admin can look somebody up in the directory. Nobody waits for the test of another one.
type directoryTests struct {
	mu sync.Mutex
	of map[string]*testsOf // by user ID
}

type testsOf struct {
	running bool
	began   []time.Time // those that still count, oldest first
}

// begin returns how long to wait if this admin has reached a limit. Otherwise the caller calls end.
func (d *directoryTests) begin(admin string, now time.Time) (end func(), wait time.Duration, over *limit) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.DeleteFunc(d.of, func(_ string, t *testsOf) bool {
		return !t.running && now.Sub(t.began[len(t.began)-1]) >= testsWithin
	})
	t := d.of[admin]
	if t == nil {
		t = &testsOf{}
		d.of[admin] = t
	}
	for len(t.began) > 0 && now.Sub(t.began[0]) >= testsWithin {
		t.began = t.began[1:]
	}
	switch {
	case t.running:
		return nil, time.Second, &limit{"running_directory_tests", 1, 1}
	case len(t.began) >= maxTests:
		return nil, t.began[0].Add(testsWithin).Sub(now), &limit{"directory_tests", maxTests, maxTests}
	}
	t.running, t.began = true, append(t.began, now)
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		t.running = false
	}, 0, nil
}

// testDirectory shows an admin what a sign-in would find for a username. What was typed gets into the log and the audit trail only
// as the ID of the entry that it has found: it can be a password in the wrong field.
func (a *api) testDirectory(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Source   string `json:"source"`
		Username string `json:"username"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	wrong := typed(typedField{"username", in.Username, maxTyped})
	if in.Source != directorySource {
		wrong = append(wrong, notTheDirectory())
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	users, err := a.directoryUsers(c.source)
	if err != nil {
		return err
	}
	end, wait, over := a.tests.begin(c.ID, time.Now())
	if over != nil {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		message := "Your last test is still running."
		if over.Max > 1 {
			message = fmt.Sprintf("You can run %d tests in a minute.", over.Max)
		}
		return &problem{status: http.StatusTooManyRequests, code: "limit_reached", limit: over, message: message}
	}
	defer end()

	found, err := users.Test(r.Context(), in.Username)
	if errors.Is(err, signin.ErrUnavailable) {
		a.Log.Error("the directory cannot be tested", "error", err, "correlation_id", c.source.CorrelationID)
		return unavailable()
	}
	event := audit.Event{Source: c.source, Action: "directory.test", Result: audit.OK, Details: map[string]any{"source": users.Provider.Issuer}}
	why := ""
	if err != nil {
		if why = noTest(err); why == "" {
			return err
		}
		event.Result, event.Reason = audit.Failed, err.Error()
	} else {
		event.Details["entry"] = found.ID
		if found.UserID != nil {
			event.Details["user_id"] = *found.UserID
		}
	}
	// Before the answer, and only if the caller is still an admin after the directory took its time.
	if err := a.change(r, c, func(tx pgx.Tx) error { return audit.Record(r.Context(), tx, event) }); err != nil {
		return err
	}
	if why != "" {
		return invalid(field{"username", why})
	}
	write(w, http.StatusOK, found)
	return nil
}

// noTest says why the directory has nothing to show for a username, or "" if the error is another one.
func noTest(err error) string {
	attribute := (*directory.AttributeError)(nil)
	switch {
	case errors.Is(err, directory.ErrNotFound):
		return "No user found. userFilter can also exclude them."
	case errors.Is(err, directory.ErrAmbiguous):
		return "Several entries have this username."
	case errors.As(err, &attribute):
		return "The search account can't read the attribute " + attribute.Name + ", or its value is wrong."
	case errors.Is(err, lookup.ErrNoGroups):
		return "The search account can't see any groups."
	}
	return ""
}

func notTheDirectory() field { return field{"source", "Use " + directorySource + "."} }

// resetFailedInDirectory is resetFailedSignIns for somebody who has never signed in, so they have no user ID.
func (a *api) resetFailedInDirectory(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Source string `json:"source"`
		ID     string `json:"id"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	wrong := typed(typedField{"id", in.ID, maxEntry})
	if in.Source != directorySource {
		wrong = append(wrong, notTheDirectory())
	}
	if len(wrong) > 0 {
		return invalid(wrong...)
	}
	users, err := a.directoryUsers(c.source)
	if err != nil {
		return err
	}
	if err := a.change(r, c, func(tx pgx.Tx) error {
		return attempts.ResetFailed(r.Context(), tx, users.Provider.Issuer, in.ID, c.source)
	}); err != nil {
		return signInRuns(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// signInRuns makes an answer of attempts.ErrRunning. Other errors stay.
func signInRuns(err error) error {
	if errors.Is(err, attempts.ErrRunning) {
		return &problem{status: http.StatusConflict, code: "sign_in_running", message: "The user is signing in right now. Try again in 30 seconds."}
	}
	return err
}
