package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func event(reason string) audit.Event {
	return audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c1"}, Action: "test.run", Result: audit.OK, Reason: reason}
}

func count(t *testing.T, db *pgxpool.Pool, table string) (n int) {
	t.Helper()
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func addGroup(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "INSERT INTO groups (id, name, seen) VALUES ('grp_research', 'research', true)")
	return err
}

func TestChangeAndEventAreSavedTogether(t *testing.T) {
	db := dbtest.New(t)
	failed := errors.New("failed")
	invalid := event("")
	invalid.CorrelationID = ""
	for _, tt := range []struct {
		name  string
		event audit.Event
		err   error
		want  int
	}{
		{"the change fails", event(""), failed, 0},
		{"the event cannot be written", invalid, nil, 0},
		{"both work", event(""), nil, 1},
	} {
		err := audit.Change(t.Context(), db, func(tx pgx.Tx) (audit.Event, error) {
			if err := addGroup(t.Context(), tx); err != nil {
				return audit.Event{}, err
			}
			return tt.event, tt.err
		})
		if (err == nil) != (tt.want == 1) || (tt.err != nil && !errors.Is(err, tt.err)) {
			t.Errorf("%s: got error %v", tt.name, err)
		}
		for _, table := range []string{"groups", "audit_events", "audit_export"} {
			want := tt.want
			if table == "groups" {
				want++ // local:everyone
			}
			if n := count(t, db, table); n != want {
				t.Errorf("%s: %d rows in %s, want %d", tt.name, n, table, want)
			}
		}
	}
}

// output collects what is exported.
type output struct {
	mu     sync.Mutex
	b      bytes.Buffer
	broken bool
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.broken {
		return 0, io.ErrClosedPipe
	}
	return o.b.Write(p)
}

func (o *output) reasons(t *testing.T) (all []string) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	for line := range strings.Lines(o.b.String()) {
		var e struct{ Reason string }
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		all = append(all, e.Reason)
	}
	return all
}

// export runs until done returns true or the time is up, then stops as the server does.
func export(t *testing.T, db *pgxpool.Pool, o *output, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	go func() { audit.Export(ctx, db, o, slog.New(slog.DiscardHandler)); close(stopped) }()
	for !done() {
		if ctx.Err() != nil {
			t.Fatal("the export did not finish in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-stopped
}

func TestExportSkipsNothing(t *testing.T) {
	db := dbtest.New(t)
	o := &output{}

	// This transaction adds the first event and is still open when later ones are exported.
	slow, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Record(t.Context(), slow, event("slow")); err != nil {
		t.Fatal(err)
	}
	const writers, each = 8, 150 // together more than one batch
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				if err := audit.Record(t.Context(), db, event(fmt.Sprint(w, "-", i))); err != nil {
					t.Error(err)
				}
			}
		})
	}
	export(t, db, o, func() bool { return len(o.reasons(t)) >= writers*each/2 })
	wg.Wait()
	export(t, db, o, func() bool { return len(o.reasons(t)) >= writers*each })
	if err := slow.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	export(t, db, o, func() bool { return len(o.reasons(t)) > writers*each && count(t, db, "audit_export") == 0 })

	seen := map[string]int{}
	for _, r := range o.reasons(t) {
		seen[r]++
	}
	if len(seen) != writers*each+1 || seen["slow"] != 1 {
		t.Errorf("exported %d different events, want %d", len(seen), writers*each+1)
	}
}

func TestExportKeepsWhatItCannotWrite(t *testing.T) {
	db := dbtest.New(t)
	if err := audit.Record(t.Context(), db, event("kept")); err != nil {
		t.Fatal(err)
	}
	tried := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		audit.Export(ctx, db, &output{broken: true}, slog.New(slog.NewTextHandler(signal(tried), nil)))
		close(stopped)
	}()
	select {
	case <-tried: // it has logged the error
	case <-time.After(10 * time.Second):
		t.Error("no error was logged")
	}
	cancel()
	<-stopped
	if n := count(t, db, "audit_export"); n != 1 {
		t.Fatalf("%d events wait for the export, want 1", n)
	}
	o := &output{}
	export(t, db, o, func() bool { return len(o.reasons(t)) == 1 })
}

type signal chan struct{}

func (s signal) Write(p []byte) (int, error) {
	select {
	case s <- struct{}{}:
	default:
	}
	return len(p), nil
}

// The event of a deleted grant is the only place that still says who was given what.
func TestDetailsReachTheTableAndTheExport(t *testing.T) {
	db := dbtest.New(t)
	want := []string{
		`{"expires_at": null, "grant_id": "grt_1", "group": "R&D <Zürich>", "role": "releaser"}`,
		`{"policy_version": "policy-2"}`, // must not show anything of the event before it
		"NULL",                           // an event without details, after one with them
	}
	with := event("")
	with.Details = map[string]any{"grant_id": "grt_1", "role": "releaser", "group": "R&D <Zürich>", "expires_at": nil}
	other := event("")
	other.Details = map[string]any{"policy_version": "policy-2"}
	for _, e := range []audit.Event{with, other, event("")} {
		if err := audit.Record(t.Context(), db, e); err != nil {
			t.Fatal(err)
		}
	}

	rows, _ := db.Query(t.Context(), "SELECT coalesce(details::text, 'NULL') FROM audit_events ORDER BY seq")
	stored, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(stored) != len(want) {
		t.Fatal(stored, err)
	}
	o := &output{}
	export(t, db, o, func() bool { return len(o.reasons(t)) == len(want) })
	if strings.Contains(o.b.String(), `"about"`) { // only the API looks up a name, an exported event never changes
		t.Errorf("exported with a name: %s", o.b.String())
	}
	dec := json.NewDecoder(&o.b)
	for i := range want {
		var line struct{ Details map[string]any }
		if err := dec.Decode(&line); err != nil {
			t.Fatal(err)
		}
		var details map[string]any
		if want[i] != "NULL" {
			if err := json.Unmarshal([]byte(want[i]), &details); err != nil {
				t.Fatal(err)
			}
			var inTable map[string]any
			if err := json.Unmarshal([]byte(stored[i]), &inTable); err != nil || !reflect.DeepEqual(inTable, details) {
				t.Errorf("event %d: the table has %s, %v, want %s", i, stored[i], err, want[i])
			}
		} else if stored[i] != "NULL" {
			t.Errorf("event %d: the table has %s, want NULL", i, stored[i])
		}
		if !reflect.DeepEqual(line.Details, details) {
			t.Errorf("event %d: exported %v, want %v", i, line.Details, details)
		}
	}
}

func TestEventAsJSON(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("", 3600))
	for _, tt := range []struct {
		event audit.Event
		want  string
	}{
		{
			audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}, ID: "evt_1", Time: at, Action: "release.expire", Result: audit.OK},
			`{"id":"evt_1","time":"2026-01-02T02:04:05Z","actor":{"type":"system","id":null,"name":null,"source":null},"action":"release.expire","result":"ok","submission_id":null,"release_id":null,"filename":null,"digest":null,"old_state":null,"new_state":null,"evaluation_id":null,"compliance":null,"details":null,"reason":null,"correlation_id":"c","source_ip":null,"client_id":null}`,
		},
		{
			audit.Event{
				Source: audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Kim", Source: "https://login.example.com"}, CorrelationID: "c", IP: "192.0.2.10", ClientID: "cli"},
				ID:     "evt_2", Time: at, Filename: "a.pdf", Action: "submission.reject", Result: audit.Refused,
				SubmissionID: "sub_1", ReleaseID: "rel_1", Digest: "ab", OldState: "A", NewState: "B", EvaluationID: "evl_1", Details: map[string]any{"form_version": "form-1"}, Reason: "why",
			},
			`{"id":"evt_2","time":"2026-01-02T02:04:05Z","actor":{"type":"user","id":"usr_1","name":"Kim","source":"https://login.example.com"},"action":"submission.reject","result":"refused","submission_id":"sub_1","release_id":"rel_1","filename":"a.pdf","digest":{"algorithm":"sha256","value":"ab"},"old_state":"A","new_state":"B","evaluation_id":"evl_1","compliance":null,"details":{"form_version":"form-1"},"reason":"why","correlation_id":"c","source_ip":"192.0.2.10","client_id":"cli"}`,
		},
	} {
		if got, err := json.Marshal(tt.event); err != nil || string(got) != tt.want {
			t.Errorf("got  %s, %v\nwant %s", got, err, tt.want)
		}
	}
}
