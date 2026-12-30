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
	defer slow.Rollback(context.Background()) //nolint:errcheck // after a failure, the database can only be closed without it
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

// A rare action must not take longer than a common one: the list must not go through all events to find it.
func TestListByActionReadsOnlyItsEvents(t *testing.T) {
	db := dbtest.New(t)
	dbtest.AsOwner(t, db, `INSERT INTO audit_events (id, time, actor_type, action, result, reason, correlation_id)
		SELECT 'evt_' || n, now() - n * interval '1 minute', 'system', CASE WHEN n % 5000 = 0 THEN 'test.rare' ELSE 'test.common' END, 'ok', n::text, 'c1' FROM generate_series(1, 20000) n`)
	dbtest.AsOwner(t, db, "ANALYZE audit_events")
	cfg := db.Config()
	cfg.MaxConns = 1 // the one that counts what it reads
	one, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	read := func() (n int) {
		t.Helper()
		if _, err := one.Exec(t.Context(), "SELECT pg_stat_force_next_flush()"); err != nil {
			t.Fatal(err)
		}
		if err := one.QueryRow(t.Context(), "SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_user_tables WHERE relname = 'audit_events'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for action, want := range map[string]string{"test.rare": "5000 10000 | 15000 20000 | ", "test.common": "1 2 | 3 4 | 5 6", "test.none": " |  | "} {
		var pages []string
		var after *audit.Position
		before := read()
		for range 3 {
			events, err := audit.List(t.Context(), one, audit.Filter{Action: action}, after, 2)
			if err != nil {
				t.Fatal(err)
			}
			var page []string
			for _, e := range events {
				page, after = append(page, e.Reason), new(e.Position())
			}
			pages = append(pages, strings.Join(page, " "))
		}
		if got, n := strings.Join(pages, " | "), read()-before; got != want || n > 20 {
			t.Errorf("%s: %q after reading %d events, want %q", action, got, n, want)
		}
	}
}

func TestExportKeepsWhatItCannotWrite(t *testing.T) {
	db := dbtest.New(t)
	if err := audit.Record(t.Context(), db, event("kept")); err != nil {
		t.Fatal(err)
	}
	fails(t, db, &output{broken: true})
	if n := count(t, db, "audit_export"); n != 1 {
		t.Fatalf("%d events wait for the export, want 1", n)
	}
	o := &output{}
	export(t, db, o, func() bool { return len(o.reasons(t)) == 1 })
}

// breaks is an output that fails after a number of writes.
type breaks struct {
	*output
	after int
}

func (b *breaks) Write(p []byte) (int, error) {
	if b.after--; b.after < 0 {
		return 0, io.ErrClosedPipe
	}
	return b.output.Write(p)
}

// add adds events with the reasons 1 to n. The last one is the first row in the table.
func add(t *testing.T, db *pgxpool.Pool, n int) {
	t.Helper()
	dbtest.AsOwner(t, db, fmt.Sprintf(`
		INSERT INTO audit_events (seq, id, time, actor_type, action, result, reason, correlation_id) OVERRIDING SYSTEM VALUE
			SELECT n, 'evt_' || n, now(), 'system', 'test.run', 'ok', n::text, 'c1' FROM generate_series(%d, 1, -1) n;
		INSERT INTO audit_export SELECT seq FROM audit_events`, n))
}

// fails runs an export until it has logged an error.
func fails(t *testing.T, db *pgxpool.Pool, w io.Writer) {
	t.Helper()
	tried := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		audit.Export(ctx, db, w, slog.New(slog.NewTextHandler(signal(tried), nil)))
		close(stopped)
	}()
	select {
	case <-tried:
	case <-time.After(10 * time.Second):
		t.Error("no error was logged")
	}
	cancel()
	<-stopped
}

func TestExportContinuesInOrder(t *testing.T) {
	for _, tt := range []struct{ events, writes, written int }{{500, 0, 0}, {501, 1, 500}, {1200, 1, 500}} { // a batch has 500
		db := dbtest.New(t)
		add(t, db, tt.events)
		o := &output{}
		fails(t, db, &breaks{output: o, after: tt.writes})
		if n, left := len(o.reasons(t)), count(t, db, "audit_export"); n != tt.written || n+left != tt.events {
			t.Errorf("%d of %d events are exported and %d wait, want %d exported", n, tt.events, left, tt.written)
		}
		export(t, db, o, func() bool { return count(t, db, "audit_export") == 0 })
		all := o.reasons(t)
		if len(all) != tt.events {
			t.Fatalf("%d events are exported, want %d", len(all), tt.events)
		}
		for i, n := range all {
			if n != fmt.Sprint(i+1) {
				t.Fatalf("event %s is number %d of the export", n, i+1)
			}
		}
	}
}

func TestTwoExports(t *testing.T) {
	db := dbtest.New(t)
	add(t, db, 3000)
	o := &output{}
	done := func() bool { return count(t, db, "audit_export") == 0 }
	var wg sync.WaitGroup
	wg.Go(func() { export(t, db, o, done) })
	export(t, db, o, done)
	wg.Wait()
	seen := map[string]bool{}
	for _, n := range o.reasons(t) {
		seen[n] = true
	}
	if n := len(o.reasons(t)); n != 3000 || len(seen) != 3000 {
		t.Errorf("%d events are exported, %d of them different, want 3000", n, len(seen))
	}
}

// The server cannot delete an event. This is only for the case that one is missing.
func TestExportKeepsTheListIfAnEventIsMissing(t *testing.T) {
	db := dbtest.New(t)
	add(t, db, 3)
	dbtest.AsOwner(t, db, "ALTER TABLE audit_export DROP CONSTRAINT audit_export_seq_fkey; DELETE FROM audit_events WHERE seq = 2")
	o := &output{}
	fails(t, db, o)
	if n, left := len(o.reasons(t)), count(t, db, "audit_export"); n != 0 || left != 3 {
		t.Errorf("%d events are exported and %d wait, want 0 and 3", n, left)
	}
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
	if strings.Contains(o.b.String(), `"about"`) || strings.Contains(o.b.String(), `"users"`) { // only the API looks up a name, an exported event never changes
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
			`{"id":"evt_1","time":"2026-01-02T02:04:05Z","actor":{"type":"system","id":null,"name":null,"username":null,"source":null},"action":"release.expire","result":"ok","submission_id":null,"release_id":null,"filename":null,"digest":null,"old_state":null,"new_state":null,"evaluation_id":null,"compliance":null,"details":null,"reason":null,"correlation_id":"c","source_ip":null,"client_id":null}`,
		},
		{
			audit.Event{
				Source: audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Kim", Username: "kim.e", Source: "https://login.example.com"}, CorrelationID: "c", IP: "192.0.2.10", ClientID: "cli"},
				ID:     "evt_2", Time: at, Filename: "a.pdf", Action: "submission.reject", Result: audit.Refused,
				SubmissionID: "sub_1", ReleaseID: "rel_1", Digest: "ab", OldState: "A", NewState: "B", EvaluationID: "evl_1", Details: map[string]any{"form_version": "form-1"}, Reason: "why",
			},
			`{"id":"evt_2","time":"2026-01-02T02:04:05Z","actor":{"type":"user","id":"usr_1","name":"Kim","username":"kim.e","source":"https://login.example.com"},"action":"submission.reject","result":"refused","submission_id":"sub_1","release_id":"rel_1","filename":"a.pdf","digest":{"algorithm":"sha256","value":"ab"},"old_state":"A","new_state":"B","evaluation_id":"evl_1","compliance":null,"details":{"form_version":"form-1"},"reason":"why","correlation_id":"c","source_ip":"192.0.2.10","client_id":"cli"}`,
		},
	} {
		if got, err := json.Marshal(tt.event); err != nil || string(got) != tt.want {
			t.Errorf("got  %s, %v\nwant %s", got, err, tt.want)
		}
	}
}
