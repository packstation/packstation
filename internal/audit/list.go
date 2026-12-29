package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database"
)

// Filter says which events to list. An empty field does not limit them.
type Filter struct {
	Since, Until time.Time // Until itself is not included
	ActorID      string
	Action       string
	Result       string
	SubmissionID string
	ReleaseID    string
	Filename     string // part of the name
	Digest       string
}

// Position is where a page ended.
type Position struct {
	Time time.Time `json:"t"`
	Seq  int64     `json:"s"`
}

// List returns events, newest first. after is nil for the first page.
func List(ctx context.Context, db *pgxpool.Pool, f Filter, after *Position, limit int) ([]Event, error) {
	var where []string
	var args []any
	add := func(condition string, values ...any) {
		n := make([]any, len(values))
		for i := range values {
			n[i] = len(args) + i + 1
		}
		where, args = append(where, fmt.Sprintf(condition, n...)), append(args, values...)
	}
	if !f.Since.IsZero() {
		add("e.time >= $%d", f.Since)
	}
	if !f.Until.IsZero() {
		add("e.time < $%d", f.Until)
	}
	for _, c := range []struct{ column, value string }{
		{"actor_id", f.ActorID}, {"action", f.Action}, {"result", f.Result}, {"submission_id", f.SubmissionID}, {"release_id", f.ReleaseID},
	} {
		if c.value != "" {
			add("e."+c.column+" = $%d", c.value)
		}
	}
	if f.Filename != "" {
		// Few files: look their events up by submission. Many: go through the events by time, which soon fills a page.
		// PostgreSQL cannot tell the two apart and would search all events for a rare name.
		const few = 1000
		rows, err := db.Query(ctx, "SELECT id FROM submissions WHERE filename ILIKE $1 LIMIT $2", database.OwnPlan, database.Contains(f.Filename), few+1)
		if err != nil {
			return nil, fmt.Errorf("find files by name: %w", err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, fmt.Errorf("find files by name: %w", err)
		}
		if len(ids) <= few {
			add("e.submission_id = ANY($%d)", ids)
		} else {
			add("EXISTS (SELECT FROM submissions s WHERE s.id = e.submission_id AND s.filename ILIKE $%d)", database.Contains(f.Filename))
		}
	}
	if f.Digest != "" { // through the file, because its first event has no digest yet
		add("e.submission_id IN (SELECT submission_id FROM objects WHERE digest = $%d)", f.Digest)
	}
	if after != nil {
		add("(e.time, e.seq) < ($%d, $%d)", after.Time, after.Seq)
	}
	sql := "SELECT " + shown + " FROM audit_events e"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += fmt.Sprintf(" ORDER BY e.time DESC, e.seq DESC LIMIT %d", limit)
	rows, err := db.Query(ctx, sql, append([]any{database.OwnPlan}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	events, err := pgx.CollectRows(rows, scanShown)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	return events, nil
}

// Read returns one event, or ErrNoEvent.
func Read(ctx context.Context, db *pgxpool.Pool, id string) (Event, error) {
	rows, err := db.Query(ctx, "SELECT "+shown+" FROM audit_events e WHERE e.id = $1", id)
	if err != nil {
		return Event{}, fmt.Errorf("read audit event: %w", err)
	}
	e, err := pgx.CollectExactlyOneRow(rows, scanShown)
	if errors.Is(err, pgx.ErrNoRows) {
		return Event{}, ErrNoEvent
	}
	if err != nil {
		return Event{}, fmt.Errorf("read audit event: %w", err)
	}
	return e, nil
}

// ErrNoEvent means that there is no event with this ID.
var ErrNoEvent = errors.New("no such event")

// shown selects an event e for scanShown.
const shown = columns + `,
	(SELECT jsonb_build_object('id', u.id, 'name', u.name, 'source', u.issuer, 'username', CASE WHEN u.issuer = 'local' THEN u.subject END)
		FROM users u WHERE u.id = coalesce(e.details ->> 'member_user_id', e.details ->> 'user_id'))`

func scanShown(row pgx.CollectableRow) (Event, error) {
	e := Event{shown: true}
	return e, row.Scan(append(e.targets(), &e.about)...)
}
