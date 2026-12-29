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
	sql := "SELECT " + columns + " FROM audit_events e"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += fmt.Sprintf(" ORDER BY e.time DESC, e.seq DESC LIMIT %d", limit)
	rows, err := db.Query(ctx, sql, append([]any{database.OwnPlan}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	events, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	return events, addNames(ctx, db, events)
}

// Read returns one event, or ErrNoEvent.
func Read(ctx context.Context, db *pgxpool.Pool, id string) (Event, error) {
	rows, err := db.Query(ctx, "SELECT "+columns+" FROM audit_events e WHERE e.id = $1", id)
	if err != nil {
		return Event{}, fmt.Errorf("read audit event: %w", err)
	}
	e, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return Event{}, ErrNoEvent
	}
	if err != nil {
		return Event{}, fmt.Errorf("read audit event: %w", err)
	}
	one := []Event{e}
	err = addNames(ctx, db, one)
	return one[0], err
}

// ErrNoEvent means that there is no event with this ID.
var ErrNoEvent = errors.New("no such event")

func scan(row pgx.CollectableRow) (e Event, err error) { return e, row.Scan(e.targets()...) }

// addNames looks up the users in the details of all events at once.
func addNames(ctx context.Context, db *pgxpool.Pool, events []Event) error {
	var ids []string
	named := make([][]string, len(events))
	for i, e := range events {
		named[i] = e.named()
		ids = append(ids, named[i]...)
	}
	found := map[string]Person{}
	if len(ids) > 0 {
		rows, _ := db.Query(ctx, "SELECT id, name, issuer, CASE WHEN issuer = 'local' THEN subject END FROM users WHERE id = ANY ($1)", ids)
		users, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Person])
		if err != nil {
			return fmt.Errorf("find the users of audit events: %w", err)
		}
		for _, u := range users {
			found[u.ID] = u
		}
	}
	for i := range events {
		e := &events[i]
		e.shown, e.users = true, []Person{}
		for _, id := range named[i] {
			if u, ok := found[id]; ok {
				e.users = append(e.users, u)
			}
		}
	}
	return nil
}

// named returns the IDs of users in the details, each one once. It looks only at keys with such an ID: a name or a group can be
// any text, also one that looks like an ID.
func (e Event) named() (ids []string) {
	seen := map[string]bool{} // a group can have thousands of members
	add := func(v any) {
		if id, ok := v.(string); ok && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	audience, _ := e.Details["audience"].(map[string]any)
	limit, _ := e.Details["uploads_from"].(map[string]any)
	for _, v := range []any{
		e.Details["user_id"], e.Details["member_user_id"], e.Details["same_person"], e.Details["same_address_as"],
		e.Details["member_user_ids"], e.Details["responsible_user_ids"], e.Details["blocked_user_ids"], audience["users"], limit["users"],
	} {
		if all, ok := v.([]any); ok {
			for _, one := range all {
				add(one)
			}
		} else {
			add(v)
		}
	}
	return ids
}

// about returns the user that the event as a whole is about.
func (e Event) about() *Person {
	for _, key := range []string{"member_user_id", "user_id"} {
		for i, u := range e.users {
			if u.ID == e.Details[key] {
				return &e.users[i]
			}
		}
	}
	return nil
}
