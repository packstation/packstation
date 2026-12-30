package release

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/queue"
)

// after calls a function once, when the first query has all its rows.
type after func()

func (after) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (a *after) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
	if f := *a; f != nil {
		*a = nil
		f()
	}
}

// A list has two queries. The server takes one release more than a page has as the sign for a next page, so one that ends in
// between must not be missing.
func TestReleaseEndsDuringTheList(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 3})
	for range 2 {
		id, _ := e.file()
		e.attempt(true)
		e.released(id)
	}
	e.exec("INSERT INTO users (id, issuer, subject, name) VALUES ('usr_2', 'i', 'rob', 'Rob')")
	e.exec("INSERT INTO grants (id, role, user_id) VALUES ('grt_1', 'releaser', 'usr_2')")
	var releaser access.User
	if err := pgx.BeginFunc(t.Context(), e.DB, func(tx pgx.Tx) (err error) {
		releaser, err = access.User{ID: "usr_2"}.Refresh(t.Context(), tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		user access.User
		f    Filter
	}{
		"releaser":   {releaser, Filter{Statuses: []string{Active}}},
		"releasable": {releaser, Filter{Statuses: []string{Active}, Releasable: true}},
		"recipient":  {access.User{ID: "usr_3", Groups: []string{"research"}}, Filter{}},
	} {
		var end after
		cfg := e.DB.Config()
		cfg.ConnConfig.Tracer = &end
		db, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		end = func() {
			e.exec("UPDATE releases SET status = 'revoked', status_changed_at = now() WHERE id = (SELECT max(id) FROM releases)")
		}
		all, err := (&Releases{DB: db}).List(t.Context(), tt.user, tt.f, nil, 2)
		if err != nil {
			t.Fatal(err)
		}
		revoked := 0
		for _, i := range all {
			if i.Status == Revoked {
				revoked++
			}
		}
		if len(all) != 2 || revoked != 1 {
			t.Errorf("%s: %d releases, %d of them revoked, want 2 and 1", name, len(all), revoked)
		}
		e.exec("UPDATE releases SET status = 'active'")
		if one, err := (&Releases{DB: e.DB}).List(t.Context(), tt.user, tt.f, nil, 1); err != nil || len(one) != 1 {
			t.Errorf("%s: %d releases with a limit of 1: %v", name, len(one), err)
		}
	}
}
