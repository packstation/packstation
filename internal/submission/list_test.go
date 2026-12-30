package submission

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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

// A list has two queries. The server takes one submission more than a page has as the sign for a next page, so one that no
// longer fits the filters in between must not be missing. All of these are from the same moment, so the IDs decide the order.
func TestSubmissionChangesDuringTheList(t *testing.T) {
	m, _, _ := receiving(t)
	set := func(sql string) {
		t.Helper()
		if _, err := m.DB.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	set(`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT 'sub_' || i, 'usr_1', '{}', 'f', '{central}', s.created_at, s.state, now() FROM submissions s, generate_series(2, 4) i`)
	var change after
	cfg := m.DB.Config()
	cfg.ConnConfig.Tracer = &change
	db, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	set("INSERT INTO users (id, issuer, subject, name) VALUES ('usr_2', 'i', 'rob', 'Rob')")
	set("INSERT INTO roles (id, name, description, permissions) VALUES ('rol_own', 'Own', '', '{submissions:read,submissions:release,submissions:release-own}')")
	releaser := withRoles(t, m.DB, "usr_2", "rol_own")
	for oldest, want := range map[bool]string{true: "sub_1 PENDING_RELEASE, sub_2 REJECTED, sub_3 PENDING_RELEASE", false: "sub_4 PENDING_RELEASE, sub_3 PENDING_RELEASE, sub_2 REJECTED"} {
		set("UPDATE submissions SET state = 'PENDING_RELEASE'")
		change = func() { set("UPDATE submissions SET state = 'REJECTED' WHERE id = 'sub_2'") }
		all, err := (&Submissions{DB: db}).List(t.Context(), releaser, Filter{States: []string{"PENDING_RELEASE"}, Releasable: true, OldestFirst: oldest}, nil, 3)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range all {
			got = append(got, s.ID+" "+string(s.State))
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("oldest first %v: %q, want %q", oldest, got, want)
		}
	}
}
