package submission

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/database/dbtest"
	"github.com/podcd/packstation/internal/policy"
	"github.com/podcd/packstation/internal/storage"
	"github.com/podcd/packstation/internal/storage/filesystem"
)

var by = audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}

// receiving returns an empty store, a user and their open submission.
func receiving(t *testing.T) (*Submissions, access.User, string) {
	t.Helper()
	db := dbtest.New(t)
	store, err := filesystem.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, by) }); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 'ada', 'Ada')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('sub_1', 'usr_1', '{}', 'f', '{main}', now(), 'RECEIVING', now())`); err != nil {
		t.Fatal(err)
	}
	return &Submissions{DB: db, Store: store, Log: slog.New(slog.DiscardHandler), MaxBytes: 100, MaxOpen: 10, MaxUserBytes: 100}, access.User{ID: "usr_1", Permissions: []access.Permission{access.SubmissionsReadOwn}}, "sub_1"
}

func (m *Submissions) stay(t *testing.T) (files int) {
	t.Helper()
	for _, err := range m.Store.List(t.Context()) {
		if err != nil {
			t.Fatal(err)
		}
		files++
	}
	return files
}

// The answer of the database is lost. Only the database knows whether the file belongs to the submission.
func TestLostAnswerOfTheDatabase(t *testing.T) {
	m, user, id := receiving(t)
	lost := errors.New("lost")
	content := func() Content {
		return Content{Body: strings.NewReader("x"), Length: 1, Deadline: func(time.Time) {}}
	}
	_, err := m.Receive(t.Context(), user, id, content(), by, func(f func(pgx.Tx) error) error {
		return pgx.BeginFunc(t.Context(), m.DB, func(tx pgx.Tx) error { return errors.Join(f(tx), lost) })
	})
	if !errors.Is(err, lost) || m.stay(t) != 0 {
		t.Errorf("rolled back: %v, %d files", err, m.stay(t))
	}
	s, err := m.Receive(t.Context(), user, id, content(), by, func(f func(pgx.Tx) error) error {
		return errors.Join(pgx.BeginFunc(t.Context(), m.DB, f), lost)
	})
	if err != nil || s.State != "QUARANTINED" || m.stay(t) != 1 {
		t.Errorf("committed: %v, state %s, %d files", err, s.State, m.stay(t))
	}

	m, user, id = receiving(t)
	if _, err = m.Receive(t.Context(), user, id, content(), by, func(func(pgx.Tx) error) error { m.DB.Close(); return lost }); err == nil || m.stay(t) != 1 {
		t.Errorf("without a database: %v, %d files, the file must stay", err, m.stay(t))
	}
}

// A file is in the database before its upload ends. It must not count twice in that moment.
func TestStoredFileCountsOnce(t *testing.T) {
	m, user, id := receiving(t)
	content := Content{Body: strings.NewReader(strings.Repeat("x", 60)), Length: 60, Deadline: func(time.Time) {}}
	_, err := m.Receive(t.Context(), user, id, content, by, func(f func(pgx.Tx) error) error {
		if err := pgx.BeginFunc(t.Context(), m.DB, f); err != nil {
			return err
		}
		if _, err := m.begin(t.Context(), user.ID, "sub_2", 41); err == nil {
			t.Error("101 of 100 bytes are accepted")
		}
		if _, err := m.begin(t.Context(), user.ID, "sub_3", 40); err != nil {
			t.Errorf("100 of 100 bytes: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
}

func TestTooLargeWithoutALength(t *testing.T) {
	m, user, id := receiving(t)
	m.MaxUserBytes = 1000
	content := Content{Body: strings.NewReader(strings.Repeat("x", 101)), Length: -1, Deadline: func(time.Time) {}}
	if _, err := m.Receive(t.Context(), user, id, content, by, nil); !errors.Is(err, ErrTooLarge) || m.stay(t) != 0 {
		t.Errorf("%v, %d files", err, m.stay(t))
	}
}

// silent sends one part and then nothing until its deadline.
type silent struct {
	sent bool
	over chan struct{}
}

func (s *silent) Read(p []byte) (int, error) {
	if !s.sent {
		s.sent = true
		return copy(p, "part"), nil
	}
	<-s.over
	return 0, os.ErrDeadlineExceeded
}

func TestSilentClient(t *testing.T) {
	before := silence
	silence = 200 * time.Millisecond
	defer func() { silence = before }()
	m, user, id := receiving(t)
	change := func(f func(pgx.Tx) error) error { return pgx.BeginFunc(t.Context(), m.DB, f) }

	body := &silent{over: make(chan struct{})}
	_, err := m.Receive(t.Context(), user, id, Content{Body: body, Length: 50, Deadline: func(at time.Time) {
		if !at.IsZero() && !at.After(time.Now()) {
			close(body.over)
		}
	}}, by, change)
	if !errors.Is(err, ErrSilent) || m.stay(t) != 0 {
		t.Errorf("silent client: %v, %d files", err, m.stay(t))
	}

	// A slow client is not a silent one, and the store can take its time.
	r, w := io.Pipe()
	go func() {
		for range 4 {
			time.Sleep(100 * time.Millisecond)
			_, _ = w.Write([]byte("x"))
		}
		_ = w.Close()
	}()
	m.Store = slowly{m.Store}
	if _, err := m.Receive(t.Context(), user, id, Content{Body: r, Length: -1, Deadline: func(at time.Time) {
		if !at.IsZero() && !at.After(time.Now()) {
			_ = r.CloseWithError(os.ErrDeadlineExceeded)
		}
	}}, by, change); err != nil {
		t.Errorf("slow client: %v", err)
	}
}

type slowly struct{ storage.Store }

func (s slowly) Create(ctx context.Context, key string, r io.Reader) error {
	return s.Store.Create(ctx, key, readerFunc(func(p []byte) (int, error) {
		n, err := r.Read(p)
		time.Sleep(250 * time.Millisecond)
		return n, err
	}))
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
