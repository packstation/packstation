package acceptance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
	localusers "github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	releasing "github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/server"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/filesystem"
	"github.com/packstation/packstation/internal/submission"
)

// options is what a test instance has to be configured with.
type options struct {
	issuer      string // OIDC issuer, the only one to trust
	apiAudience string // audience of access tokens
	adminGroup  string // holds the admin role from the start, as after `packstation init`
	maxUpload   int64  // upload limit in bytes

	maxOpen       int   // open submissions of one user
	maxQuarantine int64 // bytes of one user in quarantine

	publicURL              string // where browsers reach the instance; the tests talk to the address that launch returns
	clientID, clientSecret string // for the sign-in with a browser
}

// makeOlder moves the results that a scanner has for a submission into the past. A test cannot wait for days.
var makeOlder func(submission, scanner string, by time.Duration) error

// launch starts a Central Packstation with the first policy of a new installation. This is the only file here to
// change while the server grows.
//
// The scanners acme and clamav are stand-ins. The first word of a file tells them what to report, see the verdict
// constants. They never finish a file that starts with verdictNone, and go on with other files meanwhile.
func launch(o options) (url string, stop func(), err error) {
	ctx := context.Background()
	runtime, owner, drop, err := dbtest.Create(ctx)
	if errors.Is(err, dbtest.ErrNoServer) {
		srv := httptest.NewServer(http.NotFoundHandler()) // nothing is built without a database, so every test skips
		return srv.URL, srv.Close, nil
	}
	if err != nil {
		return "", nil, err
	}
	if _, _, err := database.Migrate(ctx, owner, runtime); err != nil {
		return "", nil, errors.Join(err, drop())
	}
	db, err := database.Open(ctx, runtime)
	if err != nil {
		return "", nil, errors.Join(err, drop())
	}
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "acceptance"}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := access.Init(ctx, tx, o.adminGroup, by); err != nil {
			return err
		}
		// The stand-in for a worker. It is removed, so it is in no list.
		if _, err := tx.Exec(ctx, "INSERT INTO components (id, kind, name, scanners, created_at, removed_at) VALUES ('cmp_acceptance', 'worker', 'stand-in', '{clamav}', now(), now())"); err != nil {
			return err
		}
		return policy.Init(ctx, tx, by)
	})
	if err != nil {
		db.Close()
		return "", nil, errors.Join(err, drop())
	}
	log := slog.New(slog.DiscardHandler)
	tokens := auth.New(auth.Config{Issuer: o.issuer, Audiences: []string{o.apiAudience}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: log})
	provider := tokens.Browser(o.clientID, o.clientSecret, server.CallbackURL(o.publicURL, ""), []string{"openid", "profile", "email", "offline_access"})
	sessions := &session.Sessions{Store: session.Database{Pool: db}, Idle: time.Hour, Max: 12 * time.Hour, Refreshers: map[string]session.Refresher{o.issuer: provider}, Local: true, Log: log}
	users, err := localusers.New(db, sessions, []byte(strings.Repeat("k", 32)), "packstation.example", nil)
	if err != nil {
		db.Close()
		return "", nil, errors.Join(err, drop())
	}
	dir, err := os.MkdirTemp("", "packstation-acceptance-") // for the files and the CA
	if err != nil {
		db.Close()
		return "", nil, errors.Join(err, drop())
	}
	quarantineDir, releaseDir := filepath.Join(dir, "quarantine"), filepath.Join(dir, "release")
	if err := errors.Join(os.Mkdir(quarantineDir, 0o700), os.Mkdir(releaseDir, 0o700)); err != nil {
		db.Close()
		return "", nil, errors.Join(err, os.RemoveAll(dir), drop())
	}
	quarantine, err := filesystem.New(quarantineDir)
	if err != nil {
		db.Close()
		return "", nil, errors.Join(err, os.RemoveAll(dir), drop())
	}
	released, err := filesystem.New(releaseDir)
	if err != nil {
		db.Close()
		return "", nil, errors.Join(err, quarantine.Close(), os.RemoveAll(dir), drop())
	}
	ca, err := pki.Create(filepath.Join(dir, "keys", pki.File), time.Now())
	if err != nil {
		db.Close()
		return "", nil, errors.Join(err, quarantine.Close(), released.Close(), os.RemoveAll(dir), drop())
	}
	files := &submission.Submissions{DB: db, Store: quarantine, Log: log, MaxBytes: o.maxUpload, MaxOpen: int64(o.maxOpen), MaxRunning: 50, MaxRunningPerUser: 10, MaxUserBytes: o.maxQuarantine, Timeout: time.Hour}
	jobs := queue.New(db, queue.Config{Hold: time.Minute, MaxScanTime: time.Hour, Attempts: 3})
	releases := &releasing.Releases{DB: db, Queue: jobs, Quarantine: quarantine, Store: released, KeepEnded: time.Hour, Log: log}
	srv := httptest.NewServer(server.Handler(server.Options{
		CA: ca, DB: db, Log: log, Ready: db.Ping, Tokens: tokens, Local: users,
		Submissions: files, Releases: releases, Values: &metrics.Central{DB: db, Log: log, Failed: &metrics.Counter{}}, Zone: time.UTC,
		Browsers: &server.Browsers{PublicURL: o.publicURL, Providers: []server.Provider{{Browser: provider}}, Sessions: sessions},
	}))
	makeOlder = func(submission, scanner string, by time.Duration) error {
		c, err := pgx.Connect(ctx, owner) // Central Packstation itself may not change a result
		if err != nil {
			return err
		}
		defer c.Close(ctx) //nolint:errcheck // the change is saved by then
		done, err := c.Exec(ctx, `UPDATE evidence v SET finished_at = v.finished_at - make_interval(secs => $3), signature_time = v.signature_time - make_interval(secs => $3)
			FROM jobs j WHERE j.id = v.job_id AND j.submission_id = $1 AND j.scanner = $2`, submission, scanner, by.Seconds())
		if err == nil && done.RowsAffected() == 0 {
			err = fmt.Errorf("%s has no result for %s", scanner, submission)
		}
		return err
	}
	work, stopWork := context.WithCancel(ctx)
	var working sync.WaitGroup
	working.Go(func() { scan(work, &inspection.Inspections{DB: db, Queue: jobs}, quarantine, log) })
	working.Go(func() { releases.Run(work) })
	return srv.URL, func() {
		srv.Close()
		stopWork()
		working.Wait()
		db.Close()
		if err := errors.Join(quarantine.Close(), released.Close(), os.RemoveAll(dir), drop()); err != nil {
			fmt.Fprintln(os.Stderr, "acceptance:", err)
		}
	}, nil
}

// scan is both stand-in scanners. It keeps the job of a file that starts with verdictNone and goes on with the next one.
func scan(ctx context.Context, i *inspection.Inspections, files storage.Store, log *slog.Logger) {
	by := audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: "cmp_acceptance", Name: "stand-in"}, CorrelationID: "acceptance"}
	for ctx.Err() == nil {
		// The result of acme always comes first, so that the order of two results is always the same. A file can arrive between
		// the two questions, so its scan with acme is done before the one with clamav that is already held.
		clamav, err := i.Queue.TakeScan(ctx, []string{"clamav"}, by)
		held := err == nil
		for err == nil || errors.Is(err, queue.ErrEmpty) {
			var acme queue.Job
			if acme, err = i.Queue.TakeScan(ctx, []string{"acme"}, by); err != nil {
				break
			}
			err = report(ctx, i, files, acme.Hold, acme.Scanner, by)
		}
		if held && (errors.Is(err, queue.ErrEmpty) || errors.Is(err, queue.ErrNotHeld)) {
			err = report(ctx, i, files, clamav.Hold, clamav.Scanner, by)
		}
		if err != nil {
			if !errors.Is(err, queue.ErrEmpty) && !errors.Is(err, queue.ErrNotHeld) && ctx.Err() == nil {
				log.Error("the stand-in scanner failed", "error", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
}

func report(ctx context.Context, i *inspection.Inspections, files storage.Store, h queue.Hold, scanner string, by audit.Source) error {
	o, err := i.Queue.Object(ctx, h)
	if err != nil {
		return err
	}
	f, err := files.Open(ctx, o.Key)
	if err != nil {
		return err
	}
	defer f.Close()           //nolint:errcheck // it was only read
	start := make([]byte, 40) // enough for two verdicts
	n, err := io.ReadFull(f, start)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return err
	}
	verdict, _, _ := strings.Cut(string(start[:n]), " ")
	if acme, clamav, two := strings.Cut(verdict, "/"); two {
		verdict = map[string]string{"acme": acme, "clamav": clamav}[scanner]
	}
	now := time.Now()
	r := inspection.Report{Verdict: verdict, Digest: o.Digest, Bytes: o.Bytes, AdapterVersion: "1", EngineVersion: "1", SignatureVersion: "1", SignatureTime: &now}
	switch verdict {
	case verdictNone:
		return nil
	case verdictMalicious, verdictSuspicious:
		r.Findings = []inspection.Finding{{Code: "Stand-In." + verdict, Type: "malware"}}
		if scanner == "acme" && verdict == verdictSuspicious {
			r.Findings[0].Type = "export-control"
		}
	case verdictUnsupported:
		r.CoverageGaps = []string{"Windows installer"}
	case verdictUnknown:
		r.CoverageGaps = []string{"everything"}
	default:
		r.Verdict = verdictClean
	}
	return i.Submit(ctx, h, r, by)
}
