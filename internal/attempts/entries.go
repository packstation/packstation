package attempts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	reserved   = 30 * time.Second // for one attempt. If the server stops, the next one is possible after it.
	sendWithin = 15 * time.Second // of these. The rest is for a directory that counts late.
	waitFor    = 1500 * time.Millisecond
	lookAgain  = 50 * time.Millisecond
	storeTime  = 5 * time.Second
)

var (
	// ErrNoneLeft means that no more passwords can be sent for this entry now.
	ErrNoneLeft = errors.New("no attempts are left for this entry of the directory")
	// ErrAnother means that another attempt for this entry was running, and that it was wrong or took too long.
	ErrAnother = errors.New("another attempt for this entry of the directory was wrong or is still running")
)

// Entries counts the passwords that were sent to a directory for each of its entries. The count is in the database, so a
// restart does not forget it. It has only entries that exist, or strangers could fill the database.
type Entries struct{ DB *pgxpool.Pool }

// Attempt is a password that can be sent once. Without an answer from the directory, call none of its methods: it can still
// count the attempt.
type Attempt struct {
	db               *pgxpool.Pool
	directory, entry string
	before           count
	until            time.Time // of the database. It is different for each attempt.
	sendBy           time.Time // of this server
}

// Begin counts an attempt as wrong before the password is sent. known says that the browser belongs to this entry. Whoever
// waits for a free connection has to do it before, because the time for the attempt starts here.
//
// There is one attempt at a time for each entry. Otherwise a wrong password can reach the directory after the correct one, and
// only the directory counts it. A second attempt waits a short time. If the first one was correct, it is sent. If not, it is
// not: somebody has pressed the button twice, and would lose two attempts.
func (e Entries) Begin(ctx context.Context, directory, entry string, known bool, r Rules) (*Attempt, error) {
	fail := func(err error) (*Attempt, error) {
		return nil, fmt.Errorf("count an attempt for the directory: %w", err)
	}
	if _, err := e.DB.Exec(ctx, "INSERT INTO directory_attempts (directory, entry) VALUES ($1, $2) ON CONFLICT DO NOTHING", directory, entry); err != nil {
		return fail(err)
	}
	waited := 0 // the count of the attempt that this one has waited for
	for end := time.Now().Add(waitFor); ; {
		a := &Attempt{db: e.DB, directory: directory, entry: entry, sendBy: time.Now().Add(sendWithin)}
		var running bool
		err := pgx.BeginFunc(ctx, e.DB, func(tx pgx.Tx) error {
			var now time.Time
			err := tx.QueryRow(ctx, "SELECT used, strangers, until, clock_timestamp() FROM directory_attempts WHERE directory = $1 AND entry = $2 FOR UPDATE", directory, entry).
				Scan(&a.before.used, &a.before.strangers, &a.before.until, &now)
			if err != nil {
				return err
			}
			if a.before.until.Sub(now) > 2*reserved { // no attempt can run for so long: the clock of the database was corrected
				a.before.until = now
			}
			if running = a.before.until.After(now); running {
				return nil
			}
			if waited > 0 && a.before.used >= waited {
				return ErrAnother
			}
			next, ok := a.before.add(now, r, known)
			if !ok {
				return ErrNoneLeft
			}
			return tx.QueryRow(ctx, "UPDATE directory_attempts SET used = $3, strangers = $4, until = clock_timestamp() + $5, allowed = $6, quiet = $7 WHERE directory = $1 AND entry = $2 RETURNING until",
				directory, entry, next.used, next.strangers, reserved, r.Attempts, r.Quiet).Scan(&a.until)
		})
		switch {
		case errors.Is(err, ErrAnother), errors.Is(err, ErrNoneLeft):
			return nil, err
		case err != nil:
			return fail(err)
		case !running:
			return a, nil
		case !time.Now().Before(end):
			return nil, ErrAnother
		}
		waited = a.before.used
		select {
		case <-time.After(lookAgain):
		case <-ctx.Done():
			return fail(ctx.Err())
		}
	}
}

// Context returns the time in which the password can be sent and answered.
func (a *Attempt) Context(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithDeadline(ctx, a.sendBy)
}

// Wrong ends the attempt. The quiet time begins.
func (a *Attempt) Wrong(ctx context.Context) error { return a.end(ctx, "until = clock_timestamp()") }

// TakeBack is for a correct password, and for one that has certainly not reached the directory. The wrong ones from before
// stay, and so does their quiet time: each domain controller of an Active Directory has a count of its own, and a correct
// password ends only the one of the controller that has checked it.
func (a *Attempt) TakeBack(ctx context.Context) error {
	return a.end(ctx, "used = $4, strangers = $5, until = $6", a.before.used, a.before.strangers, a.before.until)
}

// end also works if the browser has hung up. It does nothing if the attempt took too long and there was another one.
func (a *Attempt) end(ctx context.Context, set string, more ...any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTime)
	defer cancel()
	if _, err := a.db.Exec(ctx, "UPDATE directory_attempts SET "+set+" WHERE directory = $1 AND entry = $2 AND until = $3", append([]any{a.directory, a.entry, a.until}, more...)...); err != nil {
		return fmt.Errorf("count an attempt for the directory: %w", err)
	}
	return nil
}
