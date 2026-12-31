package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/signin"
)

const (
	directoryPrefix = "ldap:"
	directoryName   = "default" // in the metrics
	identifyTimeout = 15 * time.Second
	directoryPause  = 30 * time.Second // between two looks at the password file, and at a directory that has not answered
)

var (
	errMixed  = errors.New("the addresses belong to different directories")
	errNotAll = errors.New("a new directory is used only after all addresses have answered")
)

// ldapServer is a directory.Directory.
type ldapServer interface {
	signin.Source
	lookup.Reader
	Identities(ctx context.Context) (found map[string][]string, silent []error, err error)
	Lockout(ctx context.Context) (directory.Lockout, error)
	Answers(ctx context.Context) (*directory.Lockout, error)
	GroupBase(ctx context.Context) error
	KeepQuiet(ctx context.Context, quiet time.Duration) error
	SetPassword(password string)
	ReadRefusals(ctx context.Context) error
	Close()
}

// ldapDirectory is the LDAP directory of the configuration while the server runs.
type ldapDirectory struct {
	config.LDAP
	db       *pgxpool.Pool
	sessions *session.Sessions
	log      *slog.Logger
	open     func(directory.Settings) (ldapServer, error)
	lookups  *metrics.Counter
	checks   *metrics.Counter

	sources lookup.Sources
	users   atomic.Pointer[signin.Users] // nil until it has answered
	state   directoryState

	checking sync.Mutex     // while check waits for an answer
	running  sync.WaitGroup // the same and askResponsible, for the end

	// Only the start and then run use these.
	password     string
	passwordGone bool   // the file could not be read the last time
	id           string // of the one that is in use
	server       ldapServer
	problem      error     // the last one in the log
	reported     time.Time // when
}

// newDirectory checks the settings. A mistake in them ends the start, a directory without an answer does not.
func newDirectory(l config.LDAP, db *pgxpool.Pool, log *slog.Logger) (*ldapDirectory, error) {
	d := &ldapDirectory{LDAP: l, db: db, log: log, lookups: &metrics.Counter{}, checks: &metrics.Counter{}}
	d.open = func(s directory.Settings) (ldapServer, error) { return directory.New(s) }
	complete, err := directory.New(d.settings(""))
	if err != nil {
		return nil, fmt.Errorf("auth.ldap.%w", err)
	}
	d.GroupBaseDN, d.UsernameAttribute, d.EmailAttribute = complete.GroupBaseDN, complete.UsernameAttribute, complete.EmailAttribute
	d.password, err = l.Password()
	return d, err
}

func (d *ldapDirectory) settings(id string) directory.Settings {
	return directory.Settings{
		Addresses: d.Addresses, ID: id, ActiveDirectory: d.Type == config.ActiveDirectory, SearchDN: d.SearchAccount, BaseDN: d.BaseDN, GroupBaseDN: d.GroupBaseDN,
		UsernameAttribute: d.UsernameAttribute, EmailAttribute: d.EmailAttribute, Filter: d.UserFilter, GroupFilter: d.GroupFilter, MemberAttribute: d.MemberAttribute,
		Refusals: attempts.SearchAccounts{DB: d.db, Quiet: d.FailedSignIns.ResetAfter}, Log: d.log,
	}
}

// provider returns the directory as a source of users. id is empty if it has not answered.
func (d *ldapDirectory) provider(id string) access.Provider {
	claim := "entryUUID"
	if d.Type == config.ActiveDirectory {
		claim = "objectGUID"
	}
	return access.Provider{Issuer: id, Name: d.Name, Claim: claim, Prefix: directoryPrefix, Separate: d.WithoutEmail == config.Separate, Everyone: d.Everyone, Directory: true}
}

// identify asks each address for the ID of its directory. It is another directory than the known one only if all addresses
// say so. Otherwise one wrong address could end the access of everybody. known is the ID that the last start found.
func (d *ldapDirectory) identify(ctx context.Context) (id, known string, err error) {
	if known, err = access.KnownDirectory(ctx, d.db, directoryPrefix); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, identifyTimeout)
	defer cancel()
	s, err := d.open(d.settings("")) // a new one, so it reads the stored refusals again
	if err != nil {
		return "", known, err
	}
	defer s.Close()
	s.SetPassword(d.password)
	found, silent, err := s.Identities(ctx)
	if err != nil {
		return "", known, err
	}
	if known != "" && found[known] != nil {
		delete(found, known)
		for other, addresses := range found {
			d.log.Error("this LDAP server is not used, because it belongs to another directory", "setting", "auth.ldap.addresses", "addresses", addresses, "directory", known, "other", other)
		}
		return known, known, nil
	}
	ids := slices.Sorted(maps.Keys(found))
	switch {
	case len(ids) == 1 && len(silent) == 0:
		return ids[0], known, nil
	case len(ids) > 1:
		return "", known, fmt.Errorf("%w: %s", errMixed, strings.Join(ids, ", "))
	case len(ids) == 1:
		return "", known, fmt.Errorf("%w: only %s has the directory %s: %w", errNotAll, strings.Join(found[ids[0]], ", "), ids[0], errors.Join(silent...))
	}
	return "", known, errors.Join(silent...)
}

// use makes the directory with this ID the one for lookups. answered says that its users can sign in, too.
func (d *ldapDirectory) use(ctx context.Context, id string, answered bool) error {
	if id != d.id {
		s, err := d.open(d.settings(id))
		if err != nil {
			return err
		}
		s.SetPassword(d.password)
		if d.server != nil {
			d.sources.Remove(d.id)
			d.server.Close()
		}
		d.id, d.server = id, s
		d.state.set(func() { d.state.id = id })
		d.sources.Add(lookup.New(lookup.Settings{DB: d.db, Directory: watchedServer{s, &d.state}, ID: id, Prefix: directoryPrefix, Name: directoryName, Errors: d.lookups, Log: d.log}))
	}
	if !answered {
		return nil
	}
	key, err := access.KnownKey(ctx, d.db)
	if err != nil {
		return err
	}
	d.users.Store(signin.New(signin.Settings{
		DB: d.db, Sessions: d.sessions, Directory: d.server, Provider: d.provider(id), Key: key, OwnGroups: d.Type == config.ActiveDirectory,
		Name: directoryName, Errors: d.checks, Log: d.log,
		Domain: &attempts.Domain{
			Configured: attempts.Rules{Attempts: d.FailedSignIns.Max, Quiet: d.FailedSignIns.ResetAfter}, Lockout: d.server.Lockout, KeepQuiet: d.server.KeepQuiet, Log: d.log,
		},
	}))
	d.state.set(func() {
		d.state.answers, d.state.reason, d.state.since, d.state.next, d.state.failed = true, "", time.Time{}, time.Time{}, time.Time{}
	})
	d.log.Info("users of the LDAP directory can sign in", "directory", id)
	ctx, cancel := context.WithTimeout(ctx, identifyTimeout)
	defer cancel()
	if base := (*directory.BaseError)(nil); errors.As(d.server.GroupBase(ctx), &base) {
		d.log.Warn("admins can't find and add groups of the LDAP directory", "error", base)
	}
	return nil
}

// report logs why the directory is not in use: at first, when the reason changes, and once an hour. The text alone does not say
// whether it has changed, because it can contain a time or a local port.
func (d *ldapDirectory) report(err error) {
	d.state.down(err)
	reason := err
	for _, known := range []error{directory.ErrSearchAccount, errMixed, errNotAll, directory.ErrNoAnswer} {
		if errors.Is(err, known) {
			reason = known
			break
		}
	}
	if base := (*directory.BaseError)(nil); errors.As(err, &base) { // it stays until somebody changes something, so it must show
		reason = base
	}
	if d.problem != nil && d.problem.Error() == reason.Error() && time.Since(d.reported) < time.Hour {
		return
	}
	d.problem, d.reported = reason, time.Now()
	d.log.Warn("users of the LDAP directory can't sign in yet, Packstation tries again every 30 seconds", "error", err)
}

// run reads the password file again, and asks a directory that has not answered at the start, until ctx ends. again records
// which sources are in use, see useProviders. Once an hour, it asks about users who are responsible for a service account.
func (d *ldapDirectory) run(ctx context.Context, pause time.Duration, again func(context.Context, string) error) {
	d.running.Go(func() { d.askResponsible(ctx) })
	for tick := time.NewTicker(pause); ; {
		d.check(ctx)
		select {
		case <-ctx.Done():
			tick.Stop()
			d.running.Wait()
			d.sources.Close()
			if d.server != nil {
				d.server.Close()
			}
			return
		case <-tick.C:
		}
		d.readPassword()
		if d.server != nil {
			if err := d.server.ReadRefusals(ctx); err != nil && ctx.Err() == nil {
				d.log.Warn("can't read whether the search account can be tried again", "error", err)
			}
		}
		if d.users.Load() != nil {
			continue
		}
		id, _, err := d.identify(ctx)
		if err == nil {
			err = again(ctx, id)
		}
		if err == nil {
			err = d.use(ctx, id, true)
		}
		if err != nil && ctx.Err() == nil {
			d.report(err)
		}
	}
}

// askResponsible runs Lookups.AskResponsible once an hour until ctx ends.
func (d *ldapDirectory) askResponsible(ctx context.Context) {
	for tick := time.NewTicker(time.Hour); ; {
		var id string
		d.state.set(func() { id = d.state.id })
		if m := d.sources.Of(id); m != nil {
			if err := m.AskResponsible(ctx); err != nil && ctx.Err() == nil {
				d.log.Warn("can't check the users who are responsible for a service account", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
		}
	}
}

// readPassword sets the password of the search account if the file has another one. Without a new one, the old one stays.
func (d *ldapDirectory) readPassword() {
	password, err := d.Password()
	if err != nil {
		if !d.passwordGone {
			d.log.Warn("the password of the search account can't be read again, so the last one stays in use", "error", err)
		}
		d.passwordGone = true
		return
	}
	d.passwordGone = false
	if password == d.password {
		return
	}
	d.password, d.problem = password, nil
	if d.server != nil {
		d.server.SetPassword(password)
	}
	d.state.set(func() { d.state.heard = time.Time{} }) // so that check tries it now, and a wrong one shows at once
	d.log.Info("the password of the search account has changed", "setting", "auth.ldap.searchPasswordFile")
}

// withGroup runs a change in a transaction. If it needs a group of the LDAP directory that has not been added, it adds the group
// and runs the change again. So the directory is only needed for a new group. Without a display name, the group gets the one from
// the directory.
func withGroup(ctx context.Context, cfg config.Config, db *pgxpool.Pool, group, displayName string, by audit.Source, change func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, db, change)
	if !errors.Is(err, access.ErrNotAdded) || !strings.HasPrefix(group, directoryPrefix) {
		return err
	}
	if cfg.Auth.LDAP == nil {
		return fmt.Errorf("%w, and auth.ldap is not set", err)
	}
	if err := cfg.CheckProviders(); err != nil {
		return err
	}
	d, err := newDirectory(*cfg.Auth.LDAP, db, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}
	return d.addGroup(ctx, group, displayName, by, change)
}

func (d *ldapDirectory) addGroup(ctx context.Context, group, displayName string, by audit.Source, change func(pgx.Tx) error) error {
	id, known, err := d.identify(ctx)
	if err != nil {
		return fmt.Errorf("read the group %q in the LDAP directory: %w", group, err)
	}
	if known != "" && id != known {
		return errors.New("this is another LDAP directory than before. Restart the server first, so that it records the change")
	}
	s, err := d.open(d.settings(id))
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetPassword(d.password)
	users := signin.New(signin.Settings{DB: d.db, Directory: s, Provider: d.provider(id), OwnGroups: d.Type == config.ActiveDirectory, Name: directoryName, Errors: d.checks, Log: d.log})
	err = users.AddGroup(ctx, group, displayName, by, func(add func(pgx.Tx) (access.Group, error)) error {
		return pgx.BeginFunc(ctx, d.db, func(tx pgx.Tx) error {
			if err := access.LockGrants(ctx, tx); err != nil { // before the lock for groups, as everywhere
				return err
			}
			if _, err := add(tx); err != nil && !errors.Is(err, access.ErrGroupExists) {
				return err
			}
			return change(tx)
		})
	})
	if errors.Is(err, access.ErrDisplayName) {
		return fmt.Errorf("--group-name: %w. Use 1 to 255 visible characters, without spaces at the start or end, and not local:, service: or ldap: at the start", access.ErrDisplayName)
	}
	if errors.Is(err, access.ErrDisplayNameTaken) || errors.Is(err, signin.ErrDisplayName) {
		return fmt.Errorf("%w. Choose a name for the group in Packstation with --group-name", err)
	}
	if errors.Is(err, directory.ErrNotFound) {
		return fmt.Errorf("the LDAP directory has no group %q. Use %s and its permanent ID, which is the objectSid in Active Directory and the entryUUID elsewhere", group, directoryPrefix)
	}
	return err
}
