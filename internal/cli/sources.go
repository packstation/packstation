package cli

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/server"
)

// quietDirectory is how long the directory can give no answer until this server asks for one: with no user in Packstation,
// nothing else would notice that it is down.
const quietDirectory = 5 * time.Minute

// directoryState is what this server knows about the directory. Requests read it while run and the lookups change it.
type directoryState struct {
	mu      sync.Mutex
	id      string    // empty if it has never answered
	answers bool      // it is in use, and has answered at least once since the start
	reason  string    // why it is not in use, see server.SignInSource. Empty: nothing is known.
	since   time.Time // of the reason
	next    time.Time // see directory.NextTry
	heard   time.Time // the last answer
	failed  time.Time // the first error since then
	lockout *directory.Lockout
}

func (s *directoryState) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// saw notes the result of a request to the directory that is in use. A single error is no outage yet: due is true then, and
// the next check decides.
func (s *directoryState) saw(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.set(func() {
		if !errors.Is(err, directory.ErrNoAnswer) && !errors.Is(err, directory.ErrSearchAccount) { // also an answer about one entry
			s.heard, s.failed = time.Now(), time.Time{}
			if s.answers {
				s.reason, s.since, s.next = "", time.Time{}, time.Time{}
			}
		} else if s.failed.IsZero() {
			s.failed = time.Now()
		}
	})
}

// due reports whether the directory has to be asked whether it answers.
func (s *directoryState) due() (due bool) {
	s.set(func() { due = s.reason != "" || !s.failed.IsZero() || time.Since(s.heard) >= quietDirectory })
	return due
}

// down notes why the directory cannot be used.
func (s *directoryState) down(err error) {
	reason := ""
	other, prefix := (*access.SourceError)(nil), (*access.PrefixError)(nil)
	switch {
	case errors.Is(err, directory.ErrSearchAccount):
		reason = server.SearchAccount
	case errors.Is(err, errMixed):
		reason = server.MixedDirectories
	case errors.Is(err, errNotAll), errors.Is(err, directory.ErrNoAnswer):
		reason = server.NoAnswer
	case errors.As(err, &other), errors.As(err, &prefix), errors.Is(err, access.ErrPrefixUsed):
		reason = server.PrefixOfOtherSource
	default: // for example the database: it says nothing about the directory
		return
	}
	s.set(func() {
		if s.reason == "" {
			if s.since = s.failed; s.since.IsZero() {
				s.since = time.Now()
			}
		}
		s.reason, s.next = reason, directory.NextTry(err)
	})
}

// watchedServer notes whether the directory answers the lookups.
type watchedServer struct {
	ldapServer
	state *directoryState
}

func (w watchedServer) Read(ctx context.Context, id string) (directory.User, []string, error) {
	u, groups, err := w.ldapServer.Read(ctx, id)
	w.state.saw(err)
	return u, groups, err
}

// check asks the directory for an answer if there was none for some time or if the last one was an error. It does not wait for
// it, and there is only one at a time.
func (d *ldapDirectory) check(ctx context.Context) {
	if d.users.Load() == nil || !d.state.due() || !d.checking.TryLock() {
		return
	}
	s := d.server
	d.running.Go(func() {
		defer d.checking.Unlock()
		ctx, cancel := context.WithTimeout(ctx, identifyTimeout)
		defer cancel()
		lockout, err := s.Answers(ctx)
		if lockout != nil {
			d.state.set(func() { d.state.lockout = lockout })
		}
		if d.state.saw(err); err != nil && !errors.Is(err, context.Canceled) {
			d.state.down(err)
		}
	})
}

// source returns the directory for the list of sources.
func (d *ldapDirectory) source() server.SignInSource {
	one := server.SignInSource{ID: directoryName, Kind: server.KindDirectory, Name: d.Name, State: server.InUse, Separate: d.WithoutEmail == config.Separate}
	settings := server.DirectorySettings{
		Addresses: d.Addresses, GroupPrefix: directoryPrefix, Everyone: d.Everyone, SearchAccount: d.SearchAccount, BaseDN: d.BaseDN, GroupBaseDN: d.GroupBaseDN,
		UsernameAttribute: d.UsernameAttribute, EmailAttribute: d.EmailAttribute,
		FailedSignIns: server.FailedSignIns{Max: d.FailedSignIns.Max, ResetAfter: int64(d.FailedSignIns.ResetAfter / time.Second)},
	}
	d.state.set(func() {
		one.Source, one.Reason, one.Since, one.NextTry = d.state.id, d.state.reason, d.state.since, d.state.next
		if l := d.state.lockout; l != nil {
			settings.Lockout = &server.Lockout{Threshold: l.Threshold}
			if l.Window < directory.ForEver {
				window := int64(l.Window / time.Second)
				settings.Lockout.Window = &window
			}
		}
	})
	one.Settings = settings
	users := d.users.Load()
	if users == nil {
		one.Reason = cmp.Or(one.Reason, server.NoAnswer)
	} else if at := users.CopySince(); one.Reason == "" && !at.IsZero() {
		one.Reason, one.Since = server.Copy, at
	}
	switch one.Reason {
	case "":
	case server.NoAnswer, server.SearchAccount:
		one.State = server.Unreachable
	default:
		one.State = server.NotInUse
	}
	return one
}

// signInSources returns the configured sources of users for an admin. refused is from useProviders at the start: a provider is
// not used later without a restart.
func signInSources(cfg config.Config, ldap *ldapDirectory, refused map[string]error) func() []server.SignInSource {
	var providers []server.SignInSource
	for _, p := range cfg.Providers() {
		one := server.SignInSource{
			ID: p.ID, Kind: server.KindProvider, Name: shownName(p.OIDC), Source: p.Issuer, State: server.InUse, Separate: p.WithoutEmail == config.Separate,
			Settings: server.ProviderSettings{Issuer: p.Issuer, GroupPrefix: p.GroupPrefix, Everyone: p.Everyone, ClientID: orNull(p.ClientID), UserIDClaim: p.UserIDClaim, GroupsClaim: p.GroupsClaim},
		}
		if err := refused[p.Issuer]; err != nil {
			one.State, one.Reason = server.NotInUse, server.PrefixOfOtherSource
			if e := (*access.PrefixError)(nil); errors.As(err, &e) {
				one.Reason, one.PreviousPrefix = server.PrefixChanged, e.Remembered
			}
		}
		providers = append(providers, one)
	}
	return func() []server.SignInSource {
		if ldap == nil {
			return providers
		}
		return append(providers[:len(providers):len(providers)], ldap.source())
	}
}

// shownName returns the name on the sign-in page. A provider that is not on it can have none.
func shownName(p config.OIDC) string {
	if p.ClientID == "" {
		return p.Name
	}
	return p.Title()
}

func orNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
