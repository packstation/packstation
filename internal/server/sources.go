package server

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/packstation/packstation/internal/access"
)

// The kinds, states and reasons of a SignInSource.
const (
	KindProvider  = "provider"
	KindDirectory = "directory"
	kindLocal     = "local"

	InUse       = "in_use"
	Unreachable = "unreachable"
	NotInUse    = "not_in_use"

	PrefixChanged       = "prefix_changed"
	PrefixOfOtherSource = "prefix_of_other_source"
	NoAnswer            = "no_answer"
	SearchAccount       = "search_account"
	MixedDirectories    = "mixed_directories"
	Copy                = "copy"
	reasonNotConfigured = "not_configured"
)

// lookupCounts is how long the last answer of a directory counts, see lookup.Lookups.
const lookupCounts = time.Hour

// SignInSource is a configured identity provider or directory, as far as this server knows it without the database.
type SignInSource struct {
	ID, Kind, Name string
	Source         string // its issuer or permanent ID. Empty for a directory that has never answered.
	State, Reason  string
	PreviousPrefix string    // with PrefixChanged
	Since          time.Time // when this server noticed the Reason. Zero: at the start.
	NextTry        time.Time // with SearchAccount. Zero: only another password helps.
	Separate       bool      // config.Separate
	Settings       any       // ProviderSettings or DirectorySettings
}

// ProviderSettings are the settings of an identity provider that an admin can see. There is never a secret in them.
type ProviderSettings struct {
	Issuer      string  `json:"issuer"`
	GroupPrefix string  `json:"group_prefix"`
	Everyone    *bool   `json:"everyone"`
	ClientID    *string `json:"client_id"` // null: nobody can sign in with a browser
	UserIDClaim string  `json:"user_id_claim"`
	GroupsClaim string  `json:"groups_claim"`
}

// DirectorySettings are the settings of a directory that an admin can see. There is never a secret in them, and not the name
// of the file with it.
type DirectorySettings struct {
	Addresses         []string      `json:"addresses"`
	GroupPrefix       string        `json:"group_prefix"`
	Everyone          *bool         `json:"everyone"`
	SearchAccount     string        `json:"search_account"`
	BaseDN            string        `json:"base_dn"`
	GroupBaseDN       string        `json:"group_base_dn"`
	UsernameAttribute string        `json:"username_attribute"`
	EmailAttribute    string        `json:"email_attribute"`
	FailedSignIns     FailedSignIns `json:"failed_sign_ins"`
	Lockout           *Lockout      `json:"lockout"` // null: not known
}

// FailedSignIns says how many wrong passwords of a user can reach the directory.
type FailedSignIns struct {
	Max        int   `json:"max"`
	ResetAfter int64 `json:"reset_after_seconds"`
}

// Lockout is when the directory locks an account.
type Lockout struct {
	Threshold int    `json:"threshold"`      // 0: never
	Window    *int64 `json:"window_seconds"` // null: it never forgets a wrong password
}

// listedSource is a source in the answer.
type listedSource struct {
	ID             *string    `json:"id"` // null: not in the configuration
	Kind           string     `json:"kind"`
	Name           *string    `json:"name"`
	Source         *string    `json:"source"`
	Users          int        `json:"users"`
	State          string     `json:"state"`
	Reason         *string    `json:"reason"`
	PreviousPrefix *string    `json:"previous_prefix"`
	Since          *time.Time `json:"since"`
	NextTry        *time.Time `json:"next_try_at"`
	SessionsEnd    *time.Time `json:"sessions_end_at"`
	PreviousSource *string    `json:"previous_source"`
	WithoutEmail   bool       `json:"without_email"`
	Settings       any        `json:"settings"`
}

func (a *api) listSignInSources(w http.ResponseWriter, r *http.Request, _ caller) error {
	var configured []SignInSource
	if a.SignInSources != nil {
		configured = a.SignInSources()
	}
	var created, seen time.Time
	if a.Browsers != nil {
		created, seen = a.Browsers.Sessions.Oldest()
	}
	known, err := access.KnownSources(r.Context(), a.DB, created, seen)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, map[string]any{"items": listSources(configured, known, a.Local != nil)})
	return nil
}

// listSources puts the configured sources first, then local users, and then those that only have users left.
func listSources(configured []SignInSource, known map[string]access.KnownSource, local bool) []listedSource {
	all := []listedSource{}
	left := maps.Clone(known)
	for _, s := range configured {
		k := known[s.Source]
		delete(left, s.Source)
		one := listedSource{
			ID: &s.ID, Kind: s.Kind, Name: orNull(s.Name), Source: orNull(s.Source), Users: k.Users, State: s.State, Reason: orNull(s.Reason), Since: orNull(s.Since.UTC()), NextTry: orNull(s.NextTry.UTC()),
			PreviousSource: k.Previous, WithoutEmail: len(configured) > 1 && !s.Separate && k.Users > 0 && !k.Addresses, Settings: s.Settings,
		}
		if s.Reason == PrefixChanged {
			one.PreviousPrefix = &s.PreviousPrefix // also an empty one
		}
		if s.State == Unreachable && k.LastLookup != nil {
			end := k.LastLookup.Add(lookupCounts).UTC()
			one.SessionsEnd = &end
		}
		for _, other := range known {
			if s.Kind == KindDirectory && other.Successor != nil && *other.Successor == s.Source {
				one.PreviousSource = &other.Issuer
			}
		}
		all = append(all, one)
	}
	if people := known[access.Local]; local || people.Users > 0 {
		id := kindLocal
		one := listedSource{ID: &id, Kind: kindLocal, Source: &id, Users: people.Users, State: InUse}
		if !local {
			one.ID, one.State, one.Reason = nil, NotInUse, orNull(reasonNotConfigured)
		}
		all = append(all, one)
	}
	delete(left, access.Local)
	for _, s := range slices.SortedFunc(maps.Values(left), func(a, b access.KnownSource) int { return cmp.Compare(a.Issuer, b.Issuer) }) {
		if s.Users == 0 {
			continue
		}
		kind := KindProvider
		if s.Directory {
			kind = KindDirectory
		}
		all = append(all, listedSource{Kind: kind, Name: s.Name, Source: &s.Issuer, Users: s.Users, State: NotInUse, Reason: orNull(reasonNotConfigured)})
	}
	return all
}

func orNull[T comparable](v T) *T {
	if v == *new(T) {
		return nil
	}
	return &v
}

// signInProblem reports whether people of a configured source cannot sign in, or whether that is about to end their access. It
// needs no database, because each page asks for it.
func (a *api) signInProblem() bool {
	return a.SignInSources != nil && slices.ContainsFunc(a.SignInSources(), func(s SignInSource) bool { return s.State != InUse })
}
