package signin

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
)

const maxTested = 200 // groups in the answer

// Tested is what a sign-in with the correct password would find.
type Tested struct {
	Name      string           `json:"name"` // can be empty
	ID        string           `json:"id"`
	Entry     string           `json:"entry"`
	Emails    []string         `json:"emails"`
	Problems  []string         `json:"problems"`
	BlockedBy *access.Person   `json:"blocked_by"`     // see access.ReadBlock
	Previous  *string          `json:"previous_group"` // the name of the group, with ofPrevious
	UserID    *string          `json:"user_id"`        // nil: nobody has signed in with this entry yet
	OwnPolicy bool             `json:"own_policy"`     // fewer wrong passwords are sent
	Failed    *attempts.Failed `json:"failed_sign_ins"`
	Groups    []TestedGroup    `json:"groups"`
	More      bool             `json:"more_groups"`
}

// TestedGroup is a group of the user. Without a display name, the search account cannot see the group.
type TestedGroup struct {
	Group
	ID    *string  `json:"id"` // nil: not added
	Roles []string `json:"roles"`
}

// Test looks somebody up as a sign-in does, but sends no password and counts nothing. It uses the connections of the sign-ins, so
// it cannot delay the lookups, which take rights away. The error is directory.ErrNotFound, directory.ErrAmbiguous,
// a *directory.AttributeError or lookup.ErrNoGroups if this is the answer about the user, else ErrUnavailable or one of the database.
func (s *Users) Test(ctx context.Context, username string) (t Tested, err error) {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	u, err := s.Directory.Find(ctx, username)
	if err != nil {
		return t, answered(err)
	}
	person, err := access.ReadNewcomer(ctx, s.DB, s.Provider, u.ID)
	if err != nil {
		return t, err
	}
	u, ids, err := s.Directory.ReadForSignIn(ctx, u.ID)
	if err != nil {
		return t, answered(err)
	} else if u.NoGroupsVisible && person.Groups {
		return t, lookup.ErrNoGroups
	}
	t = Tested{Name: u.Name, ID: u.ID, Entry: u.DN, Emails: append([]string{}, u.Emails...), Problems: problems(u), OwnPolicy: u.OwnPolicy}
	if person.ID != "" {
		t.UserID = &person.ID
	}
	isBlocked, by, err := access.ReadBlock(ctx, s.DB, person.ID, u.Emails)
	if err != nil {
		return t, err
	} else if isBlocked {
		t.Problems, t.BlockedBy = append(t.Problems, blocked), by
	}
	if t.Previous, err = s.testPrevious(ctx, person.Successor, ids, &t.Problems); err != nil {
		return t, err
	}
	if t.Failed, err = attempts.ReadFailed(ctx, s.DB, s.Provider.Issuer, u.ID); err != nil {
		return t, err
	}
	t.Groups, t.More, err = s.testGroups(ctx, ids)
	return t, err
}

// testPrevious adds the problems after another directory was replaced. For ofPrevious, it returns the group. It searches like the
// first sign-in, but this directory does not take over.
func (s *Users) testPrevious(ctx context.Context, successor bool, ids []string, all *[]string) (group *string, err error) {
	if successor {
		if _, err := s.searchPrevious(ctx); errors.Is(err, ErrCopy) {
			*all = append(*all, isCopy)
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	var other *access.OtherDirectoryError
	if err := access.CheckDirectory(ctx, s.DB, s.Provider.Issuer, s.groupNames(ids)); errors.As(err, &other) {
		*all = append(*all, ofPrevious)
		return &other.Group, nil
	} else if err != nil {
		return nil, err
	}
	return nil, nil
}

// groupNames returns the names in Packstation of the groups with these IDs.
func (s *Users) groupNames(ids []string) []string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = s.Provider.Prefix + id
	}
	return names
}

// answered tells an answer about the user from none.
func answered(err error) error {
	about := errors.Is(err, directory.ErrNotFound) || errors.Is(err, directory.ErrAmbiguous) || errors.As(err, new(*directory.AttributeError))
	if about && !errors.Is(err, directory.ErrNoAnswer) { // or it is about the top entry
		return err
	}
	return unavailable(err)
}

// testGroups returns the groups with these IDs. The added ones come first, so that they are never among those that are left out.
func (s *Users) testGroups(ctx context.Context, ids []string) (groups []TestedGroup, more bool, err error) {
	names := s.groupNames(ids)
	added, err := access.RolesOfGroups(ctx, s.DB, s.Provider, names)
	if err != nil {
		return nil, false, err
	}
	groups = make([]TestedGroup, len(names))
	for i, name := range names {
		groups[i] = TestedGroup{Group: Group{Name: name}, Roles: []string{}}
		if g, ok := added[name]; ok {
			groups[i].Added, groups[i].ID, groups[i].Roles = true, &g.ID, g.Roles
		}
	}
	first := func(a, b TestedGroup) int {
		switch {
		case a.Added == b.Added:
			return 0
		case a.Added:
			return -1
		}
		return 1
	}
	slices.SortFunc(groups, func(a, b TestedGroup) int { return cmp.Or(first(a, b), strings.Compare(a.Name, b.Name)) })
	if more = len(groups) > maxTested; more {
		groups = groups[:maxTested]
	}
	shown := make([]string, len(groups))
	for i, g := range groups {
		shown[i] = strings.TrimPrefix(g.Name, s.Provider.Prefix)
	}
	found, err := s.Directory.ReadGroups(ctx, shown)
	if err != nil {
		return nil, false, unavailable(err)
	}
	known := map[string]directory.Group{}
	for _, g := range found {
		known[s.Provider.Prefix+g.ID] = g
	}
	for i := range groups {
		g := known[groups[i].Name]
		groups[i].DisplayName, groups[i].Place = g.Name, g.Place()
	}
	slices.SortFunc(groups, func(a, b TestedGroup) int {
		return cmp.Or(first(a, b), strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)), strings.Compare(a.Name, b.Name))
	})
	return groups, more, nil
}
