package signin

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/directory"
)

var (
	// ErrDisplayName means that the name of a group in the directory cannot be its name in Packstation.
	ErrDisplayName = errors.New("the name of the group in the directory cannot be used")
	// ErrCopy means that the directory has the groups of the one that it replaces, so its users are the same people.
	ErrCopy = errors.New("the directory is a copy of the previous one")
)

// Group is a group of the directory for an admin.
type Group struct {
	Name        string `json:"name"` // in Packstation, with the permanent ID
	DisplayName string `json:"display_name"`
	Place       string `json:"place"` // Two groups in different places can have the same display name.
	Added       bool   `json:"added"` // by an admin. A group from a sign-in alone is not.
}

// SearchGroups looks in the directory for groups with a text in their name. more says that there are more than it returns.
func (s *Users) SearchGroups(ctx context.Context, text string) (groups []Group, more bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	found, more, err := s.Directory.SearchGroups(ctx, text)
	if err != nil {
		return nil, false, unavailable(err)
	}
	groups, names := make([]Group, len(found)), make([]string, len(found))
	for i, g := range found {
		names[i] = s.Provider.Prefix + g.ID
		groups[i] = Group{Name: names[i], DisplayName: g.Name, Place: g.Place()}
	}
	added, err := access.AddedGroups(ctx, s.DB, s.Provider, names)
	if err != nil {
		return nil, false, err
	}
	for i := range groups {
		groups[i].Added = added[groups[i].Name]
	}
	return groups, more, nil
}

// AddGroup reads a group in the directory and adds it for an admin, see access.AddGroup. Without a display name, it gets the
// one from the directory. run runs the change in a transaction, and can be called again. The error is directory.ErrNotFound,
// ErrDisplayName, ErrCopy, ErrUnavailable or one from run.
func (s *Users) AddGroup(ctx context.Context, name, displayName string, by audit.Source, run func(change func(pgx.Tx) (access.Group, error)) error) error {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	g, err := s.Directory.ReadGroup(ctx, strings.TrimPrefix(name, s.Provider.Prefix))
	if errors.Is(err, directory.ErrNotFound) {
		return err
	} else if err != nil {
		return unavailable(err)
	}
	if displayName == "" {
		if displayName = g.Name; !access.ValidDisplayName(displayName) {
			return ErrDisplayName
		}
	}
	add := func(tx pgx.Tx) (access.Group, error) {
		return access.AddGroup(ctx, tx, s.Provider, s.Provider.Prefix+g.ID, displayName, by)
	}
	successor, err := access.IsSuccessor(ctx, s.DB, s.Provider)
	if err != nil {
		return err
	} else if !successor {
		return run(add)
	}
	return s.takeOver(ctx, by, func(first func(pgx.Tx) error) error {
		return run(func(tx pgx.Tx) (access.Group, error) {
			if err := first(tx); err != nil {
				return access.Group{}, err
			}
			return add(tx)
		})
	})
}
