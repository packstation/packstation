package access

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
)

// ErrOtherResponsible means that somebody else is responsible for the service account than the admin has seen.
var ErrOtherResponsible = errors.New("who is responsible has changed")

// Confirmation is what an admin confirms: that the right people are responsible for a service account.
//
// It is needed after Replace if one of the groups is from before that. The new provider may call its groups differently, so
// that nobody is in this one. Then nobody counts as responsible, and somebody who still has a token of the account could
// release what they have uploaded with it. The same goes for an account that gets such a group later.
//
// It is also needed after Move, until one of the earlier users has signed in: that shows that the provider is still the same.
// If none of them comes back, only an admin can end this.
type Confirmation struct {
	Waiting bool               `json:"waiting"`
	Reason  *Reason            `json:"reason"`  // null if it is not waiting
	Version string             `json:"version"` // stands for all groups, members and users, also for those that are not shown, and for the providers
	Groups  []ResponsibleGroup `json:"groups"`
	Users   []Person           `json:"users"`
}

// Reason is why an account waits for a confirmation. ProviderReplaced comes first, because it does not end without one.
type Reason string

const (
	ProviderReplaced Reason = "provider_replaced"
	ProviderMoved    Reason = "provider_moved"
)

// ResponsibleGroup is a group of a Confirmation. Seen is only there for a group of an identity provider.
type ResponsibleGroup struct {
	Group
	Members *ResponsibleMembers `json:"members,omitempty"` // of a group of Packstation
}

// ResponsibleMembers is who is in a group of Packstation.
type ResponsibleMembers struct {
	Users  int     `json:"users"`
	Groups []Group `json:"groups"`
}

// ReadConfirmation returns who is responsible for a service account.
func ReadConfirmation(ctx context.Context, db querier, user string) (Confirmation, error) {
	fail := func(err error) (Confirmation, error) {
		return Confirmation{}, fmt.Errorf("read who is responsible: %w", err)
	}
	a, err := ReadService(ctx, db, user)
	if err != nil {
		return Confirmation{}, err
	}
	names, users := a.Responsible.names()
	members, err := Members(ctx, db, names)
	if err != nil {
		return fail(err)
	}
	all := names
	for _, m := range members {
		all = append(all, m.Groups...)
	}
	rows, err := db.Query(ctx, "SELECT "+columns+" FROM groups g WHERE g.name = ANY ($1) ORDER BY g.name", all)
	if err != nil {
		return fail(err)
	}
	groups, err := pgx.CollectRows(rows, scanGroup)
	if err != nil {
		return fail(err)
	}
	known, seen := map[string]Group{}, map[string]bool{}
	for _, g := range groups {
		if strings.HasPrefix(g.Name, local) {
			g.Seen = nil
		} else {
			seen[g.Name] = *g.Seen
		}
		known[g.Name] = g
	}
	c := Confirmation{Waiting: a.Waiting, Reason: a.reason, Groups: []ResponsibleGroup{}, Users: []Person{}}
	for _, p := range a.Responsible.Users {
		c.Users = append(c.Users, p.Person)
	}
	for _, name := range names {
		g := ResponsibleGroup{Group: known[name]}
		if m, ok := members[name]; ok {
			g.Members = &ResponsibleMembers{Users: len(m.Users), Groups: []Group{}}
			for _, member := range m.Groups {
				g.Members.Groups = append(g.Members.Groups, known[member])
			}
		}
		c.Groups = append(c.Groups, g)
	}
	// What an admin has seen before a provider was replaced or moved does not count afterwards, although the names are the
	// same. All of them and not only the last one, because a clock can step back.
	rows, err = db.Query(ctx, "SELECT concat_ws(' ', issuer, coalesce(extract(epoch FROM since), 0), extract(epoch FROM moved_at)) FROM sources ORDER BY issuer")
	if err != nil {
		return fail(err)
	}
	sources, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fail(err)
	}
	// The keys of a map are sorted.
	stands, err := json.Marshal([]any{names, users, members, seen, sources})
	if err != nil {
		return fail(err)
	}
	sum := sha256.Sum256(stands)
	c.Version = base64.RawURLEncoding.EncodeToString(sum[:])
	return c, nil
}

// Confirm records that an admin has checked who is responsible for a service account. What it uploads from now on does not
// count as an own upload of everybody any more, see Away. Earlier files still do. version is the one that the admin has
// seen. The error is ErrOtherResponsible if it is another one now.
func Confirm(ctx context.Context, tx pgx.Tx, user, version string, by audit.Source) (ServiceAccount, error) {
	if err := lockGroups(ctx, tx); err != nil { // groups, members and accounts only change with it
		return ServiceAccount{}, fmt.Errorf("confirm who is responsible: %w", err)
	}
	c, err := ReadConfirmation(ctx, tx, user)
	if err != nil {
		return ServiceAccount{}, err
	}
	if c.Version != version {
		return ServiceAccount{}, ErrOtherResponsible
	}
	var groups []string
	for _, g := range c.Groups {
		groups = append(groups, g.Name)
	}
	if previous, err := ofPrevious(ctx, tx, groups); err != nil {
		return ServiceAccount{}, fmt.Errorf("confirm who is responsible: %w", err)
	} else if len(previous) > 0 {
		return ServiceAccount{}, &PreviousGroupsError{previous}
	}
	if c.Waiting { // each one only if it is needed, otherwise the files since the first confirmation would count again
		if _, err := tx.Exec(ctx, `
			UPDATE service_accounts SET confirmed_at = CASE WHEN confirmed_at = 'infinity' THEN clock_timestamp() ELSE confirmed_at END,
				move_confirmed_at = CASE WHEN `+afterMove("responsible_groups", notConfirmed)+` THEN greatest(clock_timestamp(), (SELECT max(moved_at) FROM sources)) ELSE move_confirmed_at END
			WHERE user_id = $1`, user); err != nil {
			return ServiceAccount{}, fmt.Errorf("confirm who is responsible: %w", err)
		}
	}
	a, err := ReadService(ctx, tx, user)
	if err != nil || !c.Waiting {
		return a, err
	}
	return a, audit.Record(ctx, tx, a.event("service_account.confirm", by))
}

// orphaned is a condition: one of these groups is from before Replace, or one of their members is, and nobody from the new
// provider has been in it. only limits it to some groups.
func orphaned(groups, only string) string {
	return "EXISTS (SELECT FROM groups WHERE orphaned AND (name = ANY (" + groups + ") OR name IN (SELECT member_group FROM group_members WHERE group_name = ANY (" + groups + ")))" + only + ")"
}

// afterMove is a condition: one of these groups, or one of their members, is of a provider that was moved, and none of its
// users has signed in since. only limits it to some providers x.
func afterMove(groups, only string) string {
	return "EXISTS (SELECT FROM (SELECT unnest(" + groups + ") UNION ALL SELECT member_group FROM group_members WHERE group_name = ANY (" + groups + `)) n (name)
		JOIN sources x ON x.prefix = ` + sourceOf("n.name") + " WHERE NOT starts_with(n.name, 'local:') AND x.moved_at IS NOT NULL" + only + ")"
}

const notConfirmed = " AND NOT coalesce(move_confirmed_at >= x.moved_at, false)"

const (
	wait          = "UPDATE service_accounts SET confirmed_at = 'infinity' WHERE "
	waitAfterMove = "UPDATE service_accounts SET move_confirmed_at = NULL WHERE "
)

// waitForAccount needs the lock for groups. It lets a service account wait for Confirm if one of its groups is orphaned, or
// of a provider that was moved. An admin has confirmed the groups from before, but not these ones.
func waitForAccount(ctx context.Context, tx pgx.Tx, user string) error {
	if _, err := tx.Exec(ctx, wait+"user_id = $1 AND "+orphaned("responsible_groups", ""), user); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, waitAfterMove+"user_id = $1 AND "+afterMove("responsible_groups", ""), user)
	return err
}

// waitForMembers does the same for all accounts that a group of Packstation is responsible for, after its members changed.
func waitForMembers(ctx context.Context, tx pgx.Tx, group string) error {
	if _, err := tx.Exec(ctx, wait+"$1 = ANY (responsible_groups) AND "+orphaned("ARRAY[$1]", ""), group); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, waitAfterMove+"$1 = ANY (responsible_groups) AND "+afterMove("ARRAY[$1]", ""), group)
	return err
}
