package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
)

// Member is a user or a group of the identity provider in a group of Packstation.
type Member struct {
	ID    string `json:"id"`
	User  *Found `json:"user"`
	Group *Group `json:"group"`
	Seq   int64  `json:"-"` // the order in which they were added
}

// MaxMembers is how many members a group can have. Every evaluation reads and stores those of all groups in the policy.
// A large group belongs in the identity provider, and can be one member here.
const MaxMembers = 1000

const selectMembers = `
	SELECT m.id, m.seq, CASE WHEN u.id IS NOT NULL THEN jsonb_build_object('id', u.id, 'name', u.name, 'source', u.issuer, 'email', u.email,
			'username', CASE WHEN u.issuer = 'local' THEN u.subject END) END,
		g.id, g.name, g.display_name
	FROM group_members m LEFT JOIN users u ON u.id = m.user_id LEFT JOIN groups g ON g.name = m.member_group`

func scanMember(row pgx.CollectableRow) (Member, error) {
	var m Member
	var group, groupName, displayName *string
	err := row.Scan(&m.ID, &m.Seq, &m.User, &group, &groupName, &displayName)
	if group != nil {
		m.Group = &Group{ID: *group, Name: *groupName, DisplayName: displayName, Kind: kind(*groupName)}
	}
	return m, err
}

// Managed reports whether the members of the group are stored here. Only such a group can be deleted.
func (g Group) Managed() bool { return g.Name != Everyone && strings.HasPrefix(g.Name, local) }

// managed returns a group whose members are stored here.
func managed(ctx context.Context, db querier, group string) (Group, error) {
	g, err := readGroup(ctx, db, group)
	if err == nil && !g.Managed() {
		err = ErrNotManaged
	}
	return g, err
}

// ListMembers returns the members of a group in the order in which they were added. after is the Seq of the last one of
// the page before.
func ListMembers(ctx context.Context, db *pgxpool.Pool, group string, after int64, limit int) ([]Member, error) {
	g, err := managed(ctx, db, group)
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	rows, err := db.Query(ctx, selectMembers+" WHERE m.group_name = $1 AND m.seq > $2 ORDER BY m.seq LIMIT $3", g.Name, after, limit)
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	return pgx.CollectRows(rows, scanMember)
}

func (m Member) details(group string) map[string]any {
	if m.User != nil {
		return map[string]any{"group": group, "member_user_id": m.User.ID}
	}
	return map[string]any{"group": group, "member_group": m.Group.Name}
}

// AddMember puts a user or a group of the identity provider, named by its exact value, into a group and records it.
func AddMember(ctx context.Context, tx pgx.Tx, group, user, memberGroup string, by audit.Source) (Member, error) {
	if (user == "") == (memberGroup == "") {
		return Member{}, errors.New("a member is either a user or a group")
	}
	if err := lockGroups(ctx, tx); err != nil {
		return Member{}, fmt.Errorf("add member: %w", err)
	}
	g, err := managed(ctx, tx, group)
	if err != nil {
		return Member{}, fmt.Errorf("add member: %w", err)
	}
	if user != "" {
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM users WHERE id = $1)", user).Scan(&known); err != nil {
			return Member{}, fmt.Errorf("add member: %w", err)
		}
		if !known {
			return Member{}, ErrUnknownUser
		}
	} else {
		if err := knownIfLocal(ctx, tx, memberGroup); strings.HasPrefix(memberGroup, local) || errors.Is(err, ErrNoLocalGroup) {
			return Member{}, ErrNested
		} else if err != nil {
			return Member{}, fmt.Errorf("add member: %w", err)
		}
		if _, err := insertGroup(ctx, tx, memberGroup, "", false); err != nil && !errors.Is(err, ErrGroupExists) {
			return Member{}, fmt.Errorf("add member: %w", err)
		}
	}
	member := id.New("mbr")
	tag, err := tx.Exec(ctx, `
		INSERT INTO group_members (id, group_name, user_id, member_group) VALUES ($1, $2, nullif($3, ''), nullif($4, ''))
		ON CONFLICT DO NOTHING`, member, g.Name, user, memberGroup)
	if err != nil {
		return Member{}, fmt.Errorf("add member: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Member{}, ErrMemberExists
	}
	var members int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM group_members WHERE group_name = $1", g.Name).Scan(&members); err != nil {
		return Member{}, fmt.Errorf("add member: %w", err)
	}
	if members > MaxMembers {
		return Member{}, ErrTooManyMembers
	}
	if memberGroup != "" { // a person can only restrict
		if err := waitForMembers(ctx, tx, g.Name); err != nil {
			return Member{}, fmt.Errorf("add member: %w", err)
		}
	}
	m, err := readMember(ctx, tx, g, member)
	if err != nil {
		return Member{}, fmt.Errorf("add member: %w", err)
	}
	return m, audit.Record(ctx, tx, audit.Event{Source: by, Action: "group.add_member", Result: audit.OK, Details: m.details(g.Name)})
}

func readMember(ctx context.Context, tx pgx.Tx, g Group, member string) (Member, error) {
	rows, err := tx.Query(ctx, selectMembers+" WHERE m.group_name = $1 AND m.id = $2", g.Name, member)
	if err != nil {
		return Member{}, err
	}
	m, err := pgx.CollectExactlyOneRow(rows, scanMember)
	if errors.Is(err, pgx.ErrNoRows) {
		return Member{}, ErrNoMember
	}
	return m, err
}

// RemoveMember takes a member out of a group and records it.
func RemoveMember(ctx context.Context, tx pgx.Tx, group, member string, by audit.Source) error {
	if err := lockGroups(ctx, tx); err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	g, err := managed(ctx, tx, group)
	if err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	m, err := readMember(ctx, tx, g, member)
	if err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	if err := rememberMembers(ctx, tx, g.Name, m.ID); err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM group_members WHERE id = $1", m.ID); err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	if err := waitForMembers(ctx, tx, g.Name); err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "group.remove_member", Result: audit.OK, Details: m.details(g.Name)})
}

// InUseError says what still names a group, see UsedBy.
type InUseError struct{ By []string }

func (e *InUseError) Error() string {
	return "the group is still used by " + strings.Join(e.By, " and ")
}

// UsedBy returns what names a group and keeps it from being deleted: grant, policy, release and service_account, or
// nothing. inPolicy lists the groups that the policy in force names.
func UsedBy(ctx context.Context, tx pgx.Tx, g Group, inPolicy []string) ([]string, error) {
	var granted, released, responsible bool
	// While a file is being released, there is no release yet, or only an earlier one. Then only the authorization names the groups.
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT FROM grants WHERE (group_name = $1 OR $1 = ANY (from_groups)) AND (expires_at IS NULL OR expires_at > clock_timestamp())),
			EXISTS (SELECT FROM release_recipients WHERE recipient = 'group:' || $1 AND status IN ('active', 'paused') AND ends_at > clock_timestamp())
				OR EXISTS (
					SELECT FROM submissions s JOIN evaluations e ON e.submission_id = s.id JOIN authorizations a ON a.evaluation_id = e.id
					WHERE s.state IN ('RELEASING', 'RELEASE_FAILED') AND e.audience->'groups' ? $1 AND a.expires_at > clock_timestamp()),
			EXISTS (SELECT FROM service_accounts WHERE $1 = ANY (responsible_groups))`, g.Name).Scan(&granted, &released, &responsible)
	if err != nil {
		return nil, fmt.Errorf("find uses of a group: %w", err)
	}
	by := []string{}
	for _, u := range []struct {
		is   bool
		what string
	}{{granted, "grant"}, {slices.Contains(inPolicy, g.Name), "policy"}, {released, "release"}, {responsible, "service_account"}} {
		if u.is {
			by = append(by, u.what)
		}
	}
	return by, nil
}

// DeleteGroup deletes a group of Packstation with its members and records it. The name stays reserved. inPolicy lists
// the groups that the policy in force names. The error is an *InUseError if something still names the group.
func DeleteGroup(ctx context.Context, tx pgx.Tx, group string, inPolicy []string, by audit.Source) error {
	// In the order of AddGrant. A grant for the group must not be added or extended in the meantime.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if err := lockGroups(ctx, tx); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	g, err := managed(ctx, tx, group)
	if err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	// This waits for a release to the group that is just authorized, and the next one waits for us.
	if _, err := tx.Exec(ctx, "SELECT FROM groups WHERE name = $1 FOR UPDATE", g.Name); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	used, err := UsedBy(ctx, tx, g, inPolicy)
	if err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if len(used) > 0 {
		return &InUseError{used}
	}
	members, err := Members(ctx, tx, []string{g.Name})
	if err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if err := rememberMembers(ctx, tx, g.Name, ""); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM group_members WHERE group_name = $1", g.Name); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	if _, err := tx.Exec(ctx, "UPDATE groups SET deleted_at = now(), display_name = NULL WHERE name = $1", g.Name); err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "group.delete", Result: audit.OK, Details: map[string]any{
		"group": g.Name, "member_user_ids": members[g.Name].Users, "member_groups": members[g.Name].Groups,
	}})
}

// MemberList names who is in a group of Packstation.
type MemberList struct {
	Users  []string `json:"users"`  // IDs
	Groups []string `json:"groups"` // of the identity provider
}

// Members returns the members of those groups that are groups of Packstation, also if there are none. Everyone and the
// groups of the identity provider are missing: their members are not known.
func Members(ctx context.Context, db querier, groups []string) (map[string]MemberList, error) {
	all := map[string]MemberList{}
	for _, g := range groups {
		if strings.HasPrefix(g, local) && g != Everyone {
			all[g] = MemberList{Users: []string{}, Groups: []string{}}
		}
	}
	rows, err := db.Query(ctx, "SELECT group_name, coalesce(user_id, ''), coalesce(member_group, '') FROM group_members WHERE group_name = ANY ($1) ORDER BY seq", groups)
	if err != nil {
		return nil, fmt.Errorf("read members: %w", err)
	}
	var name, user, group string
	_, err = pgx.ForEachRow(rows, []any{&name, &user, &group}, func() error {
		m := all[name]
		if user != "" {
			m.Users = append(m.Users, user)
		} else {
			m.Groups = append(m.Groups, group)
		}
		all[name] = m
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read members: %w", err)
	}
	return all, nil
}
