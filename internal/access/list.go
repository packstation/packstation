package access

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database"
)

// Found is a user in a list from which one is chosen. The email address tells users with the same name apart.
type Found struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Source string  `json:"source"`
	Email  *string `json:"email"`
	// Username is only for local users.
	Username *string `json:"username,omitempty"`
}

// ListedUser is a user as only an admin sees them.
type ListedUser struct {
	Found
	Blocked  bool       `json:"blocked"`
	UsedAt   *time.Time `json:"last_used_at"`
	GroupsAt *time.Time `json:"groups_as_of"`
	Grants   []Grant    `json:"grants"`
	SameAddress
}

// UserFilter says which users to return. An empty field leaves nobody out.
type UserFilter struct {
	Text   string // in the name, the username or the email address
	Source string // SourceProvider, SourcePeople, Local or Service
	Group  string // the name of a group they are in
}

// Values of UserFilter.Source that are not the source of a user.
const (
	SourceProvider = "provider" // everybody from the identity provider
	SourcePeople   = "people"   // everybody except service accounts
)

// UserPosition is where a page ends.
type UserPosition struct {
	ID     string
	Name   string     `json:",omitempty"`
	UsedAt *time.Time `json:",omitempty"`
}

// SearchUsers returns users: with a text sorted by name, otherwise those who were here last come first. after is where the
// page before has ended.
func SearchUsers(ctx context.Context, db querier, f UserFilter, after *UserPosition, limit int) ([]Found, error) {
	rows, err := selectUsers(ctx, db, f, after, limit, "")
	if err != nil {
		return nil, fmt.Errorf("search users: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Found])
}

// FoundPerson is a user that FindPeople has found.
type FoundPerson struct {
	Person
	SameName bool `json:"same_name"` // another one has the same name and source, and there is no username to tell them apart
}

// FindPeople returns users whose name or username contains the text, for somebody who must not learn an email address. So it
// does not search in them, and leaves out names with an @: without a name in the token, the name of a user can be their
// address. Service accounts and blocked users are left out too. Those with exactly this name or username come first, or a
// short name would never be among the first results. It ignores UserFilter.Group.
func FindPeople(ctx context.Context, db querier, f UserFilter, limit int) ([]FoundPerson, error) {
	// All with the same name match the text, so the window has them too, also those after the limit.
	rows, err := db.Query(ctx, "SELECT "+PersonColumns("u")+`, u.issuer <> 'local' AND count(*) OVER (PARTITION BY u.issuer, lower(u.name)) > 1
		FROM users u
		WHERE (u.name ILIKE @text OR u.issuer = 'local' AND u.subject ILIKE @text) AND u.name NOT LIKE '%@%'
			AND u.issuer <> 'service' AND u.blocked_at IS NULL AND `+ofKind(f.Source)+`
		ORDER BY lower(u.name) = lower(@exact) OR u.issuer = 'local' AND u.subject = lower(@exact) DESC, u.name, u.id LIMIT @limit`,
		pgx.NamedArgs{"text": database.Contains(f.Text), "exact": f.Text, "source": f.Source, "limit": limit})
	if err != nil {
		return nil, fmt.Errorf("find people: %w", err)
	}
	people, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p FoundPerson, err error) {
		return p, row.Scan(&p.ID, &p.Name, &p.Source, &p.Username, &p.SameName)
	})
	if err != nil {
		return nil, fmt.Errorf("find people: %w", err)
	}
	return people, nil
}

// WhereUploadedBy is the condition that text is a part of the name or username of the uploader of a submission s, or of one
// of their groups at the time of the upload. An email address has to match as a whole, because not everybody who can
// search sees it. The prefix of a local group only counts if the text starts with it, and local:everyone never matches.
//
// What matches is collected once, as the keys of an object. The time for a submission then hardly depends on how many
// users and groups match, or on the plan of PostgreSQL.
func WhereUploadedBy(args pgx.NamedArgs, text string) string {
	args["uploaded_by"], args["uploaded_by_part"] = text, database.Contains(text)
	name := "regexp_replace(name, '^" + local + "', '')"
	if strings.HasPrefix(strings.ToLower(text), local) {
		name = "name"
	}
	return `((SELECT jsonb_object_agg(id, 1) FROM users
			WHERE name ILIKE @uploaded_by_part OR issuer = '` + Local + `' AND subject ILIKE @uploaded_by_part OR lower(email) = lower(@uploaded_by)) ? s.uploader
		OR (SELECT jsonb_object_agg(name, 1) FROM groups
			WHERE (` + name + ` ILIKE @uploaded_by_part OR display_name ILIKE @uploaded_by_part) AND name <> '` + Everyone + `') ?| s.uploader_groups)`
}

// neverUsed stands for the last use of a user who was never here.
const neverUsed = "timestamptz '0001-01-01 00:00:00+00'"

// ofKind is the condition for UserFilter.Source, with the parameter source.
func ofKind(source string) string {
	switch source {
	case "":
		return "true"
	case SourcePeople:
		return "u.issuer <> 'service'"
	case SourceProvider:
		return "u.issuer NOT IN ('local', 'service')"
	}
	return "u.issuer = @source"
}

func selectUsers(ctx context.Context, db querier, f UserFilter, after *UserPosition, limit int, more string) (pgx.Rows, error) {
	args := pgx.NamedArgs{"text": database.Contains(f.Text), "source": f.Source, "group": f.Group, "limit": limit}
	where, order := "true", "coalesce(u.used_at, "+neverUsed+") DESC, u.id DESC"
	if f.Text != "" {
		where, order = "(u.name ILIKE @text OR u.email ILIKE @text OR u.issuer = 'local' AND u.subject ILIKE @text)", "u.name, u.id"
	}
	where += " AND " + ofKind(f.Source)
	switch f.Group { // the same as readGroups, the other way round
	case "":
	case Everyone:
		where += " AND " + inEveryone("u")
	default:
		where += ` AND (u.token_groups && (ARRAY[@group] || ARRAY(SELECT member_group FROM group_members WHERE group_name = @group AND member_group IS NOT NULL))
			OR u.id = ANY (ARRAY(SELECT user_id FROM group_members WHERE group_name = @group AND user_id IS NOT NULL)))`
	}
	if after != nil {
		args["id"], args["name"], args["used"] = after.ID, after.Name, after.UsedAt
		if f.Text != "" {
			where += " AND (u.name, u.id) > (@name, @id)"
		} else {
			where += " AND (coalesce(u.used_at, " + neverUsed + "), u.id) < (coalesce(@used::timestamptz, " + neverUsed + "), @id)"
		}
	}
	return db.Query(ctx, `
		SELECT u.id, coalesce(u.name, ''), u.issuer, u.email, CASE WHEN u.issuer = 'local' THEN u.subject END`+more+`
		FROM users u WHERE `+where+" ORDER BY "+order+" LIMIT @limit", args)
}

// ListUsers returns the same users as SearchUsers, with what only an admin may see. The number of queries does not depend
// on the number of users. Like in an Overview, the groups of the identity provider are those of the newest token.
func ListUsers(ctx context.Context, db *pgxpool.Pool, f UserFilter, after *UserPosition, limit int) (list []ListedUser, err error) {
	err = snapshot(ctx, db, func(tx pgx.Tx) error {
		rows, err := selectUsers(ctx, tx, f, after, limit, ", u.blocked_at IS NOT NULL, u.used_at, u.token_at, u.token_groups")
		if err != nil {
			return err
		}
		var users []*User
		if list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (u ListedUser, err error) {
			rights := &User{}
			err = row.Scan(&u.ID, &u.Name, &u.Source, &u.Email, &u.Username, &u.Blocked, &u.UsedAt, &u.GroupsAt, &rights.Directory)
			rights.ID, rights.Source = u.ID, u.Source
			users = append(users, rights)
			return u, err
		}); err != nil {
			return err
		}
		if err := readGroups(ctx, tx, users...); err != nil {
			return err
		}
		grants, err := grantsOf(ctx, tx, users...)
		if err != nil {
			return err
		}
		ids := make([]string, len(list))
		for i := range list {
			ids[i] = list[i].ID
		}
		accounts, err := withSameAddress(ctx, tx, ids)
		if err != nil {
			return err
		}
		for i := range list {
			list[i].Grants, list[i].SameAddress = grants[i], accounts[ids[i]]
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return list, nil
}

// snapshot gives all queries of f the same state of the database, so that what they return fits together.
func snapshot(ctx context.Context, db *pgxpool.Pool, f func(tx pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, f)
}

// grantsOf returns the grants that are in force for each of the users, the newest first. It needs their groups.
func grantsOf(ctx context.Context, db querier, users ...*User) ([][]Grant, error) {
	var ids, groups []string
	for _, u := range users {
		ids, groups = append(ids, u.ID), append(groups, u.Groups...)
	}
	slices.Sort(groups)
	rows, err := db.Query(ctx, selectGrants+`
		WHERE (g.group_name = ANY ($1) OR g.user_id = ANY ($2)) AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
		ORDER BY g.created_at DESC, g.id DESC`, slices.Compact(groups), ids)
	if err != nil {
		return nil, fmt.Errorf("read grants: %w", err)
	}
	all, err := pgx.CollectRows(rows, scanGrant)
	if err != nil {
		return nil, fmt.Errorf("read grants: %w", err)
	}
	of := make([][]Grant, len(users))
	for i, u := range users {
		of[i] = []Grant{}
		for _, g := range all {
			if g.User != nil && g.User.ID == u.ID || g.Group != nil && slices.Contains(u.Groups, g.Group.Name) {
				of[i] = append(of[i], g)
			}
		}
	}
	return of, nil
}

// ListedGroup is a group as only an admin sees it.
type ListedGroup struct {
	Group
	Members *int    `json:"member_count"` // direct ones. Nil: Packstation does not decide who is in it.
	Grants  []Grant `json:"grants"`       // of the group, and of the groups of Packstation that have it as a member
}

// DescribeGroups adds to groups what only an admin may see. The number of queries does not depend on the number of groups.
func DescribeGroups(ctx context.Context, db *pgxpool.Pool, groups []Group) ([]ListedGroup, error) {
	list, users, names := make([]ListedGroup, len(groups)), make([]*User, len(groups)), make([]string, len(groups))
	for i, g := range groups {
		list[i].Group, names[i] = g, g.Name
		users[i] = &User{Source: Service, Directory: names[i : i+1]} // somebody who is only in this group
	}
	err := snapshot(ctx, db, func(tx pgx.Tx) error {
		if err := readGroups(ctx, tx, users...); err != nil {
			return err
		}
		grants, err := grantsOf(ctx, tx, users...)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT count(m.id) FROM unnest($1::text[]) WITH ORDINALITY n (name, i) LEFT JOIN group_members m ON m.group_name = n.name GROUP BY n.i ORDER BY n.i", names)
		if err != nil {
			return err
		}
		members, err := pgx.CollectRows(rows, pgx.RowTo[int])
		if err != nil {
			return err
		}
		for i, g := range groups {
			if list[i].Grants = grants[i]; g.Managed() {
				list[i].Members = &members[i]
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("describe groups: %w", err)
	}
	return list, nil
}
