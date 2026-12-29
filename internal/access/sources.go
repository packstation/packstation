package access

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Provider is an identity provider as it is configured.
type Provider struct {
	Issuer string
	Claim  string // the user ID claim
}

// SourceError means that the configured provider cannot be used, because the names of the groups belong to another one.
type SourceError struct{ Expected, Configured string }

func (e *SourceError) Error() string {
	return fmt.Sprintf("the groups in the database belong to the issuer %s, but %s is configured", e.Expected, e.Configured)
}

// UseProvider records which source is in use from now on: p, or none if it is nil. Everybody from another one is away, see
// Away. With a SourceError, no source is in use, and p must not sign anybody in: a group with the same name would get the
// roles of the old one.
//
// A new provider is not recorded here but when the first person signs in, so a typing mistake leaves nothing behind.
func UseProvider(ctx context.Context, db *pgxpool.Pool, p *Provider) error {
	var issuer, claim *string
	if p != nil {
		issuer, claim = &p.Issuer, &p.Claim
	}
	// Not in one transaction with the check: the old source is away in any case.
	if _, err := db.Exec(ctx, "UPDATE sources SET claim = CASE WHEN issuer = $1 THEN $2 END", issuer, claim); err != nil {
		return fmt.Errorf("record the identity provider: %w", err)
	}
	if p == nil {
		return nil
	}
	var other string
	err := db.QueryRow(ctx, "SELECT issuer FROM sources WHERE prefix = '' AND issuer <> $1", issuer).Scan(&other)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("record the identity provider: %w", err)
	}
	return &SourceError{other, p.Issuer}
}

// ErrNoSource means that a token is from a provider that is not in use, or that cannot have users in this database.
var ErrNoSource = errors.New("the identity provider is not in use")

// Conditions for a user w and for the name of a group: the source is in use. Without a row for it, it is not.
const (
	UserInUse  = "(w.issuer IN ('" + Local + "', '" + Service + "') OR EXISTS (SELECT FROM sources x WHERE x.issuer = w.issuer AND x.claim = w.claim))"
	groupInUse = "EXISTS (SELECT FROM sources x WHERE x.claim IS NOT NULL AND starts_with(%s, x.prefix))"
)

// Away is a condition for a submission s: its uploader, or somebody responsible for the service account that uploaded it,
// is from a source that is not in use. They can have another account now, and nobody knows which one. So the file counts
// as an own upload of everybody.
//
// The groups of Packstation with such a member are read once for a query and not for each file.
var Away = `(EXISTS (SELECT FROM users w WHERE w.id = ANY (s.uploader || s.responsible_users || ` + ofAccount("responsible_users") + `) AND NOT ` + UserInUse + `)
	OR EXISTS (SELECT FROM unnest(s.responsible_groups || ` + ofAccount("responsible_groups") + `) g WHERE CASE WHEN starts_with(g, 'local:')
		THEN g = ANY (ARRAY(SELECT m.group_name FROM group_members m LEFT JOIN users w ON w.id = m.user_id
			WHERE CASE WHEN m.member_group IS NULL THEN NOT ` + UserInUse + ` ELSE NOT ` + fmt.Sprintf(groupInUse, "m.member_group") + ` END))
		ELSE NOT ` + fmt.Sprintf(groupInUse, "g") + ` END))`

func ofAccount(column string) string {
	return "coalesce((SELECT " + column + " FROM service_accounts WHERE user_id = s.uploader), '{}')"
}
