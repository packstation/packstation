package access

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// SourceOfSQL is SourceOf for a query.
var SourceOfSQL = sourceOf

// LockGroups makes everybody wait who adds a group.
var LockGroups = lockGroups

// UseProvider is UseProviders for one, or for none if p is nil.
func UseProvider(ctx context.Context, db *pgxpool.Pool, p *Provider) error {
	var all []Provider
	if p != nil {
		all = append(all, *p)
	}
	refused, err := UseProviders(ctx, db, nil, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "start"}, all...)
	if err != nil || p == nil {
		return err
	}
	return refused[p.Issuer]
}
