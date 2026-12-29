package attempts

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"

	"github.com/packstation/packstation/internal/audit"
)

// SearchAccounts remembers that an LDAP server has refused the password of the search account. Otherwise each restart sends
// it again, and that locks the account for every program that uses it. It implements directory.Refusals.
//
// The permanent ID of the directory cannot be read without the search account. So this is stored for the address of a server
// and the name of the account.
type SearchAccounts struct {
	DB    *pgxpool.Pool
	Quiet time.Duration // the configured one. A longer one of the directory counts instead, or 24 hours if that one is not known.
}

// Wait returns how long this password must not be sent to a server. stored says that the server has refused one.
func (s SearchAccounts) Wait(ctx context.Context, server, account, password string) (wait time.Duration, stored bool, err error) {
	var salt, check []byte
	var left time.Duration
	err = s.DB.QueryRow(ctx, "SELECT salt, hash_byte, refused_at + greatest(quiet, $3) - clock_timestamp() FROM search_accounts WHERE server = $1 AND account = $2 AND refused_at IS NOT NULL", server, account, s.Quiet).
		Scan(&salt, &check, &left)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	} else if err != nil {
		return 0, false, fmt.Errorf("read the refusals of the search account: %w", err)
	}
	if left <= 0 || !same(password, salt, check) {
		return 0, true, nil
	}
	return left, true, nil
}

// Refused stores a refusal for some servers, and returns how long the password must not be sent to them.
func (s SearchAccounts) Refused(ctx context.Context, servers []string, account, password string) (wait time.Duration, err error) {
	fail := func(err error) (time.Duration, error) {
		return 0, fmt.Errorf("store a refusal of the search account: %w", err)
	}
	// The same password keeps its salt. With a new one each time, the bytes together would say more about it.
	rows, _ := s.DB.Query(ctx, "SELECT DISTINCT salt, hash_byte FROM search_accounts WHERE server = ANY ($1) AND account = $2 AND refused_at IS NOT NULL", servers, account)
	type hash struct{ Salt, Byte []byte }
	old, err := pgx.CollectRows(rows, pgx.RowToStructByPos[hash])
	if err != nil {
		return fail(err)
	}
	var h hash
	for _, o := range old {
		if same(password, o.Salt, o.Byte) {
			h = o
		}
	}
	if h.Salt == nil {
		h.Salt = make([]byte, 16)
		_, _ = rand.Read(h.Salt) // it never fails
		h.Byte = hashByte(password, h.Salt)
	}
	rows, _ = s.DB.Query(ctx, `
		INSERT INTO search_accounts (server, account, salt, hash_byte, refused_at) SELECT server, $2, $3, $4, clock_timestamp() FROM unnest($1::text[]) server ORDER BY server
		ON CONFLICT (server, account) DO UPDATE SET salt = excluded.salt, hash_byte = excluded.hash_byte, refused_at = excluded.refused_at
		RETURNING greatest(quiet, $5)`, servers, account, h.Salt, h.Byte, s.Quiet)
	waits, err := pgx.CollectRows(rows, pgx.RowTo[time.Duration])
	if err != nil {
		return fail(err)
	}
	for _, w := range waits {
		wait = max(wait, w)
	}
	return wait, nil
}

// Accepted forgets the refusal of a server.
func (s SearchAccounts) Accepted(ctx context.Context, server, account string) error {
	if _, err := s.DB.Exec(ctx, "UPDATE search_accounts SET salt = NULL, hash_byte = NULL, refused_at = NULL WHERE server = $1 AND account = $2", server, account); err != nil {
		return fmt.Errorf("forget a refusal of the search account: %w", err)
	}
	return nil
}

// RetrySearchAccount forgets that servers have refused the password of an account, and records it if one had. It returns them.
// The password itself is not known here: the running server tries it once more.
func RetrySearchAccount(ctx context.Context, tx pgx.Tx, account string, by audit.Source) (servers []string, err error) {
	rows, _ := tx.Query(ctx, "UPDATE search_accounts SET salt = NULL, hash_byte = NULL, refused_at = NULL WHERE account = $1 AND refused_at IS NOT NULL RETURNING server", account)
	if servers, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, fmt.Errorf("forget the refusals of the search account: %w", err)
	}
	if len(servers) == 0 {
		return nil, nil
	}
	slices.Sort(servers)
	return servers, audit.Record(ctx, tx, audit.Event{Source: by, Action: "directory.retry_search_account", Result: audit.OK, Details: map[string]any{"account": account, "servers": servers}})
}

// KeepQuiet stores the quiet time that follows from the lockout settings of the directory. They cannot be read any more when
// the search account is refused.
func (s SearchAccounts) KeepQuiet(ctx context.Context, servers []string, account string, quiet time.Duration) error {
	_, err := s.DB.Exec(ctx, `
		INSERT INTO search_accounts (server, account, quiet) SELECT server, $2, $3 FROM unnest($1::text[]) server ORDER BY server
		ON CONFLICT (server, account) DO UPDATE SET quiet = excluded.quiet`, servers, account, quiet)
	if err != nil {
		return fmt.Errorf("store the quiet time of the directory: %w", err)
	}
	return nil
}

// hashByte returns only one byte. That is enough to notice another password in most cases, and too little to find it out.
func hashByte(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)[:1]
}

func same(password string, salt, check []byte) bool {
	return subtle.ConstantTimeCompare(hashByte(password, salt), check) == 1
}
