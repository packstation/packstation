package component

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/pki"
)

const (
	usedStep    = time.Minute // how exactly the last request is stored
	refusedStep = time.Hour   // how often a replaced certificate is recorded, so that a copy cannot fill the audit trail
)

// ErrReplaced means that a newer certificate has taken the place of this one.
var ErrReplaced = errors.New("the certificate was replaced by a newer one")

// TokenError says why a join token is refused. Only the log may tell.
type TokenError struct{ ComponentID, Reason string } // no ID: the token is not known

func (e *TokenError) Error() string { return "join token: " + e.Reason }

// Issued is a new certificate for a component.
type Issued struct {
	Component
	Certificate *x509.Certificate
}

// Join issues the first certificate of a component, or a new one after the old ones were lost. It uses up the token, ends
// all earlier certificates and records it.
func Join(ctx context.Context, db *pgxpool.Pool, ca *pki.CA, token string, key *mldsa.PublicKey, now time.Time, by audit.Source) (Issued, error) {
	hash := sha256.Sum256([]byte(token))
	var out Issued
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		no := &TokenError{Reason: "it is not known"}
		err := tx.QueryRow(ctx, "SELECT component_id FROM join_tokens WHERE hash = $1", hash[:]).Scan(&no.ComponentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return no
		}
		if err != nil {
			return err
		}
		c, err := lock(ctx, tx, no.ComponentID) // before its tokens, as everywhere
		if errors.Is(err, ErrNone) {
			no.Reason = "the component was removed"
			return no
		}
		if err != nil {
			return err
		}
		var used, replaced, expired bool
		if err := tx.QueryRow(ctx, "SELECT used_at IS NOT NULL, replaced_at IS NOT NULL, expires_at <= clock_timestamp() FROM join_tokens WHERE hash = $1", hash[:]).
			Scan(&used, &replaced, &expired); err != nil {
			return err
		}
		switch {
		case used:
			no.Reason = "it was used before, so there may be a copy of it"
		case replaced:
			no.Reason = "it was replaced by a newer one"
		case expired:
			no.Reason = "it has expired"
		}
		if used || replaced || expired {
			return no
		}
		if _, err := tx.Exec(ctx, "UPDATE join_tokens SET used_at = clock_timestamp() WHERE hash = $1", hash[:]); err != nil {
			return err
		}
		all, err := certificates(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		number, join := all.NextJoin(now)
		cert, err := ca.Issue(pki.Identity{ID: c.ID, Number: number, Join: join}, key, now)
		if err != nil {
			return err
		}
		all.Joined(Certificate{Number: number, Join: join, Fingerprint: pki.Fingerprint(cert)})
		all.CA = new(Fingerprint(pki.Key(ca.Certificate)))
		if _, err := tx.Exec(ctx, "UPDATE components SET certificates = $2, certificate_expires_at = $3, joined_at = clock_timestamp() WHERE id = $1", c.ID, all, cert.NotAfter); err != nil {
			return err
		}
		if c, err = Read(ctx, tx, c.ID); err != nil {
			return err
		}
		out = Issued{c, cert}
		by.Actor = c.Actor()
		return record(ctx, tx, "component.join", c, map[string]any{"certificate": number, "expires_at": cert.NotAfter}, by)
	})
	if no := (*TokenError)(nil); err != nil && !errors.As(err, &no) {
		return Issued{}, fmt.Errorf("join: %w", err)
	}
	return out, err
}

// Actor names the component in the audit trail.
func (c Component) Actor() audit.Actor { return audit.Actor{Type: c.Kind, ID: c.ID, Name: c.Name} }

func certificates(ctx context.Context, tx pgx.Tx, component string) (c Certificates, err error) {
	err = tx.QueryRow(ctx, "SELECT certificates FROM components WHERE id = $1", component).Scan(&c)
	return c, err
}

// Shown is the certificate that a component shows in a request. The connection has checked that it is from the CA.
type Shown struct {
	pki.Identity
	Certificate *x509.Certificate
}

func (s Shown) certificate() Certificate {
	return Certificate{Number: s.Number, Join: s.Join, Fingerprint: pki.Fingerprint(s.Certificate)}
}

// Identify returns the component that shows a certificate. Call it for every request: a removal and a replaced
// certificate take effect with the next one. The error is ErrNone or ErrReplaced if the component is refused.
func Identify(ctx context.Context, db *pgxpool.Pool, ca *pki.CA, shown Shown, now time.Time, by audit.Source) (Component, error) {
	var c Component
	var all Certificates
	var used bool
	err := db.QueryRow(ctx, `
		SELECT id, kind, name, scanners, certificates, coalesce(used_at > clock_timestamp() - make_interval(secs => $2), false)
		FROM components WHERE id = $1 AND removed_at IS NULL`, shown.ID, usedStep.Seconds()).Scan(&c.ID, &c.Kind, &c.Name, &c.Scanners, &all, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return Component{ID: shown.ID}, ErrNone
	}
	if err != nil {
		return Component{}, fmt.Errorf("identify component: %w", err)
	}
	ok, changed := all.Use(shown.certificate(), now)
	key := Fingerprint(pki.Key(ca.Certificate))
	if changed || all.learns(shown.certificate(), key) {
		if ok, err = use(ctx, db, key, shown, now); err != nil {
			return Component{}, fmt.Errorf("identify component: %w", err)
		}
	}
	if !ok {
		by.Actor = c.Actor()
		if err := refused(ctx, db, c, shown, by); err != nil {
			return Component{}, fmt.Errorf("identify component: %w", err)
		}
		return c, ErrReplaced
	}
	if !used {
		if _, err := db.Exec(ctx, "UPDATE components SET used_at = clock_timestamp(), used_from = nullif($2, '') WHERE id = $1", c.ID, by.IP); err != nil {
			return Component{}, fmt.Errorf("identify component: %w", err)
		}
	}
	return c, nil
}

// use records the first use of a certificate, and the CA. It decides again, because another request may have been faster.
func use(ctx context.Context, db *pgxpool.Pool, ca Fingerprint, shown Shown, now time.Time) (ok bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := lock(ctx, tx, shown.ID); err != nil {
			return err
		}
		all, err := certificates(ctx, tx, shown.ID)
		if err != nil {
			return err
		}
		var changed bool
		ok, changed = all.Use(shown.certificate(), now)
		if learns := all.learns(shown.certificate(), ca); !changed && !learns {
			return nil
		}
		all.CA = &ca
		_, err = tx.Exec(ctx, "UPDATE components SET certificates = $2, certificate_expires_at = $3 WHERE id = $1", shown.ID, all, shown.Certificate.NotAfter)
		return err
	})
	return ok, err
}

// refused records the use of a replaced certificate, which can be a copy.
func refused(ctx context.Context, db *pgxpool.Pool, c Component, shown Shown, by audit.Source) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE components SET refused_at = clock_timestamp() WHERE id = $1 AND (refused_at IS NULL OR refused_at < clock_timestamp() - make_interval(secs => $2))", c.ID, refusedStep.Seconds())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{Source: by, Action: "component.connect", Result: audit.Refused, Details: map[string]any{
			"component_id": c.ID, "kind": c.Kind, "name": c.Name, "certificate": shown.Number, "reason": "replaced_certificate",
		}})
	})
}

// Renew issues the next certificate of a component. The current one works until ten minutes after the first use of the
// new one. Only the current one can be renewed: else a copy of the one before could take its place. The error is ErrNone
// or ErrReplaced if the component is refused.
func Renew(ctx context.Context, db *pgxpool.Pool, ca *pki.CA, shown Shown, key *mldsa.PublicKey, now time.Time, by audit.Source) (*x509.Certificate, error) {
	var cert *x509.Certificate
	var c Component
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
		if c, err = lock(ctx, tx, shown.ID); err != nil {
			return err
		}
		all, err := certificates(ctx, tx, shown.ID)
		if err != nil {
			return err
		}
		if all.Current == nil || *all.Current != shown.certificate() {
			return ErrReplaced
		}
		number, join := all.NextRenewal(now)
		if cert, err = ca.Issue(pki.Identity{ID: shown.ID, Number: number, Join: join}, key, now); err != nil {
			return err
		}
		all.Renewal(Certificate{Number: number, Join: join, Fingerprint: pki.Fingerprint(cert)})
		_, err = tx.Exec(ctx, "UPDATE components SET certificates = $2 WHERE id = $1", shown.ID, all)
		return err
	})
	if errors.Is(err, ErrReplaced) {
		if failed := refused(ctx, db, c, shown, by); failed != nil {
			err = failed
		}
	}
	if err != nil {
		return nil, fmt.Errorf("renew certificate: %w", err)
	}
	return cert, nil
}
