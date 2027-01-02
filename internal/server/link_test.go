package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/link"
	"github.com/packstation/packstation/internal/pki"
)

func (p *port) open(dir, token string) (*link.Link, error) {
	l, err := link.Open(p.Context(), link.Options{URL: p.url, Dir: dir, Token: token, Log: slog.New(slog.NewTextHandler(p.log, nil)), Now: p.now})
	if err != nil {
		return nil, err
	}
	p.links = append(p.links, l)
	return l, l.Close() // for the next one with this directory. The link can still be used.
}

func (p *port) mustOpen(dir, token string) *link.Link {
	p.Helper()
	l, err := p.open(dir, token)
	if err != nil {
		p.Fatal(err)
	}
	return l
}

// works makes a request that is wrong, so it changes nothing. The code says what Central Packstation thinks of the
// certificate.
func (p *port) works(what string, l *link.Link, want string) {
	p.Helper()
	err := l.Call(p.Context(), http.MethodPost, "/internal/v1/renew", map[string]string{"certificate_request": "eA=="}, nil)
	if e := (*link.Error)(nil); !errors.As(err, &e) || e.Code != want || e.CorrelationID == "" {
		p.Errorf("%s: %v, want %s", what, err, want)
	}
}

func TestLinkJoinsOnce(t *testing.T) {
	p := newPort(t)
	id, token := newWorker(t, p.public, "scan-1")
	dir := filepath.Join(t.TempDir(), "new")
	if _, err := p.open(dir, ""); err == nil || !strings.Contains(err.Error(), "there is no join token") {
		t.Errorf("neither certificate nor token: %v", err)
	}
	l := p.mustOpen(dir, token)
	if l.Name() != "scan-1" || strings.Join(l.Scanners(), " ") != "clamav" {
		t.Errorf("%s has %v", l.Name(), l.Scanners())
	}
	p.works("joined", l, "invalid")
	file := filepath.Join(dir, link.File)
	content, err := os.ReadFile(file) //nolint:gosec // from the test
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", info, err)
	}
	if strings.Contains(string(content)+p.log.String(), token) || !strings.Contains(string(content), id) {
		t.Error("the file or the log has the token, or the file has no ID")
	}
	if all, _ := os.ReadDir(dir); len(all) != 1 {
		t.Errorf("files: %v", all)
	}

	// After a restart, the token is still in the settings, or not.
	p.works("the same token", p.mustOpen(dir, token), "invalid")
	p.works("no token", p.mustOpen(dir, ""), "invalid")
	if n := len(p.events("component.join")); n != 1 {
		t.Errorf("%d joins, want 1", n)
	}

	a := call(t, p.public, admin, "POST", components+"/"+id+"/join-token", "")
	again := p.mustOpen(dir, text(a, "value"))
	p.works("joined again", again, "invalid")
	p.works("from before", l, "certificate_replaced")

	expect(t, "remove", call(t, p.public, admin, "DELETE", components+"/"+id, ""), 204, "")
	p.works("removed", again, "not_registered")
}

func TestLinkRenews(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	dir := t.TempDir()
	l := p.mustOpen(dir, token)
	number := func() (n int64) {
		t.Helper()
		if err := p.db.QueryRow(t.Context(), "SELECT (certificates->'current'->>'number')::bigint FROM components").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	renew := func(l *link.Link) {
		t.Helper()
		if err := l.Renew(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	first := number()
	p.later(pki.Lifetime - pki.RenewBefore - time.Minute)
	renew(l)
	if p.works("too early", l, "invalid"); number() != first {
		t.Error("the certificate was renewed too early")
	}
	p.later(2 * time.Minute)
	old := p.mustOpen(dir, "")
	renew(l)
	if p.works("renewed", l, "invalid"); number() <= first {
		t.Error("the certificate was not renewed")
	}
	second := number()
	p.works("the one before, during the ten minutes", old, "invalid")
	p.later(11 * time.Minute)
	p.works("the one before, after them", old, "certificate_replaced")
	p.works("after a restart", p.mustOpen(dir, token), "invalid")

	// Central Packstation was away for some days. The certificate lasts until the end.
	p.later(pki.Lifetime - time.Hour)
	renew(l)
	if p.works("renewed late", l, "invalid"); number() <= second {
		t.Error("the certificate was not renewed late")
	}
	p.later(pki.Lifetime + time.Minute)
	if err := l.Renew(t.Context()); err == nil || !strings.Contains(err.Error(), "create a new join token") {
		t.Errorf("after the end: %v", err)
	}
}

// caFor returns a CA whose certificate ends at different times. Its key and its name are always the same.
// names are the only ones that it can issue certificates for. None: all.
func caFor(t *testing.T) func(end time.Time, names ...string) *pki.CA {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return func(end time.Time, names ...string) *pki.CA {
		t.Helper()
		c := &x509.Certificate{
			SerialNumber: big.NewInt(end.Unix()), Subject: pkix.Name{CommonName: "a"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: end,
			KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, PermittedDNSDomains: names,
		}
		der, err := x509.CreateCertificate(rand.Reader, c, c, key.PublicKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		content := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...)
		path := filepath.Join(t.TempDir(), pki.File)
		if err := pki.CreatePrivate(path, content); err != nil {
			t.Fatal(err)
		}
		ca, err := pki.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
}

// byCompany returns the CA with a certificate that the root of a company has signed.
func byCompany(t *testing.T, ca *pki.CA) *pki.CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := *ca.Certificate
	c.SignatureAlgorithm = 0
	der, err := x509.CreateCertificate(rand.Reader, &c, &x509.Certificate{Subject: pkix.Name{CommonName: "Example Root"}}, c.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ca.With(der, time.Now())
	if err != nil || !next.Signed() {
		t.Fatalf("not signed by the company: %v", err)
	}
	return next
}

// A worker trusts the certificate that the CA had when it joined. It gets the next one with a renewal, before that one ends.
func TestLinkGetsTheNextCertificateOfTheCA(t *testing.T) {
	const day = 24 * time.Hour
	start := func(t *testing.T, end time.Duration) (*port, func(time.Time, ...string) *pki.CA, string, *link.Link) {
		p, ca := newPort(t), caFor(t)
		p.restart(ca(time.Now().Add(end)))
		_, token := newWorker(t, p.public, "scan-1")
		dir := t.TempDir()
		return p, ca, dir, p.mustOpen(dir, token)
	}
	renew := func(t *testing.T, l *link.Link) {
		t.Helper()
		if err := l.Renew(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for name, next := range map[string]func(*pki.CA) *pki.CA{
		"years before the end":                      func(ca *pki.CA) *pki.CA { return ca },
		"years before the end, signed by a company": func(ca *pki.CA) *pki.CA { return byCompany(t, ca) },
	} {
		t.Run(name, func(t *testing.T) {
			p, ca, dir, l := start(t, 90*day)
			p.restart(next(ca(time.Now().Add(1000 * day))))
			_, token := newWorker(t, p.public, "scan-2")
			both := []*link.Link{l, p.mustOpen(t.TempDir(), token)}
			for range 5 { // until day 105
				p.later(21 * day)
				for _, l := range both {
					renew(t, l)
					p.works("renewed", l, "invalid")
				}
			}
			p.restart(p.ca) // a connection that is still open would hide the end
			for _, l := range both {
				p.works("after the first end", l, "invalid")
			}
			p.works("after the first end and a restart of the worker", p.mustOpen(dir, ""), "invalid")
		})
	}
	t.Run("after an update from a release that ignores it", func(t *testing.T) {
		p, ca, dir, l := start(t, 90*day)
		file := filepath.Join(dir, link.File)
		stored := func() (s map[string]any) {
			t.Helper()
			content, err := os.ReadFile(file) //nolint:gosec // from the test
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(content, &s); err != nil {
				t.Fatal(err)
			}
			return s
		}
		first := stored()["ca"]
		p.restart(ca(time.Now().Add(1000 * day)))
		for range 4 { // until day 84
			p.later(21 * day)
			renew(t, l)
		}
		s := stored() // the certificate of the worker is from today, and the one of the CA from its join
		s["ca"] = first
		content, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = l.Close()
		l = p.mustOpen(dir, "")
		renew(t, l)
		after := stored()
		renew(t, l)
		if stored()["ca"] == first || stored()["certificate"] != after["certificate"] {
			t.Error("the worker has not taken the next certificate of the CA, or asks again and again")
		}
		p.later(11 * day)
		p.restart(p.ca)
		p.works("after the first end", l, "invalid")
	})
	t.Run("on the last day", func(t *testing.T) {
		p, ca, dir, l := start(t, 25*day)
		for range 24 { // the certificate of the worker ends with the CA, so it asks again and again
			p.later(day)
			renew(t, l)
		}
		p.restart(ca(time.Now().Add(1000 * day)))
		renew(t, l)
		p.later(2 * day)
		p.restart(p.ca)
		p.works("after the end", l, "invalid")
		p.works("after the end and a restart of the worker", p.mustOpen(dir, ""), "invalid")
	})
}

// The certificate of the CA has a limit that stops new workers. The ones from before trust the previous certificate, so they
// go on, and they must not get the new one.
func TestBrokenCertificateOfTheCA(t *testing.T) {
	p, ca := newPort(t), caFor(t)
	year := time.Now().AddDate(1, 0, 0)
	p.restart(ca(year))
	_, token := newWorker(t, p.public, "scan-1")
	dir := t.TempDir()
	l := p.mustOpen(dir, token)
	p.restart(ca(year.Add(time.Hour), "corp.example.org"))
	_, token = newWorker(t, p.public, "scan-2")
	if _, err := p.open(t.TempDir(), token); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Errorf("a new worker: %v", err)
	}
	p.later(21 * 24 * time.Hour)
	if err := l.Renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.works("renewed", l, "invalid")
	p.works("renewed, after a restart", p.mustOpen(dir, ""), "invalid")
}

// Central Packstation remembers which CA a component trusts, so that it can name the ones that another ca.pem locks out.
func TestCAOfAComponent(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	stored := func() (text *string) {
		t.Helper()
		if err := p.db.QueryRow(t.Context(), "SELECT certificates->>'ca' FROM components").Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	change := func(sql string) {
		t.Helper()
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET "+sql); err != nil {
			t.Fatal(err)
		}
	}
	others := func(ca *pki.CA) string {
		t.Helper()
		names, err := component.OfAnotherCA(t.Context(), p.users, ca.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, " ")
	}
	want := fmt.Sprintf("%x", pki.Key(p.ca.Certificate))
	if got := stored(); got == nil || *got != want {
		t.Errorf("after the join: %v, want %s", got, want)
	}

	// The release before does not know the value, and drops it when it stores a certificate.
	for _, sql := range []string{"certificates = certificates - 'ca'", "certificates = certificates || '{\"ca\": null}'"} {
		change(sql)
		if n := others(p.ca); n != "" {
			t.Errorf("not known yet, but named: %s", n)
		}
		w.use("the next request", w.cert, "")
		if got := stored(); got == nil || *got != want {
			t.Errorf("%s, after a request: %v, want %s", sql, got, want)
		}
	}

	// The previous certificate still works for some minutes. It ends earlier, and that must not be stored.
	p.later(21 * 24 * time.Hour)
	before := w.cert
	next := w.renew(before)
	w.use("the renewal", next, "")
	change("certificates = certificates - 'ca'")
	w.use("the one before", before, "")
	c := call(t, p.public, admin, "GET", components+"/"+w.id, "").body
	if end, _ := time.Parse(time.RFC3339, fmt.Sprint(c["certificate_expires_at"])); !end.Equal(next.Leaf.NotAfter) {
		t.Errorf("the API shows the end %v, want %v", end, next.Leaf.NotAfter)
	}
	w.use("the renewal again", next, "")

	other, err := pki.Create(filepath.Join(t.TempDir(), pki.File), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	newWorker(t, p.public, "never-joined")
	p.joined("scan-0")
	if got := others(p.ca); got != "" {
		t.Errorf("the right CA: %s", got)
	}
	if got := others(other); got != "scan-0 scan-1" {
		t.Errorf("another CA: %q", got)
	}
	change("certificate_expires_at = now() WHERE name = 'scan-1'")
	change("removed_at = now() WHERE name = 'scan-0'")
	if got := others(other); got != "" {
		t.Errorf("another CA, one expired and one removed: %q", got)
	}
}

func TestLinkKeepsTheToken(t *testing.T) {
	p, other := newPort(t), newPort(t)
	_, token := newWorker(t, p.public, "scan-1")

	// Another Central Packstation gets the connection, and must not get the token.
	mine := p.url
	p.url = other.url
	if _, err := p.open(t.TempDir(), token); err == nil || !strings.Contains(err.Error(), "another CA") {
		t.Errorf("another Central Packstation: %v", err)
	}
	p.url = mine
	if strings.Contains(other.log.String(), "refused") {
		t.Errorf("the other Central Packstation got a request: %s", other.log)
	}
	readOnly := t.TempDir()
	if err := os.Chmod(readOnly, 0o500); err != nil { //nolint:gosec // a directory
		t.Fatal(err)
	}
	if os.Getuid() != 0 { // root can write everywhere
		if _, err := p.open(readOnly, token); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("the certificate cannot be stored: %v", err)
		}
	}
	for _, bad := range []string{"pkj_x", token[4:], token + "eA"} {
		if _, err := p.open(t.TempDir(), bad); err == nil || strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "not a join token") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	p.works("the token still works", p.mustOpen(t.TempDir(), token), "invalid")
	if _, err := p.open(t.TempDir(), token); err == nil || !strings.Contains(err.Error(), "join_refused") {
		t.Errorf("a used token: %v", err)
	}
}

func TestReplaceTheCA(t *testing.T) {
	p := newPort(t)
	id, token := newWorker(t, p.public, "scan-1")
	_, unused := newWorker(t, p.public, "scan-2")
	third := p.joined("scan-3")
	old := third.cert
	dir := t.TempDir()
	l := p.mustOpen(dir, token)
	p.works("before", l, "invalid")
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error {
		_, err := component.ReplaceCA(t.Context(), tx, time.Now(), operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The server was not restarted yet, so the connection still works.
	p.works("the old certificate", l, "certificate_replaced")
	forged, err := p.ca.Issue(pki.Identity{ID: third.id, Number: 50, Join: 50}, third.key.PublicKey(), time.Now()) // with the stolen key
	if err != nil {
		t.Fatal(err)
	}
	third.use("a forged certificate", &tls.Certificate{Certificate: [][]byte{forged.Raw}, PrivateKey: third.key, Leaf: forged}, "certificate_replaced")
	if _, err := p.open(t.TempDir(), unused); err == nil || !strings.Contains(err.Error(), "join_refused") {
		t.Errorf("a token from before: %v", err)
	}
	if c := call(t, p.public, admin, "GET", components+"/"+id, "").body; c["state"] != "waiting" || c["certificate_expires_at"] != nil {
		t.Errorf("the API shows %v", c)
	}

	ca, err := pki.Create(filepath.Join(t.TempDir(), pki.File), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p.ca = ca
	p.public = checkContract(t, Handler(Options{DB: p.db, CA: ca, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler)}))
	p.start()
	if err := p.mustOpen(dir, "").Call(t.Context(), http.MethodPost, "/internal/v1/renew", nil, nil); err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Errorf("the worker trusts another CA: %v", err)
	}
	tr := &http.Transport{TLSClientConfig: pki.ClientTLS(ca.Certificate, func() (*tls.Certificate, error) { return old, nil }, p.now), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.url+"/internal/v1/renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.RoundTrip(r); err == nil {
		_ = res.Body.Close()
		t.Errorf("a certificate from the old CA: %s", res.Status)
	}
	a := call(t, p.public, admin, "POST", components+"/"+id+"/join-token", "")
	p.works("joined again", p.mustOpen(dir, text(a, "value")), "invalid")
}
