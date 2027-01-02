package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/pki"
)

// company signs a certificate request as a PKI does that copies the extensions.
func company(t *testing.T, request string, from, end time.Time) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(request))
	if block == nil {
		t.Fatalf("no request: %q", request)
	}
	r, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), RawSubject: r.RawSubject, NotBefore: from, NotAfter: end, ExtraExtensions: r.Extensions},
		&x509.Certificate{Subject: pkix.Name{CommonName: "Example Root"}}, r.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCAOfACompany(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	t.Setenv("SUDO_USER", "kim")
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, file := filepath.Join(dir, pki.File), filepath.Join(dir, "signed.crt")
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	for _, args := range [][]string{{"request"}, {"import", file}, {"renew"}} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, append([]string{"ca"}, args...)...); err == nil || !strings.Contains(err.Error(), "keysDir: ") {
			t.Errorf("%v without a CA: %v", args, err)
		}
	}
	if _, err := run(t, "ca", "create"); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), `
		DELETE FROM audit_events;
		INSERT INTO components (id, kind, name, scanners, created_at, joined_at, certificate_expires_at, certificates, removed_at) VALUES
			('cmp_1', 'worker', 'w-2', '{clamav}', now(), now(), now(), '{"last": 7, "current": {"number": 7}}', NULL),
			('cmp_2', 'worker', 'w-1', '{clamav}', now(), NULL, NULL, '{}', NULL),
			('cmp_3', 'worker', 'gone', '{clamav}', now(), now(), now(), '{"last": 3}', now())`); err != nil {
		t.Fatal(err)
	}
	tokens := func() {
		t.Helper()
		if _, err := conn.Exec(t.Context(), `DELETE FROM join_tokens;
			INSERT INTO join_tokens (hash, component_id, created_at, expires_at, used_at) VALUES
				('used', 'cmp_1', now(), now() + interval '1 hour', now()), ('old', 'cmp_1', now(), now(), NULL), ('open', 'cmp_2', now(), now() + interval '1 hour', NULL)`); err != nil {
			t.Fatal(err)
		}
	}
	tokens()
	state := func() (s string) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), `SELECT
			(SELECT string_agg(concat_ws(' ', id, joined_at IS NOT NULL, certificates), ', ' ORDER BY id) FROM components) || ' open ' ||
			(SELECT count(*) FROM join_tokens WHERE used_at IS NULL AND replaced_at IS NULL) || ' events ' ||
			(SELECT coalesce(string_agg(concat_ws(' ', actor_name, action, result, details->>'join_tokens'), ', ' ORDER BY seq), '') FROM audit_events)`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	load := func() *pki.CA {
		t.Helper()
		ca, err := pki.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	first := load()
	day := func(t time.Time) string { return t.UTC().Format(time.DateOnly) }

	request, err := run(t, "ca", "request")
	if err != nil {
		t.Fatal(err)
	}
	if !load().Certificate.Equal(first.Certificate) {
		t.Error("a request changes the CA")
	}
	now := time.Now()
	importing := func(content []byte, args ...string) (string, error) {
		t.Helper()
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return run(t, append([]string{"ca", "import", file}, args...)...)
	}

	// Nothing changes if the certificate is refused, or if the file cannot be written.
	before := state()
	const workers = `cmp_1 t {"last": 7, "current": {"number": 7}}, cmp_2 f {}, cmp_3 t {"last": 3}`
	if want := workers + " open 2 events kim ca.request ok"; before != want {
		t.Errorf("got %s, want %s", before, want)
	}
	short := company(t, request, now.Add(-time.Hour), now.AddDate(0, 0, 50))
	for name, test := range map[string]struct {
		content []byte
		want    string
	}{
		"nothing": {nil, "no certificate"},
		"short":   {short, "ends on " + day(now.AddDate(0, 0, 50)) + ", but it has to be valid for at least 60 days. The current one ends on " + day(first.Certificate.NotAfter) + ". To import it anyway, add --allow-short"},
		"expired": {company(t, request, now.Add(-2*time.Hour), now.Add(-time.Hour)), "expired"},
	} {
		if out, err := importing(test.content); err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(out, "stored") {
			t.Errorf("%s: %q, %v, want %q", name, out, err, test.want)
		}
	}
	if out, err := importing(company(t, request, now.Add(-2*time.Hour), now.Add(-time.Hour)), "--allow-short"); err == nil {
		t.Errorf("--allow-short permits an expired one: %q", out)
	}
	if _, err := run(t, "ca", "import", file+"x"); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("no file: %v", err)
	}
	if state() != before || !load().Certificate.Equal(first.Certificate) {
		t.Errorf("a refused certificate changed something: %s", state())
	}

	signed := company(t, request, now.Add(-time.Hour), now.AddDate(3, 0, 0))
	out, err := importing(signed)
	if want := "stored the new certificate of the CA: " + path + "\nissued by: CN=Example Root\nend before: " + day(first.Certificate.NotAfter) + "\nend now: " + day(now.AddDate(3, 0, 0)) +
		"\nRestart packstation serve now. Until then, it uses the old certificate. Then back up ca.pem.\nJoin tokens that stopped working: 1. After the restart, create new ones for workers that have not joined yet.\n"; err != nil || out != want {
		t.Errorf("got %q, %v, want %q", out, err, want)
	}
	if ca := load(); !ca.Signed() || !pki.Same(ca.Certificate, first.Certificate) {
		t.Error("the certificate of the company is not there, or the key is another one")
	}
	if got, want := state(), workers+" open 0 events kim ca.request ok, kim ca.import ok 1"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}

	var end time.Time
	if err := conn.QueryRow(t.Context(), "SELECT (details->>'expires_at')::timestamptz FROM audit_events WHERE action = 'ca.import'").Scan(&end); err != nil || !end.Equal(load().Certificate.NotAfter) {
		t.Errorf("the audit log has the end %v, %v", end, err)
	}

	// The next one comes from standard input, and may be short.
	var output bytes.Buffer
	root := newRootCommand()
	root.SetIn(bytes.NewReader(short))
	root.SetOut(&output)
	root.SetArgs([]string{"ca", "import", "-", "--allow-short"})
	if err := root.ExecuteContext(t.Context()); err != nil || strings.Contains(output.String(), "Join tokens") || day(load().Certificate.NotAfter) != day(now.AddDate(0, 0, 50)) {
		t.Errorf("from standard input: %q, %v", output.String(), err)
	}

	// Without the switch, no command replaces what the company signed.
	current := load()
	for command, want := range map[string]string{"renew": "packstation ca request and packstation ca import", "replace": "If the key was stolen"} {
		if _, err := run(t, "ca", command); err == nil || !strings.Contains(err.Error(), "run: packstation ca "+command+" --discard-signed") || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "Example Root") {
			t.Errorf("%s: %v", command, err)
		}
	}
	if !load().Certificate.Equal(current.Certificate) {
		t.Error("the CA was replaced")
	}
	tokens()
	if out, err := run(t, "ca", "renew", "--discard-signed"); err != nil || !strings.Contains(out, "issued by: CN=Packstation internal CA\n") || !strings.Contains(out, "stopped working: 1.") || strings.Contains(out, "each worker") {
		t.Errorf("back to the CA of Packstation: %q, %v", out, err)
	}
	renewed := load()
	if renewed.Signed() || !pki.Same(renewed.Certificate, first.Certificate) || renewed.Certificate.NotAfter.Before(first.Certificate.NotAfter) {
		t.Errorf("renewed until %v", renewed.Certificate.NotAfter)
	}
	if out, err := run(t, "ca", "renew"); err != nil || !strings.Contains(out, "back up ca.pem") || !strings.Contains(out, "Restart packstation serve now") {
		t.Errorf("once more: %q, %v", out, err)
	}
	if got, want := state(), ", kim ca.import ok 1, kim ca.import ok 0, kim ca.renew ok 1, kim ca.renew ok 0"; !strings.HasPrefix(got, workers+" open 0 ") || !strings.HasSuffix(got, want) {
		t.Errorf("got %s, want %s", got, want)
	}

	// After the end of the CA, no worker has a certificate that still works. That holds for both commands.
	old, err := pki.Replace(path, now.AddDate(-1, 0, 0), now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for what, args := range map[string][]string{"renew": {"ca", "renew"}, "import": {"ca", "import", file}} {
		if err := old.Save(path); err != nil {
			t.Fatal(err)
		}
		if what == "import" {
			request, err := run(t, "ca", "request")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, company(t, request, now.Add(-time.Hour), now.AddDate(1, 0, 0)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := run(t, args...); err != nil || !strings.HasSuffix(out, "After the restart, create a new join token for each worker: w-1, w-2\n") {
			t.Errorf("%s after the end: %q, %v", what, out, err)
		}
	}

	// After a theft. A file that cannot be read never stops this, whoever signed the CA.
	if err := old.Save(path); err != nil {
		t.Fatal(err)
	}
	request, err = run(t, "ca", "request")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := importing(company(t, request, now.Add(-time.Hour), time.Now().Add(2*time.Second)), "--allow-short"); err != nil {
		t.Fatal(err)
	}
	for time.Now().Before(load().Certificate.NotAfter) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := run(t, "ca", "replace"); err == nil || !strings.Contains(err.Error(), "--discard-signed") || !load().Signed() {
		t.Errorf("replace after the end of the company's certificate: %v", err)
	}
	if _, err := run(t, "ca", "replace", "--discard-signed"); err != nil || load().Signed() || pki.Same(load().Certificate, old.Certificate) {
		t.Errorf("replace --discard-signed: %v", err)
	}
	for name, change := range map[string]func() error{
		"missing":           func() error { return os.Remove(path) },
		"broken":            func() error { return os.WriteFile(path, signed, 0o600) },
		"open for everyone": func() error { return os.Chmod(path, 0o644) }, //nolint:gosec // that is the mistake
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, "ca", "replace"); err != nil {
			t.Errorf("replace with a file that is %s: %v", name, err)
		}
		load()
	}
}

// If the file cannot be written, the command reports that and records nothing.
func TestCAThatCannotBeStored(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write everywhere")
	}
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	dir := t.TempDir()
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	for _, command := range []string{"migrate", "create"} {
		args := []string{"ca", command}
		if command == "migrate" {
			args = args[1:]
		}
		if _, err := run(t, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a folder needs x
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() //nolint:gosec // as above
	if out, err := run(t, "ca", "renew"); err == nil || !strings.Contains(err.Error(), "keysDir: ") || strings.Contains(out, "stored") {
		t.Errorf("got %q, %v", out, err)
	}
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	var events int
	if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'ca.renew'").Scan(&events); err != nil || events != 0 {
		t.Errorf("%d events, %v", events, err)
	}
}

// The setting is for each command that makes a certificate, and for nothing else.
func TestLifetimeOfTheCA(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, pki.File)
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	lasts := func(what string, days int, args ...string) {
		t.Helper()
		out, err := run(t, args...)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		ca, err := pki.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if off := time.Until(ca.Certificate.NotAfter) - time.Duration(days)*24*time.Hour; off > 0 || off < -time.Minute {
			t.Errorf("%s: the CA ends at %v, want %d days: %s", what, ca.Certificate.NotAfter, days, out)
		}
	}
	lasts("the default", 3650, "ca", "create")
	t.Setenv("PACKSTATION_INTERNAL_CA_LIFETIME", "8760h")
	lasts("a CA that is there", 3650, "ca", "create")
	lasts("renewed", 365, "ca", "renew")
	t.Setenv("PACKSTATION_INTERNAL_CA_LIFETIME", "1440h")
	lasts("replaced", 60, "ca", "replace")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PACKSTATION_INTERNAL_CA_LIFETIME", "2400h")
	lasts("created by init", 100, "init", "--admin-user", "ada")
	t.Setenv("PACKSTATION_INTERNAL_CA_LIFETIME", "1h")
	if _, err := run(t, "ca", "renew"); err == nil || !strings.Contains(err.Error(), "at least 1440h") {
		t.Errorf("one hour: %v", err)
	}
}

// The metrics and the page Statistics have the end of the certificate that Central Packstation uses, whoever signed it.
func TestMetricsOfARenewedCA(t *testing.T) {
	server, owner := dbtest.Empty(t)
	dir := t.TempDir()
	path, file := filepath.Join(dir, pki.File), filepath.Join(dir, "signed.crt")
	listen, metrics := freeAddress(t), freeAddress(t)
	for name, value := range map[string]string{
		"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "QUARANTINE_PATH": t.TempDir(), "RELEASE_PATH": t.TempDir(), "KEYS_DIR": dir,
		"OIDC_ISSUER": "https://127.0.0.1:1", "OIDC_API_AUDIENCES": "packstation", "LISTEN": listen, "INTERNAL_LISTEN": freeAddress(t), "METRICS_LISTEN": metrics,
	} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	for _, args := range [][]string{{"migrate"}, {"ca", "create"}} {
		if _, err := run(t, args...); err != nil {
			t.Fatal(err)
		}
	}
	left := func() (seconds float64) {
		t.Helper()
		_, rest, _ := strings.Cut(read(t, "http://"+metrics+"/metrics"), "\npackstation_certificate_remaining_seconds{certificate=\"ca\"} ")
		value, _, _ := strings.Cut(rest, "\n")
		seconds, err := strconv.ParseFloat(value, 64)
		if err != nil {
			t.Fatal(err)
		}
		return seconds
	}
	for _, step := range []struct {
		name   string
		days   float64
		change func(now time.Time) []string
	}{
		{"signed by a company", 80, func(now time.Time) []string {
			request, err := run(t, "ca", "request")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, company(t, request, now.Add(-time.Hour), now.Add(80*24*time.Hour)), 0o600); err != nil {
				t.Fatal(err)
			}
			return []string{"ca", "import", file}
		}},
		{"renewed", 3650, func(time.Time) []string { return []string{"ca", "renew", "--discard-signed"} }},
	} {
		if _, err := run(t, step.change(time.Now())...); err != nil {
			t.Fatal(err)
		}
		t.Run(step.name, func(t *testing.T) { // the server stops at the end
			logs := startServer(t, listen)
			if off := left() - step.days*86400; off > 0 || off < -60 {
				t.Errorf("the metric is %.0f seconds off", off)
			}
			ca, err := pki.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(20 * time.Second); step.days < 90 && !strings.Contains(logs.String(), "ends soon") && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond) // it is logged beside the start
			}
			if soon := strings.Contains(logs.String(), "the internal CA ends soon"); soon != (step.days < 90) || !strings.Contains(logs.String(), "ca_expires="+ca.Certificate.NotAfter.UTC().Format("2006-01-02T15:04:05")) {
				t.Errorf("the log is\n%s", logs)
			}
		})
	}
}

// reader runs something before the first byte is read.
type reader struct {
	io.Reader
	first func()
}

func (r *reader) Read(p []byte) (int, error) {
	if r.first != nil {
		r.first()
		r.first = nil
	}
	return r.Reader.Read(p)
}

// Two commands at the same moment: whoever comes second reads the CA that the first one has written, and never brings back its
// key from before. That one can be stolen.
func TestOneCommandChangesTheCA(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	dir := t.TempDir()
	path, file := filepath.Join(dir, pki.File), filepath.Join(dir, "signed.crt")
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	for _, args := range [][]string{{"migrate"}, {"ca", "create"}} {
		if _, err := run(t, args...); err != nil {
			t.Fatal(err)
		}
	}
	db, err := pgxpool.New(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	request, err := run(t, "ca", "request")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	signed := company(t, request, now.Add(-time.Hour), now.AddDate(1, 0, 0))
	if err := os.WriteFile(file, signed, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ command, want string }{{"import " + file, "no certificate in the file is for the key"}, {"renew", ""}, {"replace", ""}} {
		first, err := db.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = first.Rollback(context.WithoutCancel(t.Context())) }() // or the pool never closes
		if err := component.LockCA(t.Context(), first); err != nil {
			t.Fatal(err)
		}
		stolen, err := pki.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		second := make(chan error, 1)
		go func() {
			root := newRootCommand()
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			root.SetArgs(append([]string{"ca"}, strings.Fields(test.command)...))
			second <- root.ExecuteContext(t.Context())
		}()
		for waiting := 0; waiting == 0; time.Sleep(5 * time.Millisecond) {
			if err := db.QueryRow(t.Context(), "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'advisory'").Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-second:
				t.Fatalf("%s did not wait: %v", test.command, err)
			default:
			}
		}
		if _, err := run(t, "ca", "request"); err != nil { // it changes nothing, so it does not wait
			t.Error(err)
		}
		if _, err := pki.Replace(path, now, now.AddDate(2, 0, 0)); err != nil {
			t.Fatal(err)
		}
		if err := first.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-second; (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", test.command, err)
		}
		if ca, err := pki.Load(path); err != nil || pki.Same(ca.Certificate, stolen.Certificate) {
			t.Errorf("%s brought the key from before back, %v", test.command, err)
		}
	}

	// Who types the certificate holds up nobody.
	if request, err = run(t, "ca", "request"); err != nil {
		t.Fatal(err)
	}
	root := newRootCommand()
	root.SetIn(&reader{bytes.NewReader(company(t, request, now.Add(-time.Hour), now.AddDate(1, 0, 0))), func() {
		if _, err := run(t, "ca", "renew"); err != nil {
			t.Errorf("while the other command waits for its input: %v", err)
		}
	}})
	root.SetOut(io.Discard)
	root.SetArgs([]string{"ca", "import", "-"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Error(err)
	}
}

// caOfAnotherUser puts a link to a file of another user in the place of ca.pem. The second file is for ca import.
func caOfAnotherUser(t *testing.T, foreign string) (path, file string) {
	t.Helper()
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	dir := t.TempDir()
	path, file = filepath.Join(dir, pki.File), filepath.Join(t.TempDir(), "signed.crt")
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, path); err != nil {
		t.Fatal(err)
	}
	return path, file
}

// As root, the new file would belong to root, and the user that runs Packstation could not read it.
func TestCAOfAnotherUser(t *testing.T) {
	const foreign = "/etc/passwd"
	if os.Getuid() == 0 {
		t.Skip("the file has to belong to another user")
	}
	path, file := caOfAnotherUser(t, foreign)
	for _, args := range [][]string{{"import", file}, {"renew"}, {"replace"}} {
		if _, err := run(t, append([]string{"ca"}, args...)...); err == nil || !strings.Contains(err.Error(), "belongs to the user 0 (root), but this command runs as "+strconv.Itoa(os.Getuid())) || !strings.HasSuffix(err.Error(), "Run the command as 0 (root)") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if to, err := os.Readlink(path); err != nil || to != foreign {
		t.Errorf("the file was replaced: %s, %v", to, err)
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Errorf("files left behind: %v", files)
	}
}

// An earlier command as root has left a file that Packstation can't read. Only a new CA helps, or the right owner.
func TestCAThatCannotBeRead(t *testing.T) {
	const foreign = "/etc/shadow"
	if f, err := os.Open(foreign); !errors.Is(err, fs.ErrPermission) {
		_ = f.Close()
		t.Skipf("%s has to be a file that this user can't read: %v", foreign, err)
	}
	path, file := caOfAnotherUser(t, foreign)
	for _, args := range [][]string{{"request"}, {"import", file}, {"renew"}} {
		if _, err := run(t, append([]string{"ca"}, args...)...); !errors.Is(err, fs.ErrPermission) || strings.Contains(err.Error(), "Run the command as") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if to, err := os.Readlink(path); err != nil || to != foreign {
		t.Errorf("the file was replaced: %s, %v", to, err)
	}
	if out, err := run(t, "ca", "replace"); err != nil {
		t.Fatalf("replace: %v\n%s", err, out)
	}
	if out, err := run(t, "ca", "request"); err != nil {
		t.Errorf("request with the new CA: %v\n%s", err, out)
	}
}
