package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
)

// TestStartWithActiveDirectory and TestStartWithOpenLDAP go from an empty database to a signed-in admin, with the commands and
// the configuration file of an operator.
func TestStartWithActiveDirectory(t *testing.T) {
	const ou = "ou=start,dc=example,dc=test"
	add, address := realServer(t, "PACKSTATION_TEST_AD", "administrator@example.test")
	add(ou, map[string][]string{"objectClass": {"organizationalUnit"}})
	var secret []byte
	for _, c := range utf16.Encode([]rune(`"` + realPassword + `"`)) {
		secret = binary.LittleEndian.AppendUint16(secret, c)
	}
	for _, name := range []string{"start-search", "start-jane"} {
		add("cn="+name+","+ou, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {name}, "userPrincipalName": {name + "@example.test"}, "displayName": {"Jane Miller"}, "unicodePwd": {string(secret)}, "userAccountControl": {"512"}})
	}
	add("cn=start-admins,"+ou, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"start-admins"}, "groupType": {"-2147483646"}, "member": {"cn=start-jane," + ou}})
	startAndSignIn(t, config.LDAP{Type: config.ActiveDirectory, Addresses: []string{address}, SearchAccount: "start-search@example.test"}, 1) // Domain Users
}

func TestStartWithOpenLDAP(t *testing.T) {
	const ou = "ou=start,dc=example,dc=test"
	add, address := realServer(t, "PACKSTATION_TEST_OPENLDAP", "cn=admin,dc=example,dc=test")
	add(ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"start"}}) // the tests of the directory have made the entry above it
	add("cn=start-search,"+ou, map[string][]string{"objectClass": {"applicationProcess", "simpleSecurityObject"}, "cn": {"start-search"}, "userPassword": {realPassword}})
	add("uid=start-jane,"+ou, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"start-jane"}, "cn": {"Jane Miller"}, "sn": {"Miller"}, "userPassword": {realPassword}})
	add("cn=start-admins,"+ou, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"start-admins"}, "member": {"uid=start-jane," + ou}})
	startAndSignIn(t, config.LDAP{Type: config.OtherDirectory, Addresses: []string{address}, SearchAccount: "cn=start-search," + ou}, 0)
}

const realPassword = "Only-for-tests-4" //nolint:gosec // for containers that end with the test

func realServer(t *testing.T, variable, admin string) (add func(dn string, attributes map[string][]string), address string) {
	t.Helper()
	if address = os.Getenv(variable); address == "" {
		t.Skip(variable + " is not set. Run it with make test-ldap")
	}
	c, err := ldap.DialURL(address, ldap.DialWithTLSConfig(&tls.Config{RootCAs: testRoots(t), MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Bind(admin, os.Getenv("PACKSTATION_TEST_LDAP_PASSWORD")); err != nil {
		t.Fatal(err)
	}
	return func(dn string, attributes map[string][]string) {
		t.Helper()
		r := ldap.NewAddRequest(dn, nil)
		for name, values := range attributes {
			r.Attribute(name, values)
		}
		if err := c.Add(r); err != nil {
			t.Fatalf("%s: %v", dn, err)
		}
	}, address
}

func testRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("PACKSTATION_TEST_LDAP_CA")) //nolint:gosec // from the script
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(b)
	return roots
}

func startAndSignIn(t *testing.T, l config.LDAP, otherGroups int) {
	const base = "dc=example,dc=test"
	server, owner := dbtest.Empty(t)
	_, port, _ := net.SplitHostPort(freeAddress(t))
	dir, public := t.TempDir(), "https://localhost:"+port
	ca := os.Getenv("PACKSTATION_TEST_LDAP_CA")
	t.Setenv("SSL_CERT_FILE", ca)
	passwordFile, file := filepath.Join(dir, "password"), filepath.Join(dir, "packstation.yaml")
	setPassword := func(password string) {
		t.Helper()
		next := passwordFile + ".new" // renamed, so that the server never reads an empty file
		if err := os.WriteFile(next, []byte(password+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, passwordFile); err != nil {
			t.Fatal(err)
		}
	}
	settings := fmt.Sprintf(`listen: 127.0.0.1:%s
tls: {certFile: %s, keyFile: %s}
database: {url: '%s', migrationUrl: '%s'}
storage: {quarantine: {path: %s}, release: {path: %s}}
ui: {publicUrl: '%s'}
auth:
  ldap:
    type: %s
    addresses: ['%s']
    searchAccount: '%s'
    searchPasswordFile: %s
    baseDn: '%s'
    name: Company
`, port, filepath.Join(filepath.Dir(ca), "cert.pem"), filepath.Join(filepath.Dir(ca), "key.pem"), server, owner, t.TempDir(), t.TempDir(), public, l.Type, l.Addresses[0], l.SearchAccount, passwordFile, base)
	if err := os.WriteFile(file, []byte(settings), 0o600); err != nil { //nolint:gosec // in a directory of the test
		t.Fatal(err)
	}
	t.Setenv("PACKSTATION_CONFIG", file)
	setPassword(realPassword)
	if out, err := run(t, "migrate"); err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}

	d, err := directory.New(directory.Settings{Addresses: l.Addresses, CAFile: ca, ActiveDirectory: l.Type == config.ActiveDirectory, SearchDN: l.SearchAccount, BaseDN: base})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetPassword(realPassword)
	groups, _, err := d.SearchGroups(t.Context(), "start-admins")
	if err != nil || len(groups) != 1 {
		t.Fatalf("groups: %+v, %v", groups, err)
	}
	admins := directoryPrefix + groups[0].ID
	if out, err := run(t, "init", "--admin-group", "ldap:start-admins"); err == nil || !strings.Contains(err.Error(), "Use ldap: and its permanent ID") {
		t.Errorf("init with the name: %v\n%s", err, out)
	}
	if out, err := run(t, "init", "--admin-group", admins); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: testRoots(t), MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	send := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, public+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", public)
		res, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	waitUntil := func(what string, limit time.Duration, logs *lockedBuffer, done func() bool) {
		t.Helper()
		for end := time.Now().Add(limit); !done(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: not after %s\n%s", what, limit, logs)
			}
		}
	}
	start := func() (logs *lockedBuffer, stop func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		logs = &lockedBuffer{}
		root := newRootCommand()
		root.SetOut(io.Discard)
		root.SetErr(logs)
		root.SetArgs([]string{"serve"})
		done := make(chan error, 1)
		go func() { done <- root.ExecuteContext(ctx) }()
		waitUntil("the start", 30*time.Second, logs, func() bool {
			select {
			case err := <-done:
				t.Fatalf("serve: %v\n%s", err, logs)
			default:
			}
			code, _ := send(http.MethodGet, "/readyz", "")
			return code == http.StatusNoContent
		})
		return logs, func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("serve: %v", err)
			}
		}
	}
	available := func() bool {
		t.Helper()
		_, body := send(http.MethodGet, "/api/v1/sign-in-methods", "")
		var got struct {
			Directories []struct {
				ID, Name  string
				Available bool
			}
		}
		if err := json.Unmarshal([]byte(body), &got); err != nil || len(got.Directories) != 1 || got.Directories[0].ID != "default" || got.Directories[0].Name != "Company" {
			t.Fatalf("sign-in methods: %s, %v", body, err)
		}
		return got.Directories[0].Available
	}
	signIn := func(what, password string, want int) {
		t.Helper()
		if got, body := send(http.MethodPost, "/api/v1/session", `{"source": "default", "username": "start-jane", "password": "`+password+`"}`); got != want {
			t.Errorf("%s: %d %s, want %d", what, got, body, want)
		}
	}
	me := func(what string) {
		t.Helper()
		code, body := send(http.MethodGet, "/api/v1/me", "")
		var got struct {
			Name        string
			Groups      []struct{ ID, Name string }
			OtherGroups int `json:"other_groups"`
			Permissions []string
		}
		if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK || got.Name != "Jane Miller" || len(got.Groups) != 2 || got.OtherGroups != otherGroups || len(got.Permissions) == 0 || !strings.Contains(body, `"start-admins"`) || !strings.Contains(body, `"local:everyone"`) {
			t.Errorf("%s: %d %s, %v", what, code, body, err)
		}
	}

	logs, stop := start()
	if !available() {
		t.Errorf("the directory is not available:\n%s", logs)
	}
	signIn("a wrong password", "wrong", http.StatusBadRequest)
	signIn("the first sign-in", realPassword, http.StatusCreated)
	me("after the sign-in")
	stop()

	// The search account has a wrong password: the server starts, the session stays, and a corrected file is enough.
	setPassword("wrong")
	logs, stop = start()
	defer func() { stop() }()
	if available() || !strings.Contains(logs.String(), "can't sign in yet") {
		t.Errorf("the directory is available with a wrong password:\n%s", logs)
	}
	me("the session after a restart")
	signIn("without the search account", realPassword, http.StatusServiceUnavailable)
	db, err := pgxpool.New(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// 1 password in 256 has the same stored byte as the refused one. The server does not try it, so the test needs the command then.
	cfg, err := config.Load(file, os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	_, host, _ := strings.Cut(l.Addresses[0], "://")
	wait, stored, err := attempts.SearchAccounts{DB: db, Quiet: cfg.Auth.LDAP.FailedSignIns.ResetAfter}.Wait(t.Context(), host, l.SearchAccount, realPassword)
	if err != nil || !stored {
		t.Fatalf("the refusal by %s is not stored: %v", host, err)
	}
	setPassword(realPassword)
	if wait > 0 {
		t.Log("the corrected password has the same stored byte as the wrong one")
		if out, err := run(t, "retry-search-account"); err != nil {
			t.Fatalf("retry-search-account: %v\n%s", err, out)
		}
	}
	waitUntil("the corrected password", 2*directoryPause+identifyTimeout, logs, available) // time for a second attempt
	signIn("after the correction", realPassword, http.StatusCreated)
	me("after the second sign-in")
	if text := logs.String(); strings.Contains(text, realPassword) || !strings.Contains(text, "the password of the search account has changed") {
		t.Errorf("the log:\n%s", text)
	}
}
