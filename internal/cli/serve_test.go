package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth/authtest"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/policy"
)

// freeAddress returns an address that stays free until the server of the test listens. The system gives out ports from 32768 on
// by itself, to any program and at any time, so this one is below. The UDP port with the same number is held until the test
// ends: it keeps the port from other tests, also in another process, and does not stop the server from using TCP.
func freeAddress(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	for range 100 {
		address := fmt.Sprintf("127.0.0.1:%d", 20000+mathrand.IntN(12000)) //nolint:gosec // not a secret
		held, err := lc.ListenPacket(t.Context(), "udp", address)
		if err != nil { // another test has it
			continue
		}
		ln, err := lc.Listen(t.Context(), "tcp", address)
		if err != nil { // a program that has nothing to do with the tests
			_ = held.Close()
			continue
		}
		_ = ln.Close()
		t.Cleanup(func() { _ = held.Close() })
		return address
	}
	t.Fatal("found no free port")
	return ""
}

func status(t *testing.T, url string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func waitFor(t *testing.T, url string, want int) {
	t.Helper()
	got := 0
	for range 100 {
		if got = status(t, url); got == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s answers %d, want %d", url, got, want)
}

// From an empty database to a running instance, with the commands an operator uses.
func TestMigrateAndServe(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	quarantine, release := t.TempDir(), t.TempDir()
	t.Setenv("PACKSTATION_QUARANTINE_PATH", quarantine)
	t.Setenv("PACKSTATION_RELEASE_PATH", release)
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://127.0.0.1:1") // down, which does not stop the server
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	addr := freeAddress(t)
	t.Setenv("PACKSTATION_LISTEN", addr)

	if out, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), "run packstation migrate") {
		t.Fatalf("serve on an empty database: %v\n%s", err, out)
	}
	if out, err := run(t, "migrate"); err != nil || !strings.HasPrefix(out, "schema version ") {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	wrong, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	wrong.User = url.UserPassword(wrong.User.Username(), "geheim")
	t.Setenv("PACKSTATION_DATABASE_URL", wrong.String())
	if out, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), "password authentication failed") || strings.Contains(out+err.Error(), "geheim") {
		t.Fatalf("serve with a wrong password: %v\n%s", err, out)
	}
	t.Setenv("PACKSTATION_DATABASE_URL", server)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var events, logs bytes.Buffer
	root := newRootCommand()
	root.SetOut(&events)
	root.SetErr(&logs)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)

	// An audit event reaches the output.
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if err := audit.Record(t.Context(), conn, audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}, Action: "test.run", Result: audit.OK}); err != nil {
		t.Fatal(err)
	}
	for left := 1; left > 0; time.Sleep(20 * time.Millisecond) {
		if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM audit_export").Scan(&left); err != nil {
			t.Fatal(err)
		}
	}

	// A lost disk makes it not ready, but it stays alive.
	if err := os.RemoveAll(filepath.Join(release, "objects")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "http://"+addr+"/readyz", http.StatusServiceUnavailable)
	waitFor(t, "http://"+addr+"/healthz", http.StatusNoContent)

	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not stop")
	}
	var e struct{ Action string }
	if err := json.Unmarshal(events.Bytes(), &e); err != nil || e.Action != "test.run" {
		t.Errorf("exported %q, %v", events.String(), err)
	}
	if !strings.Contains(logs.String(), `msg="not ready" error="release: `) {
		t.Errorf("the log does not name the part that failed:\n%s", logs.String())
	}
}

// The groups in the database belong to another provider. Then its people cannot sign in, and everybody else can.
func TestServeWithAnotherIssuer(t *testing.T) {
	server, owner := dbtest.Empty(t)
	addr, metrics, keys := freeAddress(t), freeAddress(t), t.TempDir()
	for name, value := range map[string]string{
		"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "QUARANTINE_PATH": t.TempDir(), "RELEASE_PATH": t.TempDir(), "LISTEN": addr, "METRICS_LISTEN": metrics,
		"OIDC_ISSUER": "https://new.example", "OIDC_API_AUDIENCES": "packstation", "OIDC_CLIENT_ID": "ui", "OIDC_CLIENT_SECRET": "geheim", "UI_PUBLIC_URL": "https://p.example",
		"LOCAL_ENABLED": "true", "KEYS_DIR": keys, "INTERNAL_LISTEN": freeAddress(t), "TRUSTED_PROXIES": "127.0.0.1",
	} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	if out, err := run(t, "migrate"); err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://old.example', '', 'sub'); INSERT INTO users (id, issuer, claim, subject) VALUES ('usr_1', 'https://old.example', 'sub', 'ada')"); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.Create(filepath.Join(keys, pki.File), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), "local.key") || !strings.Contains(err.Error(), "Run packstation ca create") {
		t.Fatalf("without the key for local users: %v", err)
	}
	if out, err := run(t, "ca", "create"); err != nil {
		t.Fatalf("ca create: %v\n%s", err, out)
	}
	ctx, stop := context.WithCancel(t.Context())
	logs := &lockedBuffer{}
	root := newRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(logs)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)
	if got := read(t, "http://"+addr+"/api/v1/sign-in-methods"); !strings.Contains(got, `"local":true`) || !strings.Contains(got, `"providers":[]`) {
		t.Errorf("ways to sign in: %s", got)
	}
	if got := read(t, "http://"+metrics+"/metrics"); !strings.Contains(got, "\npackstation_identity_provider_up{provider=\"default\"} 0\n") {
		t.Errorf("metrics: %s", got)
	}
	var left int
	if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM sources WHERE claim IS NOT NULL OR issuer <> 'https://old.example'").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sources are in use, %v", left, err)
	}
	if got := logs.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "expected=https://old.example configured=https://new.example") || !strings.Contains(got, "Local users and service accounts still work") || !strings.Contains(got, "run packstation move-sign-in") || !strings.Contains(got, "--new-users") {
		t.Errorf("the log does not say why:\n%s", got)
	}
}

// Without another way to sign in, a person still gets a page, and not the answer of the API.
func TestServeWithOnlyARefusedProvider(t *testing.T) {
	server, owner := dbtest.Empty(t)
	addr := freeAddress(t)
	for name, value := range map[string]string{
		"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "QUARANTINE_PATH": t.TempDir(), "RELEASE_PATH": t.TempDir(), "LISTEN": addr,
		"OIDC_ISSUER": "https://new.example", "OIDC_API_AUDIENCES": "packstation", "OIDC_CLIENT_ID": "ui", "OIDC_CLIENT_SECRET": "geheim", "UI_PUBLIC_URL": "https://p.example",
	} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	if out, err := run(t, "migrate"); err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://old.example', '', 'sub'); INSERT INTO users (id, issuer, claim, subject) VALUES ('usr_1', 'https://old.example', 'sub', 'ada')"); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	root := newRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	page, _ := io.ReadAll(res.Body)
	if res.Request.URL.Path != "/sign-in" || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(page), "Sign-in is not available") {
		t.Errorf("%s: %d %s", res.Request.URL, res.StatusCode, page)
	}
}

// One that does not fit to the database stays away alone, and the log says why.
func TestServeWithSeveralProviders(t *testing.T) {
	server, owner := dbtest.Empty(t)
	sso, partner := authtest.New(t), authtest.New(t)
	addr, metrics, dir := freeAddress(t), freeAddress(t), t.TempDir()
	file := filepath.Join(dir, "packstation.yaml")
	entry := func(id, issuer, more string) string {
		return "  - {id: " + id + ", issuer: '" + issuer + "', apiAudiences: [packstation], allowHttp: true, everyone: false" + more + "}\n"
	}
	yaml := "listen: '" + addr + "'\nmetrics: {listen: '" + metrics + "'}\nui: {publicUrl: 'https://p.example'}\nstorage: {quarantine: {path: '" + t.TempDir() + "'}, release: {path: '" + t.TempDir() + "'}}\n" +
		"auth:\n  oidc: {issuer: '" + sso.URL + "', apiAudiences: [packstation], allowHttp: true, everyone: true, clientId: ui}\n  additionalProviders:\n" +
		entry("partner", partner.URL, ", clientId: ui, name: Northwind, withoutEmail: separate") + entry("in-policy", "https://policy.example", "") +
		entry("moved", "https://new.example", "") + entry("renamed", "https://renamed.example", "")
	if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "CONFIG": file} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	for _, args := range [][]string{{"migrate"}, {"init", "--admin-group", "admins"}} {
		if out, err := run(t, args...); err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
	}
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), `INSERT INTO sources (issuer, prefix) VALUES ('https://old.example', 'moved:'), ('https://renamed.example', 'before:');
		INSERT INTO users (id, issuer, claim, subject) VALUES ('usr_1', 'https://old.example', 'sub', 'ada'), ('usr_2', 'https://renamed.example', 'sub', 'bob')`); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
		now, err := policy.InForce(t.Context(), tx)
		if err != nil {
			return err
		}
		_, err = policy.Save(t.Context(), tx, now.Document+"\nrules: [{name: builds, from: {groups: ['in-policy:build']}, to: {groups: [build], destinations: [central]}, action: release}]\n", now.Number, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	logs := &lockedBuffer{}
	root := newRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(logs)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)
	if got, want := read(t, "http://"+addr+"/api/v1/sign-in-methods"), `"providers":[{"id":"default","name":"single sign-on"},{"id":"partner","name":"Northwind"}]`; !strings.Contains(got, want) {
		t.Errorf("ways to sign in: %s", got)
	}
	up := read(t, "http://"+metrics+"/metrics")
	for id, value := range map[string]string{"default": "1", "partner": "1", "in-policy": "0", "moved": "0", "renamed": "0"} {
		if !strings.Contains(up, "\npackstation_identity_provider_up{provider=\""+id+"\"} "+value+"\n") {
			t.Errorf("metric of %s: %s", id, up)
		}
	}
	for _, want := range []string{
		"provider=in-policy setting=auth.additionalProviders.groupPrefix configured=in-policy:",
		"provider=moved setting=auth.additionalProviders.issuer expected=https://old.example configured=https://new.example",
		"provider=renamed setting=auth.additionalProviders.groupPrefix expected=before: configured=renamed:",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("%q is missing in the log:\n%s", want, logs)
		}
	}
	var inUse string
	if err := conn.QueryRow(t.Context(), "SELECT string_agg(prefix || separate || ' ' || everyone, ' ' ORDER BY prefix) FROM sources WHERE claim = 'sub'").Scan(&inUse); err != nil || inUse != "false true partner:true false" {
		t.Errorf("in use: %q, %v", inUse, err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for id, want := range map[string]string{"default": sso.URL + " https://p.example/sign-in/callback", "partner": partner.URL + " https://p.example/sign-in/callback/partner"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/sign-in?provider="+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = a.Body.Close()
		if to, err := a.Location(); err != nil || to.Scheme+"://"+to.Host+" "+to.Query().Get("redirect_uri") != want {
			t.Errorf("%s: to %v, %v", id, to, err)
		}
	}
}

// The first admin of a new installation can sign in, with the commands in the order of the guide.
func TestFirstAdminWithAPrefix(t *testing.T) {
	for name, tt := range map[string]struct{ id, back string }{
		"one provider":      {"default", ""},
		"one of two":        {"partner", "/partner"},
		"the first of them": {"default", ""},
	} {
		t.Run(name, func(t *testing.T) {
			server, owner := dbtest.Empty(t)
			provider := authtest.New(t)
			provider.Back = "https://p.example/sign-in/callback" + tt.back
			provider.Access["groups"] = []string{"admins"}
			settings := "{issuer: '" + provider.URL + "', apiAudiences: [packstation], allowHttp: true, clientId: ui, clientSecret: ui-secret, everyone: true, groupPrefix: 'corp:', name: Example Corp"
			other := "{issuer: 'https://other.example', apiAudiences: [packstation], everyone: true"
			var auth string
			switch name {
			case "one provider":
				auth = "  oidc: " + settings + "}\n"
			case "one of two":
				auth = "  oidc: " + other + "}\n  additionalProviders:\n  - " + settings + ", id: partner}\n"
			default:
				auth = "  oidc: " + settings + "}\n  additionalProviders:\n  - " + other + ", id: other}\n"
			}
			addr, file := freeAddress(t), filepath.Join(t.TempDir(), "packstation.yaml")
			yaml := "listen: '" + addr + "'\nui: {publicUrl: 'https://p.example'}\nstorage: {quarantine: {path: '" + t.TempDir() + "'}, release: {path: '" + t.TempDir() + "'}}\nauth:\n" + auth
			if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, value := range map[string]string{"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "CONFIG": file} {
				t.Setenv("PACKSTATION_"+name, value)
			}
			if out, err := run(t, "migrate"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if name == "one provider" { // a mistake leaves nothing behind
				if _, err := run(t, "init", "--admin-group", "admins"); err == nil || !strings.Contains(err.Error(), "begin with a prefix: corp:") {
					t.Errorf("a group without the prefix: %v", err)
				}
			}
			if out, err := run(t, "init", "--admin-group", "corp:admins"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}

			logs := startServer(t, addr)
			get, session, body := signInAt(t, addr, tt.id, provider)
			if _, _, me := get("/api/v1/me", session); !strings.Contains(me, `"access:manage"`) {
				t.Errorf("the first admin: %s after %s\n%s", me, body, logs)
			}
			if _, _, users := get("/access/users", session); strings.Contains(users, ">Example Corp</span>") != (name != "one provider") {
				t.Errorf("the list of users needs the name of the provider only if there are several:\n%s", users)
			}
		})
	}
}

// The provider in auth.oidc can change its place with another one. Only that one can be without a prefix, so the log says
// what to do, and that works.
func TestAProviderWithoutAPrefixLeavesAuthOIDC(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO sources (issuer, prefix) VALUES ('https://plain.example', ''), ('https://corp.example', 'corp:');
		INSERT INTO users (id, issuer, claim, subject) VALUES ('usr_1', 'https://plain.example', 'sub', 'ada'), ('usr_2', 'https://corp.example', 'sub', 'bob')`); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "packstation.yaml")
	for _, tt := range []struct{ main, more, up, log string }{
		{"issuer: 'https://corp.example', groupPrefix: 'corp:'", "id: plain, issuer: 'https://plain.example'", "map[default:true plain:false]", "only auth.oidc can be without one"},
		{"issuer: 'https://plain.example'", "id: other, issuer: 'https://corp.example'", "map[default:true other:false]", "Set groupPrefix to the expected one and restart the server.\" provider=other setting=auth.additionalProviders.groupPrefix expected=corp: configured=other:"},
		{"issuer: 'https://plain.example'", "id: other, issuer: 'https://corp.example', groupPrefix: 'corp:'", "map[default:true other:true]", ""},
	} {
		yaml := "auth:\n  oidc: {" + tt.main + ", apiAudiences: [a], everyone: true}\n  additionalProviders: [{" + tt.more + ", apiAudiences: [a], everyone: false}]\n"
		if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(file, func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.CheckProviders(); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		_, up, _, err := useProviders(t.Context(), db, cfg, nil, "", slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil || fmt.Sprint(up) != tt.up || !strings.Contains(logs.String(), tt.log) || (tt.log == "") != (logs.Len() == 0) {
			t.Errorf("%s: up %v, %v\n%s", yaml, up, err, logs.String())
		}
	}
}

// startServer runs the server with the configuration in the environment until the test ends.
func startServer(t *testing.T, addr string) (logs *lockedBuffer) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	logs = &lockedBuffer{}
	root := newRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(logs)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)
	return logs
}

type getPage func(path string, cookies []*http.Cookie) (to string, set []*http.Cookie, body string)

// signInAt signs somebody in with a browser at the provider with this ID. body is the answer to the last step.
func signInAt(t *testing.T, addr, id string, provider *authtest.Provider) (get getPage, session []*http.Cookie, body string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get = func(path string, cookies []*http.Cookie) (to string, set []*http.Cookie, body string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cookies {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value}) //nolint:gosec // a request has only names and values
		}
		a, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Body.Close() }()
		data, err := io.ReadAll(a.Body)
		if err != nil {
			t.Fatal(err)
		}
		return a.Header.Get("Location"), a.Cookies(), string(data)
	}
	page, begun, body := get("/sign-in?provider="+id, nil)
	if !strings.HasPrefix(page, provider.URL) {
		t.Fatalf("sent to %q\n%s", page, body)
	}
	code, state := provider.SignIn(t, page)
	_, session, body = get(strings.TrimPrefix(provider.Back, "https://p.example")+"?"+url.Values{"code": {code}, "state": {state}}.Encode(), begun)
	return get, session, body
}

// The first admins were set for auth.oidc without a prefix, which then got one. A group with the same name at an additional
// provider is another one, also if nobody has set a prefix for it.
func TestAnAdditionalProviderAlwaysHasAPrefix(t *testing.T) {
	for name, setting := range map[string]string{"not set": "", "empty": ", groupPrefix: ''"} {
		t.Run(name, func(t *testing.T) {
			server, owner := dbtest.Empty(t)
			partner := authtest.New(t)
			partner.Back = "https://p.example/sign-in/callback/partner"
			partner.Access["groups"] = []string{"admins"}
			addr, file := freeAddress(t), filepath.Join(t.TempDir(), "packstation.yaml")
			configure := func(auth string) {
				t.Helper()
				yaml := "listen: '" + addr + "'\nui: {publicUrl: 'https://p.example'}\nstorage: {quarantine: {path: '" + t.TempDir() + "'}, release: {path: '" + t.TempDir() + "'}}\nauth:\n" + auth
				if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, value := range map[string]string{"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "CONFIG": file} {
				t.Setenv("PACKSTATION_"+name, value)
			}
			configure("  oidc: {issuer: 'https://sso.example', apiAudiences: [packstation]}\n")
			for _, args := range [][]string{{"migrate"}, {"init", "--admin-group", "admins"}} {
				if out, err := run(t, args...); err != nil {
					t.Fatalf("%s: %v\n%s", args, err, out)
				}
			}
			configure("  oidc: {issuer: 'https://sso.example', apiAudiences: [packstation], everyone: true, groupPrefix: 'corp:'}\n" +
				"  additionalProviders:\n  - {id: partner, issuer: '" + partner.URL + "', apiAudiences: [packstation], allowHttp: true, clientId: ui, clientSecret: ui-secret, everyone: false" + setting + "}\n")
			logs := startServer(t, addr)
			get, session, body := signInAt(t, addr, "partner", partner)
			if _, _, me := get("/api/v1/me", session); !strings.Contains(me, `"partner:admins"`) || strings.Contains(me, `"access:manage"`) {
				t.Errorf("somebody in admins of the partner: %s after %s\n%s", me, body, logs)
			}
		})
	}
}

func TestListenOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "http.sock")
	first, err := listenOn(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o660 {
		t.Errorf("only the group of the server can connect: %v, %v", info, err)
	}
	if ln, err := listenOn(t.Context(), path); err == nil {
		_ = ln.Close()
		t.Error("two servers on one socket")
	}
	first.(*net.UnixListener).SetUnlinkOnClose(false) // as after a crash
	_ = first.Close()
	second, err := listenOn(t.Context(), path)
	if err != nil {
		t.Fatalf("after a crash: %v", err)
	}
	_ = second.Close()

	if err := os.WriteFile(path, []byte("no socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ln, err := listenOn(t.Context(), path); err == nil {
		_ = ln.Close()
		t.Error("another file is replaced")
	}
}

func TestOpenStoreChecksVersioning(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		answer  string
		wantErr string
		wantLog string
	}{
		{"off", http.StatusOK, `<VersioningConfiguration/>`, "", ""},
		{"on", http.StatusOK, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`, "turn it off", ""},
		{"no answer", http.StatusForbidden, `<Error><Code>AccessDenied</Code></Error>`, "", "level=WARN"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("versioning") {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.answer)
			}
		}))
		var logs bytes.Buffer
		cfg := config.Store{S3: config.S3{Endpoint: srv.URL, Bucket: "bucket", AccessKey: "a", SecretKey: "b", AllowHTTP: true}}
		_, err := openStore(t.Context(), "quarantine", cfg, slog.New(slog.NewTextHandler(&logs, nil)))
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.wantErr)
		}
		if (logs.Len() == 0) != (tt.wantLog == "") || !strings.Contains(logs.String(), tt.wantLog) {
			t.Errorf("%s: logged %q, want %q", tt.name, logs.String(), tt.wantLog)
		}
		srv.Close()
	}
}

// The settings that decide who somebody is reach the server.
func TestServeUsesTheSettings(t *testing.T) {
	server, owner := dbtest.Empty(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var provider *httptest.Server
	provider = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { // one answer for both addresses
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": provider.URL, "jwks_uri": provider.URL, "authorization_endpoint": provider.URL + "/authorize", "token_endpoint": provider.URL, "keys": []any{jose.JSONWebKey{Key: &key.PublicKey, Algorithm: "ES256"}}})
	}))
	defer provider.Close()
	addr, workers, metrics := freeAddress(t), freeAddress(t), freeAddress(t)
	for name, value := range map[string]string{
		"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "QUARANTINE_PATH": t.TempDir(), "RELEASE_PATH": t.TempDir(), "LISTEN": addr,
		"OIDC_ISSUER": provider.URL, "OIDC_ALLOW_HTTP": "true", "OIDC_API_AUDIENCES": "packstation", "OIDC_USER_ID_CLAIM": "oid", "OIDC_GROUPS_CLAIM": "roles",
		"KEYS_DIR": t.TempDir(), "INTERNAL_LISTEN": workers, "METRICS_LISTEN": metrics, "TRUSTED_PROXIES": "127.0.0.1", "UI_PUBLIC_URL": "https://p.example", "TLS_HSTS_MAX_AGE": "24h", "OIDC_CLIENT_ID": "ui", "OIDC_CLIENT_SECRET": "geheim", "OIDC_SCOPES": "openid,roles",
	} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	for _, args := range [][]string{{"migrate"}, {"init", "--admin-group", "admins"}} {
		if out, err := run(t, args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	// A worker has disappeared during a scan. It counts as a failed attempt once the server runs.
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	for _, sql := range []string{
		"INSERT INTO users (id, issuer, subject) VALUES ('usr_1', 'i', 's')",
		"INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('sub_1', 'usr_1', '{}', 'f', '{central}', now(), 'INSPECTING', now())",
		"INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, attempts, holder, taken_at, held_until) VALUES ('job_1', 'sub_1', 'usr_1', 'scan', 'clamav', 'running', 1, 'w', now(), now())",
	} {
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	keys := os.Getenv("PACKSTATION_KEYS_DIR")
	t.Setenv("PACKSTATION_KEYS_DIR", t.TempDir())
	if _, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), "keysDir: ") {
		t.Errorf("serve without the CA: %v", err)
	}
	t.Setenv("PACKSTATION_KEYS_DIR", keys)
	for name, address := range map[string]string{"internal.listen: ": workers, "metrics.listen: ": metrics} {
		taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("serve with a port that is taken: %v", err)
		}
		_ = taken.Close()
	}
	ctx, stop := context.WithCancel(t.Context())
	root := newRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)

	ask := func(method, path string, claims map[string]any) (body string) {
		t.Helper()
		claims["iss"], claims["aud"], claims["exp"] = provider.URL, "packstation", time.Now().Add(time.Hour).Unix()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(claims)
		signed, err := signer.Sign(data)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := signed.CompactSerialize()
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+raw)
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		all, _ := io.ReadAll(res.Body)
		return string(all)
	}
	ca, err := pki.Load(filepath.Join(keys, pki.File))
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: pki.ClientTLS(ca.Certificate, func() (*tls.Certificate, error) { return &tls.Certificate{}, nil }, time.Now), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+workers+"/internal/v1/renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.RoundTrip(req); err != nil {
		t.Errorf("the internal port: %v", err)
	} else {
		body, _ := io.ReadAll(res.Body)
		if _ = res.Body.Close(); !strings.Contains(string(body), "certificate_required") {
			t.Errorf("the internal port answers %s", body)
		}
		if got := res.Header.Values("Strict-Transport-Security"); len(got) > 0 {
			t.Errorf("the internal port sends %q", got)
		}
	}
	get := func(path string, claims map[string]any) string { t.Helper(); return ask(http.MethodGet, path, claims) }
	if body := ask(http.MethodPost, "/api/v1/components/cmp_1/join-token", map[string]any{"oid": "ada", "roles": []string{"admins"}}); !strings.Contains(body, "not_found") {
		t.Errorf("the server does not use the CA: %s", body)
	}
	if body := get("/api/v1/grants", map[string]any{"oid": "eve", "groups": []string{"admins"}}); !strings.Contains(body, "forbidden") {
		t.Errorf("another groups claim counts: %s", body)
	}
	if body := get("/api/v1/events?result=refused", map[string]any{"oid": "ada", "roles": []string{"admins"}}); !strings.Contains(body, `"source_ip":"203.0.113.9"`) {
		t.Errorf("the client behind the proxy is not recorded: %s", body)
	}
	req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/sign-in", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if got := res.Header.Get("Strict-Transport-Security"); got != "max-age=86400" {
		t.Errorf("the public port sends %q", got)
	}
	to, err := res.Location()
	if err != nil {
		t.Fatal(err)
	}
	workerMetrics(t, conn, ca, workers, metrics)
	if q := to.Query(); to.Path != "/authorize" || q.Get("client_id") != "ui" || q.Get("redirect_uri") != "https://p.example/sign-in/callback" || q.Get("scope") != "openid roles" || strings.Contains(to.String(), "geheim") {
		t.Errorf("sign-in with a browser: %s", to)
	}
}

func read(t *testing.T, url string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = res.Body.Close() }()
	all, _ := io.ReadAll(res.Body)
	return string(all)
}

// workerMetrics starts a worker without a scanner, and reads the metrics of both.
func workerMetrics(t *testing.T, conn *pgx.Conn, ca *pki.CA, workers, central string) {
	t.Helper()
	var token component.Token
	err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) (err error) {
		_, token, err = component.AddWorker(t.Context(), tx, "w1", []string{"clamav"}, pki.Fingerprint(ca.Certificate), audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	address := freeAddress(t)
	for name, value := range map[string]string{"WORKER_URL": "https://" + workers, "WORKER_DIR": t.TempDir(), "WORKER_JOIN_TOKEN": token.Value, "WORKER_SCANNERS": "clamav=http://" + freeAddress(t), "METRICS_LISTEN": address} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	ctx, stop := context.WithCancel(t.Context())
	root := newRootCommand()
	root.SetErr(io.Discard)
	root.SetArgs([]string{"worker"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	waitFor(t, "http://"+address+"/metrics", http.StatusOK)
	own := read(t, "http://"+address+"/metrics")
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
	for _, want := range []string{`packstation_certificate_remaining_seconds{certificate="worker"} `, `packstation_scans_total{scanner="clamav",verdict="CLEAN"} 0`} {
		if !strings.Contains(own, "\n"+want) {
			t.Errorf("the worker does not have %s:\n%s", want, own)
		}
	}
	all := read(t, "http://"+central+"/metrics")
	for _, want := range []string{
		`packstation_dependency_up{dependency="database"} 1`, `packstation_dependency_up{dependency="quarantine"} 1`, `packstation_dependency_up{dependency="release"} 1`,
		`packstation_certificate_remaining_seconds{certificate="ca"} `, `packstation_certificate_remaining_seconds{certificate="worker"} `, `packstation_workers{state="not_ready"} 1`,
		`packstation_job_failed_attempts_total{kind="scan",scanner="clamav"} 1`, `packstation_identity_provider_up{provider="default"} 1`,
	} {
		if !strings.Contains(all, "\n"+want) {
			t.Errorf("Central Packstation does not have %s:\n%s", want, all)
		}
	}
	if n := status(t, "http://"+central+"/readyz"); n != http.StatusNotFound {
		t.Errorf("the port for metrics answers /readyz with %d", n)
	}
}

func TestServeWithTLS(t *testing.T) {
	server, owner := dbtest.Empty(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	for name, block := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: cert}, keyFile: {Type: "PRIVATE KEY", Bytes: secret}} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{
		"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "QUARANTINE_PATH": t.TempDir(), "RELEASE_PATH": t.TempDir(),
		"OIDC_ISSUER": "https://127.0.0.1:1", "OIDC_API_AUDIENCES": "packstation", "TLS_KEY_FILE": keyFile,
	} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	if out, err := run(t, "migrate"); err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	t.Setenv("PACKSTATION_TLS_CERT_FILE", certFile+"x")
	if _, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), "tls: open ") {
		t.Errorf("without the file: %v", err)
	}

	_, port, _ := net.SplitHostPort(freeAddress(t))
	metrics := freeAddress(t)
	t.Setenv("PACKSTATION_METRICS_LISTEN", metrics)
	for _, tt := range []struct {
		name, certFile, keyFile, listen, proxies string
		warns                                    bool
	}{
		{"TLS on every address", certFile, keyFile, ":" + port, "", false},
		{"no TLS on every address", "", "", ":" + port, "", true},
		{"no TLS behind a proxy", "", "", ":" + port, "10.0.0.1", false},
		{"no TLS on this computer only", "", "", "127.0.0.1:" + port, "", false},
	} {
		t.Setenv("PACKSTATION_TLS_CERT_FILE", tt.certFile)
		t.Setenv("PACKSTATION_TLS_KEY_FILE", tt.keyFile)
		t.Setenv("PACKSTATION_LISTEN", tt.listen)
		t.Setenv("PACKSTATION_TRUSTED_PROXIES", tt.proxies)
		ctx, stop := context.WithCancel(t.Context())
		var logs bytes.Buffer
		root := newRootCommand()
		root.SetOut(io.Discard)
		root.SetErr(&logs)
		root.SetArgs([]string{"serve"})
		done := make(chan error, 1)
		go func() { done <- root.ExecuteContext(ctx) }()

		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
		scheme := map[bool]string{true: "https", false: "http"}[tt.certFile != ""]
		ready := false
		for end := time.Now().Add(20 * time.Second); !ready && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, scheme+"://127.0.0.1:"+port+"/readyz", nil)
			if err != nil {
				t.Fatal(err)
			}
			if res, err := client.Do(req); err == nil {
				ready = res.StatusCode == http.StatusNoContent
				_ = res.Body.Close()
			}
		}
		client.CloseIdleConnections()
		page := read(t, "http://"+metrics+"/metrics")
		if got := strings.Contains(page, `packstation_certificate_remaining_seconds{certificate="tls"} 3`); got != (tt.certFile != "") || !strings.Contains(page, "packstation_workers") {
			t.Errorf("%s: the metrics are\n%s", tt.name, page)
		}
		stop()
		if err := <-done; err != nil || !ready {
			t.Errorf("%s: ready %v, %v", tt.name, ready, err)
		}
		if got := strings.Contains(logs.String(), "sent unencrypted"); got != tt.warns {
			t.Errorf("%s: warned %v, want %v", tt.name, got, tt.warns)
		}
	}
}

// A role for one of its groups would block the prefix of a provider that is configured later.
func TestFirstAdminNeedsAProvider(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	for _, group := range []string{"admins", "corp:admins"} {
		if out, err := run(t, "init", "--admin-group", group); err == nil || !strings.Contains(err.Error(), "set auth.oidc.issuer") || strings.Contains(out, "are admins now") {
			t.Errorf("%s: %q, %v", group, out, err)
		}
	}
	if _, err := run(t, "init", "--admin-group", "local:admins"); err == nil || !strings.Contains(err.Error(), "no such group of Packstation") {
		t.Errorf("a group of Packstation needs no provider: %v", err)
	}
	// The attempts stored nothing, otherwise there would be an admin already.
	if out, err := run(t, "init", "--admin-user", "jane"); err != nil {
		t.Errorf("a local user: %q, %v", out, err)
	}
}

// Mistakes that would let init work, but nobody sign in afterwards.
func TestInitChecksTheProviders(t *testing.T) {
	server, owner := dbtest.Empty(t)
	file := filepath.Join(t.TempDir(), "packstation.yaml")
	for name, value := range map[string]string{"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "CONFIG": file} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	configure := func(more string) {
		t.Helper()
		if err := os.WriteFile(file, []byte("auth: {oidc: {issuer: 'https://sso.example', groupPrefix: 'corp:'"+more+"}}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(what, group, want string) {
		t.Helper()
		if out, err := run(t, "init", "--admin-group", group); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q, %v", what, out, err)
		}
	}
	configure("")
	if out, err := run(t, "migrate"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	refused("no audience", "corp:admins", "auth.oidc: ")

	configure(", apiAudiences: [packstation]")
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}
	save := func(rules string) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
			if err := policy.Init(t.Context(), tx, by); err != nil {
				return err
			}
			now, err := policy.InForce(t.Context(), tx)
			if err != nil {
				return err
			}
			head, _, _ := strings.Cut(now.Document, "\nrules:")
			_, err = policy.Save(t.Context(), tx, head+rules+"\n", now.Number, by)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	save("\nrules: [{name: no, from: {groups: ['corp:guests']}, action: deny}]")
	refused("the policy has a group with this prefix", "corp:admins", "there are groups in the database whose names begin with this prefix")

	save("\nrules: [{name: no, from: {groups: [guests]}, action: deny}]")
	if out, err := run(t, "init", "--admin-group", "corp:admins"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	refused("there is an admin, and the group has no prefix", "admins", "there already is an admin")
}

func TestHostCommands(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	t.Setenv("PACKSTATION_KEYS_DIR", filepath.Join(t.TempDir(), "keys"))
	t.Setenv("SUDO_USER", "kim")
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://sso.example")
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	for _, tt := range []struct {
		args string
		want string // in the output or in the error
		ok   bool
	}{
		{"init --admin-group admins", "run packstation migrate", false},
		{"migrate", "schema version", true},
		{"init", "admin-group", false},
		{"init --admin-group grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA", "this is an ID", false},
		// The attempt before it failed and created nothing, else this one would keep the CA.
		{"init --admin-group admins", "created the internal CA: " + filepath.Join(os.Getenv("PACKSTATION_KEYS_DIR"), "ca.pem") + "\ncreated the key for local users: " + filepath.Join(os.Getenv("PACKSTATION_KEYS_DIR"), "local.key") + "\nmembers of the group \"admins\" are admins now", true},
		{"init --admin-group others", "already is an admin", false},
		{"init --admin-user jane", "already is an admin", false},
		{"!DELETE FROM grants", "", true},
		{"init --admin-user Jane", "a username has", false},
		{"init --admin-user=", "cannot be empty", false},
		{"init --admin-user jane --admin-group admins", "admin-user", false},
		{"init --admin-group admins --admin-email jane@example.org", "--admin-email needs --admin-user", false},
		{"init --admin-user jane --admin-email jane", "--admin-email: this is not an email address", false},
		{"init --admin-user jane --admin-email=", "--admin-email: this is not an email address", false},
		{"!INSERT INTO users (id, issuer, subject, name, blocked_at) VALUES ('usr_old', 'https://a', 'old', 'Jane', now()); INSERT INTO user_addresses (address, user_id) VALUES ('jane@example.org', 'usr_old')", "", true},
		{"init --admin-user jane --admin-email Jane@example.org", "--admin-email: the email address belongs to a blocked account, nothing was changed", false},
		{"!UPDATE users SET blocked_at = NULL WHERE id = 'usr_old'", "", true}, // the username is still free
		{"init --admin-user jane --admin-email Jane@example.org", "not shown again.\nwarning: local users are turned off", true},
		{"!DELETE FROM grants", "", true},
		{"init --admin-user jane", `already is a local user "jane", use packstation grant --role admin --user usr_`, false},
		{"!UPDATE local_users SET password = 'x', secret = 'x', setup_hash = NULL, setup_expires_at = NULL", "", true},
		{"setup-code jane", `for the local user "jane" (usr_`, true},
		{"block-user jane", "blocked usr_", true},
		{"setup-code jane", "warning: the user is blocked", true},
		{"setup-code nobody", `no local user "nobody"`, false},
		{"!DELETE FROM grants", "", true},
		{"init --admin-group admins", "kept the internal CA", true}, // nobody was an admin any more; the policy and the CA stay
		{"grant --role releaser --group grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA", "this is an ID", false},
		{"grant --role releaser --group staff --for 2h", "granted releaser to staff", true},
		{"grant --role releaser --group staff", "already granted to staff", true},
		{"grant --role releaser --group staff", "end before: never\nend now: never", true},
		{"grant --role releaser --group staff --for 1h", "end before: never\nend now: 2", true},
		{"grant --role boss --group staff", "no role", false},
		{"grant --role auditor", "group user", false},
		{"grant --role auditor --group g --user u", "group user", false},
		{"grant --role auditor --user usr_X", "no such user", false},
		{"grant --role auditor --group x --for -1h", "longer than 0", false},
		{"grant --role auditor --group x --for 0s", "longer than 0", false},
		{"grant --role releaser --group staff --uploads-from-group finance --uploads-from-group a,b", "only for uploads of: finance, a,b", true},
		{"grant --role releaser --group staff --uploads-from-group a,b --uploads-from-group finance", "already granted", true},
		{"grant --role auditor --group staff --uploads-from-group finance", "this role cannot be limited", false},
		{"grant --role releaser --group staff --uploads-from-user usr_X", "users[0]: there is no such user", false},
		{"grant --role releaser --group staff --uploads-from-group=", "1 to 255 characters", false},
		{"block-user ada", "no user", false},
		{"!INSERT INTO users (id, issuer, subject, name, username, email) VALUES ('usr_1', 'i', 'ada', E'Ada\\x1b[2J', NULL, 'a@x'), ('usr_2', 'i', 'eve', 'Eve', 'eve.x', 'a@x')", "", true},
		{"block-user a@x", `usr_2 source="i" username="eve.x" name="Eve" subject="eve" email="a@x"`, false},
		{"block-user EVE.X", `blocked usr_2 source="i" username="eve.x" name="Eve" subject="eve" email="a@x"`, true},
		{"unblock-user eve.x", `unblocked usr_2 source="i" username="eve.x"`, true},
		{"block-user ada", `blocked usr_1 source="i" username="" name="Ada\x1b[2J" subject="ada" email="a@x"`, true},
		{"unblock-user usr_1", "unblocked usr_1", true},
		{"move-sign-in https://a", "accepts 2 arg", false},
		{"move-sign-in https://a sso.example", `"sso.example" is not a URL`, false},
		{"move-sign-in https://a https://b", `"https://a": nobody has signed in with this issuer`, false},
		{"!INSERT INTO sources (issuer, prefix, claim) VALUES ('i', '', 'sub')", "", true},
		{"move-sign-in i https://b", "moved 2 users from i to https://b and ended 0 sessions, restart the server now\nwarning: no identity provider in the configuration has the issuer \"https://b\", change it there", true},
		{"move-sign-in https://b https://b", "is already in the database, nothing was changed", false},
		{"move-sign-in --new-users https://b https://c", "nothing was changed: answer y", false},
		{"move-sign-in --new-users https://a https://c", `"https://a": nobody has signed in with this issuer, or another one has replaced it`, false},
		{"move-sign-in --new-users --yes https://b https://c", "https://c replaces https://b: 2 users stay behind, 2 roles, memberships and policy rules of groups stay, and 0 sessions ended, restart the server now\nwarning", true},
		{"move-sign-in https://c https://b", "is already in the database, nothing was changed", false},
		{"move-sign-in --new-users --yes https://c https://b", "https://b replaces https://c: 0 users stay behind", true},
		{"!INSERT INTO sources (issuer, prefix, claim, directory) VALUES ('S-1-5-21-1-2-3', 'ldap:', 'objectGUID', true)", "", true},
		{"move-sign-in S-1-5-21-1-2-3 https://d", "S-1-5-21-1-2-3 is an LDAP directory and https://d is an identity provider. This command cannot change one into the other", false},
		{"move-sign-in --new-users --yes S-1-5-21-1-2-3 https://d", "cannot change one into the other", false},
		{"move-sign-in https://b S-1-5-21-1-2-4", "https://b is an identity provider and S-1-5-21-1-2-4 is an LDAP directory", false},
		{"move-sign-in --new-users --yes https://b S-1-5-21-1-2-4", "cannot change one into the other", false},
		{"move-sign-in --new-users --yes S-1-5-21-1-2-3 S-1-5-21-1-2-4", "without this command", false},
		{"move-sign-in https://a S-1-5-21-1-2-4", `"https://a": nobody has signed in`, false},
		{"move-sign-in S-1-5-21-1-2-3 0f8fad5b-d9cb-469f-a165-70867728950e", "moved 0 users from S-1-5-21-1-2-3 to 0f8fad5b-d9cb-469f-a165-70867728950e and ended 0 sessions, restart the server now\n", true},
		{"revoke rel_1", "reason", false},
		{"revoke rel_1 --reason=", "cannot be empty", false},
		{"revoke rel_1 --reason stolen", `no release "rel_1"`, false},
		{`!INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, state, created_at, state_changed_at) SELECT 'sub_' || i, 'usr_1', '{}', 'a.zip', '{central}', 'RELEASED', now(), now() FROM generate_series(1, 2) i;
			INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, evaluated_at, expire_after)
				SELECT 'evl_' || i, 'sub_' || greatest(i, 1), true, 1, repeat('a', 64), '{}', '{}', '{"uploader": true, "users": [], "groups": []}', '{central}', 'REQUIRE_APPROVAL', 'default', now(), 86400 FROM generate_series(0, 2) i;
			INSERT INTO authorizations (id, evaluation_id, releaser, expires_at) VALUES ('aut_0', 'evl_0', 'usr_1', now()), ('aut_1', 'evl_1', 'usr_1', now() + interval '1 day'), ('aut_2', 'evl_2', 'usr_1', now());
			INSERT INTO releases (id, submission_id, authorization_id, storage_key, status, expires_at)
				SELECT rel, sub, id, rel, status, expires_at FROM (VALUES ('rel_0', 'sub_1', 'aut_0', 'expired'), ('rel_1', 'sub_1', 'aut_1', 'active'), ('rel_2', 'sub_2', 'aut_2', 'active')) r (rel, sub, id, status) JOIN authorizations USING (id)`, "", true},
		{"revoke rel_0 --reason stolen", "rel_0 was already revoked or has expired", false}, // an earlier release of sub_1
		{"revoke sub_1 --reason stolen", `revoked rel_1 filename="a.zip"`, true},
		{"revoke rel_1 --reason stolen", "rel_1 was already revoked or has expired", false},
		{"revoke rel_2 --reason stolen", "rel_2 was already revoked or has expired", false},
	} {
		if sql, ok := strings.CutPrefix(tt.args, "!"); ok {
			if _, err := conn.Exec(t.Context(), sql); err != nil {
				t.Fatal(err)
			}
			continue
		}
		out, err := run(t, strings.Fields(tt.args)...)
		if err != nil {
			out += err.Error()
		}
		if (err == nil) != tt.ok || !strings.Contains(out, tt.want) {
			t.Errorf("%s: got %q, want %q and success %v", tt.args, out, tt.want, tt.ok)
		}
		if strings.HasPrefix(tt.args, "move-sign-in S-") && strings.Contains(out, "warning") {
			t.Errorf("%s: %s", tt.args, out) // it is not in the list of identity providers
		}
	}
	// With components, a missing CA is not replaced, and nothing else is changed either.
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://b") // the users have been moved
	t.Setenv("PACKSTATION_KEYS_DIR", t.TempDir())
	for _, sql := range []string{"DELETE FROM grants WHERE role = 'admin'", "INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'w', '{clamav}', now())"} {
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := run(t, "init", "--admin-group", "admins"); err == nil || !strings.Contains(err.Error(), "restore it from your backup") {
		t.Errorf("init without the CA of the components: %v", err)
	}
	var lasts time.Duration
	if err := conn.QueryRow(t.Context(), "SELECT expires_at - now() FROM grants WHERE role = 'releaser' AND from_groups IS NULL").Scan(&lasts); err != nil || lasts < 55*time.Minute || lasts > time.Hour {
		t.Errorf("the grant ends in %v, %v, want 1h", lasts, err)
	}
	var events string
	err = conn.QueryRow(t.Context(), "SELECT string_agg(concat_ws(' ', actor_type, actor_name, action), ', ' ORDER BY seq) FROM audit_events").Scan(&events)
	if want := "operator kim grant.create, operator kim policy.save, operator kim local_user.create, operator kim grant.create, operator kim local_user.setup_code, operator kim user.block, operator kim local_user.setup_code, operator kim grant.create, operator kim grant.create, operator kim grant.update, operator kim grant.update, operator kim grant.create, operator kim user.block, operator kim user.unblock, operator kim user.block, operator kim user.unblock, operator kim identity_provider.move, operator kim identity_provider.replace, operator kim identity_provider.replace, operator kim identity_provider.move, operator kim release.revoke"; err != nil || events != want {
		t.Errorf("recorded %q, %v, want %q", events, err, want)
	}
}

// The admins of another provider can be other people, so the command says who gets what before it does it.
func TestReplaceProviderAsks(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://sso.example")
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "init", "--admin-group", "admins"); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background()) //nolint:errcheck // the test is over
	if _, err := conn.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://a', '', 'sub')"); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
		now, err := policy.InForce(t.Context(), tx)
		if err != nil {
			return err
		}
		_, err = policy.Save(t.Context(), tx, now.Document+"\nrules: [{name: builds, from: {groups: [build]}, to: {groups: [build], destinations: [central]}, action: release}]\n", now.Number, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(t.Context(), "INSERT INTO users (id, issuer, claim, subject, name, email, blocked_at) VALUES ('usr_1', 'https://a', 'sub', '1', 'Eve', 'eve@a', now()), ('usr_2', 'https://a', 'sub', '2', 'Ada', NULL, NULL), ('usr_3', 'https://z', 'sub', '3', 'Zoe', NULL, now()), ('usr_4', 'local', '', 'ada-local', 'Ada', NULL, NULL), ('usr_5', 'local', '', 'bob-local', 'Bob', NULL, NULL)"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"INSERT INTO users (id, issuer, subject, name) VALUES ('usr_6', 'service', 'ci', 'ci'), ('usr_7', 'service', 'lab', 'lab')", "INSERT INTO groups (name, id, seen) VALUES ('build', 'grp_1', true)",
		"INSERT INTO service_accounts (user_id, responsible_groups, responsible_users) VALUES ('usr_6', '{build}', '{}'), ('usr_7', '{}', '{usr_4}')",
		"INSERT INTO local_users (user_id, password, secret) VALUES ('usr_4', 'x', 'x'), ('usr_5', 'x', 'x')", "INSERT INTO user_addresses (address, user_id) VALUES ('bob@b', 'usr_5')"} {
		if _, err := conn.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct{ answer, holds string }{{"", "https://a"}, {"n\n", "https://a"}, {"y\n", "https://b"}} {
		var out bytes.Buffer
		root := newRootCommand()
		root.SetIn(strings.NewReader(tt.answer))
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{"move-sign-in", "--new-users", "https://a", "https://b"})
		err := root.ExecuteContext(t.Context())
		if yes := tt.holds == "https://b"; (err == nil) != yes || !strings.Contains(out.String(), "2 users of https://a can't sign in any more.\nThese 2 roles, memberships and policy rules then apply to users of https://b in a group with the same name:\n  \"admin: admins\"\n  \"policy rule builds: build\"\nThese 1 users are blocked. A new account of theirs is blocked only if it has the same email address. Otherwise block them at the provider, or again after their first sign-in:\n  \"Eve <eve@a>\"\nThese 1 local users have no email address. Enter it under Administration > Users, or uploads with a new account of the same person aren't treated as their own:\n  \"ada-local\"\n"+
			"An admin has to confirm these service accounts. Until then, releasing their files requires the permission submissions:release-own:\n  \"ci\"\nFiles") ||
			yes != strings.Contains(out.String(), "restart the server now\nconfirm these service accounts under Administration > Service accounts: ci\n") {
			t.Errorf("%q: %v, %s", tt.answer, err, &out)
		}
		var holds string
		var events int
		if err := conn.QueryRow(t.Context(), "SELECT issuer, (SELECT count(*) FROM audit_events WHERE action = 'identity_provider.replace') FROM sources WHERE prefix = ''").Scan(&holds, &events); err != nil || holds != tt.holds || (events == 1) != (err == nil && tt.holds == "https://b") {
			t.Errorf("%q: %s has the groups, %d events, %v", tt.answer, holds, events, err)
		}
	}
}

func TestReplaceCA(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	t.Setenv("SUDO_USER", "kim")
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "ca", "replace"); err == nil || !strings.Contains(err.Error(), "keysDir is not set") {
		t.Errorf("without keysDir: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, pki.File)
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), `
		INSERT INTO components (id, kind, name, scanners, created_at, joined_at, certificate_expires_at, certificates, removed_at) VALUES
			('cmp_1', 'worker', 'w-2', '{clamav}', now(), now(), now(), '{"last": 7, "current": {"number": 7}}', NULL),
			('cmp_2', 'worker', 'w-1', '{clamav}', now(), NULL, NULL, '{}', NULL),
			('cmp_3', 'worker', 'gone', '{clamav}', now(), now(), now(), '{"last": 3}', now());
		INSERT INTO join_tokens (hash, component_id, created_at, expires_at, used_at) VALUES ('a', 'cmp_1', now(), now(), now()), ('b', 'cmp_2', now(), now() + interval '1 hour', NULL)`); err != nil {
		t.Fatal(err)
	}
	state := func() (s string) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), `SELECT
			(SELECT string_agg(concat_ws(' ', id, joined_at IS NULL, certificate_expires_at IS NULL, certificates), ', ' ORDER BY id) FROM components) || ' tokens ' ||
			(SELECT string_agg(concat_ws(' ', component_id, replaced_at IS NULL), ', ' ORDER BY component_id) FROM join_tokens) || ' events ' ||
			(SELECT count(*) FROM audit_events)`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	// The file cannot be written, so nothing is changed.
	before := state()
	t.Setenv("PACKSTATION_KEYS_DIR", filepath.Join(path, "x"))
	if err := os.WriteFile(path, []byte("lost"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "ca", "replace"); err == nil || !strings.Contains(err.Error(), "keysDir: ") || state() != before {
		t.Errorf("no place for the file: %v, %s", err, state())
	}

	t.Setenv("PACKSTATION_KEYS_DIR", dir) // the file there is broken, and that does not matter
	out, err := run(t, "ca", "replace")
	if want := "created a new internal CA: " + path + "\nRestart packstation serve now. Until then, it uses the old CA.\nThen create a new join token for each worker: w-1, w-2\n"; err != nil || out != want {
		t.Errorf("got %q, %v, want %q", out, err, want)
	}
	if got, want := state(), `cmp_1 t t {"last": 7, "ended": true}, cmp_2 t t {"last": 0, "ended": true}, cmp_3 f f {"last": 3} tokens cmp_1 t, cmp_2 f events 1`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	first, err := pki.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var event string
	if err := conn.QueryRow(t.Context(), "SELECT concat_ws(' ', actor_type, actor_name, action, result, details->>'components', (details->>'expires_at')::timestamptz = $1) FROM audit_events", first.Certificate.NotAfter).Scan(&event); err != nil || event != "operator kim ca.replace ok 2 t" {
		t.Errorf("recorded %q, %v", event, err)
	}
	if _, err := run(t, "ca", "replace"); err != nil {
		t.Fatal(err)
	}
	if second, err := pki.Load(path); err != nil || second.Certificate.Equal(first.Certificate) {
		t.Errorf("the second one is the same CA (%v)", err)
	}
	if _, err := conn.Exec(t.Context(), "UPDATE components SET removed_at = now()"); err != nil {
		t.Fatal(err)
	}
	if out, err := run(t, "ca", "replace"); err != nil || strings.Contains(out, "each worker") {
		t.Errorf("without workers: %q, %v", out, err)
	}
}

func TestCreateCA(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "ca", "create"); err == nil || !strings.Contains(err.Error(), "keysDir is not set") {
		t.Errorf("without keysDir: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, pki.File)
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	if out, err := run(t, "ca", "create"); err != nil || out != "created the internal CA: "+path+"\ncreated the key for local users: "+filepath.Join(dir, "local.key")+"\n" {
		t.Fatalf("the first time: %q, %v", out, err)
	}
	first, err := pki.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	kept := func(what string, args ...string) {
		t.Helper()
		if out, err := run(t, args...); err != nil || !strings.Contains(out, "kept the internal CA: "+path+"\n") {
			t.Errorf("%s: %q, %v", what, out, err)
		}
		if now, err := pki.Load(path); err != nil || !now.Certificate.Equal(first.Certificate) {
			t.Errorf("%s: another CA, %v", what, err)
		}
	}
	kept("again", "ca", "create")
	kept("init after it", "init", "--admin-user", "ada")

	// Workers have certificates of the lost CA, so a new one without a word would only stop them.
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), "INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'w-1', '{clamav}', now())"); err != nil {
		t.Fatal(err)
	}
	kept("with a worker", "ca", "create")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "ca", "create"); err == nil || !strings.Contains(err.Error(), "restore it from your backup") {
		t.Errorf("lost, with a worker: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file was written: %v", err)
	}
}

func TestInitKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if _, err := initKeys(dir, pki.DefaultCALifetime, true); err == nil || !strings.Contains(err.Error(), "restore it from your backup") {
		t.Errorf("components without a CA: %v", err)
	}
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := initKeys(dir, pki.DefaultCALifetime, true); err == nil || !strings.Contains(err.Error(), "keysDir: "+path) {
		t.Errorf("a broken CA: %v", err)
	}
	after, _ := os.ReadFile(path) //nolint:gosec // a file of this test
	if string(after) != "broken" {
		t.Error("init replaced a file")
	}
	if _, err := initKeys(path, pki.DefaultCALifetime, false); err == nil || !strings.Contains(err.Error(), "keysDir") {
		t.Errorf("a file as the directory: %v", err)
	}
}

func TestCreateLocalKey(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	dir := t.TempDir()
	path := filepath.Join(dir, "local.key")
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	t.Setenv("PACKSTATION_INTERNAL_LISTEN", freeAddress(t))
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PACKSTATION_LOCAL_KEY_FILE", filepath.Join(dir, "another.key"))
	if out, err := run(t, "ca", "create"); err != nil || strings.Contains(out, "local users") {
		t.Errorf("with keyFile: %q, %v", out, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("with keyFile, there is a key in keysDir: %v", err)
	}
	t.Setenv("PACKSTATION_LOCAL_KEY_FILE", "")
	if out, err := run(t, "init", "--admin-user", "jane"); err != nil || !strings.Contains(out, "created the key for local users: "+path+"\n") {
		t.Fatalf("init: %q, %v", out, err)
	}
	first, err := local.ReadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the key: %v, %v", info.Mode(), err)
	}
	if out, err := run(t, "ca", "create"); err != nil || !strings.Contains(out, "kept the key for local users: "+path+"\n") {
		t.Errorf("again: %q, %v", out, err)
	}
	if now, err := local.ReadKey(path); err != nil || !bytes.Equal(now, first) {
		t.Errorf("again: another key, %v", err)
	}

	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	for what, change := range map[string]string{
		"a second factor":              "password = 'x', secret = 'x', setup_hash = NULL, setup_expires_at = NULL",
		"a second factor in the setup": "setup_secret = 'x'",
	} {
		if _, err := conn.Exec(t.Context(), "UPDATE local_users SET "+change); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, "ca", "create"); err == nil || !strings.Contains(err.Error(), "restore it from your backup") || !strings.HasSuffix(err.Error(), ": jane") {
			t.Errorf("lost, with %s: %v", what, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("lost, with %s: a file was written: %v", what, err)
		}
		// The way that the error names
		if _, err := run(t, "setup-code", "jane"); err != nil {
			t.Fatal(err)
		}
		if out, err := run(t, "ca", "create"); err != nil || !strings.Contains(out, "created the key for local users") {
			t.Errorf("after a new setup code, with %s: %q, %v", what, out, err)
		}
	}
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "ca", "create"); err == nil || !strings.Contains(err.Error(), "keysDir: "+path) {
		t.Errorf("a broken key: %v", err)
	}
}

func TestInitWithAWorker(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := run(t, "init", "--admin-user", "jane", "--worker", "scanner-1"); err == nil || !strings.Contains(err.Error(), "keysDir") {
		t.Errorf("without keysDir: %v", err)
	}
	dir := t.TempDir()
	t.Setenv("PACKSTATION_KEYS_DIR", dir)
	t.Setenv("PACKSTATION_INTERNAL_LISTEN", freeAddress(t))
	there := filepath.Join(dir, "there")
	if err := os.WriteFile(there, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for what, args := range map[string][]string{
		"a name with a space":   {"--worker", "scanner 1"},
		"an empty name":         {"--worker="},
		"a file, but no worker": {"--join-token-file", filepath.Join(dir, "new")},
		"a file that is there":  {"--worker", "scanner-1", "--join-token-file", there},
	} {
		if out, err := run(t, append([]string{"init", "--admin-user", "jane"}, args...)...); err == nil {
			t.Errorf("%s: %q", what, out)
		}
	}
	if left, _ := os.ReadFile(there); string(left) != "mine" { //nolint:gosec // a file of this test
		t.Errorf("init replaced a file with %q", left)
	}
	var found int
	if err := conn.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM components) + (SELECT count(*) FROM local_users)").Scan(&found); err != nil || found != 0 {
		t.Errorf("the failed attempts left %d rows, %v", found, err)
	}

	joins := func(value, name, scanners string) {
		t.Helper()
		var got string
		hash := sha256.Sum256([]byte(strings.TrimSpace(value)))
		if err := conn.QueryRow(t.Context(), "SELECT c.name || ' ' || array_to_string(c.scanners, ' ') FROM components c JOIN join_tokens t ON t.component_id = c.id WHERE t.hash = $1 AND t.used_at IS NULL AND t.expires_at > now()", hash[:]).Scan(&got); err != nil || got != name+" "+scanners {
			t.Errorf("the join token of %s is for %q, %v", name, got, err)
		}
	}
	out, err := run(t, "init", "--admin-user", "jane", "--worker", "scanner-1")
	if err != nil {
		t.Fatal(err)
	}
	_, value, _ := strings.Cut(out, "join token: ")
	value, _, _ = strings.Cut(value, "\n")
	joins(value, "scanner-1", "clamav")

	if _, err := conn.Exec(t.Context(), "DELETE FROM grants"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "init", "--admin-user", "joe", "--worker", "scanner-1"); err == nil || !strings.Contains(err.Error(), "is registered") {
		t.Errorf("the same name: %v", err)
	}

	// Another policy, and a transaction that fails only at its end
	for _, sql := range []string{
		`INSERT INTO policy_versions (version, document) SELECT version + 1, replace(document, 'default:', E'  second: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: deny}\ndefault:') FROM policy_versions`,
		`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'refused at the end'; END $$`,
		`CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON components DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`,
	} {
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "sub", "join-token")
	if _, err := run(t, "init", "--admin-user", "joe", "--worker", "scanner-2", "--join-token-file", file); err == nil || !strings.Contains(err.Error(), "refused at the end") {
		t.Errorf("a transaction that fails: %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the file of a failed attempt: %v", err)
	}
	if _, err := conn.Exec(t.Context(), "DROP TRIGGER refuse ON components"); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, "init", "--admin-user", "joe", "--worker", "scanner-2", "--join-token-file", file)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(file) //nolint:gosec // a file of this test
	if err != nil {
		t.Fatal(err)
	}
	joins(string(content), "scanner-2", "clamav second")
	if strings.Contains(out, strings.TrimSpace(string(content))) || !strings.Contains(out, file) {
		t.Errorf("with a file: %q", out)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the file: %v", err)
	}
}

func TestTrial(t *testing.T) {
	server, owner := dbtest.Empty(t)
	dir := t.TempDir()
	cert, key, token := filepath.Join(dir, "trial.crt"), filepath.Join(dir, "trial.key"), filepath.Join(dir, "join-token")
	for name, value := range map[string]string{
		"DATABASE_URL": server, "DATABASE_MIGRATION_URL": owner, "KEYS_DIR": dir, "INTERNAL_LISTEN": freeAddress(t), "LOCAL_ENABLED": "true",
		"UI_PUBLIC_URL": "https://localhost:8443", "TLS_CERT_FILE": cert, "TLS_KEY_FILE": key,
	} {
		t.Setenv("PACKSTATION_"+name, value)
	}
	if _, err := run(t, "migrate"); err != nil {
		t.Fatal(err)
	}
	trial := func() (string, error) {
		return run(t, "init", "--trial", "--admin-user", "admin", "--worker", "trial", "--join-token-file", token)
	}
	for name, value := range map[string]string{
		"UI_PUBLIC_URL": "https://localhost.example.org", "OIDC_ISSUER": "https://sso.example.org", "TLS_KEY_FILE": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PACKSTATION_"+name, value)
			if _, err := trial(); err == nil || !strings.Contains(err.Error(), "--trial") {
				t.Errorf("init --trial: %v", err)
			}
		})
	}
	if _, err := os.Stat(cert); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a trial that was refused has a certificate: %v", err)
	}

	out, err := trial()
	if err != nil || !strings.Contains(out, "setup code: ") {
		t.Fatalf("the first start: %q, %v", out, err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	for _, host := range []string{"localhost", "127.0.0.1"} {
		if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
			t.Errorf("the certificate for %s: %v", host, err)
		}
	}
	files := func() (all string) {
		for _, path := range []string{cert, key, token, filepath.Join(dir, "ca.pem"), filepath.Join(dir, "local.key")} {
			content, err := os.ReadFile(path) //nolint:gosec // a file of this test
			if err != nil {
				t.Error(err)
			}
			all += string(content)
		}
		return all
	}
	before := files()

	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	state := func() (s string) {
		if err := conn.QueryRow(t.Context(), "SELECT concat_ws(' ', (SELECT count(*) FROM local_users), (SELECT count(*) FROM components), (SELECT count(*) FROM join_tokens), (SELECT count(*) FROM grants), (SELECT count(*) FROM policy_versions), (SELECT max(setups) FROM local_users))").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	again, err := trial()
	if err != nil || !strings.Contains(again, "setup code: ") || again == out {
		t.Errorf("before the setup: %q, %v", again, err)
	}
	if got := state(); got != "1 1 1 2 1 1" {
		t.Errorf("users, workers, tokens, grants, policies and setup codes: %s", got)
	}
	roles := func() (s string) {
		if err := conn.QueryRow(t.Context(), "SELECT string_agg(coalesce(r.name || ' ' || r.permissions::text, g.role), ', ' ORDER BY g.role) FROM grants g JOIN local_users u USING (user_id) LEFT JOIN roles r ON r.id = g.custom_role WHERE g.expires_at IS NULL").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	const both = "admin, Release own uploads {releases:read,releases:revoke,submissions:read,submissions:reject,submissions:release,submissions:release-own,submissions:retry}"
	if got := roles(); got != both {
		t.Errorf("the roles of the admin: %s", got)
	}
	if _, err := conn.Exec(t.Context(), "UPDATE local_users SET password = 'x', secret = 'x', setup_hash = NULL, setup_expires_at = NULL"); err != nil {
		t.Fatal(err)
	}
	if again, err := trial(); err != nil || !strings.Contains(again, "nothing was changed") {
		t.Errorf("after the setup: %q, %v", again, err)
	}
	if got := state(); got != "1 1 1 2 1 1" {
		t.Errorf("after the setup, there are %s", got)
	}
	if files() != before {
		t.Error("a file has changed")
	}

	// Without an admin, a trial starts again with the role from before, but only if it still allows the same.
	exec := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	next := func(name string) (string, error) { return run(t, "init", "--trial", "--admin-user", name) }
	exec("DELETE FROM grants")
	exec("UPDATE roles SET permissions = array_append(permissions, 'audit:read')")
	if _, err := next("second"); err == nil || !strings.Contains(err.Error(), `"Release own uploads"`) {
		t.Errorf("with a changed role: %v", err)
	}
	if got := state(); got != "1 1 1 0 1 1" {
		t.Errorf("after the refusal, there are %s", got)
	}
	exec("UPDATE roles SET permissions = array_remove(permissions, 'audit:read')")
	if out, err := next("second"); err != nil || !strings.Contains(out, "setup code: ") {
		t.Errorf("with the role from before: %q, %v", out, err)
	}
	if got := roles(); got != both {
		t.Errorf("the roles of the second admin: %s", got)
	}

	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := trial(); err == nil || !strings.Contains(err.Error(), "or neither") {
		t.Errorf("a certificate without its key: %v", err)
	}
}

func TestOnePortEndsTheOther(t *testing.T) {
	lost := errors.New("the port is lost")
	fails := func(context.Context) error { return lost }
	runs := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(10 * time.Second):
			return errors.New("it still runs")
		}
	}
	for _, all := range [][]func(context.Context) error{{fails}, {fails, runs}, {runs, fails}, {runs, runs, fails}} {
		if err := together(t.Context(), all...); err == nil || err.Error() != lost.Error() {
			t.Errorf("got %v", err)
		}
	}
}

func TestReportCA(t *testing.T) {
	now := time.Now()
	ca, err := pki.Create(filepath.Join(t.TempDir(), pki.File), now)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ca.Request()
	if err != nil {
		t.Fatal(err)
	}
	end := ca.Certificate.NotAfter
	signed, err := ca.With(company(t, string(request), now.Add(-time.Hour), end), now)
	if err != nil {
		t.Fatal(err)
	}
	const soon, ended = "level=WARN msg=\"the internal CA ends soon", "level=ERROR msg=\"the internal CA has expired"
	for name, test := range map[string]struct {
		ca    *pki.CA
		now   time.Time
		daily bool
		want  []string // one for each line
	}{
		"good":                        {ca, now, true, nil},
		"91 days left":                {ca, end.AddDate(0, 0, -91), true, nil},
		"89 days left":                {ca, end.AddDate(0, 0, -89), true, []string{soon + ".*run packstation ca renew, .* days_left=89"}},
		"89 days left, signed":        {signed, end.AddDate(0, 0, -89), true, []string{soon + ".*run packstation ca request, .*run packstation ca import, .* days_left=89"}},
		"89 days left, an hour later": {ca, end.AddDate(0, 0, -89), false, nil},
		"at the end":                  {ca, end, false, []string{ended + ".*run packstation ca renew, .*new join token"}},
		"not valid yet":               {ca, now.Add(-time.Hour), false, []string{"level=ERROR msg=\"the certificate of the internal CA does not work.* error=.*not yet valid"}},
	} {
		var log bytes.Buffer
		reportCA(test.ca, test.now, test.daily, slog.New(slog.NewTextHandler(&log, nil)))
		lines := strings.Split(strings.TrimSpace(log.String()), "\n")
		if log.Len() == 0 {
			lines = nil
		}
		ok := len(lines) == len(test.want)
		for i := range lines {
			ok = ok && regexp.MustCompile(test.want[i]).MatchString(lines[i])
		}
		if !ok {
			t.Errorf("%s: got %q, want %q", name, lines, test.want)
		}
	}
}

func TestWatchCA(t *testing.T) {
	server, owner := dbtest.Empty(t)
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	create := func(days int) *pki.CA {
		ca, err := pki.CreateUntil(filepath.Join(t.TempDir(), pki.File), now, now.AddDate(0, 0, days))
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	ca, other := create(1000), create(80)
	if _, err := db.Exec(t.Context(), `
		INSERT INTO components (id, kind, name, scanners, created_at, joined_at, certificate_expires_at, certificates) VALUES
			('cmp_1', 'worker', 'w-2', '{clamav}', now(), now(), now() + interval '1 day', jsonb_build_object('ca', $1::text)),
			('cmp_2', 'worker', 'w-1', '{clamav}', now(), now(), now() + interval '1 day', jsonb_build_object('ca', $1::text))`, fmt.Sprintf("%x", pki.Key(ca.Certificate))); err != nil {
		t.Fatal(err)
	}

	// The end once a day, from the start on. The workers once an hour, but not before they have had the time to connect.
	const rounds = 50
	var log bytes.Buffer
	seen := func(other *pki.CA) (soon, locked []int, waits []time.Duration) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		log.Reset()
		watchCA(ctx, db, other, slog.New(slog.NewTextHandler(&log, nil)), func(d time.Duration) <-chan time.Time {
			if strings.Contains(log.String(), "level=WARN msg=\"the internal CA ends soon") {
				soon = append(soon, len(waits))
			}
			if strings.Contains(log.String(), "create a new join token for each of them.") && strings.Contains(log.String(), "workers=\"[w-1 w-2]\"") {
				locked = append(locked, len(waits))
			}
			log.Reset()
			if waits = append(waits, d); len(waits) == rounds {
				stop()
				return nil
			}
			next := make(chan time.Time, 1)
			next <- now
			return next
		})
		return soon, locked, waits
	}
	soon, locked, waits := seen(other)
	if !slices.Equal(soon, []int{0, 24, 48}) {
		t.Errorf("says in the rounds %v that the CA ends soon", soon)
	}
	if len(locked) != rounds-1 || locked[0] != 1 {
		t.Errorf("names the workers in the rounds %v", locked)
	}
	if waits[0] != 5*time.Minute || slices.ContainsFunc(waits[1:], func(d time.Duration) bool { return d != time.Hour }) {
		t.Errorf("waits %v", waits)
	}
	if soon, locked, _ := seen(ca); soon != nil || locked != nil || log.Len() > 0 {
		t.Errorf("the right CA: %v, %v, %s", soon, locked, &log)
	}

	// A stop is not an error.
	ctx, stop := context.WithCancel(t.Context())
	stop()
	reportWorkers(ctx, db, other, slog.New(slog.NewTextHandler(&log, nil)))
	if log.Len() > 0 {
		t.Errorf("after the stop: %s", &log)
	}
}
