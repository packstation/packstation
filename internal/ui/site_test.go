package ui_test

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // as in authenticator apps
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/auth/authtest"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/server"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/ui"
)

// asAdmin starts everything behind the pages and signs in.
func asAdmin(t *testing.T) (*pgxpool.Pool, func(method, path, from string, form ...url.Values) (int, string, string)) {
	t.Helper()
	db, provider := dbtest.New(t), authtest.New(t)
	provider.Set(func() { provider.Access["groups"] = []string{"admins"} })
	if _, err := access.Init(t.Context(), db, "admins", audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	tokens := auth.New(auth.Config{Issuer: provider.URL, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: log})
	browser := tokens.Browser(authtest.ClientID, authtest.Secret, authtest.Redirect, []string{"openid"})

	s := httptest.NewUnstartedServer(nil)
	s.StartTLS() // browsers send the session cookie only with TLS
	t.Cleanup(s.Close)
	hsts := time.Hour
	s.Config.Handler = server.Handler(server.Options{
		DB: db, Tokens: tokens, Log: log, HSTSMaxAge: &hsts,
		Browsers: &server.Browsers{PublicURL: s.URL, Providers: []server.Provider{{Browser: browser}}, Sessions: &session.Sessions{
			Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Refreshers: map[string]session.Refresher{provider.URL: browser}, Log: log,
		}},
		Pages: func(api http.Handler) http.Handler { return ui.Handler(api, ui.Options{Zone: time.UTC, Log: log}) },
	})
	client := s.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	do := func(method, path, from string, form ...url.Values) (int, string, string) {
		t.Helper()
		body := ""
		if len(form) > 0 {
			body = form[0].Encode()
		}
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if method == http.MethodPost {
			r.Header.Set("Sec-Fetch-Site", from)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		answer, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Header.Values("Strict-Transport-Security"); len(got) != 1 || got[0] != "max-age=3600" {
			t.Errorf("%s %s: Strict-Transport-Security is %q", method, path, got)
		}
		return res.StatusCode, res.Header.Get("Location"), string(answer)
	}

	_, signIn, _ := do("GET", "/access", "")
	if signIn != "/sign-in?return_to=%2Faccess" {
		t.Fatalf("not signed in: %s", signIn)
	}
	_, page, _ := do("GET", signIn, "")
	code, state := provider.SignIn(t, page)
	status, back, body := do("GET", "/sign-in/callback?"+url.Values{"code": {code}, "state": {state}, "iss": {provider.URL}}.Encode(), "")
	if status != http.StatusSeeOther || back != s.URL+"/access" {
		t.Fatalf("callback: %d %s %s", status, back, body)
	}
	return db, do
}

// seenIn is what the question on this page says, as its form sends it.
func seenIn(page string) string {
	_, seen, _ := strings.Cut(page, `name="seen" value="`)
	seen, _, _ = strings.Cut(seen, `"`)
	return seen
}

// The pages with everything behind them: sign in, change the roles, sign out.
func TestWithTheServer(t *testing.T) {
	db, do := asAdmin(t)
	var status int
	var body string
	const role = "/access/roles/submitter"
	revoke := regexp.MustCompile(`name="revoke" value="([\w-]+)"`)
	if _, _, body = do("GET", role, ""); !strings.Contains(body, `<small>Off</small>`) {
		t.Fatalf("before: %s", body)
	}
	if status, _, body = do("POST", role+"/edit", "same-origin", url.Values{"everyone": {"yes"}}); status != http.StatusConflict {
		t.Fatalf("without the question: %d %s", status, body)
	}
	seen := seenIn(body)
	if status, _, body = do("POST", role+"/edit", "cross-site", url.Values{"everyone": {"yes"}, "seen": {seen}}); status != http.StatusForbidden {
		t.Fatalf("form on another site: %d %s", status, body)
	}
	if status, _, body = do("POST", role+"/edit", "same-origin", url.Values{"everyone": {"yes"}, "seen": {seen}}); status != http.StatusSeeOther {
		t.Fatalf("allow: %d %s", status, body)
	}
	_, _, body = do("GET", role+"/edit?draft=yes&ask=yes", "")
	found := revoke.FindStringSubmatch(body)
	seen = seenIn(body)
	if found == nil || !strings.Contains(body, "<dialog open") {
		t.Fatalf("after: %s", body)
	}
	if status, _, body = do("POST", role+"/edit", "cross-site", url.Values{"revoke": {found[1]}, "seen": {seen}}); status != http.StatusForbidden {
		t.Errorf("form on another site: %d %s", status, body)
	}
	if status, _, body = do("POST", role+"/edit", "same-origin", url.Values{"revoke": {found[1]}, "seen": {seen}}); status != http.StatusSeeOther {
		t.Errorf("revoke: %d %s", status, body)
	}
	if _, _, body = do("GET", role, ""); !strings.Contains(body, `<small>Off</small>`) {
		t.Errorf("still there: %s", body)
	}

	// One click is one request in the audit trail.
	var requests, events int
	err := db.QueryRow(t.Context(), "SELECT count(DISTINCT correlation_id), count(*) FROM audit_events WHERE action IN ('grant.create', 'grant.delete') AND actor_type = 'user'").Scan(&requests, &events)
	if err != nil || requests != 2 || events != 2 {
		t.Errorf("audit trail: %d requests, %d events, %v", requests, events, err)
	}

	if status, _, body = do("POST", "/sign-out", "cross-site"); status != http.StatusForbidden {
		t.Errorf("sign out from another site: %d %s", status, body)
	}
	if status, _, body = do("POST", "/sign-out", "same-origin"); status != http.StatusOK || !strings.Contains(body, "Signed out") {
		t.Errorf("sign out: %d %s", status, body)
	}
	if _, signIn, _ := do("GET", "/access", ""); !strings.HasPrefix(signIn, "/sign-in") {
		t.Errorf("the session goes on: %q", signIn)
	}
}

// The API decides which extra right ends with a change, and the question before it only announces that. So both have to agree.
func TestQuestionAndServerAgree(t *testing.T) {
	db, do := asAdmin(t)
	const night, releaser, own = "night", "releaser", "self_release"
	const change, revoke, revokeAndChange, remove, assign, assignReleaser = "change", "revoke", "revoke and change", "delete", "assign", "assign a releaser"
	const assignTwo, assignThree = "assign with one that keeps the right", "assign with a releaser and one that keeps the right"
	const assignLab, assignHall, assignOwn, assignAuto = "assign for uploads from lab", "assign for uploads from hall", "assign with Own uploads", "assign with Automatic releases"
	type has struct {
		role  string
		ended bool // after all of them were given
		early bool // ended before the next one was given
		limit bool
	}
	reads := []access.Permission{access.SubmissionsRead}
	releases := append(slices.Clone(reads), access.SubmissionsRelease, access.ReleasesRead)
	both := append(slices.Clone(releases), access.SubmissionsReleaseOwn)
	audits := append(slices.Clone(releases), access.AuditRead)
	policy := append(slices.Clone(both), access.PolicyManage)
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	chosen, ends := regexp.MustCompile(`name="group_chosen" value="([^"]*)"`), regexp.MustCompile(`name="ends" value="([^"]*)"`)
	allows := func(p []access.Permission) bool { // Own uploads has an effect with it
		return slices.Contains(p, access.SubmissionsRelease) && !slices.Contains(p, access.SubmissionsReleaseOwn)
	}
	var keeper access.Role // it comes after the others in the form
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
		keeper, err = access.AddRole(t.Context(), tx, access.NewRole{Name: "The last role", Permissions: releases}, by)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for i, tt := range []struct {
		what   string
		before []access.Permission
		has    []has
		do     string
		after  []access.Permission
		gone   bool // Own uploads
	}{
		{"release is taken out", releases, []has{{role: night}, {role: own}}, change, reads, true},
		{"with a limit and without", releases, []has{{role: night}, {role: night, limit: true}, {role: own}}, change, reads, true},
		{"one of the two has ended", releases, []has{{role: night}, {role: night, limit: true, ended: true}, {role: own}}, change, reads, true},
		{"the role has ended", releases, []has{{role: night, ended: true}, {role: own}}, change, reads, true},
		{"a releaser too", releases, []has{{role: night}, {role: releaser}, {role: own}}, change, reads, false},
		{"something else is taken out", audits, []has{{role: night}, {role: own}}, change, releases, false},
		{"release-own is taken out", both, []has{{role: night}, {role: own}}, change, releases, true},
		{"release-own is taken out, a releaser too", both, []has{{role: night}, {role: releaser}, {role: own}}, change, releases, false},
		{"release-own is taken out, a releaser before", both, []has{{role: night}, {role: releaser, ended: true}, {role: own}}, change, releases, true},
		{"both are taken out", both, []has{{role: night}, {role: own}}, change, reads, true},
		{"release is added, a releaser before", reads, []has{{role: releaser, ended: true}, {role: own}, {role: night}}, change, releases, true},
		{"release is added, a releaser before, the role has ended", reads, []has{{role: releaser, ended: true}, {role: own}, {role: night, ended: true}}, change, releases, true},
		{"release is added, the right came first", reads, []has{{role: own}, {role: night}}, change, releases, false},
		{"release is added, the right came first, the role has ended", reads, []has{{role: own}, {role: night, ended: true}}, change, releases, false},
		{"release is added, a releaser before the right", reads, []has{{role: releaser, early: true}, {role: own}, {role: night}}, change, releases, false},
		{"release is taken out, the role had ended before the right", releases, []has{{role: night, early: true}, {role: own}}, change, reads, false},
		{"audit is added to a role that has ended", releases, []has{{role: night, ended: true}, {role: own}}, change, audits, false},
		{"release-own is added", releases, []has{{role: night}, {role: own}}, change, both, true},
		{"revoked", releases, []has{{role: night}, {role: own}}, revoke, nil, true},
		{"revoked, both", both, []has{{role: night}, {role: own}}, revoke, nil, true},
		{"revoked, both, a releaser too", both, []has{{role: night}, {role: releaser}, {role: own}}, revoke, nil, false},
		{"revoked after it has ended", releases, []has{{role: night, ended: true}, {role: own}}, revoke, nil, true},
		{"revoked, with another limit too", releases, []has{{role: night}, {role: night, limit: true}, {role: own}}, revoke, nil, false},
		{"revoked, without files", reads, []has{{role: night}, {role: own}}, revoke, nil, false},
		{"one revoked, release-own is taken out", both, []has{{role: night}, {role: night, limit: true}, {role: own}}, revokeAndChange, releases, true},
		{"one revoked, release is taken out", releases, []has{{role: night}, {role: night, limit: true}, {role: own}}, revokeAndChange, reads, true},
		{"one revoked, release-own is added", releases, []has{{role: night}, {role: night, limit: true}, {role: own}}, revokeAndChange, both, true},
		{"one revoked, release is added", reads, []has{{role: night}, {role: night, limit: true}, {role: own}}, revokeAndChange, releases, false},
		{"one revoked, something else is taken out", audits, []has{{role: night}, {role: night, limit: true}, {role: own}}, revokeAndChange, releases, false},
		{"one revoked, release-own is taken out, a releaser too", both, []has{{role: night}, {role: night, limit: true}, {role: releaser}, {role: own}}, revokeAndChange, releases, false},
		{"revoked, release-own is taken out", both, []has{{role: night}, {role: own}}, revokeAndChange, releases, true},
		{"deleted after it has ended", releases, []has{{role: night, ended: true}, {role: own}}, remove, nil, true},
		{"deleted, it had ended before the right", releases, []has{{role: night, early: true}, {role: own}}, remove, nil, false},
		{"deleted after it has ended, both", both, []has{{role: night, ended: true}, {role: own}}, remove, nil, true},
		{"deleted after it has ended, a releaser too", releases, []has{{role: night, ended: true}, {role: releaser}, {role: own}}, remove, nil, false},
		{"assigned again", both, []has{{role: night, limit: true}, {role: own}}, assign, nil, true},
		{"assigned after it has ended", both, []has{{role: night, ended: true}, {role: own}}, assign, nil, true},
		{"assigned, it had ended before the right", both, []has{{role: night, early: true}, {role: own}}, assign, nil, false},
		{"assigned after it has ended, without the tick", releases, []has{{role: night, ended: true}, {role: own}}, assign, nil, true},
		{"assigned after it has ended, with the tick", releases, []has{{role: night, ended: true}, {role: own}}, assignOwn, nil, false},
		{"assigned, the same is there", both, []has{{role: night}, {role: own}}, assign, nil, false},
		{"assigned, the same is there, Automatic releases is new", policy, []has{{role: night}, {role: own}}, assignAuto, nil, false},
		{"assigned, the same limit is there", both, []has{{role: night, limit: true}, {role: own}}, assignLab, nil, false},
		{"assigned, the same limit has ended", both, []has{{role: night, limit: true, ended: true}, {role: own}}, assignLab, nil, true},
		{"assigned, another limit is there", both, []has{{role: night, limit: true}, {role: own}}, assignHall, nil, true},
		{"assigned for some, it is there for all", both, []has{{role: night}, {role: own}}, assignLab, nil, true},
		{"assigned, a releaser too", both, []has{{role: night, limit: true}, {role: releaser}, {role: own}}, assign, nil, false},
		{"assigned for the first time", both, []has{{role: own}}, assign, nil, false},
		{"releaser assigned after it has ended", releases, []has{{role: night, ended: true}, {role: own}}, assignReleaser, nil, true},
		{"releaser assigned after it has ended, both", both, []has{{role: night, ended: true}, {role: own}}, assignReleaser, nil, true},
		{"assigned with one that keeps the right, which came first", both, []has{{role: own}}, assignTwo, nil, true},
		{"assigned with one that keeps the right, without files", reads, []has{{role: own}}, assignTwo, nil, false},
		{"assigned with one that keeps the right, it has ended", releases, []has{{role: night, ended: true}, {role: own}}, assignTwo, nil, true},
		{"assigned with one that keeps the right, it is there", both, []has{{role: night}, {role: own}}, assignTwo, nil, true},
		{"assigned with one that keeps the right, a releaser too", both, []has{{role: releaser}, {role: own}}, assignTwo, nil, false},
		{"assigned with a releaser first", both, []has{{role: own}}, assignThree, nil, false},
		{"assigned with a releaser first, it has ended", both, []has{{role: night, ended: true}, {role: own}}, assignThree, nil, true},
		{"assigned, without files", reads, []has{{role: releaser, ended: true}, {role: own}}, assign, nil, false},
	} {
		name, group := fmt.Sprintf("Role %02d", i), fmt.Sprintf("group-%02d", i)
		var role access.Role
		var first string
		err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
			role, err = access.AddRole(t.Context(), tx, access.NewRole{Name: name, Permissions: tt.before}, by)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		var ended []string
		for _, h := range tt.has { // each in its own transaction, so that they have their own times
			n := access.NewGrant{Role: h.role, Group: group}
			if h.role == night {
				n.Role = role.ID
			}
			if h.limit {
				n.Limit = &access.Limit{Groups: []string{"lab"}}
			}
			var g access.Grant
			if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) { g, err = access.AddGrant(t.Context(), tx, n, by); return err }); err != nil {
				t.Fatalf("%s: %v", tt.what, err)
			}
			if h.role == night && first == "" {
				first = g.ID
			}
			if h.ended {
				ended = append(ended, g.ID)
			}
			if h.early {
				if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE id = $1", g.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE id = ANY ($1)", ended); err != nil {
			t.Fatal(err)
		}

		path := "/access/roles/" + role.ID
		draft := url.Values{"name": {name}, "what": {""}, "version": {"1"}}
		for _, p := range tt.after {
			draft.Add("can", string(p))
		}
		var status int
		var page, to string
		var save func() (int, string, string)
		switch tt.do {
		case change:
			_, _, page = do("GET", path+"/edit?draft=yes&ask=yes&"+draft.Encode(), "")
			draft.Set("seen", seenIn(page))
			save = func() (int, string, string) { return do("POST", path+"/edit", "same-origin", draft) }
		case revoke, revokeAndChange:
			draft.Set("revoke", first)
			if tt.do == revoke {
				for _, p := range tt.before {
					draft.Add("can", string(p))
				}
			}
			_, _, page = do("GET", path+"/edit?draft=yes&ask=yes&"+draft.Encode(), "")
			draft.Set("seen", seenIn(page))
			save = func() (int, string, string) { return do("POST", path+"/edit", "same-origin", draft) }
		case remove:
			_, _, page = do("GET", path+"?delete", "")
			save = func() (int, string, string) { return do("POST", path+"/delete", "same-origin", url.Values{}) }
		default: // assign
			give := role.ID
			if tt.do == assignReleaser {
				give = releaser
			}
			var id string
			if err := db.QueryRow(t.Context(), "SELECT id FROM groups WHERE name = $1", group).Scan(&id); err != nil {
				t.Fatal(err)
			}
			_, _, page = do("GET", "/access/new?group="+id+"&role="+give, "")
			found := chosen.FindStringSubmatch(page)
			if found == nil {
				t.Fatalf("%s: the group is not in the form: %s", tt.what, page)
			}
			form := url.Values{"kind": {"group"}, "group_chosen": {html.UnescapeString(found[1])}, "role": {give}, "version." + role.ID: {"1"}}
			if tt.do == assignTwo || tt.do == assignThree {
				// As if the group was typed: this person has not seen a tick, so its absence revokes nothing.
				form.Set("group_chosen", regexp.MustCompile(`,"own":"[^"]*"`).ReplaceAllString(form.Get("group_chosen"), ""))
				form.Add("role", keeper.ID)
				form.Set("version."+keeper.ID, "1")
			}
			if tt.do == assignThree {
				form.Add("role", releaser)
			}
			for what, field := range map[string]string{assignOwn: "own", assignAuto: "auto"} {
				if tt.do == what {
					form.Set(field, "yes")
				}
			}
			for what, from := range map[string]string{assignLab: "lab", assignHall: "hall"} {
				if tt.do == what {
					form.Set("limit", "some")
					form.Set("from_chosen", `{"group":true,"id":"`+from+`","title":"`+from+`"}`)
				}
			}
			status, to, page = do("POST", "/access/new", "same-origin", form)
			if seen := ends.FindStringSubmatch(page); status == http.StatusConflict && seen != nil {
				form.Set("ends", seen[1])
				save = func() (int, string, string) { return do("POST", "/access/new", "same-origin", form) }
			}
		}
		var question string
		if strings.HasPrefix(tt.do, assign) {
			_, question, _ = strings.Cut(page, "Not saved yet")
			question, _, _ = strings.Cut(question, "</dl>")
		} else {
			if _, question, _ = strings.Cut(page, "<dialog open"); question == "" {
				t.Errorf("%s: there is no question", tt.what)
			}
			question, _, _ = strings.Cut(question, "</dialog>")
		}
		if says := strings.Contains(question, "Own uploads") && !strings.Contains(question, "Own uploads starts to work"); says != tt.gone {
			t.Errorf("%s: the question says that the right ends: %v, want %v", tt.what, says, tt.gone)
		}
		if tt.do == change || tt.do == revokeAndChange {
			var before, after bool
			skip := tt.do == revokeAndChange // the first one is revoked
			for _, h := range tt.has {
				if h.ended || h.early || h.role == own {
					continue
				}
				before = before || h.role == releaser || allows(tt.before)
				if h.role == night && skip {
					skip = false
					continue
				}
				after = after || h.role == releaser || allows(tt.after)
			}
			if says, want := strings.Contains(question, "Own uploads starts to work"), !before && after && !tt.gone; says != want {
				t.Errorf("%s: the question says that the right starts to work: %v, want %v", tt.what, says, want)
			}
		}
		if n := strings.Count(question, "Own uploads"); n > 1 {
			t.Errorf("%s: the question names the right %d times", tt.what, n)
		}
		if save != nil {
			status, to, page = save()
		}
		if status != http.StatusSeeOther && !strings.Contains(page, "already has the role") {
			t.Fatalf("%s: %d %s", tt.what, status, page)
		}
		var left bool
		if err := db.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM grants WHERE role = 'self_release' AND group_name = $1)", group).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if roles := map[string]int{assignTwo: 2, assignThree: 3}[tt.do]; roles > 0 {
			// Each new role has an event of its own, and all of one click are one request.
			var given, requests int
			err := db.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT correlation_id) FROM audit_events
				WHERE action = 'grant.create' AND actor_type = 'user' AND details->>'group' = $1`, group).Scan(&given, &requests)
			if tt.what == "assigned with one that keeps the right, it is there" {
				roles--
			}
			if err != nil || given != roles || requests != 1 {
				t.Errorf("%s: %d events of %d requests, %v", tt.what, given, requests, err)
			}
			if !strings.HasPrefix(to, "/access/groups/") || strings.Count(to, "given=") != roles {
				t.Errorf("%s: to %q", tt.what, to)
			}
		}
		if left == tt.gone {
			t.Errorf("%s: the right has ended: %v, want %v", tt.what, !left, tt.gone)
		}
	}
}

// otp is what an authenticator app shows.
func otp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1e6)
}

// A local user sets up the account and signs in with the pages only, without an identity provider and through a proxy.
func TestLocalUserWithTheServer(t *testing.T) {
	db := dbtest.New(t)
	source := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	_, setupCode, err := access.InitLocal(t.Context(), db, access.NewLocalUser{Username: "jane"}, source)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	now := time.Now()
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	t.Cleanup(s.Close)
	sessions := &session.Sessions{Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Log: log, Local: true}
	users, err := local.New(db, sessions, []byte(strings.Repeat("k", 32)), "packstation.example", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Handler = server.Handler(server.Options{
		DB: db, Log: log, Local: users, Proxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Browsers: &server.Browsers{PublicURL: s.URL, Sessions: sessions},
		Pages:    func(api http.Handler) http.Handler { return ui.Handler(api, ui.Options{Zone: time.UTC, Log: log}) },
	})
	client := s.Client()
	if client.Jar, err = cookiejar.New(nil); err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path, from string, form url.Values) (int, string, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"Accept": "text/html", "Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": from, "X-Forwarded-For": "192.0.2.7"} {
			r.Header.Set(name, value)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header.Get("Location"), string(body)
	}
	cookies := func() (names []string) {
		u, _ := url.Parse(s.URL)
		for _, c := range client.Jar.Cookies(u) {
			names = append(names, c.Name)
		}
		slices.Sort(names)
		return names
	}

	if _, to, _ := do("GET", "/access", "none", nil); to != "/sign-in/local?return_to=%2Faccess" {
		t.Fatalf("not signed in: %s", to)
	}
	status, _, page := do("POST", "/setup", "same-origin", url.Values{"setup_code": {setupCode}})
	uri := regexp.MustCompile(`name="uri" value="([^"]+)"`).FindStringSubmatch(page)
	if status != http.StatusOK || uri == nil {
		t.Fatalf("setup: %d %s", status, page)
	}
	address := html.UnescapeString(uri[1])
	secret, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	const password = "correct horse battery"
	finish := url.Values{"setup_code": {setupCode}, "password": {password}, "code": {"0"}, "uri": {address}}
	if status, _, page = do("POST", "/setup/finish", "same-origin", finish); status != http.StatusUnprocessableEntity || !strings.Contains(page, uri[1]) {
		t.Errorf("wrong code: %d %s", status, page)
	}
	finish.Set("code", otp(t, secret.Query().Get("secret"), now))
	if status, to, page := do("POST", "/setup/finish", "same-origin", finish); status != http.StatusSeeOther || to != "/setup/done" {
		t.Fatalf("finish: %d %s %s", status, to, page)
	}
	if got := cookies(); !slices.Equal(got, []string{"__Host-packstation-known"}) {
		t.Errorf("cookies after the setup: %v", got)
	}

	now = now.Add(time.Minute)
	in := url.Values{"username": {"jane"}, "password": {"wrong"}, "code": {otp(t, secret.Query().Get("secret"), now)}, "return_to": {"/access"}}
	if status, _, page = do("POST", "/sign-in/local", "same-origin", in); status != http.StatusBadRequest || !strings.Contains(page, "Not signed in") {
		t.Errorf("wrong password: %d %s", status, page)
	}
	in.Set("password", password)
	if status, _, _ = do("POST", "/sign-in/local", "cross-site", in); status != http.StatusForbidden {
		t.Errorf("form on another site: %d", status)
	}
	if status, to, page := do("POST", "/sign-in/local", "same-origin", in); status != http.StatusSeeOther || to != "/access" {
		t.Fatalf("sign in: %d %s %s", status, to, page)
	}
	if got := cookies(); !slices.Equal(got, []string{"__Host-packstation", "__Host-packstation-known"}) {
		t.Errorf("cookies after the sign-in: %v", got)
	}
	if status, _, page = do("GET", "/access", "same-origin", nil); status != http.StatusOK || !strings.Contains(page, "jane") {
		t.Errorf("signed in: %d %s", status, page)
	}

	// The address of the browser, and not of the proxy, is in the audit trail.
	var refused, signedIn int
	err = db.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE result = 'refused'), count(*) FILTER (WHERE result <> 'refused')
		FROM audit_events WHERE action = 'session.create' AND source_ip = '192.0.2.7'`).Scan(&refused, &signedIn)
	if err != nil || refused != 1 || signedIn != 1 {
		t.Errorf("audit trail: %d refused, %d signed in, %v", refused, signedIn, err)
	}

	if status, _, page = do("POST", "/sign-out", "same-origin", nil); status != http.StatusOK || !strings.Contains(page, `href="/sign-in/local?return_to=%2F"`) {
		t.Errorf("sign out: %d %s", status, page)
	}
	if got := cookies(); !slices.Equal(got, []string{"__Host-packstation-known"}) {
		t.Errorf("cookies after the sign-out: %v", got)
	}
}
