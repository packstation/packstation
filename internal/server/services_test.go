package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/network"
	"github.com/packstation/packstation/internal/policy"
)

const services = "/api/v1/service-accounts"

func text(a answer, name string) string { s, _ := a.body[name].(string); return s }

// newAccount creates an account for which ada is responsible.
func newAccount(t *testing.T, h http.Handler, name string) (id string) {
	t.Helper()
	ada := text(call(t, h, "ada:staff", "GET", "/api/v1/me", ""), "id")
	a := call(t, h, admin, "POST", services, fmt.Sprintf(`{"name":%q,"responsible":{"users":[%q]}}`, name, ada))
	expect(t, "create "+name, a, 201, "")
	return text(a, "id")
}

func newToken(t *testing.T, h http.Handler, account, more string) (id, value string) {
	t.Helper()
	a := call(t, h, admin, "POST", services+"/"+account+"/tokens", `{"name":"pipeline"`+more+`}`)
	expect(t, "create token", a, 201, "")
	return text(a, "id"), text(a, "value")
}

func TestServiceAccount(t *testing.T) {
	h, _ := newAPI(t)
	id := newAccount(t, h, "build-server")
	token, value := newToken(t, h, id, "")
	if !strings.HasPrefix(value, "pks_") || len(value) != 47 {
		t.Fatalf("token %q", value)
	}
	me := call(t, h, value, "GET", "/api/v1/me", "")
	expect(t, "me", me, 200, "")
	if me.body["name"] != "build-server" || me.body["source"] != "service" || me.body["id"] != id || fmt.Sprint(me.body["groups"], me.body["permissions"]) != "[] []" {
		t.Errorf("me: %s", me.Body)
	}
	expect(t, "no role", call(t, h, value, "GET", "/api/v1/grants", ""), 403, "forbidden")
	expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"auditor","user_id":%q}`, id)), 201, "")
	for _, role := range []string{"self_release", "automatic_release"} {
		expect(t, role, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"user_id":%q}`, role, id)), 422, "invalid")
	}
	seen := call(t, h, value, "GET", "/api/v1/events?result=refused", "")
	expect(t, "with the role", seen, 200, "")
	if e := seen.items()[0].(map[string]any); e["client_id"] != token || fmt.Sprint(e["actor"]) != fmt.Sprintf("map[id:%s name:build-server source:service type:user username:<nil>]", id) {
		t.Errorf("event: %v", e)
	}
	expect(t, "no session", call(t, h, value, "GET", "/api/v1/session", ""), 404, "not_found")

	read := call(t, h, admin, "GET", services+"/"+id, "")
	if read.body["last_used_at"] == nil || read.body["next_expiry"] == nil || read.body["disabled"] != false || read.body["description"] != nil {
		t.Errorf("account: %s", read.Body)
	}
	list := call(t, h, admin, "GET", services+"/"+id+"/tokens", "").items()
	if one := list[0].(map[string]any); len(list) != 1 || one["state"] != "active" || one["last_used_from"] != "192.0.2.1" || one["destination"] != "central" || fmt.Sprint(one["networks"]) != "[]" {
		t.Errorf("tokens: %v", list)
	}
	if left := time.Until(expiry(t, list[0])); left < 89*24*time.Hour || left > 91*24*time.Hour {
		t.Errorf("ends in %v", left)
	}

	expect(t, "off", call(t, h, admin, "PATCH", services+"/"+id, `{"disabled":true}`), 200, "")
	expect(t, "while it is off", call(t, h, value, "GET", "/api/v1/me", ""), 401, "unauthenticated")
	expect(t, "on", call(t, h, admin, "PATCH", services+"/"+id, `{"disabled":false,"description":"Nightly"}`), 200, "")
	expect(t, "nothing new", call(t, h, admin, "PATCH", services+"/"+id, `{"disabled":false,"description":"Nightly"}`), 200, "")
	expect(t, "on again", call(t, h, value, "GET", "/api/v1/me", ""), 200, "")
	for range 2 {
		expect(t, "revoke", call(t, h, admin, "DELETE", services+"/"+id+"/tokens/"+token, ""), 204, "")
	}
	expect(t, "revoked", call(t, h, value, "GET", "/api/v1/me", ""), 401, "unauthenticated")

	var got []string
	for _, e := range call(t, h, admin, "GET", "/api/v1/events?result=ok&limit=200", "").items() {
		e := e.(map[string]any)
		if action := e["action"].(string); strings.HasPrefix(action, "service_account.") || strings.HasPrefix(action, "token.") {
			got = append(got, action)
		}
	}
	if want := "token.revoke service_account.update service_account.disable token.create service_account.create"; strings.Join(got, " ") != want {
		t.Errorf("events: %v", got)
	}
}

func expiry(t *testing.T, token any) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, token.(map[string]any)["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestServiceAccountInvalid(t *testing.T) {
	h, _ := newAPI(t)
	id := newAccount(t, h, "robot")
	many := `"` + strings.TrimSuffix(strings.Repeat(`g","`, 51), `","`) + `"`
	for _, tt := range []struct {
		method, path, body string
		status             int
		code, field        string
	}{
		{"POST", "", `{"name":"a","responsible":{"groups":[]}}`, 422, "invalid", "responsible"},
		{"POST", "", `{"name":"a"}`, 422, "invalid", "responsible"},
		{"POST", "", `{"name":"A","responsible":{"groups":["g"]}}`, 422, "invalid", "name"},
		{"POST", "", `{"name":"service:a","responsible":{"groups":["g"]}}`, 422, "invalid", "name"},
		{"POST", "", `{"name":"a","description":" x","responsible":{"groups":["g"]}}`, 422, "invalid", "description"},
		{"POST", "", `{"name":"a","responsible":{"groups":["g","local:everyone"]}}`, 422, "invalid", "responsible.groups[1]"},
		{"POST", "", `{"name":"a","responsible":{"groups":["local:none"]}}`, 422, "invalid", "responsible.groups[0]"},
		{"POST", "", `{"name":"a","responsible":{"groups":["service:x"]}}`, 422, "invalid", "responsible.groups[0]"},
		{"POST", "", `{"name":"a","responsible":{"groups":["grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"]}}`, 422, "invalid", "responsible.groups[0]"},
		{"POST", "", `{"name":"a","responsible":{"groups":[""]}}`, 422, "invalid", "responsible.groups[0]"},
		{"POST", "", `{"name":"a","responsible":{"groups":[` + many + `]}}`, 422, "invalid", "responsible.groups"},
		{"POST", "", `{"name":"a","responsible":{"users":[` + many + `]}}`, 422, "invalid", "responsible.users"},
		{"POST", "", `{"name":"a","responsible":{"users":["usr_none"]}}`, 422, "invalid", "responsible.users[0]"},
		{"POST", "", `{"name":"a","responsible":{"users":["` + id + `"]}}`, 422, "invalid", "responsible.users[0]"},
		{"POST", "", `{"name":"robot","responsible":{"groups":["g"]}}`, 409, "already_exists", ""},
		{"GET", "/usr_none", "", 404, "not_found", ""},
		{"PATCH", "/usr_none", `{"disabled":true}`, 404, "not_found", ""},
		{"PATCH", "/" + id, `{}`, 422, "invalid", "description"},
		{"PATCH", "/" + id, `{"name":"other"}`, 422, "invalid", "name"},
		{"PATCH", "/" + id, `{"description":""}`, 422, "invalid", "description"},
		{"PATCH", "/" + id, `{"responsible":{}}`, 422, "invalid", "responsible"},
		{"PATCH", "/" + id, `{"responsible":{"users":["` + id + `"]}}`, 422, "invalid", "responsible.users[0]"},
		{"GET", "/usr_none/tokens", "", 404, "not_found", ""},
		{"POST", "/usr_none/tokens", `{"name":"a"}`, 404, "not_found", ""},
		{"POST", "/" + id + "/tokens", `{"name":""}`, 422, "invalid", "name"},
		{"POST", "/" + id + "/tokens", `{"name":"a\nb"}`, 422, "invalid", "name"},
		{"POST", "/" + id + "/tokens", `{"name":"a","expires_at":"2020-01-01T00:00:00Z"}`, 422, "invalid", "expires_at"},
		{"POST", "/" + id + "/tokens", `{"name":"a","expires_at":"` + time.Now().AddDate(0, 0, 366).Format(time.RFC3339) + `"}`, 422, "invalid", "expires_at"},
		{"POST", "/" + id + "/tokens", `{"name":"a","destination":"plant"}`, 422, "invalid", "destination"},
		{"POST", "/" + id + "/tokens", `{"name":"a","networks":[]}`, 422, "invalid", "networks"},
		{"POST", "/" + id + "/tokens", `{"name":"a","networks":[` + many + `]}`, 422, "invalid", "networks"},
		{"POST", "/" + id + "/tokens", `{"name":"a","networks":["10.0.0.0/8","host"]}`, 422, "invalid", "networks[1]"},
		{"DELETE", "/" + id + "/tokens/tok_none", "", 404, "not_found", ""},
	} {
		a := call(t, h, admin, tt.method, services+tt.path, tt.body)
		what := tt.method + " " + tt.path + " " + tt.body[:min(len(tt.body), 90)]
		expect(t, what, a, tt.status, tt.code)
		if tt.field != "" && !strings.Contains(a.Body.String(), `"field":"`+tt.field+`"`) {
			t.Errorf("%s: %s, want the field %s", what, a.Body, tt.field)
		}
	}
	other := newAccount(t, h, "other")
	token, _ := newToken(t, h, other, "")
	expect(t, "token of another account", call(t, h, admin, "DELETE", services+"/"+id+"/tokens/"+token, ""), 404, "not_found")
	expect(t, "with a key", call(t, h, admin, "POST", services+"/"+id+"/tokens", `{"name":"a"}`, "Idempotency-Key", "k"), 400, "bad_request")
	ends := time.Now().AddDate(0, 0, 364).Format(time.RFC3339)
	newToken(t, h, id, `,"expires_at":"`+ends+`"`)
}

// Whatever is wrong with a token, the caller gets the same answer. The log knows more, but never the value.
func TestServiceTokenRefused(t *testing.T) {
	log := &bytes.Buffer{}
	server, owner := dbtest.Empty(t)
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	asOwner, err := pgxpool.New(t.Context(), owner) // the server itself cannot change a token this way
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(asOwner.Close)
	if _, err := access.Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	proxy, _ := network.Parse("192.0.2.1") // where the tests connect from
	h := checkContract(t, Handler(Options{DB: db, Tokens: tokens{}, Log: slog.New(slog.NewTextHandler(log, nil)), Proxies: []netip.Prefix{proxy}}))
	id := newAccount(t, h, "robot")
	sql := func(query string, args ...any) {
		t.Helper()
		if _, err := asOwner.Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	ok := func(what, value, from string) {
		t.Helper()
		expect(t, what, call(t, h, value, "GET", "/api/v1/me", "", "X-Forwarded-For", from), 200, "")
	}
	refused := func(what, value, from, tokenID, reason string) {
		t.Helper()
		log.Reset()
		a := call(t, h, value, "GET", "/api/v1/me", "", "X-Forwarded-For", from)
		expect(t, what, a, 401, "unauthenticated")
		if a.body["message"] != "You are not signed in. The token or the session is missing, expired or not accepted." {
			t.Errorf("%s: the answer is different: %s", what, a.Body)
		}
		if s := log.String(); !strings.Contains(s, reason) || !strings.Contains(s, "token_id="+tokenID) || len(value) > 8 && strings.Contains(s, value[4:12]) {
			t.Errorf("%s: log %s", what, s)
		}
	}
	token, value := newToken(t, h, id, `,"networks":["10.0.0.0/8","2001:db8::5"]`)
	ok("from the network", value, "10.1.2.3")
	ok("from the address", value, "2001:db8::5")
	refused("from another network", value, "11.0.0.1", token, "not allowed from this address")
	refused("the client wrote the first address itself", value, "10.1.2.3, 11.0.0.1", token, "not allowed from this address")

	token, value = newToken(t, h, id, "")
	ok("from everywhere", value, "11.0.0.1")
	refused("one character is different", value[:46]+map[bool]string{true: "B", false: "A"}[value[46] == 'A'], "", `""`, "not known")
	refused("only the prefix", "pks_", "", `""`, "does not look like one")
	refused("too long", value+"A", "", `""`, "does not look like one")

	sql("UPDATE service_tokens SET destination = 'plant' WHERE id = $1", token)
	refused("for another destination", value, "", token, "another destination")
	sql("UPDATE service_tokens SET destination = 'central', expires_at = now() WHERE id = $1", token)
	refused("expired", value, "", token, "expired")
	sql("UPDATE service_tokens SET expires_at = now() + interval '1 hour' WHERE id = $1", token)
	ok("valid again", value, "")
	if _, err := access.Block(t.Context(), db, id, true, operator); err != nil {
		t.Fatal(err)
	}
	refused("blocked", value, "", token, "is blocked")
	expect(t, "an admin cannot undo a block", call(t, h, admin, "PATCH", services+"/"+id, `{"disabled":false}`), 200, "")
	refused("still blocked", value, "", token, "is blocked")
	if a := call(t, h, admin, "GET", services+"/"+id, ""); a.body["blocked"] != true || a.body["disabled"] != false {
		t.Errorf("account: %s", a.Body)
	}
}

func TestTokenValueIsShownOnce(t *testing.T) {
	log := &bytes.Buffer{}
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	h := checkContract(t, Handler(Options{DB: db, Tokens: tokens{}, Log: slog.New(slog.NewJSONHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))}))
	id := newAccount(t, h, "robot")
	_, value := newToken(t, h, id, "")
	expect(t, "use", call(t, h, value, "DELETE", "/api/v1/grants/grt_1", ""), 403, "forbidden")
	everything := log.String() + dump(t, db)
	for _, path := range []string{services, services + "/" + id, services + "/" + id + "/tokens", "/api/v1/events?limit=200", "/api/v1/users?q=robot"} {
		everything += call(t, h, admin, "GET", path, "").Body.String()
	}
	if !strings.Contains(everything, "robot") || strings.Contains(everything, value) || strings.Contains(everything, value[4:]) {
		t.Error("the value is somewhere, or nothing was looked at")
	}
}

// dump returns all tables as text.
func dump(t *testing.T, db *pgxpool.Pool) string {
	t.Helper()
	var all string
	err := db.QueryRow(t.Context(), `
		SELECT string_agg(query_to_xml(format('SELECT * FROM %I', relname), true, false, '')::text, '')
		FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace`).Scan(&all)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// Before somebody is blocked, the page asks for the accounts that name them.
func TestServiceAccountsOfAResponsibleUser(t *testing.T) {
	h, _ := newAPI(t)
	me := func(who string) string { return text(call(t, h, who, "GET", "/api/v1/me", ""), "id") }
	ada, ben, cleo := me("ada:staff"), me("ben:leads"), me("cleo:leads")
	add := func(name, responsible string) {
		t.Helper()
		expect(t, name, call(t, h, admin, "POST", services, fmt.Sprintf(`{"name":%q,"responsible":%s}`, name, responsible)), 201, "")
	}
	add("first", fmt.Sprintf(`{"users":[%q]}`, ben))
	add("of-ada", fmt.Sprintf(`{"users":[%q]}`, ada))
	add("second", fmt.Sprintf(`{"users":[%q,%q]}`, ada, ben))
	add("by-group", fmt.Sprintf(`{"groups":["leads"],"users":[%q]}`, ada))
	add("third", fmt.Sprintf(`{"groups":["staff"],"users":[%q]}`, ben))
	for user, want := range map[string]string{
		ben:       "third second | first",
		ada:       "by-group second | of-ada",
		cleo:      "", // only through a group
		"leads":   "",
		"usr_no":  "",
		"%25":     "",
		ben[:8]:   "",
		"service": "",
	} {
		var got []string
		for next := services + "?limit=2&responsible_user=" + user; next != ""; {
			a := call(t, h, admin, "GET", next, "")
			expect(t, next, a, 200, "")
			for _, item := range a.items() {
				got = append(got, item.(map[string]any)["name"].(string))
			}
			if next = ""; a.body["next_cursor"] != nil {
				got = append(got, "|")
				next = services + "?limit=2&responsible_user=" + user + "&cursor=" + text(a, "next_cursor")
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", user, got, want)
		}
	}
	expect(t, "empty", call(t, h, admin, "GET", services+"?responsible_user=", ""), 400, "bad_request")
	expect(t, "about oneself", call(t, h, "ben:leads", "GET", services+"?responsible_user="+ben, ""), 403, "forbidden")
}

func TestManyServiceAccountsAndTokens(t *testing.T) {
	h, db := newAPI(t)
	var ids []string
	for i := range 5 {
		ids = append(ids, newAccount(t, h, fmt.Sprintf("robot-%d", i)))
	}
	for path, want := range map[string]int{services: 5, services + "/" + ids[0] + "/tokens": access.MaxTokens} {
		if want > 5 {
			if _, err := db.Exec(t.Context(), `INSERT INTO service_tokens (id, user_id, name, hash, destination, networks, created_at, expires_at)
				SELECT 'tok_' || i, $1, 'n', sha256(i::text::bytea), 'central', '{}', now(), now() + interval '1 day' FROM generate_series(1, 49) i`, ids[0]); err != nil {
				t.Fatal(err)
			}
			token, _ := newToken(t, h, ids[0], "")
			a := call(t, h, admin, "POST", path, `{"name":"one more"}`)
			expect(t, "one more", a, 409, "limit_reached")
			expect(t, "revoke", call(t, h, admin, "DELETE", path+"/"+token, ""), 204, "")
			newToken(t, h, ids[0], "")
			want++
		}
		seen := map[any]bool{}
		for next := path + "?limit=2"; next != ""; {
			a := call(t, h, admin, "GET", next, "")
			expect(t, next, a, 200, "")
			for _, item := range a.items() {
				seen[item.(map[string]any)["id"]] = true
			}
			if next = ""; a.body["next_cursor"] != nil {
				next = path + "?limit=2&cursor=" + a.body["next_cursor"].(string)
			}
		}
		if len(seen) != want {
			t.Errorf("%s: %d, want %d", path, len(seen), want)
		}
	}
	for source, want := range map[string]int{"": 5, "service": 5, "provider": 0, "local": 0} {
		query := "/api/v1/users?q=robot"
		if source != "" {
			query += "&source=" + source
		}
		if a := call(t, h, admin, "GET", query, ""); len(a.items()) != want {
			t.Errorf("%s: %s, want %d", query, a.Body, want)
		}
	}
	expect(t, "unknown source", call(t, h, admin, "GET", "/api/v1/users?q=robot&source=robots", ""), 400, "bad_request")
	// A repeat with the same key creates nothing.
	ada := text(call(t, h, "ada", "GET", "/api/v1/me", ""), "id")
	body := fmt.Sprintf(`{"name":"once","responsible":{"users":[%q]}}`, ada)
	one, two := call(t, h, admin, "POST", services, body, "Idempotency-Key", "k"), call(t, h, admin, "POST", services, body, "Idempotency-Key", "k")
	if expect(t, "repeat", two, 201, ""); one.body["id"] != two.body["id"] {
		t.Errorf("%s and %s", one.Body, two.Body)
	}
}

// An account shows which responsible users are known not to get in any more. Nothing else shows it.
func TestInactiveResponsibleUser(t *testing.T) {
	h, db := newAPI(t)
	ann, _ := withDirectory(t, db, &ldap{}, access.Provider{Issuer: "i"})
	ada := text(call(t, h, "ada:staff", "GET", "/api/v1/me", ""), "id")
	a := call(t, h, admin, "POST", services, fmt.Sprintf(`{"name":"robot","responsible":{"users":[%q,%q]}}`, ada, ann))
	if expect(t, "create", a, 201, ""); t.Failed() {
		return
	}
	account := services + "/" + text(a, "id")
	inactive := func(account map[string]any) string {
		var names []string
		for _, u := range account["responsible"].(map[string]any)["users"].([]any) {
			u := u.(map[string]any)
			if value, ok := u["inactive"]; ok {
				names = append(names, fmt.Sprint(u["id"], " ", value))
			}
		}
		return strings.Join(names, ", ")
	}
	check := func(what, want string) {
		t.Helper()
		one, list := call(t, h, admin, "GET", account, ""), call(t, h, admin, "GET", services, "")
		if expect(t, what, one, 200, ""); inactive(one.body) != want || inactive(list.items()[0].(map[string]any)) != want {
			t.Errorf("%s: want %q, got %s and in the list %s", what, want, one.Body, list.Body)
		}
	}
	check("nobody was asked about ann yet", "")
	for state, want := range map[string]string{"active": "", "must_change": "", "not_found": ann + " true", "disabled": ann + " true", "expired": ann + " true"} {
		if _, err := db.Exec(t.Context(), "INSERT INTO directory_users (user_id, looked_at, state) VALUES ($1, now(), $2) ON CONFLICT (user_id) DO UPDATE SET state = excluded.state", ann, state); err != nil {
			t.Fatal(err)
		}
		check(state, want)
	}
	if _, err := db.Exec(t.Context(), "UPDATE directory_users SET state = 'disabled'"); err != nil {
		t.Fatal(err)
	}
	grant := call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"releaser","group":"staff","uploads_from":{"users":[%q]}}`, ann))
	expect(t, "grant", grant, 201, "")
	for _, other := range []string{"/api/v1/grants", account + "/confirmation"} {
		if got := call(t, h, admin, "GET", other, "").Body.String(); !strings.Contains(got, ann) || strings.Contains(got, "inactive") {
			t.Errorf("%s: %s", other, got)
		}
	}

	expect(t, "another user", call(t, h, admin, "PATCH", account, fmt.Sprintf(`{"responsible":{"users":[%q]}}`, ada)), 200, "")
	check("ann is not responsible any more", "")
	expect(t, "block ada", call(t, h, admin, "PATCH", "/api/v1/users/"+ada, block), 200, "")
	check("blocked", ada+" true")
	expect(t, "unblock ada", call(t, h, admin, "PATCH", "/api/v1/users/"+ada, unblock), 200, "")
	check("unblocked", "")
}

func TestResponsibleGroupIsInUse(t *testing.T) {
	h, db := newAPI(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	group := text(call(t, h, admin, "POST", "/api/v1/groups", `{"name":"local:ops"}`), "id")
	a := call(t, h, admin, "POST", services, `{"name":"robot","description":"d","responsible":{"groups":["local:ops","new"]}}`)
	expect(t, "create", a, 201, "")
	who, _ := json.Marshal(a.body["responsible"])
	if !strings.Contains(string(who), `"kind":"packstation"`) || !strings.Contains(string(who), `"kind":"directory"`) {
		t.Errorf("responsible: %s", who)
	}
	if by := call(t, h, admin, "GET", "/api/v1/groups/"+group, "").body["used_by"]; fmt.Sprint(by) != "[service_account]" {
		t.Errorf("used by %v", by)
	}
	used := call(t, h, admin, "DELETE", "/api/v1/groups/"+group, "")
	if expect(t, "in use", used, 409, "in_use"); !strings.Contains(used.Body.String(), "a service account") {
		t.Errorf("answer: %s", used.Body)
	}
	change := call(t, h, admin, "PATCH", services+"/"+text(a, "id"), `{"responsible":{"groups":["new"]},"description":null}`)
	if expect(t, "change", change, 200, ""); change.body["description"] != nil {
		t.Errorf("account: %s", change.Body)
	}
	expect(t, "not in use any more", call(t, h, admin, "DELETE", "/api/v1/groups/"+group, ""), 204, "")
	last, err := audit.List(t.Context(), db, audit.Filter{Action: "service_account.update"}, nil, 1)
	if err != nil || len(last) != 1 || fmt.Sprint(last[0].Details["responsible_groups"]) != "[new]" {
		t.Errorf("event: %+v, %v", last, err)
	}
}

// Another identity provider has replaced the one from before, so an admin has to confirm who is responsible.
func TestConfirmServiceAccount(t *testing.T) {
	s := newScanning(t)
	s.reasonOptional()
	expect(t, "staff", call(t, s, "ada:staff", "GET", "/api/v1/me", ""), 200, "")
	a := call(t, s, admin, "POST", services, `{"name":"build","responsible":{"groups":["staff"]}}`)
	if expect(t, "create", a, 201, ""); a.body["waiting_for_confirmation"] != false {
		t.Errorf("a new account: %s", a.Body)
	}
	id := text(a, "id")
	file := s.waiting("CLEAN")
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET uploader = $1, uploader_groups = '{}' WHERE id = $2", id, file)
	s.exec("UPDATE service_accounts SET confirmed_at = 'infinity'")
	s.exec("UPDATE groups SET seen = false, orphaned = true WHERE name = 'staff'")

	const reason = `,"reason":"Checked"`
	refused := func(what string) {
		t.Helper()
		if f := s.read("bob:leads", file); f["own_upload"] != true || f["own_upload_reason"] != "service_account_not_confirmed" {
			t.Errorf("%s: %v %v", what, f["own_upload"], f["own_upload_reason"])
		}
		a := s.release("bob:leads", file, toStaff, reason)
		if expect(t, what, a, 403, "own_upload"); !strings.Contains(a.Body.String(), "The service account wasn't confirmed when this file was uploaded. Releasing this file requires the `self_release` role.") {
			t.Errorf("%s: %s", what, a.Body)
		}
	}
	refused("before the confirmation")
	if a := call(t, s, admin, "GET", services, "").items()[0].(map[string]any); a["waiting_for_confirmation"] != true {
		t.Errorf("list: %v", a)
	}

	path := services + "/" + id
	read := func() answer {
		t.Helper()
		a := call(t, s, admin, "GET", path+"/confirmation", "")
		expect(t, "read", a, 200, "")
		return a
	}
	first := read()
	if g := first.body["groups"].([]any)[0].(map[string]any); first.body["waiting"] != true || g["name"] != "staff" || g["seen"] != false || g["members"] != nil {
		t.Errorf("confirmation: %s", first.Body)
	}
	confirm := func(token, version string) answer {
		t.Helper()
		return call(t, s, token, "POST", path+"/confirm", fmt.Sprintf(`{"version":%q}`, version))
	}
	expect(t, "without the permission", confirm("bob:leads", text(first, "version")), 403, "forbidden")
	expect(t, "without the permission to read", call(t, s, "bob:leads", "GET", path+"/confirmation", ""), 403, "forbidden")
	expect(t, "no version", call(t, s, admin, "POST", path+"/confirm", `{}`), 422, "invalid")
	expect(t, "no account", call(t, s, admin, "POST", services+"/usr_none/confirm", `{"version":"x"}`), 404, "not_found")
	expect(t, "no account to read", call(t, s, admin, "GET", services+"/usr_none/confirmation", ""), 404, "not_found")
	expect(t, "somebody signs in", call(t, s, "ada:staff", "GET", "/api/v1/me", ""), 200, "")
	expect(t, "outdated", confirm(admin, text(first, "version")), 409, "responsible_outdated")
	s.exec("INSERT INTO sources (issuer, former_prefix, directory) VALUES ('d1', 'ldap:', true)")
	dbtest.AsOwner(t, s.db, "UPDATE groups SET directory = 'd1' WHERE name = 'staff'")
	if a := confirm(admin, text(read(), "version")); a.Code != 409 || text(a, "code") != "previous_directory" || !strings.Contains(text(a, "message"), "previous directory: staff.") {
		t.Errorf("a group of the previous directory: %d %s", a.Code, a.Body)
	}
	dbtest.AsOwner(t, s.db, "UPDATE groups SET directory = NULL WHERE name = 'staff'")
	now := read()
	if g := now.body["groups"].([]any)[0].(map[string]any); g["seen"] != true {
		t.Errorf("confirmation: %s", now.Body)
	}
	for range 2 {
		if a := confirm(admin, text(now, "version")); a.Code != 200 || a.body["waiting_for_confirmation"] != false {
			t.Errorf("confirm: %d %s", a.Code, a.Body)
		}
	}
	if got := s.value("SELECT count(*)::text FROM audit_events WHERE action = 'service_account.confirm' AND result = 'ok' AND details->>'user_id' = $1", id); got != "1" {
		t.Errorf("%s events", got)
	}
	refused("a file from before the confirmation")
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET created_at = clock_timestamp() WHERE id = $1", file)
	expect(t, "a later file", s.release("bob:leads", file, toStaff, reason), 202, "")
}
