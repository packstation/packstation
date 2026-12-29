package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/database/dbtest"
)

const (
	sourcesPath = "/api/v1/sign-in-sources"
	manager     = "ada:admins"
)

func TestSignInSources(t *testing.T) {
	s := newSite(t)
	l := &ldap{}
	partner := access.Provider{Issuer: "https://partner", Claim: "sub", Prefix: "partner:", Name: "Northwind"}
	user, all := withDirectory(t, s.db, l, access.Provider{Issuer: "i", Name: "Company"}, partner)
	yes, window := true, int64(1800)
	configured := []SignInSource{
		{ID: "default", Kind: KindProvider, Name: "Company", Source: "i", State: InUse, Settings: ProviderSettings{Issuer: "i", Everyone: &yes, UserIDClaim: "sub", GroupsClaim: "groups"}},
		{ID: "partner", Kind: KindProvider, Source: "https://partner", State: NotInUse, Reason: PrefixChanged, Settings: ProviderSettings{Issuer: "https://partner"}},
		{ID: "default", Kind: KindDirectory, Name: "Lab", Source: "d1", State: InUse, Settings: DirectorySettings{
			Addresses: []string{"ldaps://a"}, FailedSignIns: FailedSignIns{3, 3600}, Lockout: &Lockout{5, &window},
		}},
	}
	s.sessions.Directory = all.Has
	s.options.Tokens, s.options.Directories, s.options.SignInSources = tokens{}, all, func() []SignInSource { return configured }
	s.Handler = checkContract(t, Handler(s.options))
	read := func() []map[string]any {
		t.Helper()
		a := call(t, s, manager, "GET", sourcesPath, "")
		if a.Code != http.StatusOK {
			t.Fatalf("%d %s", a.Code, a.Body)
		}
		var items []map[string]any
		for _, i := range a.items() {
			items = append(items, i.(map[string]any))
		}
		return items
	}
	is := func(name string, item map[string]any, want string) {
		t.Helper()
		var fields map[string]any
		if err := json.Unmarshal([]byte(want), &fields); err != nil {
			t.Fatal(err)
		}
		for k, v := range fields {
			got, _ := json.Marshal(item[k])
			if w, _ := json.Marshal(v); string(got) != string(w) {
				t.Errorf("%s: %s is %s, want %s", name, k, got, w)
			}
		}
	}

	expect(t, "without the permission", call(t, s, "bob:devs", "GET", sourcesPath, ""), http.StatusForbidden, "forbidden")
	items := read()
	if len(items) != 3 {
		t.Fatalf("%v", items)
	}
	is("provider", items[0], `{"id":"default","kind":"provider","name":"Company","source":"i","users":2,"state":"in_use","reason":null,"since":null,"without_email":true,"previous_prefix":null}`)
	is("other prefix", items[1], `{"id":"partner","name":null,"users":0,"state":"not_in_use","reason":"prefix_changed","previous_prefix":"","without_email":false}`)
	is("directory", items[2], `{"id":"default","kind":"directory","source":"d1","users":1,"state":"in_use","sessions_end_at":null,"previous_source":null,"without_email":true}`)

	// The end of the sessions is only there during an outage.
	id, _, err := s.sessions.StartDirectory(t.Context(), "d1", user, time.Time{}, "", operator)
	if err != nil {
		t.Fatal(err)
	}
	if a := (jar{sessionCookie: id}).call(t, s, "GET", "/api/v1/me"); a.Code != http.StatusOK || strings.Contains(a.Body.String(), "sign_in_problem") {
		t.Fatalf("a user without the permission: %d %s", a.Code, a.Body)
	}
	is("reachable", read()[2], `{"sessions_end_at":null}`)
	down := time.Now().UTC().Truncate(time.Second)
	here := time.FixedZone("here", 3600)
	configured[2].State, configured[2].Reason, configured[2].Since, configured[2].NextTry, configured[2].Separate = Unreachable, SearchAccount, down.In(here), down.Add(time.Hour).In(here), true
	item := read()[2]
	is("unreachable", item, `{"state":"unreachable","reason":"search_account","since":"`+down.Format(time.RFC3339)+`","next_try_at":"`+down.Add(time.Hour).Format(time.RFC3339)+`","without_email":false}`)
	end, err := time.Parse(time.RFC3339, item["sessions_end_at"].(string))
	if in := time.Until(end); err != nil || in > time.Hour || in < 55*time.Minute {
		t.Errorf("the sessions end at %v, %v", item["sessions_end_at"], err)
	}

	// One address of any user is enough.
	dbtest.AsOwner(t, s.db, "INSERT INTO user_addresses (address, user_id) SELECT 'ada@example.org', id FROM users WHERE issuer = 'i' LIMIT 1")
	is("with an address", read()[0], `{"without_email":false}`)

	// Without the directory and the partner in the configuration, only what has users is left. A single source needs no address.
	configured = configured[:1]
	dbtest.AsOwner(t, s.db, "DELETE FROM user_addresses")
	if items = read(); len(items) != 2 {
		t.Fatalf("removed: %v", items)
	}
	is("the only one", items[0], `{"without_email":false}`)
	is("removed", items[1], `{"id":null,"kind":"directory","name":null,"source":"d1","users":1,"state":"not_in_use","reason":"not_configured","settings":null}`)
}

func TestSourcesInTheList(t *testing.T) {
	name, d2 := "Lab", "d2"
	known := map[string]access.KnownSource{
		"d1":      {Issuer: "d1", Name: &name, Directory: true, Users: 3, Successor: &d2},
		"https:b": {Issuer: "https:b", Users: 1}, "https:a": {Issuer: "https:a", Users: 1}, "https:none": {Issuer: "https:none"},
		"local": {Issuer: "local", Users: 2},
	}
	text := func(all []listedSource) string {
		var s []string
		for _, one := range all {
			line := one.Kind + " " + *one.Source + " " + one.State
			if one.PreviousSource != nil {
				line += " after " + *one.PreviousSource
			}
			s = append(s, line)
		}
		return strings.Join(s, ", ")
	}
	next := []SignInSource{{ID: "default", Kind: KindDirectory, Source: "d2", State: InUse}}
	if got, want := text(listSources(next, known, true)), "directory d2 in_use after d1, local local in_use, directory d1 not_in_use, provider https:a not_in_use, provider https:b not_in_use"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := listSources(nil, known, false)[0]; got.ID != nil || got.State != NotInUse || *got.Reason != reasonNotConfigured {
		t.Errorf("local users are turned off: %+v", got)
	}
	if got := listSources([]SignInSource{{ID: "default", Kind: KindDirectory, State: Unreachable, Reason: NoAnswer}}, nil, false); len(got) != 1 || got[0].Source != nil || got[0].Name != nil {
		t.Errorf("a directory that has never answered: %+v", got)
	}
}

func TestSignInProblem(t *testing.T) {
	s := newSite(t)
	var configured []SignInSource
	s.options.Tokens, s.options.SignInSources = tokens{}, func() []SignInSource { return configured }
	s.Handler = checkContract(t, Handler(s.options))
	problem := func(who string) any {
		t.Helper()
		a := call(t, s, who, "GET", "/api/v1/me", "")
		if a.Code != http.StatusOK {
			t.Fatalf("%d %s", a.Code, a.Body)
		}
		return a.body["sign_in_problem"]
	}
	for _, tt := range []struct {
		states []string
		want   bool
	}{{nil, false}, {[]string{InUse}, false}, {[]string{InUse, Unreachable}, true}, {[]string{NotInUse, InUse}, true}} {
		configured = nil
		for _, state := range tt.states {
			configured = append(configured, SignInSource{State: state})
		}
		if got := problem(manager); got != tt.want {
			t.Errorf("%v: %v", tt.states, got)
		}
	}
	if got := problem("bob:devs"); got != nil {
		t.Errorf("without the permission: %v", got)
	}
}
