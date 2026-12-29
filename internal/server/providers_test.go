package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/auth/authtest"
	"github.com/packstation/packstation/internal/session"
)

// withTwoProviders adds a second provider. The IDs are one and two.
func withTwoProviders(t *testing.T) (s *site, two *authtest.Provider) {
	t.Helper()
	s, two = newSite(t), authtest.New(t)
	log := slog.New(slog.NewTextHandler(s.log, nil))
	var all auth.Verifiers
	s.options.Browsers.Providers, s.sessions.Refreshers = nil, map[string]session.Refresher{}
	for id, p := range map[string]*authtest.Provider{"one": s.provider, "two": two} {
		c := auth.Config{Issuer: p.URL, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: log}
		if id == "two" {
			c.Prefix = "two:"
		}
		p.Back = CallbackURL(publicURL, id)
		v := auth.New(c)
		b := v.Browser(authtest.ClientID, authtest.Secret, p.Back, []string{"openid"})
		all, s.sessions.Refreshers[p.URL] = append(all, v), b
		s.options.Browsers.Providers = append(s.options.Browsers.Providers, Provider{id, b})
	}
	s.options.Tokens = all
	s.Handler = checkContract(t, Handler(s.options))
	return s, two
}

// answerOf starts a sign-in at a provider and returns what the provider sends back.
func (j jar) answerOf(t *testing.T, s *site, id string, p *authtest.Provider) url.Values {
	t.Helper()
	a := j.call(t, s, "GET", "/sign-in?provider="+id)
	expect(t, id, a, http.StatusSeeOther, "")
	to := a.Header().Get("Location")
	if u, _ := url.Parse(to); !strings.HasPrefix(to, p.URL+"/authorize?") || u.Query().Get("redirect_uri") != publicURL+"/sign-in/callback/"+id {
		t.Fatalf("%s: sent to %s", id, to)
	}
	code, state := p.SignIn(t, to)
	return url.Values{"code": {code}, "state": {state}}
}

func askedTokens(p *authtest.Provider) (n int) {
	p.Set(func() { n = p.Asked })
	return n
}

func TestTwoProviders(t *testing.T) {
	s, second := withTwoProviders(t)
	for id, p := range map[string]*authtest.Provider{"one": s.provider, "two": second} {
		other := s.provider
		if p == s.provider {
			other = second
		}
		before, j := askedTokens(other), jar{}
		expect(t, id, j.call(t, s, "GET", "/sign-in/callback/"+id+"?"+j.answerOf(t, s, id, p).Encode()), http.StatusSeeOther, "")
		if me := j.call(t, s, "GET", "/api/v1/me"); text(me, "source") != p.URL {
			t.Errorf("%s: %s", id, me.Body)
		}
		s.now = s.now.Add(61 * time.Minute) // the access token has expired
		own := askedTokens(p)
		expect(t, id+", refreshed", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
		if askedTokens(p) != own+1 || askedTokens(other) != before {
			t.Errorf("%s: asked %d times, and the other one %d times", id, askedTokens(p)-own, askedTokens(other)-before)
		}
		for i := range s.options.Browsers.Providers { // nothing that is stored depends on the ID
			s.options.Browsers.Providers[i].ID += "-new"
		}
		out := j.call(t, s, "DELETE", "/api/v1/session", "Sec-Fetch-Site", "same-origin")
		if expect(t, id+", sign out", out, http.StatusOK, ""); !strings.HasPrefix(text(out, "provider_sign_out_url"), p.URL+"/") {
			t.Errorf("%s: %s", id, out.Body)
		}
		for i := range s.options.Browsers.Providers {
			s.options.Browsers.Providers[i].ID = strings.TrimSuffix(s.options.Browsers.Providers[i].ID, "-new")
		}
	}
}

// A second provider is added, and the first one keeps its address without an ID.
func TestSessionAfterAnotherProviderWasAdded(t *testing.T) {
	s, second := newSite(t), authtest.New(t)
	j := signedInBrowser(t, s)
	b := auth.New(auth.Config{Issuer: second.URL, AllowHTTP: true, Log: s.options.Log}).Browser(authtest.ClientID, authtest.Secret, authtest.Redirect, nil)
	s.options.Browsers.Providers = append(s.options.Browsers.Providers, Provider{"two", b})
	s.sessions.Refreshers[second.URL] = b
	expect(t, "with a second one", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
	s.now = s.now.Add(61 * time.Minute) // the access token has expired
	expect(t, "refreshed", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
	if askedTokens(second) != 0 {
		t.Error("the second one was asked")
	}
}

// One provider passes on its answer as that of another, or the other way round. The code must not get to the wrong one.
func TestAnswerOfAnotherProvider(t *testing.T) {
	for name, tt := range map[string]struct {
		path string
		more url.Values
		log  string
	}{
		"at the address of the other one":  {"/sign-in/callback/two", nil, "address of another identity provider"},
		"and with its issuer":              {"/sign-in/callback/two", url.Values{"iss": {"two"}}, "address of another identity provider"},
		"at the address without an ID":     {"/sign-in/callback", nil, "address of another identity provider"},
		"at an address that is not there":  {"/sign-in/callback/three", nil, "address of another identity provider"},
		"with the issuer of the other one": {"/sign-in/callback/one", url.Values{"iss": {"two"}}, "from another identity provider"},
	} {
		t.Run(name, func(t *testing.T) {
			s, second := withTwoProviders(t)
			j := jar{}
			q := j.answerOf(t, s, "one", s.provider)
			if tt.more != nil {
				q.Set("iss", second.URL)
			}
			expect(t, name, j.call(t, s, "GET", tt.path+"?"+q.Encode()), http.StatusBadRequest, "sign_in_failed")
			if !strings.Contains(s.log.String(), tt.log) || j[sessionCookie] != "" || s.count(t) != 0 || askedTokens(s.provider)+askedTokens(second) != 0 {
				t.Errorf("%d sessions, asked %d and %d times, log %s", s.count(t), askedTokens(s.provider), askedTokens(second), s.log)
			}
			expect(t, name+", then at the right one", j.call(t, s, "GET", "/sign-in/callback/one?"+q.Encode()), http.StatusBadRequest, "sign_in_failed")
		})
	}
}

func TestSignInWithoutTheProvider(t *testing.T) {
	s, _ := withTwoProviders(t)
	for _, query := range []string{"", "&provider=three"} {
		j := jar{}
		a := j.call(t, s, "GET", "/sign-in?return_to=/downloads"+query)
		if want := "/sign-in/local?return_to=%2Fdownloads"; a.Header().Get("Location") != want || len(j) != 0 {
			t.Errorf("%q: to %s, cookies %v", query, a.Header().Get("Location"), j)
		}
	}
	s = newSite(t) // with one, there is nothing to choose
	for _, query := range []string{"", "?provider=three"} {
		if a := (jar{}).call(t, s, "GET", "/sign-in"+query); !strings.HasPrefix(a.Header().Get("Location"), s.provider.URL+"/authorize?") {
			t.Errorf("one provider, %q: %d, to %s", query, a.Code, a.Header().Get("Location"))
		}
	}
}
