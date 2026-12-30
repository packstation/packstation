package auth_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/auth/authtest"
)

func browser(p *authtest.Provider, allowHTTP bool) *auth.Browser {
	v := auth.New(auth.Config{Issuer: p.URL, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: allowHTTP, Log: slog.New(slog.DiscardHandler)})
	return v.Browser(authtest.ClientID, authtest.Secret, authtest.Redirect, []string{"openid", "groups"})
}

var attempt = auth.Attempt{State: "s", Nonce: "n", Verifier: strings.Repeat("v", 43)}

func TestSignInAndRefresh(t *testing.T) {
	p := authtest.New(t)
	b := browser(p, true)
	if got := b.SignOutURL(); got != "" {
		t.Errorf("sign-out before the provider has answered: %s", got)
	}
	page, err := b.URL(t.Context(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(page)
	if q := u.Query(); q.Get("scope") != "openid groups" || strings.Contains(page, attempt.Verifier) || strings.Contains(page, authtest.Secret) {
		t.Errorf("page: %s", page)
	}
	code, _ := p.SignIn(t, page)
	g, err := b.Finish(t.Context(), code, "", attempt)
	if err != nil || g.Token.Subject != "ada" || g.Token.Name != "Ada" || g.Refresh == "" || g.Token.Expires.IsZero() {
		t.Fatalf("got %+v, %v", g, err)
	}
	if _, err := b.Finish(t.Context(), code, "", attempt); !errors.Is(err, auth.ErrRefused) {
		t.Errorf("a code used twice: %v", err)
	}
	p.Set(func() { p.Access["groups"] = []string{"others"} })
	next, err := b.Refresh(t.Context(), g.Refresh)
	if err != nil || next.Token.Groups[0] != "others" || next.Refresh == g.Refresh {
		t.Errorf("refresh: %+v, %v", next, err)
	}
	if _, err := b.Refresh(t.Context(), g.Refresh); !errors.Is(err, auth.ErrRefused) {
		t.Errorf("an old refresh token: %v", err)
	}
	p.Set(func() { p.NoRefresh = true })
	if same, err := b.Refresh(t.Context(), next.Refresh); err != nil || same.Refresh != next.Refresh {
		t.Errorf("without a new refresh token, the old one stays: %+v, %v", same, err)
	}
	if got := b.SignOutURL(); got != p.URL+"/logout?client_id=ui" {
		t.Errorf("sign-out: %s", got)
	}
}

// Each of these is a token or an answer that does not belong to this sign-in.
func TestSignInRefused(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*authtest.Provider)
		want   error
		text   string
	}{
		"ID token for another application": {func(p *authtest.Provider) { p.ID["aud"] = "other" }, auth.ErrRefused, `the ID token is not accepted: the token is for ["other"], not for clientId "ui"`},
		"ID token of another sign-in":      {func(p *authtest.Provider) { p.ID["nonce"] = "other" }, auth.ErrRefused, "another sign-in"},
		"ID token without nonce":           {func(p *authtest.Provider) { delete(p.ID, "nonce"); p.ID["nonce"] = nil }, auth.ErrRefused, "another sign-in"},
		"ID token of another person":       {func(p *authtest.Provider) { p.ID["sub"] = "eve" }, auth.ErrRefused, "same user ID"},
		"ID token of another issuer":       {func(p *authtest.Provider) { p.ID["iss"] = "https://other" }, auth.ErrRefused, "ID token"},
		"ID token has expired":             {func(p *authtest.Provider) { p.ID["exp"] = 1 }, auth.ErrRefused, "expired"},
		"access token for another API":     {func(p *authtest.Provider) { p.Access["aud"] = "other" }, auth.ErrRefused, `the access token is not accepted: the token is for ["other"], not for one of apiAudiences ["packstation"]`},
		"access token of another issuer":   {func(p *authtest.Provider) { p.Access["iss"] = "https://other" }, auth.ErrRefused, "access token"},
		"the provider refuses":             {func(p *authtest.Provider) { p.Refuse = "invalid_grant" }, auth.ErrRefused, "description of the provider"},
		"the secret is wrong":              {func(p *authtest.Provider) { p.Refuse = "invalid_client" }, auth.ErrUnavailable, "\"invalid_client\", \"description of the provider\". Check clientId, the client secret and scopes"},
		"the provider fails":               {func(p *authtest.Provider) { p.Down = true }, auth.ErrUnavailable, "502"},
		"the page of a firewall":           {func(p *authtest.Provider) { p.Page = 403 }, auth.ErrUnavailable, "403"},
		"the provider is busy":             {func(p *authtest.Provider) { p.Refuse = "temporarily_unavailable" }, auth.ErrUnavailable, "temporarily"},
		"the provider has a problem":       {func(p *authtest.Provider) { p.Refuse = "server_error" }, auth.ErrUnavailable, "the identity provider cannot be used: "},
		"a wrong scope":                    {func(p *authtest.Provider) { p.Refuse = "invalid_scope" }, auth.ErrUnavailable, "invalid_scope"},
		"the client may not do this":       {func(p *authtest.Provider) { p.Refuse = "unsupported_grant_type" }, auth.ErrUnavailable, "unsupported"},
		"another error":                    {func(p *authtest.Provider) { p.Refuse = "interaction_required" }, auth.ErrRefused, "interaction_required"},
		"the provider has gone":            {func(p *authtest.Provider) { p.Close() }, auth.ErrUnavailable, "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			p := authtest.New(t)
			b := browser(p, true)
			page, err := b.URL(t.Context(), attempt)
			if err != nil {
				t.Fatal(err)
			}
			code, _ := p.SignIn(t, page)
			if name == "the provider has gone" {
				tt.change(p)
			} else {
				p.Set(func() { tt.change(p) })
			}
			_, err = b.Finish(t.Context(), code, "", attempt)
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.text) || errors.Is(err, auth.ErrRefused) == errors.Is(err, auth.ErrUnavailable) {
				t.Errorf("got %v, want %v with %q", err, tt.want, tt.text)
			}
			if says := strings.HasPrefix(err.Error(), "the identity provider refused"); says != (name == "the provider refuses" || name == "another error") {
				t.Errorf("who refused: %v", err)
			}
			if strings.Contains(err.Error(), authtest.Secret) || strings.Contains(err.Error(), code) {
				t.Errorf("the error shows a secret: %v", err)
			}
		})
	}
}

func TestAddressesOfTheProvider(t *testing.T) {
	for _, address := range []string{"", "javascript:alert(1)", "ftp://sso/x", "/authorize"} {
		for _, name := range []string{"authorization_endpoint", "token_endpoint", "end_session_endpoint"} {
			p := authtest.New(t)
			p.Discovery = authtest.Claims{name: address}
			b := browser(p, true)
			page, err := b.URL(t.Context(), attempt)
			if name == "end_session_endpoint" {
				if got := b.SignOutURL(); err != nil || got != "" {
					t.Errorf("sign-out at %q: %s, %v", address, got, err)
				}
			} else if !errors.Is(err, auth.ErrUnavailable) {
				t.Errorf("%s %q: %s, %v", name, address, page, err)
			}
		}
	}
	if _, err := browser(authtest.New(t), false).URL(t.Context(), attempt); !errors.Is(err, auth.ErrUnavailable) {
		t.Errorf("http without allowHttp: %v", err)
	}
}

func TestSecretInTheForm(t *testing.T) {
	p := authtest.New(t)
	p.Discovery = authtest.Claims{"token_endpoint_auth_methods_supported": []string{"client_secret_post"}}
	b := browser(p, true)
	page, err := b.URL(t.Context(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := p.SignIn(t, page)
	// The stand-in takes the secret only from the header, so it shows that the header is not used.
	if _, err := b.Finish(t.Context(), code, "", attempt); err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Errorf("got %v", err)
	}
}

// Everybody can make up a code. That must not keep the provider busy, or stop the refresh for people who are signed in.
func TestManySignInsAtOnce(t *testing.T) {
	p := authtest.New(t)
	b := browser(p, true)
	page, err := b.URL(t.Context(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := p.SignIn(t, page)
	g, err := b.Finish(t.Context(), code, "", attempt)
	if err != nil {
		t.Fatal(err)
	}
	var now, busy atomic.Int32
	free := make(chan struct{})
	p.Set(func() {
		p.Hold = func(r *http.Request) {
			if r.FormValue("grant_type") == "authorization_code" {
				now.Add(1)
				<-free
			}
		}
	})
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() {
			if _, err := b.Finish(t.Context(), "invented", "", attempt); errors.Is(err, auth.ErrUnavailable) && strings.Contains(err.Error(), "too many") {
				if busy.Add(1) == 40-16 {
					close(free)
				}
			}
		})
	}
	for now.Load() < 16 {
		time.Sleep(time.Millisecond)
	}
	if _, err := b.Refresh(t.Context(), g.Refresh); err != nil {
		t.Errorf("refresh during the flood: %v", err)
	}
	all.Wait()
	if now.Load() != 16 || busy.Load() != 24 {
		t.Errorf("%d requests to the provider, %d refused", now.Load(), busy.Load())
	}
	p.Set(func() { p.Hold = nil })
	code, _ = p.SignIn(t, page)
	if _, err := b.Finish(t.Context(), code, "", attempt); err != nil {
		t.Errorf("after the flood: %v", err)
	}
}

func TestSignOutWhileConnecting(t *testing.T) {
	p := authtest.New(t)
	b := browser(p, true)
	asked, free := make(chan struct{}), make(chan struct{})
	p.Set(func() { p.Hold = func(*http.Request) { close(asked); <-free } })
	done, got := make(chan struct{}), make(chan string, 1)
	go func() { _, _ = b.URL(t.Context(), attempt); close(done) }()
	<-asked
	go func() { got <- b.SignOutURL() }()
	select {
	case page := <-got:
		if page != "" {
			t.Errorf("page %s before the provider has answered", page)
		}
	case <-time.After(5 * time.Second):
		t.Error("sign-out waits for the provider")
	}
	p.Set(func() { p.Hold = nil })
	close(free)
	<-done
}

// A stranger can use up the fetch of the keys with a token that has an unknown key ID.
func TestNewKeyOfTheProvider(t *testing.T) {
	p := authtest.New(t)
	b := browser(p, true)
	page, err := b.URL(t.Context(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := p.SignIn(t, page)
	g, err := b.Finish(t.Context(), code, "", attempt) // fetches the keys
	if err != nil {
		t.Fatal(err)
	}
	p.Set(func() { p.NewKey(t) })
	next, err := b.Refresh(t.Context(), g.Refresh)
	if !errors.Is(err, auth.ErrUnavailable) || errors.Is(err, auth.ErrRefused) || next.Refresh == "" || next.Refresh == g.Refresh {
		t.Errorf("refresh: %+v, %v", next, err)
	}
	code, _ = p.SignIn(t, page)
	if _, err := b.Finish(t.Context(), code, "", attempt); !errors.Is(err, auth.ErrUnavailable) || errors.Is(err, auth.ErrRefused) {
		t.Errorf("sign-in: %v", err)
	}
}

// With several providers, one could pass on its answer as that of another. The code is not sent then.
func TestIssuerOfTheAnswer(t *testing.T) {
	for name, tt := range map[string]struct {
		always bool // the provider says that it names itself
		issuer func(p *authtest.Provider) string
		err    string
	}{
		"itself":           {false, func(p *authtest.Provider) string { return p.URL }, ""},
		"none":             {false, func(*authtest.Provider) string { return "" }, ""},
		"another":          {false, func(*authtest.Provider) string { return "https://other" }, "another identity provider"},
		"always, itself":   {true, func(p *authtest.Provider) string { return p.URL }, ""},
		"always, but none": {true, func(*authtest.Provider) string { return "" }, "does not name"},
		"always, another":  {true, func(*authtest.Provider) string { return "https://other" }, "another identity provider"},
	} {
		p := authtest.New(t)
		p.Discovery = authtest.Claims{"authorization_response_iss_parameter_supported": tt.always}
		page, err := browser(p, true).URL(t.Context(), attempt)
		if err != nil {
			t.Fatal(err)
		}
		code, _ := p.SignIn(t, page)
		_, err = browser(p, true).Finish(t.Context(), code, tt.issuer(p), attempt) // the server has started again
		if tt.err == "" && err != nil || tt.err != "" && (!errors.Is(err, auth.ErrRefused) || !strings.Contains(err.Error(), tt.err) || p.Asked != 0) {
			t.Errorf("%s: %v, asked %d times", name, err, p.Asked)
		}
	}
}
