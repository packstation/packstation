package server

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/auth/authtest"
	"github.com/packstation/packstation/internal/session"
)

// Whatever is wrong with a token, a cookie or a password, no part of it is in the log.
func TestNoSecretsInTheLog(t *testing.T) {
	s := newLocalSite(t)
	verifiers := func() auth.Verifiers { // as in serve
		return auth.Verifiers{auth.New(auth.Config{Issuer: s.provider.URL, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: s.options.Log})}
	}
	s.options.Tokens = verifiers()
	inner := checkContract(t, Handler(s.options))
	now := time.Now()
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, group, short := strings.Cut(bearer(r), ":")
		if short { // from a helper, such as root:admins
			r.Header.Set("Authorization", "Bearer "+s.provider.Token(authtest.Claims{"iss": s.provider.URL, "aud": "packstation", "sub": name, "groups": []string{group}, "exp": now.Add(time.Hour).Unix()}))
		}
		inner.ServeHTTP(w, r)
	})
	_, setupCode := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, setupCode)
	_, unused := newLocalUser(t, s, "john", "")
	_, service := newToken(t, s, newAccount(t, s, "robot"), "")
	browser := signedInBrowser(t, s)[sessionCookie]

	claims := func(name string, value any) authtest.Claims {
		c := authtest.Claims{"iss": s.provider.URL, "aud": "packstation", "sub": "ada", "exp": now.Add(time.Hour).Unix()}
		c[name] = value
		return c
	}
	good := s.provider.Token(claims("name", "Ada"))
	parts := strings.Split(good, ".")
	head, body, sign := parts[0], parts[1], parts[2]
	header := func(text string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(text)) + "." + body + "." + sign
	}
	expired, foreign := s.provider.Token(claims("exp", now.Add(-time.Hour).Unix())), s.provider.Token(claims("aud", "other"))
	stranger, id := s.provider.Token(claims("iss", "https://other.example")), s.provider.Token(claims("typ", "ID"))
	nobody, later := s.provider.Token(claims("sub", "")), s.provider.Token(claims("nbf", now.Add(time.Hour).Unix()))

	const mistyped = "the wrong words"
	secrets := []string{head, body, sign, expired, foreign, stranger, id, nobody, later, service, browser, unused, password, mistyped}
	quiet := func(what string, do func() answer, status int, line string) {
		t.Helper()
		s.log.Reset()
		if a := do(); a.Code != status {
			t.Errorf("%s: got %d %s, want %d", what, a.Code, a.Body, status)
		}
		log := s.log.String()
		if !strings.Contains(log, line) {
			t.Errorf("%s: %q is not in the log: %s", what, line, log)
		}
		for i, secret := range secrets {
			const part = 10 // characters
			for at := 0; at+part <= len(secret); at++ {
				if strings.Contains(log, secret[at:at+part]) {
					t.Fatalf("%s: a part of secret %d is in the log: %s", what, i, log)
				}
			}
		}
	}
	get := func(headers ...string) func() answer {
		return func() answer { return call(t, s, "", "GET", "/api/v1/me", "", headers...) }
	}

	expect(t, "the token is good", get("Authorization", "Bearer "+good)(), 200, "")
	expect(t, "the session is good", get("Cookie", sessionCookie+"="+browser)(), 200, "")
	expect(t, "the token of the service account is good", get("Authorization", "Bearer "+service)(), 200, "")
	for what, token := range map[string]string{
		"without its end":              good[:len(good)-6],
		"without the signature":        head + "." + body + ".",
		"without the last part":        head + "." + body,
		"only the signature":           sign,
		"a part more":                  good + "." + sign,
		"five parts, as if encrypted":  good + "." + head + "." + sign,
		"parts in another order":       sign + "." + body + "." + head,
		"the signature in the middle":  head + "." + sign + "." + body,
		"the claims at the start":      body + "." + body + "." + sign,
		"twice":                        good + good,
		"in quotes":                    `"` + good + `"`,
		"with the scheme twice":        "Bearer " + good,
		"with a percent sign":          strings.ReplaceAll(good, ".", "%2E"),
		"with a space inside":          head + ". " + body + "." + sign,
		"another signature":            head + "." + body + "." + strings.Split(foreign, ".")[2],
		"another algorithm":            header(`{"alg":"HS256"}`),
		"no algorithm":                 header(`{"alg":"none"}`),
		"an unknown key":               header(`{"alg":"ES256","kid":"other"}`),
		"a header that is no JSON":     header(`{"alg":`),
		"a header with wrong types":    header(`{"alg":1,"kid":[2]}`),
		"a header with a certificate":  header(`{"alg":"ES256","x5c":["MIIB"]}`),
		"a header with a key":          header(`{"alg":"ES256","jwk":{"kty":"oct","k":"AAAA"}}`),
		"expired":                      expired,
		"not valid yet":                later,
		"for another application":      foreign,
		"of another provider":          stranger,
		"an ID token":                  id,
		"without a user":               nobody,
		"service account, cut":         service[:len(service)-3],
		"service account, longer":      service + "abc",
		"service account, other end":   service[:len(service)-4] + "AAAA",
		"service account, upper case":  strings.ToUpper(service[:4]) + service[4:],
		"service account, with dots":   service[:20] + "." + service[20:30] + "." + service[30:],
		"service account, in quotes":   `"` + service + `"`,
		"service account, as a header": service + "." + body + "." + sign,
		"a cookie as a token":          browser,
	} {
		quiet("token "+what, get("Authorization", "Bearer "+token), 401, "sign-in refused")
	}
	for what, value := range map[string]string{
		"without the scheme": good, "for Basic": "Basic " + good, "for another scheme": "Token " + service, "after a tab": "Bearer\t" + good, "after a comma": "Bearer," + good,
	} {
		quiet("header "+what, get("Authorization", value), 401, "sign-in refused")
	}
	for what, value := range map[string]string{
		"without its end": browser[:len(browser)-1], "longer": browser + "A", "a token": good, "a token of a service account": service, "in quotes": `"` + browser + `x"`,
	} {
		quiet("cookie "+what, get("Cookie", sessionCookie+"="+value), 401, "sign-in refused")
	}

	// The code of the identity provider, and what the browser keeps until the answer.
	for what, change := range map[string]func(url.Values, jar){
		"another code":     func(q url.Values, _ jar) { q.Set("code", q.Get("code")+"x") },
		"another verifier": func(_ url.Values, j jar) { mix(j) },
		"another issuer":   func(q url.Values, _ jar) { q.Set("iss", "https://other.example") },
		"no cookie":        func(_ url.Values, j jar) { clear(j) },
		"another state":    func(q url.Values, _ jar) { q.Set("state", q.Get("state")[:8]+"x") },
	} {
		j := jar{}
		u, err := url.Parse(j.start(t, s, "/sign-in"))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		known := len(secrets)
		secrets = append(secrets, q.Get("code"), q.Get("state"))
		for _, value := range j {
			secrets = append(secrets, strings.Split(value, ".")...)
		}
		change(q, j)
		quiet("callback with "+what, func() answer { return j.call(t, s, "GET", callbackPath+"?"+q.Encode()) }, 400, "sign-in refused")
		secrets = secrets[:known]
	}

	post := func(path, body string) func() answer {
		return func() answer { return call(t, s, "", "POST", path, body) }
	}
	quiet("wrong password", post(sessions, credentials("jane", mistyped, otp(t, secret, s.now))), 400, "sign-in refused")
	quiet("wrong code", post(sessions, credentials("jane", password, "000000")), 400, "sign-in refused")
	quiet("a password as the username", post(sessions, credentials(password, mistyped, "000000")), 400, "sign-in refused")
	quiet("wrong setup code", post(setup, fmt.Sprintf(`{"setup_code":%q}`, unused+"x")), 400, "sign-in refused")

	// An error of the database.
	down, err := pgxpool.New(t.Context(), "postgres://u:p@127.0.0.1:1/db")
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	s.options.DB = down
	s.options.Browsers.Sessions = &session.Sessions{Store: session.Database{Pool: down}, Idle: twoHours, Max: twoHours, Refreshers: s.sessions.Refreshers, Log: s.options.Log}
	s.Handler = checkContract(t, Handler(s.options))
	quiet("token without the database", get("Authorization", "Bearer "+good), 503, "request failed")
	quiet("service account without the database", get("Authorization", "Bearer "+service), 503, "request failed")
	quiet("cookie without the database", get("Cookie", sessionCookie+"="+browser), 503, "request failed")
	s.provider.Set(func() { s.provider.Down = true })
	s.options.Tokens = verifiers()
	s.Handler = checkContract(t, Handler(s.options))
	quiet("token without the provider", get("Authorization", "Bearer "+good), 503, "tokens cannot be checked")
}

// mix changes the third part of the cookie of a sign-in, the verifier.
func mix(j jar) {
	for name, value := range j {
		parts := strings.Split(value, ".")
		parts[2] = parts[2][1:] + "A"
		j[name] = strings.Join(parts, ".")
	}
}
