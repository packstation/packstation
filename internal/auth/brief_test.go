package auth

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/trust"
)

// text that an answer can have: long, in lines, and with characters that change the look of a log.
var junk = "\n\x1b[31m<html>\r\n\u202e" + strings.Repeat("\u00e4\n", 200_000)

func legibleAndShort(t *testing.T, name, text string) {
	t.Helper()
	if n := utf8.RuneCountInString(text); n > 1000 || !utf8.ValidString(text) || strings.ContainsFunc(text, legible.Hidden) {
		t.Errorf("%s: %d characters: %.300q", name, n, text)
	}
}

func TestWrongIssuer(t *testing.T) {
	answer := func(status int, kind, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}
	other, _ := json.Marshal(map[string]string{"issuer": "https://other" + junk})
	private := httptest.NewTLSServer(http.NotFoundHandler())
	private.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	defer private.Close()
	for name, tt := range map[string]struct {
		issuer string
		want   []string
		advice string
	}{
		"no such realm":  {answer(404, "application/json", `{"error":"Realm does not exist"}`) + "/realms/mian/", []string{"/realms/mian/.well-known/openid-configuration: 404 Not Found", "Realm does not exist"}, "Check issuer"},
		"a long page":    {answer(404, "text/html", junk), []string{"/.well-known/openid-configuration: 404 Not Found: [31m<html> \u00e4 \u00e4"}, "Check issuer"},
		"a page":         {answer(200, "text/html", junk), []string{"/.well-known/openid-configuration: "}, "Check issuer"},
		"another issuer": {answer(200, "application/json", string(other)), []string{`belongs to the issuer "https://other`}, "Check issuer"},
		"no such host":   {"https://sso.invalid", []string{"https://sso.invalid/.well-known/openid-configuration"}, ""},
		"unknown CA":     {private.URL, []string{private.URL, "certificate signed by unknown authority"}, `Add its CA, see "Trust a private CA" in the guide`},
	} {
		err := New(Config{Issuer: tt.issuer, Audiences: []string{"packstation"}, AllowHTTP: true, Log: slog.New(slog.DiscardHandler)}).Connect(t.Context())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		text := err.Error()
		legibleAndShort(t, name, text)
		for _, want := range tt.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q is missing in %s", name, want, text)
			}
		}
		if got := text[strings.LastIndex(text, ". ")+1:]; tt.advice != "" && strings.TrimSpace(got) != tt.advice {
			t.Errorf("%s: %s", name, text)
		}
		if _, answer, _ := strings.Cut(text, "configuration: "); utf8.RuneCountInString(answer) > maxAnswer+len(". Check issuer") {
			t.Errorf("%s: too much of the answer: %s", name, answer)
		}
		if again := trust.Advise(err); again.Error() != text {
			t.Errorf("%s: the advice is there twice: %v", name, again)
		}
	}
}

func TestTextsFromOutside(t *testing.T) {
	p := newProvider(t)
	log := &strings.Builder{}
	cfg := p.config()
	cfg.Log = slog.New(slog.NewTextHandler(log, nil))
	v := New(cfg)
	encode := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	for name, token := range map[string]string{
		"algorithm":  encode(map[string]string{"alg": junk}) + "." + encode(map[string]string{"iss": p.URL}) + ".AAAA",
		"issuer":     encode(map[string]string{"alg": "ES256"}) + "." + encode(map[string]string{"iss": junk}) + ".AAAA",
		"critical":   encode(map[string]any{"alg": "ES256", "crit": []string{junk}}) + "." + encode(map[string]string{"iss": p.URL}) + ".AAAA",
		"not claims": encode(map[string]string{"alg": "ES256"}) + "." + encode(junk) + ".AAAA",
		"audience":   p.token(t, map[string]any{"aud": junk}),
	} {
		_, err := Verifiers{v}.Verify(t.Context(), token)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		legibleAndShort(t, name, err.Error())
	}

	some := junk[:len(junk)/20] // all keys together may have 1 MB
	p.keys = []any{map[string]any{"kty": some}, map[string]any{"kty": "oct", "k": "AAAA", "kid": some}}
	v = New(cfg)
	if _, err := v.Verify(t.Context(), p.token(t, nil)); err == nil {
		t.Error("no key can be used")
	}
	if n := strings.Count(log.String(), "skipped a key"); n != 2 {
		t.Errorf("%d keys skipped: %.500s", n, log)
	}
	for line := range strings.Lines(log.String()) {
		legibleAndShort(t, "keys", strings.TrimSuffix(line, "\n"))
	}
}
