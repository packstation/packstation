package local

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestCheckPassword(t *testing.T) {
	for password, want := range map[string]string{
		"correct horse battery":           "",
		"eleven char":                     "Use 12",
		"            ":                    "",
		strings.Repeat("a\u0308", 11):     "Use 12", // 22 code points, but 11 characters
		strings.Repeat("\u00e4b", 6):      "",
		strings.Repeat("x\U0001F600", 64): "",
		strings.Repeat("x\U0001F600", 65): "Use 12",
		"Qwerty123456":                    "too common",
		"1QAZ2wsx3edc":                    "too common",
		"my name is JANE.D okay":          "username",
	} {
		if got := checkPassword(password, "jane.d"); got == "" != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", password, got, want)
		}
	}
	if got := checkPassword("just a password", "a"); got != "" {
		t.Errorf("a username of one letter: %s", got)
	}
}

func TestPasswordHash(t *testing.T) {
	stored := hashPassword("caf\u00e9 au lait 12")
	if !strings.HasPrefix(stored, "$argon2id$v=19$m=19456,t=2,p=1$") || stored == hashPassword("caf\u00e9 au lait 12") {
		t.Errorf("stored as %s", stored)
	}
	for password, want := range map[string]bool{"caf\u00e9 au lait 12": true, "cafe\u0301 au lait 12": true, "cafe au lait 12": false, "": false} {
		if got, err := samePassword(password, stored); err != nil || got != want {
			t.Errorf("%q: %v, %v", password, got, err)
		}
	}
	for _, broken := range []string{"", "x", "$argon2i$v=19$m=19456,t=2,p=1$AAAA$AAAA", stored[:len(stored)-4], strings.Replace(stored, "v=19", "v=16", 1), strings.Replace(stored, "m=", "x=", 1)} {
		if got, err := samePassword("caf\u00e9 au lait 12", broken); err == nil || got {
			t.Errorf("%q was read", broken)
		}
	}
}

// The values are from RFC 6238, appendix B, without the first two digits.
func TestCodes(t *testing.T) {
	secret := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := codeAt(secret, at/codeTime); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
	}
	now := time.Unix(59, 0) // step 1
	for name, tt := range map[string]struct {
		code string
		used int64
		want int64
	}{
		"now":            {"287082", 0, 1},
		"with a space":   {" 287 082", 0, 1},
		"used":           {"287082", 1, 0},
		"a step ago":     {codeAt(secret, 0), -1, 0},
		"next":           {codeAt(secret, 2), 1, 2},
		"two steps away": {codeAt(secret, 3), 0, 0},
		"empty":          {"", 0, 0},
		"wrong":          {"287083", 0, 0},
	} {
		if step, ok := matchCode(secret, tt.code, tt.used, now); step != tt.want || ok != (tt.want != 0 || name == "a step ago") {
			t.Errorf("%s: step %d, %v", name, step, ok)
		}
	}
	if got := secretURI(secret, "packstation.example.org", "jane"); got != "otpauth://totp/packstation.example.org:jane?issuer=packstation.example.org&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Error(got)
	}
}

func TestAttempts(t *testing.T) {
	now := time.Unix(1e9, 0)
	a := attempts{now: func() time.Time { return now }, all: map[key]*failed{}}
	try := func(name, ip string, want time.Duration) {
		t.Helper()
		if got := a.waiting(limits(name, ip)); got != want {
			t.Errorf("%s from %s has to wait %v, want %v", name, ip, got, want)
		}
		if got := a.begin(limits(name, ip)); got != want {
			t.Errorf("%s from %s: begin says %v, want %v", name, ip, got, want)
		}
	}
	for range 5 {
		try("jane", "10.0.0.1", 0)
	}
	for _, wait := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 320 * time.Second, 640 * time.Second, 15 * time.Minute, 15 * time.Minute} {
		try("jane", "10.0.0.1", wait)
		try("jane", "::ffff:10.0.0.1", wait)
		now = now.Add(wait - time.Second)
		try("jane", "10.0.0.1", time.Second)
		now = now.Add(time.Second)
		try("jane", "10.0.0.1", 0)
	}
	try("jane", "10.0.0.2", 0)
	try("eve", "10.0.0.1", 0)
	now = now.Add(maxWait + forgetAfter + time.Second)
	for range 5 {
		try("jane", "10.0.0.1", 0)
	}

	for i := range 5 {
		try("v6", fmt.Sprintf("2001:db8:1:2:%d::1", i), 0)
	}
	try("v6", "2001:db8:1:2::9", 5*time.Second)
	try("v6", "2001:db8:1:3::1", 0)

	for range 4 {
		try("kim", "10.0.0.3", 0)
	}
	try("kim", "10.0.0.3", 0)
	a.succeeded(limits("kim", "10.0.0.3"))
	for range 5 {
		try("kim", "10.0.0.3", 0)
	}

	// From many networks, more attempts are free, because a stranger could keep somebody out this way.
	for i := range 50 {
		try("bob", fmt.Sprintf("10.1.%d.1", i), 0)
	}
	try("bob", "10.2.0.1", 5*time.Second)
	now = now.Add(5 * time.Second)
	try("bob", "10.2.0.1", 0)
	a.succeeded(limits("bob", "10.2.0.1"))
	if f := a.all[limits("bob", "")[1].key]; f.n != freeAttemptsAll {
		t.Errorf("after a sign-in, %d attempts from other networks count, want %d", f.n, freeAttemptsAll)
	}
	try("bob", "10.2.0.1", 0) // a sign-in that worked leaves no wait
	try("bob", "10.3.0.1", 10*time.Second)

	// One password for many usernames.
	for i := range 100 {
		try(fmt.Sprint("user-", i), "10.4.0.1", 0)
	}
	try("another", "10.4.0.1", 5*time.Second)
	try("another", "10.4.0.2", 0)
	now = now.Add(5 * time.Second)
	for range 3 { // colleagues who can sign in
		try("ada", "10.4.0.1", 0)
		a.succeeded(limits("ada", "10.4.0.1"))
	}
	try("eve", "10.4.0.1", 0)
	try("ada", "10.4.0.1", 10*time.Second)

	// Sign-ins that work do not keep old failed ones alive.
	now = now.Add(time.Minute)
	for range 3 {
		now = now.Add(forgetAfter / 2)
		a.begin(limits("ada", "10.4.0.1"))
		a.succeeded(limits("ada", "10.4.0.1"))
	}
	if a.begin(limits("ada", "10.4.0.1")); a.all[limits("ada", "10.4.0.1")[2].key].n != 1 {
		t.Error("failed attempts from this network still count")
	}

	// A server that could not check an attempt takes it back.
	for range 20 {
		try("lea", "10.5.0.1", 0)
		a.undo(limits("lea", "10.5.0.1"))
	}
	for range 5 {
		try("lea", "10.5.0.1", 0)
	}
	a.undo(limits("lea", "10.5.0.1"))
	try("lea", "10.5.0.1", 0)

	// A few passwords an hour lead to a wait, too.
	for i := range 50 {
		if i%10 == 0 {
			now = now.Add(forgetAfter + time.Second)
		}
		try("slow", fmt.Sprintf("10.6.%d.1", i%10), 0)
	}
	try("slow", "10.7.0.1", 5*time.Second)
	now = now.Add(24 * time.Hour)
	try("slow", "10.7.0.1", 0)
	if n := a.all[limits("slow", "")[1].key].n; n != 51 {
		t.Errorf("%d attempts for a username count within 24 hours, want 51", n)
	}
	try("few", "10.8.0.1", 0)
	now = now.Add(forgetAfter + time.Second)
	try("few", "10.8.0.2", 0)
	if n := a.all[limits("few", "")[1].key].n; n != 1 {
		t.Errorf("%d attempts for a username with few of them count after an hour, want 1", n)
	}
	now = now.Add(24*time.Hour + time.Hour)
	a.begin(limits("last", "10.0.0.1"))
	if len(a.all) != 3 {
		t.Errorf("%d counters were kept", len(a.all)-3)
	}
}

func TestKnownBrowser(t *testing.T) {
	users := func(key string) *Users {
		l, err := New(nil, nil, []byte(strings.Repeat(key, 32)), "h", nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := users("k")
	known := l.Known("jane")
	own := l.limits("jane", "10.0.0.1", known)
	if len(own) != 1 || own[0].free != freeAttempts || own[0].key != l.limits("jane", "10.0.0.2", known)[0].key || own[0].key == l.limits("jane", "10.0.0.1", l.Known("jane"))[0].key {
		t.Errorf("a known browser counts for %v", own)
	}
	flipped := []byte(known)
	flipped[0] ^= 1
	for name, all := range map[string][]limit{
		"none": l.limits("jane", "10.0.0.1", ""), "for another user": l.limits("eve", "10.0.0.1", known), "too short": l.limits("jane", "10.0.0.1", known[:20]),
		"changed": l.limits("jane", "10.0.0.1", string(flipped)), "changed at the end": l.limits("jane", "10.0.0.1", known[:62]+"AA"), "longer": l.limits("jane", "10.0.0.1", known+"AAAA"),
		"of another key": users("q").limits("jane", "10.0.0.1", known), "text": l.limits("jane", "10.0.0.1", "%"),
	} {
		if len(all) != 3 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPlaces()
		enter := func(network string, wait time.Duration, want error) func() {
			t.Helper()
			began := time.Now()
			done, err := p.enter(t.Context(), network)
			if took := time.Since(began); took != wait || !errors.Is(err, want) {
				t.Errorf("%s: %v after %v, want %v after %v", network, err, took, want, wait)
			}
			return done
		}
		a1, a2 := enter("a", 0, nil), enter("a", 0, nil)
		enter("a", hashWait, ErrBusy)
		b, c := enter("b", 0, nil), enter("c", 0, nil)
		enter("d", hashWait, ErrBusy)
		go func() { time.Sleep(time.Second); a1() }()
		d := enter("d", time.Second, nil)
		enter("d", hashWait, ErrBusy) // gives the place of the network back
		b()
		b = enter("d", 0, nil)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := p.enter(ctx, "e"); !errors.Is(err, context.Canceled) {
			t.Errorf("after hanging up: %v", err)
		}
		for _, done := range []func(){a2, b, c, d} {
			done()
		}
		if len(p.all) != 0 || len(p.networks) != 0 {
			t.Errorf("%d places and %d networks are left", len(p.all), len(p.networks))
		}
	})
}

func TestReadKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	for text, want := range map[string]bool{base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n": true, "": false, base64.StdEncoding.EncodeToString(make([]byte, 16)): false, "geheim": false} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if key, err := ReadKey(path); (err == nil && len(key) == 32) != want || err != nil && strings.Contains(err.Error(), "geheim") {
			t.Errorf("%q: %v", text, err)
		}
	}
}
