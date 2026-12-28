package local

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // authenticator apps support nothing else reliably, and HMAC-SHA-1 is not broken
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// The second factor is a code as in RFC 6238, with the values that every authenticator app uses.
const (
	codeTime   = 30 // seconds
	codeDigits = 6
	secretSize = 20
)

func newSecret() []byte {
	secret := make([]byte, secretSize)
	_, _ = rand.Read(secret) // it never fails
	return secret
}

func secretText(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// secretURI is what the QR code contains. The host tells apart several instances in the app.
func secretURI(secret []byte, host, username string) string {
	q := url.Values{"secret": {secretText(secret)}, "issuer": {host}}
	return (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + host + ":" + username, RawQuery: q.Encode()}).String()
}

func codeAt(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&15:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", codeDigits, n%1_000_000)
}

// matchCode returns the time step of a code that is valid now and newer than the step used. Clocks can be apart by
// half a minute.
func matchCode(secret []byte, code string, used int64, now time.Time) (step int64, ok bool) {
	code = strings.ReplaceAll(code, " ", "")
	current := now.Unix() / codeTime
	for _, s := range []int64{current - 1, current, current + 1} {
		if subtle.ConstantTimeCompare([]byte(codeAt(secret, s)), []byte(code)) == 1 && s > used {
			step, ok = s, true
		}
	}
	return step, ok
}
