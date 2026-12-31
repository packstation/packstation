package access

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/legible"
)

// FuzzNames checks what the names and addresses have in common that Packstation accepts: they are one line that can be stored, and
// they stay the same where they are compared.
func FuzzNames(f *testing.F) {
	for _, s := range []string{
		"", " ", "ada", "Ada", "a.b-c_d", ".a", "-", "ada\n", "\u0430da", "ada@example.org", "Ada.B+x@Example.org", "\"a@b\"@c.de", "ada@\u00e4rzte.de", "@x", "a@", "a@b@", "@@x", "a b@c", " a@b", "a@b\r\nBcc: c@d", "a@b\x00", "a@\xff",
		"\u0130@x", "Forschung & Entwicklung (K\u00f6ln)", "\u7814\u7a76", "local:x", "LOCAL:x", "\u2003local:x", "service:x", "ldap:x", "local", "\uff4cocal:x", "a\u202eb", "a\u200bb", "a\u2028b", "a\u200db", "e\u0301", "\u0301", "\u3164", "Finance\u2800", strings.Repeat("a", 64), strings.Repeat("a", 65), strings.Repeat("\u00f6", 255), strings.Repeat("\u00f6", 256),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		username, email, display := ValidUsername(s), ValidEmail(s), ValidDisplayName(s)
		if !username && !email && !display || email && !utf8.ValidString(s) { // an address comes in JSON, which has to be UTF-8
			return
		}
		if n := utf8.RuneCountInString(s); !utf8.ValidString(s) || n < 1 || n > auth.MaxLength || strings.TrimSpace(s) != s || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) {
			t.Fatalf("%q is accepted as username %t, email address %t, display name %t", s, username, email, display)
		}
		if username && (len(s) > 64 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789._-") != "" || strings.ContainsAny(s[:1], "._-") || sameAddress(s) != s) {
			t.Fatalf("%q is accepted as a username", s)
		}
		if email {
			at := strings.LastIndex(s, "@") // a name can have more of them, in quotes
			if same := sameAddress(s); at < 1 || at == len(s)-1 || sameAddress(same) != same || !ValidEmail(same) || sameAddress(strings.ToUpper(same)) != sameAddress(strings.ToUpper(s)) {
				t.Fatalf("%q is accepted as an email address, and compared as %q", s, same)
			}
		}
		if display && (auth.Reserved(s) || !legible.All(s)) {
			t.Fatalf("%q is accepted as a display name", s)
		}
	})
}
