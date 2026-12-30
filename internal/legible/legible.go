// Package legible finds text that nobody can see. People decide by what they read, so such text must not pass for an
// answer or a reason.
package legible

import (
	"strings"
	"unicode"
)

// Some reports whether a text has something to see. A mark, such as an accent, only changes the character before it.
func Some(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return !Hidden(r) && unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) })
}

// All reports whether a text has something to see and nothing hidden.
func All(s string) bool { return Some(s) && !strings.ContainsFunc(s, Hidden) }

// Hidden reports whether nobody can see a character. The ones in the string have no picture either, although Unicode calls
// them letters or symbols.
func Hidden(r rune) bool {
	return unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) || strings.ContainsRune("\u115f\u1160\u2800\u3164\uffa0", r)
}

// Start returns the first characters of a text, on one line and without hidden ones.
func Start(s string, longest int) string {
	s = strings.ToValidUTF8(s[:min(len(s), 8*longest)], "\ufffd") // it can be a megabyte
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || Hidden(r) }), " ")
	if r := []rune(s); len(r) > longest {
		return string(r[:longest])
	}
	return s
}
