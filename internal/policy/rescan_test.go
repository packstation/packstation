package policy

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// ages is a policy with these limits for the results of a, b and c.
func ages(a, b, c string) string {
	document := "scanners:\n"
	for i, age := range []string{a, b, c} {
		document += "  " + string(rune('a'+i)) + ": {maxSignatureAge: 48h, maxResultAge: " + age + ", suspicious: deny, unknown: review}\n"
	}
	return document + "default: review\nexpireAfter: 1d\n"
}

// Every scanner has its own limit. All those without a usable result are listed, and the first one is the reason.
func TestResultsThatCannotBeUsed(t *testing.T) {
	const h = time.Hour
	in := func(age time.Duration) *time.Time { at := now.Add(age); return &at }
	old := func(scanner string) Evidence { return aged(scanner, h, 49*h) }
	for name, tt := range map[string]struct {
		policy   string
		evidence []Evidence
		want     string // the scanners
		reason   string
		until    *time.Time
	}{
		"none":                       {ages("1h", "2d", "any"), []Evidence{aged("a", h/2, h), aged("b", h, h), aged("c", 9000*h, h)}, "", "default ", in(h / 2)},
		"the other one ends first":   {ages("3d", "2h", "any"), []Evidence{aged("a", h, h), aged("b", h, h), aged("c", h, h)}, "", "default ", in(h)},
		"just in time":               {ages("1h", "2d", "any"), []Evidence{aged("a", h-1, h), aged("b", h, h), aged("c", h, h)}, "", "default ", in(1)},
		"only the first":             {ages("1h", "2d", "any"), []Evidence{aged("a", h, h), aged("b", h, h), aged("c", h, h)}, "a", "evidence_too_old a", in(0)},
		"only the second":            {ages("3d", "1h", "any"), []Evidence{aged("a", h, h), aged("b", 2*h, h), aged("c", h, h)}, "b", "evidence_too_old b", in(-h)},
		"two of three":               {ages("1h", "2d", "3d"), []Evidence{aged("a", h, h), aged("b", h, h), aged("c", 72*h, h)}, "a c", "evidence_too_old a", in(0)},
		"for different reasons":      {ages("1h", "3d", "any"), []Evidence{aged("a", h, h), old("c")}, "a b c", "evidence_too_old a", in(0)},
		"any, but missing":           {ages("3d", "3d", "any"), []Evidence{aged("a", h, h), aged("b", h, h)}, "c", "evidence_missing c", in(71 * h)},
		"any, but old signatures":    {ages("3d", "3d", "any"), []Evidence{aged("a", h, h), aged("b", h, h), old("c")}, "c", "signatures_too_old c", in(71 * h)},
		"any for all":                {ages("any", "any", "any"), []Evidence{aged("a", 9000*h, h), aged("b", h, h), aged("c", h, h)}, "", "default ", nil},
		"any for all, one missing":   {ages("any", "any", "any"), []Evidence{aged("a", 9000*h, h), aged("b", h, h)}, "c", "evidence_missing c", nil},
		"the newest one counts":      {ages("1h", "3d", "any"), []Evidence{aged("a", 5*h, h), aged("a", h/2, h), aged("b", h, h), aged("c", h, h)}, "", "default ", in(h / 2)},
		"not required any more":      {ages("3d", "3d", "any"), []Evidence{aged("a", h, h), aged("b", h, h), aged("c", h, h), aged("d", 9000*h, 99*h)}, "", "default ", in(71 * h)},
		"malware in an old result":   {ages("1h", "3d", "any"), []Evidence{func() Evidence { e := aged("a", 9*h, h); e.Verdict = "MALICIOUS"; return e }()}, "", "malicious a", in(-8 * h)},
		"a finding in an old result": {ages("any", "3d", "any"), []Evidence{func() Evidence { e := aged("a", 9000*h, h); e.Verdict = "SUSPICIOUS"; return e }(), aged("a", h, h), aged("b", h, h), aged("c", h, h)}, "", "suspicious a", in(71 * h)},
	} {
		slices.Reverse(tt.evidence) // the order means nothing
		d := parse(t, tt.policy).Evaluate(Input{At: now, Evidence: tt.evidence})
		if got := strings.Join(d.Unusable, " "); got != tt.want || (got != "") != (d.Outcome == Indeterminate) {
			t.Errorf("%s: %s, scan again with %q, want %q", name, d.Outcome, got, tt.want)
		}
		if got := d.Code + " " + d.Scanner; got != tt.reason {
			t.Errorf("%s: %s, want %s", name, got, tt.reason)
		}
		if (d.ValidUntil == nil) != (tt.until == nil) || tt.until != nil && !d.ValidUntil.Equal(*tt.until) {
			t.Errorf("%s: valid until %v, want %v", name, d.ValidUntil, tt.until)
		}
	}
}

func TestWhoScansAgain(t *testing.T) {
	p := parse(t, ages("1h", "3d", "any"))
	for _, tt := range []struct {
		unusable string
		rounds   int
		want     string
	}{
		{"a", 0, "a"}, {"b", 0, "b"}, {"c", 0, "c"}, {"a c", 0, "a c"},
		{"a", 1, "a b"}, {"b", 1, "a b"}, {"c", 1, "a b c"},
	} {
		if got := strings.Join(p.Rescan(Decision{Unusable: strings.Fields(tt.unusable)}, tt.rounds), " "); got != tt.want {
			t.Errorf("%s after %d rounds: %q, want %q", tt.unusable, tt.rounds, got, tt.want)
		}
	}
}
