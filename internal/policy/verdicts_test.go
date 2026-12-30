package policy

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// two is a policy in which two scanners decide differently, a: deny, review, deny and b: review, deny, review.
const two = `scanners:
  a: {maxSignatureAge: any, maxResultAge: 3d, suspicious: deny, unknown: review, unsupported: deny}
  b: {maxSignatureAge: any, maxResultAge: 3d, suspicious: review, unknown: deny, unsupported: review}
default: review
expireAfter: 1d
`

// Rows are the results of a, columns those of b. The first deny decides, otherwise the first review.
const decisions = `
             | CLEAN           | SUSPICIOUS           | SUSPICIOUS+gap       | UNKNOWN         | UNSUPPORTED           | MALICIOUS
CLEAN        | rules           | review: suspicious b | deny: unknown b      | deny: unknown b | review: unsupported b | deny: malicious b
SUSPICIOUS   | deny: suspicious a | deny: suspicious a | deny: suspicious a  | deny: suspicious a | deny: suspicious a | deny: malicious b
SUSPICIOUS+gap | deny: suspicious a | deny: suspicious a | deny: suspicious a | deny: suspicious a | deny: suspicious a | deny: malicious b
UNKNOWN      | review: unknown a | review: suspicious b | deny: unknown b    | deny: unknown b | review: unknown a     | deny: malicious b
UNSUPPORTED  | deny: unsupported a | deny: unsupported a | deny: unknown b   | deny: unknown b | deny: unsupported a   | deny: malicious b
MALICIOUS    | deny: malicious a | deny: malicious a  | deny: malicious a    | deny: malicious a | deny: malicious a   | deny: malicious a
CLEAN+gap    | review: unknown a | review: suspicious b | deny: unknown b    | deny: unknown b | review: unknown a     | deny: malicious b
`

// said is a result such as SUSPICIOUS+gap. A scanner that does not support a format always says why.
func said(scanner, result string) Evidence {
	verdict, _, gaps := strings.Cut(result, "+")
	e := scan(scanner, verdict)
	e.Gaps = gaps || verdict == "UNSUPPORTED" || verdict == "UNKNOWN"
	return e
}

func TestTheStrictestResultDecides(t *testing.T) {
	const (
		fast  = "rules: [{name: fast, to: {groups: [lab], destinations: [central]}, action: release}]\n"
		never = "rules: [{name: never, action: deny}]\n"
	)
	swap := strings.NewReplacer("a", "b", "b", "a")
	other := strings.NewReplacer("  a:", "  b:", "  b:", "  a:").Replace(two) // a decides like b, and b like a
	lines := strings.Split(strings.TrimSpace(decisions), "\n")
	cells := func(line string) []string {
		all := strings.Split(line, "|")
		for i := range all {
			all[i] = strings.TrimSpace(all[i])
		}
		return all
	}
	head, n := cells("|" + strings.TrimLeft(lines[0], " |"))[1:], 0
	for _, line := range lines[1:] {
		row := cells(line)
		for i, column := range head {
			n++
			a, b := row[0], column
			for _, swapped := range []bool{false, true} {
				document, evidence, cell := two, []Evidence{said("a", a), said("b", b)}, row[i+1]
				if swapped {
					document, evidence = other, []Evidence{said("b", a), said("a", b)}
					if words := strings.Fields(cell); len(words) == 3 {
						// Both can have the same reason. The first one by name is then a different one.
						same := func(e Evidence) bool { return e.Verdict == strings.ToUpper(words[1]) }
						if words[2] = swap.Replace(words[2]); words[1] == "malicious" && same(evidence[0]) && same(evidence[1]) {
							words[2] = "a"
						}
						cell = strings.Join(words, " ")
					}
				}
				outcome, reason, _ := strings.Cut(cell, ": ")
				for rules, want := range map[string]string{
					"":    map[string]string{"deny": "DENY " + reason, "review": "REQUIRE_APPROVAL " + reason, "rules": "REQUIRE_APPROVAL default "}[outcome],
					fast:  map[string]string{"deny": "DENY " + reason, "review": "REQUIRE_APPROVAL " + reason, "rules": "ALLOW_AUTOMATIC rule fast"}[outcome], // only a clean file is released
					never: map[string]string{"deny": "DENY " + reason, "review": "DENY rule never", "rules": "DENY rule never"}[outcome],
				} {
					p := parse(t, document+rules)
					for range 2 { // in any order
						in := Input{Evidence: evidence, Audience: groups("lab"), Destinations: []string{"central"}, At: now}
						if got := decided(p.Evaluate(in)); got != want {
							t.Errorf("a %s, b %s, swapped %t, with %q: got %q, want %q", a, b, swapped, rules, got, want)
						}
						slices.Reverse(evidence)
					}
				}
			}
		}
	}
	if n != 42 {
		t.Errorf("%d combinations", n)
	}
}

func decided(d Decision) string { return string(d.Outcome) + " " + d.Code + " " + d.Scanner + d.Rule }

func TestResultsOfSeveralScans(t *testing.T) {
	old := func(e Evidence) Evidence { e.FinishedAt = now.Add(-72 * time.Hour); return e }
	before := func(e Evidence) Evidence { e.ID, e.FinishedAt = "evd_before", e.FinishedAt.Add(-time.Minute); return e }
	without := func(setting string) string { return strings.Replace(two, ", unsupported: "+setting, "", 1) }
	for name, tt := range map[string]struct {
		policy   string
		evidence []Evidence
		want     string
	}{
		// First a new scan, whatever the other one says. Only malware is before that.
		"a is missing, b denies":    {two, []Evidence{said("b", "UNKNOWN")}, "INDETERMINATE evidence_missing a"},
		"a is too old, b denies":    {two, []Evidence{old(said("a", "CLEAN")), said("b", "UNKNOWN")}, "INDETERMINATE evidence_too_old a"},
		"b is missing, a denies":    {two, []Evidence{said("a", "UNSUPPORTED")}, "INDETERMINATE evidence_missing b"},
		"a is missing, b: malware":  {two, []Evidence{said("b", "MALICIOUS")}, "DENY malicious b"},
		"a is too old, and malware": {two, []Evidence{old(said("a", "MALICIOUS")), said("b", "CLEAN")}, "DENY malicious a"},

		// All results of a scanner count.
		"clean after suspicious":        {two, []Evidence{said("a", "CLEAN"), before(said("a", "SUSPICIOUS")), said("b", "CLEAN")}, "DENY suspicious a"},
		"clean after unsupported":       {two, []Evidence{said("a", "CLEAN"), before(said("a", "UNSUPPORTED")), said("b", "CLEAN")}, "DENY unsupported a"},
		"review after deny":             {two, []Evidence{said("a", "UNKNOWN"), before(said("a", "UNSUPPORTED")), said("b", "CLEAN")}, "DENY unsupported a"},
		"deny after review":             {two, []Evidence{said("a", "UNSUPPORTED"), before(said("a", "UNKNOWN")), said("b", "CLEAN")}, "DENY unsupported a"},
		"two that a person decides":     {two, []Evidence{said("a", "CLEAN"), said("b", "UNSUPPORTED"), before(said("b", "SUSPICIOUS"))}, "REQUIRE_APPROVAL suspicious b"},
		"suspicious is too old, counts": {two, []Evidence{said("a", "CLEAN"), old(said("a", "SUSPICIOUS")), said("b", "CLEAN")}, "DENY suspicious a"},

		// Without the setting, a file that is not supported is one that was not fully scanned.
		"unsupported like unknown: review": {without("deny"), []Evidence{said("a", "UNSUPPORTED"), said("b", "CLEAN")}, "REQUIRE_APPROVAL unsupported a"},
		"unsupported like unknown: deny":   {without("review"), []Evidence{said("a", "CLEAN"), said("b", "UNSUPPORTED")}, "DENY unsupported b"},

		// A person decides about the result of a scanner that is not in the policy.
		"not in the policy, suspicious":  {two, []Evidence{said("a", "CLEAN"), said("b", "CLEAN"), said("0", "SUSPICIOUS")}, "REQUIRE_APPROVAL suspicious 0"},
		"not in the policy, unknown":     {two, []Evidence{said("a", "CLEAN"), said("b", "CLEAN"), said("0", "UNKNOWN")}, "REQUIRE_APPROVAL unknown 0"},
		"not in the policy, unsupported": {two, []Evidence{said("a", "CLEAN"), said("b", "CLEAN"), said("0", "UNSUPPORTED")}, "REQUIRE_APPROVAL unsupported 0"},
		"not in the policy, malware":     {two, []Evidence{said("a", "CLEAN"), said("b", "CLEAN"), said("0", "MALICIOUS")}, "DENY malicious 0"},
		"not in the policy, too old":     {two, []Evidence{said("a", "CLEAN"), said("b", "CLEAN"), old(said("0", "SUSPICIOUS"))}, "REQUIRE_APPROVAL suspicious 0"},
		"not in the policy, clean":       {two, []Evidence{said("a", "CLEAN"), said("b", "CLEAN"), said("0", "CLEAN")}, "REQUIRE_APPROVAL default "},
		"not in the policy, b denies":    {two, []Evidence{said("a", "CLEAN"), said("b", "UNKNOWN"), said("0", "SUSPICIOUS")}, "DENY unknown b"},

		"a verdict nobody knows, review": {two, []Evidence{scan("a", "FINE"), said("b", "CLEAN")}, "REQUIRE_APPROVAL unknown a"},
		"a verdict nobody knows, deny":   {two, []Evidence{said("a", "CLEAN"), scan("b", "FINE")}, "DENY unknown b"},
		"unsupported without a gap":      {two, []Evidence{said("a", "CLEAN"), scan("b", "UNSUPPORTED")}, "REQUIRE_APPROVAL unsupported b"},
	} {
		p := parse(t, tt.policy)
		for range 5 {
			if got := decided(p.Evaluate(Input{Evidence: tt.evidence, Audience: groups("lab"), Destinations: []string{"central"}, At: now})); got != tt.want {
				t.Errorf("%s: got %q, want %q", name, got, tt.want)
			}
			rand.Shuffle(len(tt.evidence), func(i, j int) { tt.evidence[i], tt.evidence[j] = tt.evidence[j], tt.evidence[i] })
		}
	}
}

func TestUnsupported(t *testing.T) {
	d := Decision{Outcome: RequireApproval, Code: unsupported, Scanner: "acme"}
	if got := d.Message(); got != "acme does not scan files of this format. The policy requires a person to release the file." {
		t.Error(got)
	}
	if !d.NeedsReason() || !strings.Contains(ScanWarning, "'unsupported'") || d.AboutRequest() {
		t.Error("it is not a result that somebody has to explain")
	}
	for document, want := range map[string]string{
		strings.Replace(two, "unsupported: deny", "unsupported: release", 1): "scanners.a.unsupported: Use deny or review.",
		strings.Replace(two, "unsupported: deny", "unsupported: ''", 1):      "scanners.a.unsupported: Use deny or review.",
		strings.Replace(two, "unsupported: deny", "unsupported: ", 1):        "a value is missing",
		strings.Replace(two, "maxResultAge: 3d", "maxResultAge: 2d", 1):      "scanners.b.maxResultAge: For now",
	} {
		if _, err := Parse(document); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}
