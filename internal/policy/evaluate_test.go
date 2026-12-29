package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/workflow"
)

var now = time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

// scan is a result of an hour ago with fresh signatures.
func scan(scanner, verdict string) Evidence {
	at := now.Add(-time.Hour)
	signatures := at.Add(-time.Hour)
	return Evidence{ID: "evd_" + scanner, Scanner: scanner, Verdict: verdict, FinishedAt: at, SignatureTime: &signatures}
}

// gap is a result of a scan that did not look at all of the file.
func gap(scanner, verdict string) Evidence {
	e := scan(scanner, verdict)
	e.Gaps = true
	return e
}

// aged is a clean result: how long ago it finished, and how old the signatures were then.
func aged(scanner string, age, signatures time.Duration) Evidence {
	e := scan(scanner, "CLEAN")
	e.FinishedAt = now.Add(-age)
	s := e.FinishedAt.Add(-signatures)
	e.SignatureTime = &s
	return e
}

func groups(names ...string) *workflow.Audience { return &workflow.Audience{Groups: names} }

const (
	denyExternal = "rules: [{name: never-external, audienceGroups: [external], release: deny}]\n"
	autoStaff    = "rules: [{name: staff, uploaderGroups: [staff], audienceGroups: [research, lab], destinations: [central, zone], release: automatic}]\n"
)

// both is a policy that requires two scanners, with this age of the signatures for the second one.
func both(second string) string {
	return strings.NewReplacer("[clamav]", "[clamav, second]", "48h}", "48h, second: "+second+"}").Replace(head)
}

func TestScannerState(t *testing.T) {
	p := parse(t, strings.Replace(strings.Replace(head, "[clamav]", "[clamav, second]", 1), "clamav: 48h", "clamav: 48h, second: ignore", 1))
	at := func(age time.Duration) *time.Time { from := now.Add(-age); return &from }
	for name, tt := range map[string]struct {
		scanner string
		works   bool
		from    *time.Time
		want    ScannerState
	}{
		"new":                       {"clamav", true, at(time.Hour), ScannerReady},
		"just in time":              {"clamav", true, at(48 * time.Hour), ScannerReady},
		"too old":                   {"clamav", true, at(48*time.Hour + time.Millisecond), SignaturesTooOld},
		"from the future":           {"clamav", true, at(-time.Hour), ScannerReady},
		"undated":                   {"clamav", true, nil, SignaturesUndated},
		"old, ignored":              {"second", true, at(9999 * time.Hour), ScannerReady},
		"undated, ignored":          {"second", true, nil, ScannerReady},
		"old, not required":         {"extra", true, at(9999 * time.Hour), ScannerReady},
		"undated, not required":     {"extra", true, nil, ScannerReady},
		"does not work":             {"clamav", false, at(time.Hour), ScannerNotReady},
		"does not work and too old": {"clamav", false, at(49 * time.Hour), ScannerNotReady},
		"does not work, ignored":    {"second", false, nil, ScannerNotReady},
	} {
		if got := p.ScannerState(tt.scanner, tt.works, tt.from, now); got != tt.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestTheOrder(t *testing.T) {
	review := strings.NewReplacer("suspicious: deny", "suspicious: review", "unknown: deny", "unknown: review").Replace(head)
	onlySuspiciousDenies := strings.Replace(review, "suspicious: review", "suspicious: deny", 1)
	onlyUnknownDenies := strings.Replace(review, "unknown: review", "unknown: deny", 1)
	two := both("48h")
	ignored := strings.Replace(head, "clamav: 48h", "clamav: ignore", 1)
	mixed := strings.Replace(two, "clamav: 48h", "clamav: ignore", 1)
	defaultDeny := func(s string) string { return strings.Replace(s, "default: approval", "default: deny", 1) }
	unsigned := scan("clamav", "CLEAN")
	unsigned.SignatureTime = nil
	unsignedSecond := scan("second", "CLEAN")
	unsignedSecond.SignatureTime = nil
	const ms = time.Millisecond

	for _, tt := range []struct {
		name     string
		policy   string
		evidence []Evidence
		want     string // outcome, code, and the scanner or the rule
	}{
		{"1 malware", head, []Evidence{scan("clamav", "MALICIOUS")}, "DENY malicious clamav"},
		{"1 malware cannot be permitted", review + autoStaff, []Evidence{scan("clamav", "MALICIOUS")}, "DENY malicious clamav"},
		{"1 malware before a missing result", two, []Evidence{scan("second", "MALICIOUS")}, "DENY malicious second"},
		{"1 malware found by a scanner that is not required", head, []Evidence{scan("clamav", "CLEAN"), scan("extra", "MALICIOUS")}, "DENY malicious extra"},
		{"1 malware in an old result", head, []Evidence{func() Evidence { e := aged("clamav", 999*time.Hour, 0); e.Verdict = "MALICIOUS"; return e }()}, "DENY malicious clamav"},

		{"2 no result", head + autoStaff, nil, "INDETERMINATE evidence_missing clamav"},
		{"2 one of two results", two, []Evidence{scan("clamav", "CLEAN")}, "INDETERMINATE evidence_missing second"},
		{"2 the result of another scanner", head, []Evidence{scan("extra", "CLEAN")}, "INDETERMINATE evidence_missing clamav"},
		{"2 just in time", head, []Evidence{aged("clamav", 72*time.Hour-ms, 0)}, "REQUIRE_APPROVAL default "},
		{"2 too old", head, []Evidence{aged("clamav", 72*time.Hour, 0)}, "INDETERMINATE evidence_too_old clamav"},
		{"2 signatures just in time", head, []Evidence{aged("clamav", time.Hour, 48*time.Hour)}, "REQUIRE_APPROVAL default "},
		{"2 signatures too old", head, []Evidence{aged("clamav", time.Hour, 48*time.Hour+ms)}, "INDETERMINATE signatures_too_old clamav"},
		{"2 signatures count at the scan, not now", head, []Evidence{aged("clamav", 71*time.Hour, 47*time.Hour)}, "REQUIRE_APPROVAL default "},
		{"2 signatures of unknown age", head, []Evidence{unsigned}, "INDETERMINATE signatures_too_old clamav"},
		{"2 ignored, old signatures", ignored, []Evidence{aged("clamav", time.Hour, 9999*time.Hour)}, "REQUIRE_APPROVAL default "},
		{"2 ignored, signatures of unknown age", ignored, []Evidence{unsigned}, "REQUIRE_APPROVAL default "},
		{"2 ignored, but the result is too old", ignored, []Evidence{aged("clamav", 72*time.Hour, 0)}, "INDETERMINATE evidence_too_old clamav"},
		{"2 ignored, but no result", ignored, nil, "INDETERMINATE evidence_missing clamav"},
		{"2 ignored, but malware", ignored, []Evidence{func() Evidence { e := unsigned; e.Verdict = "MALICIOUS"; return e }()}, "DENY malicious clamav"},
		{"2 ignored for one scanner only", mixed, []Evidence{unsigned, unsignedSecond}, "INDETERMINATE signatures_too_old second"},
		{"2 another time for each scanner", both("1h"), []Evidence{aged("clamav", time.Hour, 2*time.Hour), aged("second", time.Hour, 2*time.Hour)}, "INDETERMINATE signatures_too_old second"},
		{"2 before an unknown verdict", two, []Evidence{scan("clamav", "UNKNOWN")}, "INDETERMINATE evidence_missing second"},
		{"2 an old result of a scanner that is not required", head, []Evidence{scan("clamav", "CLEAN"), aged("extra", 999*time.Hour, 0)}, "REQUIRE_APPROVAL default "},
		{"2 a newer result replaces an old one", head, []Evidence{aged("clamav", 99*time.Hour, 0), aged("clamav", time.Hour, 0)}, "REQUIRE_APPROVAL default "},

		{"3 unknown", head, []Evidence{scan("clamav", "UNKNOWN")}, "DENY unknown clamav"},
		{"3 a verdict nobody knows", head, []Evidence{scan("clamav", "FINE")}, "DENY unknown clamav"},
		{"3 unknown, not required", head, []Evidence{scan("clamav", "CLEAN"), scan("extra", "UNKNOWN")}, "DENY unknown extra"},
		{"3 reviewed", review, []Evidence{scan("clamav", "UNKNOWN")}, "REQUIRE_APPROVAL unknown clamav"},
		{"3 reviewed, not automatic", review + autoStaff, []Evidence{scan("clamav", "UNKNOWN")}, "REQUIRE_APPROVAL unknown clamav"},
		{"3 reviewed, but a rule denies", review + "rules: [{name: no, release: deny}]\n", []Evidence{scan("clamav", "UNKNOWN")}, "DENY rule no"},
		{"3 reviewed, but the default denies", defaultDeny(review), []Evidence{scan("clamav", "UNKNOWN")}, "DENY default "},
		{"3 reviewed, and a rule before the default", defaultDeny(review) + autoStaff, []Evidence{scan("clamav", "UNKNOWN")}, "REQUIRE_APPROVAL unknown clamav"},

		{"4 suspicious", head + autoStaff, []Evidence{scan("clamav", "SUSPICIOUS")}, "DENY suspicious clamav"},
		{"4 reviewed", review, []Evidence{scan("clamav", "SUSPICIOUS")}, "REQUIRE_APPROVAL suspicious clamav"},
		{"4 reviewed, not automatic", review + autoStaff, []Evidence{scan("clamav", "SUSPICIOUS")}, "REQUIRE_APPROVAL suspicious clamav"},
		{"3 and 4, both deny", head, []Evidence{scan("clamav", "UNKNOWN"), scan("extra", "SUSPICIOUS")}, "DENY suspicious extra"},
		{"3 and 4, both review", review, []Evidence{scan("clamav", "UNKNOWN"), scan("extra", "SUSPICIOUS")}, "REQUIRE_APPROVAL suspicious extra"},
		{"3 and 4, only suspicious denies", onlySuspiciousDenies, []Evidence{scan("clamav", "UNKNOWN"), scan("extra", "SUSPICIOUS")}, "DENY suspicious extra"},
		{"3 and 4, only unknown denies", onlyUnknownDenies, []Evidence{scan("clamav", "UNKNOWN"), scan("extra", "SUSPICIOUS")}, "DENY unknown clamav"},

		{"1 malware next to a gap", review, []Evidence{gap("clamav", "MALICIOUS")}, "DENY malicious clamav"},
		{"3 a gap in a clean result", head, []Evidence{gap("clamav", "CLEAN")}, "DENY unknown clamav"},
		{"3 a gap in a suspicious result", onlyUnknownDenies, []Evidence{gap("clamav", "SUSPICIOUS")}, "DENY unknown clamav"},
		{"3 no gap in a suspicious result", onlyUnknownDenies, []Evidence{scan("clamav", "SUSPICIOUS")}, "REQUIRE_APPROVAL suspicious clamav"},
		{"3 a gap of the second scanner", onlyUnknownDenies, []Evidence{scan("clamav", "CLEAN"), gap("extra", "SUSPICIOUS")}, "DENY unknown extra"},
		{"3 a new clean result does not hide a gap", onlyUnknownDenies, []Evidence{func() Evidence {
			e := gap("clamav", "SUSPICIOUS")
			e.ID, e.FinishedAt = "evd_0", now.Add(-9*time.Hour)
			return e
		}(), scan("clamav", "CLEAN")}, "DENY unknown clamav"},
		{"3 and 4, a gap, both review", review + autoStaff, []Evidence{gap("clamav", "SUSPICIOUS")}, "REQUIRE_APPROVAL suspicious clamav"},
		{"3 and 4, a gap, only suspicious denies", onlySuspiciousDenies, []Evidence{gap("clamav", "SUSPICIOUS")}, "DENY suspicious clamav"},

		{"5 a deny rule after an automatic one", head + autoStaff + "  # the same document\n", []Evidence{scan("clamav", "CLEAN")}, "ALLOW_AUTOMATIC rule staff"},
		{"5 deny comes first", head + strings.Replace(autoStaff, "}]", "}, {name: no, release: deny}]", 1), []Evidence{scan("clamav", "CLEAN")}, "DENY rule no"},
		{"6 automatic", head + autoStaff, []Evidence{scan("clamav", "CLEAN")}, "ALLOW_AUTOMATIC rule staff"},
		{"6 the first rule", head + strings.Replace(autoStaff, "[{", "[{name: ask, audienceGroups: [research], destinations: [central], release: approval}, {", 1), []Evidence{scan("clamav", "CLEAN")}, "REQUIRE_APPROVAL rule ask"},
		{"7 approval", head, []Evidence{scan("clamav", "CLEAN")}, "REQUIRE_APPROVAL default "},
		{"7 deny", defaultDeny(head), []Evidence{scan("clamav", "CLEAN")}, "DENY default "},
	} {
		p := parse(t, tt.policy)
		in := Input{Evidence: tt.evidence, Uploader: "usr_1", UploaderGroups: []string{"staff"}, Audience: groups("research"), Destinations: []string{"central"}, At: now}
		d := p.Evaluate(in)
		if got := string(d.Outcome) + " " + d.Code + " " + d.Scanner + d.Rule; got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
		if m := d.Message(); d.Rule != "" && strings.Contains(m, `"`+d.Rule) || len(m) < 20 || strings.HasPrefix(m, " ") {
			t.Errorf("%s: message %q", tt.name, m)
		}
		in.Evidence = slices.Clone(tt.evidence)
		slices.Reverse(in.Evidence)
		if again := p.Evaluate(in); again.Outcome != d.Outcome || again.Code != d.Code || again.Scanner != d.Scanner {
			t.Errorf("%s: %+v, and with the results in another order %+v", tt.name, d, again)
		}
	}
}

func TestRules(t *testing.T) {
	me := &workflow.Audience{Uploader: true}
	byID := &workflow.Audience{Users: []string{"usr_1"}} // the uploader, named as a user
	user := &workflow.Audience{Users: []string{"usr_2"}}
	central := []string{"central"}
	for _, tt := range []struct {
		name         string
		rule         string
		audience     *workflow.Audience
		destinations []string
		match        bool
	}{
		{"deny: the group", "audienceGroups: [external], release: deny", groups("external"), central, true},
		{"deny: one more group does not avoid it", "audienceGroups: [external], release: deny", groups("research", "external"), central, true},
		{"deny: the uploader too does not avoid it", "audienceGroups: [external], release: deny", &workflow.Audience{Uploader: true, Users: []string{"usr_2"}, Groups: []string{"external"}}, central, true},
		{"deny: one more destination does not avoid it", "audienceGroups: [external], destinations: [zone, lab], release: deny", groups("external"), []string{"central", "zone"}, true},
		{"deny: another group", "audienceGroups: [external], release: deny", groups("research"), central, false},
		{"deny: upper case is another group", "audienceGroups: [external], release: deny", groups("External"), central, false},
		{"deny: another destination", "audienceGroups: [external], destinations: [zone], release: deny", groups("external"), central, false},
		{"deny: no audience asked for yet", "audienceGroups: [external], release: deny", nil, central, false},
		{"deny: a rule for a destination only", "destinations: [zone], release: deny", nil, []string{"zone"}, true},
		{"deny: a rule for everything", "release: deny", nil, central, true},
		{"deny: fields that are false are not given", "uploader: false, users: false, release: deny", groups("research"), central, true},
		{"deny: users", "users: true, release: deny", user, central, true},
		{"deny: users, but only groups asked for", "users: true, release: deny", groups("research"), central, false},
		{"deny: the uploader", "uploader: true, release: deny", me, central, true},
		{"deny: the uploader, named by ID", "uploader: true, release: deny", byID, central, true},
		{"deny: the uploader, but another user asked for", "uploader: true, release: deny", user, central, false},
		{"deny: group of the uploader", "uploaderGroups: [guests, staff], release: deny", groups("research"), central, true},
		{"deny: another group of uploaders", "uploaderGroups: [guests], release: deny", groups("research"), central, false},

		{"automatic: everything is listed", "audienceGroups: [a, b], destinations: [central, zone], release: automatic", groups("b"), central, true},
		{"automatic: one group more", "audienceGroups: [a, b], destinations: [central], release: automatic", groups("a", "c"), central, false},
		{"automatic: one destination more", "audienceGroups: [a], destinations: [central], release: automatic", groups("a"), []string{"central", "zone"}, false},
		{"automatic: the uploader is not listed", "audienceGroups: [a], destinations: [central], release: automatic", &workflow.Audience{Uploader: true, Groups: []string{"a"}}, central, false},
		{"automatic: the uploader is listed", "uploader: true, destinations: [central], release: automatic", me, central, true},
		{"automatic: users are not listed", "audienceGroups: [a], uploader: true, destinations: [central], release: automatic", user, central, false},
		{"automatic: users are listed", "users: true, destinations: [central], release: automatic", user, central, true},
		{"automatic: the uploader by ID needs both", "users: true, destinations: [central], release: automatic", byID, central, false},
		{"automatic: no audience", "audienceGroups: [a], destinations: [central], release: automatic", nil, central, false},
		{"automatic: an empty audience", "audienceGroups: [a], destinations: [central], release: automatic", &workflow.Audience{}, central, false},
		{"automatic: another uploader", "uploaderGroups: [guests], audienceGroups: [a], destinations: [central], release: automatic", groups("a"), central, false},

		{"deny: no destination by mistake", "audienceGroups: [a], destinations: [central], release: deny", groups("a"), nil, true},
		{"automatic: no destination by mistake", "audienceGroups: [a], destinations: [central], release: automatic", groups("a"), nil, false},
		{"approval: no destination by mistake", "audienceGroups: [a], destinations: [central], release: approval", groups("a"), []string{}, false},

		{"approval: no audience", "audienceGroups: [a], destinations: [central], release: approval", nil, central, true},
		{"approval: one group more", "audienceGroups: [a], destinations: [central], release: approval", groups("a", "b"), central, false},
	} {
		p := parse(t, head+"rules: [{name: r, "+tt.rule+"}]\n")
		in := Input{Evidence: []Evidence{scan("clamav", "CLEAN")}, Uploader: "usr_1", UploaderGroups: []string{"staff"}, Audience: tt.audience, Destinations: tt.destinations, At: now}
		if d := p.Evaluate(in); (d.Rule == "r") != tt.match {
			t.Errorf("%s: got %+v", tt.name, d)
		}
	}
}

// A rule against a group cannot be avoided by asking for another group with the same members.
func TestMembers(t *testing.T) {
	members := map[string]access.MemberList{
		"local:a": {Users: []string{"usr_1", "usr_2"}, Groups: []string{"finance"}}, "local:b": {Users: []string{"usr_2"}},
		"local:c": {Users: []string{"usr_3"}, Groups: []string{"finance"}}, "local:d": {Users: []string{"usr_4"}, Groups: []string{"research"}},
		"local:empty": {},
	}
	for _, tt := range []struct {
		of, asked string
		denied    bool
	}{
		{"local:a", "local:a", true},
		{"local:a", "local:b", true}, // a user
		{"local:a", "local:c", true}, // a group of the identity provider
		{"local:a", "local:d", false},
		{"local:b", "local:c", false},
		{"local:a", "finance", true},
		{"finance", "local:a", true},
		{"finance", "research", false},
		{"finance", "local:b", false},
		{"local:empty", "local:empty", true},
		{"local:empty", "local:a", false},
		{"local:everyone", "research", true},
		{"local:d", "local:everyone", true},
		{"local:a", "local:left-out", true}, // by mistake
		{"local:left-out", "research", true},
	} {
		in := Input{Evidence: []Evidence{scan("clamav", "CLEAN")}, Uploader: "usr_1", Audience: groups("other", tt.asked), Members: members, Destinations: []string{"central"}, At: now}
		if d := parse(t, head+"rules: [{name: r, audienceGroups: ["+tt.of+"], release: deny}]\n").Evaluate(in); (d.Outcome == Deny) != tt.denied {
			t.Errorf("deny %s, asked for %s: %+v", tt.of, tt.asked, d)
		}
		// What is allowed is only the group itself.
		in.Audience = groups(tt.asked)
		if d := parse(t, head+"rules: [{name: r, audienceGroups: ["+tt.of+"], destinations: [central], release: automatic}]\n").Evaluate(in); (d.Outcome == AllowAutomatic) != (tt.of == tt.asked) {
			t.Errorf("allow %s, asked for %s: %+v", tt.of, tt.asked, d)
		}
	}
}

// Without the groups claim, a rule for uploader groups could apply. Then only a person can release the file. If it is a
// deny rule, the reason always says so, unless a scan result is the reason.
func TestUnknownGroupsOfTheUploader(t *testing.T) {
	members := map[string]access.MemberList{
		"local:users": {Users: []string{"usr_2"}}, "local:mixed": {Users: []string{"usr_2"}, Groups: []string{"partners"}},
		"local:mine": {Users: []string{"usr_1"}, Groups: []string{"partners"}}, "local:empty": {},
	}
	const (
		deny      = "{name: no, uploaderGroups: [%s], release: deny}"
		ask       = "{name: ask, uploaderGroups: [%s], audienceGroups: [research], destinations: [central], release: approval}"
		auto      = "{name: fast, audienceGroups: [research], destinations: [central], release: automatic}"
		all       = "{name: all, audienceGroups: [research], destinations: [central], release: approval}"
		autoStaff = "{name: staff, uploaderGroups: [staff], audienceGroups: [research], destinations: [central], release: automatic}"
		held      = "REQUIRE_APPROVAL uploader_groups_unknown "
		released  = "ALLOW_AUTOMATIC rule fast"
	)
	of := func(rule, groups string) string { return strings.Replace(rule, "%s", groups, 1) }
	review := strings.Replace(head, "suspicious: deny", "suspicious: review", 1)
	clean, suspicious := scan("clamav", "CLEAN"), scan("clamav", "SUSPICIOUS")
	for _, tt := range []struct {
		name     string
		head     string
		rules    []string
		evidence Evidence
		want     string // and the usual outcome if the groups are known and empty, after a slash
	}{
		{"deny", head, []string{of(deny, "external"), auto}, clean, held + "/" + released},
		{"deny, after the automatic rule", head, []string{auto, of(deny, "external")}, clean, held + "/" + released},
		{"deny, a group with only users", head, []string{of(deny, "local:users"), auto}, clean, released},
		{"deny, a group without members", head, []string{of(deny, "local:empty"), auto}, clean, released},
		{"deny, a group with a group", head, []string{of(deny, "local:mixed"), auto}, clean, held + "/" + released},
		{"deny, a group whose members the caller left out", head, []string{of(deny, "local:left-out"), auto}, clean, held + "/" + released},
		{"deny, a group that the uploader is in anyway", head, []string{of(deny, "local:mine"), auto}, clean, "DENY rule no"},
		{"deny, everyone", head, []string{of(deny, "'local:everyone'"), auto}, clean, "DENY rule no"},
		{"deny, one known group that fits and an unknown one", head, []string{of(deny, "local:mine, external"), auto}, clean, "DENY rule no"},
		{"deny, one known group that does not fit and an unknown one", head, []string{of(deny, "local:users, external"), auto}, clean, held + "/" + released},
		{"deny, another audience", head, []string{"{name: no, uploaderGroups: [external], audienceGroups: [lab], release: deny}", auto}, clean, released},
		{"deny, another destination", head, []string{"{name: no, uploaderGroups: [external], destinations: [zone], release: deny}", auto}, clean, released},
		{"deny, but another rule denies anyway", head, []string{of(deny, "external"), "{name: all, release: deny}", auto}, clean, "DENY rule all"},

		{"approval before", head, []string{of(ask, "external"), auto}, clean, held + "/" + released},
		{"approval before, one known group that does not fit and an unknown one", head, []string{of(ask, "local:users, external"), auto}, clean, held + "/" + released},
		{"approval before, a group with only users", head, []string{of(ask, "local:users"), auto}, clean, released},
		{"approval before, a group that the uploader is in anyway", head, []string{of(ask, "local:mine"), auto}, clean, "REQUIRE_APPROVAL rule ask"},
		{"approval before, another audience", head, []string{strings.Replace(of(ask, "external"), "research", "lab", 1), auto}, clean, released},
		{"approval before, another destination", head, []string{strings.Replace(of(ask, "external"), "central", "zone", 1), auto}, clean, released},
		{"approval after", head, []string{auto, of(ask, "external")}, clean, released},

		{"an automatic rule gives no right", head, []string{autoStaff}, clean, "REQUIRE_APPROVAL default "},
		{"an automatic rule before another one", head, []string{autoStaff, auto}, clean, released},
		{"deny, and the default needs a person anyway", head, []string{of(deny, "external")}, clean, held + "/REQUIRE_APPROVAL default "},
		{"deny, and an approval rule needs a person anyway", head, []string{of(deny, "external"), all}, clean, held + "/REQUIRE_APPROVAL rule all"},
		{"deny, another audience, and the default", head, []string{"{name: no, uploaderGroups: [external], audienceGroups: [lab], release: deny}"}, clean, "REQUIRE_APPROVAL default "},
		{"deny, a group with only users, and an approval rule", head, []string{of(deny, "local:users"), all}, clean, "REQUIRE_APPROVAL rule all"},
		{"approval, and the default needs a person anyway", head, []string{of(ask, "external")}, clean, "REQUIRE_APPROVAL default "},
		{"approval, and another approval rule", head, []string{of(ask, "external"), all}, clean, "REQUIRE_APPROVAL rule all"},
		{"the default denies", strings.Replace(head, "default: approval", "default: deny", 1), []string{of(deny, "external")}, clean, "DENY default "},
		{"a scan result denies", head, []string{of(deny, "external"), auto}, suspicious, "DENY suspicious clamav"},
		{"a scan result needs a person", review, []string{of(deny, "external"), auto}, suspicious, "REQUIRE_APPROVAL suspicious clamav"},
		{"a scan result needs a person, like the default", review, []string{of(deny, "external")}, suspicious, "REQUIRE_APPROVAL suspicious clamav"},
		{"an unknown scan result needs a person", strings.Replace(head, "unknown: deny", "unknown: review", 1), []string{of(deny, "external"), all}, scan("clamav", "UNKNOWN"), "REQUIRE_APPROVAL unknown clamav"},
		{"a scan result is missing", head, []string{of(deny, "external"), auto}, scan("extra", "CLEAN"), "INDETERMINATE evidence_missing clamav"},
	} {
		p := parse(t, tt.head+"rules: ["+strings.Join(tt.rules, ", ")+"]\n")
		in := Input{
			Evidence: []Evidence{tt.evidence}, Uploader: "usr_1", UploaderGroups: []string{"local:everyone", "local:mine"}, UploaderGroupsUnknown: true,
			Audience: groups("research"), Members: members, Destinations: []string{"central"}, At: now,
		}
		unknown, known, differs := strings.Cut(tt.want, "/")
		if !differs {
			known = unknown
		}
		for _, want := range []string{unknown, known} {
			d := p.Evaluate(in)
			if got := string(d.Outcome) + " " + d.Code + " " + d.Scanner + d.Rule; got != want {
				t.Errorf("%s: unknown %v: got %q, want %q", tt.name, in.UploaderGroupsUnknown, got, want)
			}
			in.UploaderGroupsUnknown = false
		}
	}
}

// Only the groups of the provider of the uploader are unknown.
func TestUnknownGroupsOfOneProvider(t *testing.T) {
	p := parse(t, head+"rules: [{name: no, uploaderGroups: ['first:external', 'local:mixed'], release: deny}, {name: fast, audienceGroups: [research], destinations: [central], release: automatic}]\n")
	for _, tt := range []struct {
		name    string
		sources []string
		member  string
		want    Outcome
	}{
		{"the same provider", []string{"first:"}, "ops", RequireApproval},
		{"another one", []string{""}, "first:ops", AllowAutomatic},
		{"another one, but a member of the group is from this one", []string{""}, "ops", RequireApproval},
		{"nobody knows which one", []string{"", "first:"}, "first:ops", RequireApproval},
		{"left out", nil, "first:ops", RequireApproval},
	} {
		d := p.Evaluate(Input{
			Evidence: []Evidence{scan("clamav", "CLEAN")}, Uploader: "usr_1", UploaderGroupsUnknown: true, UploaderSources: tt.sources, Prefixes: []string{"", "first:"},
			Audience: groups("research"), Members: map[string]access.MemberList{"local:mixed": {Groups: []string{tt.member}}}, Destinations: []string{"central"}, At: now,
		})
		if d.Outcome != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, d.Outcome, tt.want)
		}
	}
}

// With several providers, only a rule for certain groups releases a file. Everything else is the same.
func TestRulesWithSeveralSources(t *testing.T) {
	const (
		auto  = "{name: fast, audienceGroups: [research], destinations: [central], release: automatic}"
		some  = "{name: some, uploaderGroups: [%s], audienceGroups: [research], destinations: [central], release: automatic}"
		held  = "REQUIRE_APPROVAL rule_for_everyone "
		staff = "ALLOW_AUTOMATIC rule some"
	)
	of := func(groups string) string { return strings.Replace(some, "%s", groups, 1) }
	review := strings.Replace(head, "suspicious: deny", "suspicious: review", 1)
	for _, tt := range []struct {
		name, head string
		rules      []string
		verdict    string
		several    string
		one        string
	}{
		{"for all", head, []string{auto}, "CLEAN", held + "fast", "ALLOW_AUTOMATIC rule fast"},
		{"for everyone", head, []string{of("'local:everyone'")}, "CLEAN", held + "some", staff},
		{"for everyone and a group", head, []string{of("staff, 'local:everyone'")}, "CLEAN", held + "some", staff},
		{"for a group", head, []string{of("staff")}, "CLEAN", staff, staff},
		{"for a group of Packstation", head, []string{of("'local:mine'")}, "CLEAN", staff, staff},
		{"for a group, before one for all", head, []string{of("staff"), auto}, "CLEAN", staff, staff},
		{"for all, before one for a group", head, []string{auto, of("staff")}, "CLEAN", held + "fast", "ALLOW_AUTOMATIC rule fast"},
		{"for another group, before one for all", head, []string{of("guests"), auto}, "CLEAN", held + "fast", "ALLOW_AUTOMATIC rule fast"},
		{"approval for all", head, []string{strings.Replace(auto, "automatic", "approval", 1)}, "CLEAN", "REQUIRE_APPROVAL rule fast", "REQUIRE_APPROVAL rule fast"},
		{"denied for all", head, []string{auto, "{name: no, release: deny}"}, "CLEAN", "DENY rule no", "DENY rule no"},
		{"denied for everyone", head, []string{auto, "{name: no, uploaderGroups: ['local:everyone'], release: deny}"}, "CLEAN", "DENY rule no", "DENY rule no"},
		{"another audience", head, []string{strings.Replace(auto, "research", "lab", 1)}, "CLEAN", "REQUIRE_APPROVAL default ", "REQUIRE_APPROVAL default "},
		{"suspicious", review, []string{auto}, "SUSPICIOUS", "REQUIRE_APPROVAL suspicious clamav", "REQUIRE_APPROVAL suspicious clamav"},
	} {
		p := parse(t, tt.head+"rules: ["+strings.Join(tt.rules, ", ")+"]\n")
		for several, want := range map[bool]string{true: tt.several, false: tt.one} {
			d := p.Evaluate(Input{
				Evidence: []Evidence{scan("clamav", tt.verdict)}, Uploader: "usr_1", UploaderGroups: []string{"local:everyone", "local:mine", "staff"}, SeveralSources: several,
				Audience: groups("research"), Destinations: []string{"central"}, At: now,
			})
			if got := string(d.Outcome) + " " + d.Code + " " + d.Scanner + d.Rule; got != want {
				t.Errorf("%s: several sources %v: got %q, want %q", tt.name, several, got, want)
			}
		}
	}
}

// If a deny rule could apply, that is the reason, because a releaser has to know about it.
func TestUnknownGroupsWithSeveralSources(t *testing.T) {
	p := parse(t, head+"rules: [{name: no, uploaderGroups: [external], release: deny}, {name: fast, audienceGroups: [research], destinations: [central], release: automatic}]\n")
	d := p.Evaluate(Input{Evidence: []Evidence{scan("clamav", "CLEAN")}, Uploader: "usr_1", UploaderGroupsUnknown: true, SeveralSources: true, Audience: groups("research"), Destinations: []string{"central"}, At: now})
	if d.Outcome != RequireApproval || d.Code != uploaderGroupsUnknown {
		t.Errorf("got %+v", d)
	}
}

// While a deny rule has a group that is not known, no rule releases a file. Everything else is the same.
func TestDenyRuleWithAnUnknownGroup(t *testing.T) {
	const (
		fast    = "{name: fast, audienceGroups: [research], destinations: [central], release: automatic}"
		no      = "{name: no, uploaderGroups: [gone], release: deny}"
		blocked = "REQUIRE_APPROVAL deny_group_unknown no"
		allowed = "ALLOW_AUTOMATIC rule fast"
	)
	unclear := strings.Replace(head, "suspicious: deny", "suspicious: review", 1)
	for _, tt := range []struct {
		name, head string
		rules      []string
		verdict    string
		unknown    string
		known      string
	}{
		{"of the uploader", head, []string{fast, no}, "CLEAN", blocked, allowed},
		{"with a known one", head, []string{fast, "{name: no, uploaderGroups: [guests, gone], release: deny}"}, "CLEAN", blocked, allowed},
		{"of the audience", head, []string{fast, "{name: no, audienceGroups: [gone], release: deny}"}, "CLEAN", blocked, allowed},
		{"for other files", head, []string{fast, "{name: no, uploaderGroups: [gone], audienceGroups: [lab], release: deny}"}, "CLEAN", blocked, allowed},
		{"the second deny rule", head, []string{"{name: other, uploaderGroups: [guests], release: deny}", fast, no}, "CLEAN", blocked, allowed},
		{"another one denies", head, []string{fast, no, "{name: always, release: deny}"}, "CLEAN", "DENY rule always", "DENY rule always"},
		{"approval", head, []string{strings.Replace(fast, "automatic", "approval", 1), no}, "CLEAN", "REQUIRE_APPROVAL rule fast", "REQUIRE_APPROVAL rule fast"},
		{"no rule matches", head, []string{no}, "CLEAN", "REQUIRE_APPROVAL default ", "REQUIRE_APPROVAL default "},
		{"in an automatic rule", head, []string{"{name: some, uploaderGroups: [gone], audienceGroups: [research], destinations: [central], release: automatic}", fast}, "CLEAN", allowed, allowed},
		{"in an approval rule", head, []string{"{name: some, uploaderGroups: [gone], audienceGroups: [research], destinations: [central], release: approval}", fast}, "CLEAN", allowed, allowed},
		{"suspicious", unclear, []string{fast, no}, "SUSPICIOUS", "REQUIRE_APPROVAL suspicious clamav", "REQUIRE_APPROVAL suspicious clamav"},
		{"malicious", head, []string{fast, no}, "MALICIOUS", "DENY malicious clamav", "DENY malicious clamav"},
	} {
		p := parse(t, tt.head+"rules: ["+strings.Join(tt.rules, ", ")+"]\n")
		for unknown, want := range map[string]string{"gone": tt.unknown, "other": tt.known} {
			d := p.Evaluate(Input{
				Evidence: []Evidence{scan("clamav", tt.verdict)}, Uploader: "usr_1", UploaderGroups: []string{"staff"}, UnknownGroups: []access.UnknownGroup{{Group: unknown, Reason: access.NotAdded}},
				Audience: groups("research"), Destinations: []string{"central"}, At: now,
			})
			if got := string(d.Outcome) + " " + d.Code + " " + d.Scanner + d.Rule; got != want {
				t.Errorf("%s, unknown %q: got %q, want %q", tt.name, unknown, got, want)
			}
		}
	}
}

func TestRulesByGroup(t *testing.T) {
	p := parse(t, head+"rules: [{name: one, uploaderGroups: [a, b], audienceGroups: [b], destinations: [central], release: automatic}, {name: two, audienceGroups: [b], release: deny}, {name: all, release: deny}]\n")
	if got := fmt.Sprint(p.RulesByGroup()); got != "map[a:[one] b:[one two]]" {
		t.Error(got)
	}
}

func TestGroupsOfThePolicy(t *testing.T) {
	p := parse(t, head+"rules: [{name: r, uploaderGroups: [c, local:a], audienceGroups: [b, c], release: deny}]\n")
	if got := p.Groups(); !slices.Equal(got, []string{"b", "c", "local:a"}) {
		t.Errorf("got %q", got)
	}
}

func TestTheFirstPolicyNeedsAPerson(t *testing.T) {
	in := Input{Evidence: []Evidence{scan("clamav", "CLEAN")}, Uploader: "usr_1", Audience: groups("research"), Destinations: []string{"central"}, At: now}
	p := parse(t, First)
	if d := p.Evaluate(in); d.Outcome != RequireApproval || d.Code != byDefault {
		t.Errorf("a clean file: %+v", d)
	}
	if p.ExpireAfter != 24*time.Hour {
		t.Errorf("a release ends after %s", p.ExpireAfter)
	}
}

func TestValidUntil(t *testing.T) {
	p := parse(t, both("48h"))
	in := Input{At: now, Destinations: []string{"central"}}
	if d := p.Evaluate(in); d.ValidUntil != nil {
		t.Errorf("without a result: %v", d.ValidUntil)
	}
	in.Evidence = []Evidence{aged("clamav", time.Hour, 0), aged("second", 5*time.Hour, 0), aged("extra", 50*time.Hour, 0)}
	d := p.Evaluate(in)
	if want := now.Add(67 * time.Hour); d.ValidUntil == nil || !d.ValidUntil.Equal(want) {
		t.Fatalf("got %v, want %v", d.ValidUntil, want)
	}
	in.At = d.ValidUntil.Add(-1)
	if d := p.Evaluate(in); d.Outcome != RequireApproval {
		t.Errorf("just before: %+v", d)
	}
	in.At = *d.ValidUntil
	if d := p.Evaluate(in); d.Code != evidenceTooOld {
		t.Errorf("at that time: %+v", d)
	}
}

func TestMessage(t *testing.T) {
	for want, d := range map[string]Decision{
		"clamav scanned the file with signatures that are too old.":                                                                          {Outcome: Indeterminate, Code: signaturesTooOld, Scanner: "clamav"},
		"clamav found malware. The policy does not allow the release.":                                                                       {Outcome: Deny, Code: malicious, Scanner: "clamav"},
		"clamav did not scan all of the file. The policy does not allow the release.":                                                        {Outcome: Deny, Code: unknown, Scanner: "clamav"},
		"The groups of the uploader are not known. The policy requires a person to release the file.":                                        {Outcome: RequireApproval, Code: uploaderGroupsUnknown},
		"With several identity providers, only a rule for certain groups releases a file. The policy requires a person to release the file.": {Outcome: RequireApproval, Code: ruleForEveryone, Rule: "fast"},
		"A deny rule has an unknown directory group. The policy requires a person to release the file.":                                      {Outcome: RequireApproval, Code: denyGroupUnknown, Rule: "no"},
	} {
		if got := d.Message(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
