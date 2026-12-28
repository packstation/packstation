package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/workflow"
)

var now = time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

// scan is a result of an hour ago with fresh signatures.
func scan(scanner, verdict string) Evidence {
	at := now.Add(-time.Hour)
	signatures := at.Add(-time.Hour)
	return Evidence{ID: "evd_" + scanner, Scanner: scanner, Verdict: verdict, FinishedAt: at, SignatureTime: &signatures}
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
	autoStaff    = "rules: [{name: staff, uploaderGroups: [staff], audienceGroups: [research, lab], destinations: [main, zone], release: automatic}]\n"
)

func TestTheOrder(t *testing.T) {
	review := strings.NewReplacer("suspicious: deny", "suspicious: review", "unknown: deny", "unknown: review").Replace(head)
	two := strings.Replace(head, "[clamav]", "[clamav, second]", 1)
	defaultDeny := func(s string) string { return strings.Replace(s, "default: approval", "default: deny", 1) }
	unsigned := scan("clamav", "CLEAN")
	unsigned.SignatureTime = nil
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
		{"3 and 4, only suspicious denies", strings.Replace(review, "suspicious: review", "suspicious: deny", 1), []Evidence{scan("clamav", "UNKNOWN"), scan("extra", "SUSPICIOUS")}, "DENY suspicious extra"},
		{"3 and 4, only unknown denies", strings.Replace(review, "unknown: review", "unknown: deny", 1), []Evidence{scan("clamav", "UNKNOWN"), scan("extra", "SUSPICIOUS")}, "DENY unknown clamav"},

		{"5 a deny rule after an automatic one", head + autoStaff + "  # the same document\n", []Evidence{scan("clamav", "CLEAN")}, "ALLOW_AUTOMATIC rule staff"},
		{"5 deny comes first", head + strings.Replace(autoStaff, "}]", "}, {name: no, release: deny}]", 1), []Evidence{scan("clamav", "CLEAN")}, "DENY rule no"},
		{"6 automatic", head + autoStaff, []Evidence{scan("clamav", "CLEAN")}, "ALLOW_AUTOMATIC rule staff"},
		{"6 the first rule", head + strings.Replace(autoStaff, "[{", "[{name: ask, audienceGroups: [research], destinations: [main], release: approval}, {", 1), []Evidence{scan("clamav", "CLEAN")}, "REQUIRE_APPROVAL rule ask"},
		{"7 approval", head, []Evidence{scan("clamav", "CLEAN")}, "REQUIRE_APPROVAL default "},
		{"7 deny", defaultDeny(head), []Evidence{scan("clamav", "CLEAN")}, "DENY default "},
	} {
		p := parse(t, tt.policy)
		in := Input{Evidence: tt.evidence, Uploader: "usr_1", UploaderGroups: []string{"staff"}, Audience: groups("research"), Destinations: []string{"main"}, At: now}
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
	main := []string{"main"}
	for _, tt := range []struct {
		name         string
		rule         string
		audience     *workflow.Audience
		destinations []string
		match        bool
	}{
		{"deny: the group", "audienceGroups: [external], release: deny", groups("external"), main, true},
		{"deny: one more group does not avoid it", "audienceGroups: [external], release: deny", groups("research", "external"), main, true},
		{"deny: the uploader too does not avoid it", "audienceGroups: [external], release: deny", &workflow.Audience{Uploader: true, Users: []string{"usr_2"}, Groups: []string{"external"}}, main, true},
		{"deny: one more destination does not avoid it", "audienceGroups: [external], destinations: [zone, lab], release: deny", groups("external"), []string{"main", "zone"}, true},
		{"deny: another group", "audienceGroups: [external], release: deny", groups("research"), main, false},
		{"deny: upper case is another group", "audienceGroups: [external], release: deny", groups("External"), main, false},
		{"deny: another destination", "audienceGroups: [external], destinations: [zone], release: deny", groups("external"), main, false},
		{"deny: no audience asked for yet", "audienceGroups: [external], release: deny", nil, main, false},
		{"deny: a rule for a destination only", "destinations: [zone], release: deny", nil, []string{"zone"}, true},
		{"deny: a rule for everything", "release: deny", nil, main, true},
		{"deny: fields that are false are not given", "uploader: false, users: false, release: deny", groups("research"), main, true},
		{"deny: users", "users: true, release: deny", user, main, true},
		{"deny: users, but only groups asked for", "users: true, release: deny", groups("research"), main, false},
		{"deny: the uploader", "uploader: true, release: deny", me, main, true},
		{"deny: the uploader, named by ID", "uploader: true, release: deny", byID, main, true},
		{"deny: the uploader, but another user asked for", "uploader: true, release: deny", user, main, false},
		{"deny: group of the uploader", "uploaderGroups: [guests, staff], release: deny", groups("research"), main, true},
		{"deny: another group of uploaders", "uploaderGroups: [guests], release: deny", groups("research"), main, false},

		{"automatic: everything is listed", "audienceGroups: [a, b], destinations: [main, zone], release: automatic", groups("b"), main, true},
		{"automatic: one group more", "audienceGroups: [a, b], destinations: [main], release: automatic", groups("a", "c"), main, false},
		{"automatic: one destination more", "audienceGroups: [a], destinations: [main], release: automatic", groups("a"), []string{"main", "zone"}, false},
		{"automatic: the uploader is not listed", "audienceGroups: [a], destinations: [main], release: automatic", &workflow.Audience{Uploader: true, Groups: []string{"a"}}, main, false},
		{"automatic: the uploader is listed", "uploader: true, destinations: [main], release: automatic", me, main, true},
		{"automatic: users are not listed", "audienceGroups: [a], uploader: true, destinations: [main], release: automatic", user, main, false},
		{"automatic: users are listed", "users: true, destinations: [main], release: automatic", user, main, true},
		{"automatic: the uploader by ID needs both", "users: true, destinations: [main], release: automatic", byID, main, false},
		{"automatic: no audience", "audienceGroups: [a], destinations: [main], release: automatic", nil, main, false},
		{"automatic: an empty audience", "audienceGroups: [a], destinations: [main], release: automatic", &workflow.Audience{}, main, false},
		{"automatic: another uploader", "uploaderGroups: [guests], audienceGroups: [a], destinations: [main], release: automatic", groups("a"), main, false},

		{"deny: no destination by mistake", "audienceGroups: [a], destinations: [main], release: deny", groups("a"), nil, true},
		{"automatic: no destination by mistake", "audienceGroups: [a], destinations: [main], release: automatic", groups("a"), nil, false},
		{"approval: no destination by mistake", "audienceGroups: [a], destinations: [main], release: approval", groups("a"), []string{}, false},

		{"approval: no audience", "audienceGroups: [a], destinations: [main], release: approval", nil, main, true},
		{"approval: one group more", "audienceGroups: [a], destinations: [main], release: approval", groups("a", "b"), main, false},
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
		in := Input{Evidence: []Evidence{scan("clamav", "CLEAN")}, Uploader: "usr_1", Audience: groups("other", tt.asked), Members: members, Destinations: []string{"main"}, At: now}
		if d := parse(t, head+"rules: [{name: r, audienceGroups: ["+tt.of+"], release: deny}]\n").Evaluate(in); (d.Outcome == Deny) != tt.denied {
			t.Errorf("deny %s, asked for %s: %+v", tt.of, tt.asked, d)
		}
		// What is allowed is only the group itself.
		in.Audience = groups(tt.asked)
		if d := parse(t, head+"rules: [{name: r, audienceGroups: ["+tt.of+"], destinations: [main], release: automatic}]\n").Evaluate(in); (d.Outcome == AllowAutomatic) != (tt.of == tt.asked) {
			t.Errorf("allow %s, asked for %s: %+v", tt.of, tt.asked, d)
		}
	}
}

func TestGroupsOfThePolicy(t *testing.T) {
	p := parse(t, head+"rules: [{name: r, uploaderGroups: [c, local:a], audienceGroups: [b, c], release: deny}]\n")
	if got := p.Groups(); !slices.Equal(got, []string{"b", "c", "local:a"}) {
		t.Errorf("got %q", got)
	}
}

func TestValidUntil(t *testing.T) {
	p := parse(t, strings.Replace(head, "[clamav]", "[clamav, second]", 1))
	in := Input{At: now, Destinations: []string{"main"}}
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
		"clamav scanned the file with signatures that are too old.":    {Outcome: Indeterminate, Code: signaturesTooOld, Scanner: "clamav"},
		"clamav found malware. The policy does not allow the release.": {Outcome: Deny, Code: malicious, Scanner: "clamav"},
	} {
		if got := d.Message(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
