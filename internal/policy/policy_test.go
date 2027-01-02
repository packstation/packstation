package policy

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const head = "scanners: {clamav: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: deny, unknown: deny}}\ndefault: review\nexpireAfter: 24h\n"

func parse(t *testing.T, document string) *Policy {
	t.Helper()
	p, err := Parse(document)
	if err != nil {
		t.Fatalf("%v in\n%s", err, document)
	}
	return p
}

func TestParse(t *testing.T) {
	parse(t, First)
	p := parse(t, head+`rules:
  - name: never-external
    to: {groups: [external]}
    action: deny
  - {name: nobody else, action: deny}
  - {name: nobody there, to: {destinations: [central]}, action: deny}
  - name: staff-to-research
    from: {groups: [staff]}
    to:
      groups: [research]
      uploader: true
      destinations: [central, research-zone]
    action: release
  - {name: ask, to: {users: true, destinations: [central]}, action: review}
`)
	if want := []rule{
		{Name: "never-external", AudienceGroups: []string{"external"}, Action: "deny"},
		{Name: "nobody else", Action: "deny"},
		{Name: "nobody there", Destinations: []string{"central"}, Action: "deny"},
		{Name: "staff-to-research", UploaderGroups: []string{"staff"}, AudienceGroups: []string{"research"}, Uploader: true, Destinations: []string{"central", "research-zone"}, Action: "release"},
		{Name: "ask", Users: true, Destinations: []string{"central"}, Action: "review"},
	}; !reflect.DeepEqual(p.Rules, want) {
		t.Errorf("got  %+v\nwant %+v", p.Rules, want)
	}
	for more, want := range map[string][2]bool{
		"": {}, "releaseToSelf: false\nreleaserInGroupCanDownload: false\n": {}, "releaseToSelf: true\n": {true, false}, "releaserInGroupCanDownload: true\n": {false, true},
	} {
		if p := parse(t, head+more); p.ReleaseToSelf != want[0] || p.ReleaserInGroupCanDownload != want[1] {
			t.Errorf("%q: to self %t, in a group %t", more, p.ReleaseToSelf, p.ReleaserInGroupCanDownload)
		}
	}
	with := func(old, new string) string {
		if !strings.Contains(head, old) {
			t.Fatalf("%q is not in the document", old)
		}
		return strings.Replace(head, old, new, 1)
	}
	if got := parse(t, strings.Replace(both("any"), "clamav:", "'9': &nine {maxSignatureAge: 1h, maxResultAge: 72h, suspicious: deny, unknown: deny}, Z: *nine, clamav:", 1)).Scanners(); !slices.Equal(got, []string{"9", "Z", "clamav", "second"}) {
		t.Errorf("the scanners are not in order: %s", got)
	}
	rule := func(fields string) string { return head + "rules: [{name: a, " + fields + "}]\n" }
	const toAll = ", to: {groups: [everyone], destinations: [central]}, action: release"
	parse(t, rule("from: {groups: [staff]}"+toAll))
	const useSpan, useTrue = ": Use a time", ": Use true, or leave the setting out."
	for document, want := range map[string]string{ // the field, or part of the message
		"":                       "empty",
		"# nothing\n":            "empty",
		"null\n":                 "line 1: a value is missing",
		"default: [":             "line 1",
		"- a\n":                  "line 1: wrong kind of value: a list",
		head + "---\n" + head:    "more than one document",
		head + "ruels: []\n":     "line 4: field ruels is not a setting here",
		head + "default: deny\n": "line 4: mapping key",
		"scanners: {}\ndefault: review\nexpireAfter: 24h\n":            "scanners: Name at least one",
		"default: review\nexpireAfter: 24h\n":                          "scanners: Name at least one",
		"scanners: [clamav]\n" + strings.SplitN(head, "\n", 2)[1]:      "line 1: wrong kind of value: a list",
		with("clamav:", "'':"):                                         "scanners: The name of a scanner is empty.",
		with("clamav:", "' ':"):                                        "scanners: The name of a scanner is empty.",
		with("clamav:", "~:"):                                          "a value is missing",
		with("clamav:", `"a\0":`):                                      "line 1: a character is not allowed",
		"scanners: {clamav: }\ndefault: review\nexpireAfter: 24h\n":    "line 1: a value is missing",
		"scanners: {clamav: 48h}\ndefault: review\nexpireAfter: 24h\n": "line 1: wrong kind of value: `48h`",
		"scanners: {clamav: {}}\ndefault: review\nexpireAfter: 24h\n":  "scanners.clamav.maxSignatureAge",
		strings.Replace(both("48h"), "second:", "clamav:", 1):          "mapping key",
		with("unknown: deny", "unknownn: deny"):                        "field unknownn is not a setting here",
		with("maxResultAge: 72h, ", ""):                                "scanners.clamav.maxResultAge" + useSpan,
		with("maxSignatureAge: 48h, ", ""):                             "scanners.clamav.maxSignatureAge" + useSpan,
		with("maxSignatureAge: 48h", "maxSignatureAge: "):              "a value is missing",
		with("48h", "[48h]"):                                           "scanners.clamav.maxSignatureAge" + useSpan,
		with("72h", "59m"):                                             "scanners.clamav.maxResultAge: Use a time from 1h, such as 3d, or any.",
		with("72h", "0h"):                                              "scanners.clamav.maxResultAge",
		with("72h", "Any"):                                             "scanners.clamav.maxResultAge",
		with("suspicious: deny", "suspicious: release"):                "scanners.clamav.suspicious: Use deny or review.",
		with("suspicious: deny, ", ""):                                 "scanners.clamav.suspicious",
		with("unknown: deny", "unknown: approval"):                     "scanners.clamav.unknown",
		with(", unknown: deny", ""):                                    "scanners.clamav.unknown",
		with("default: review", "default: release"):                    "default: Use review or deny.",
		with("default: review", "default: Deny"):                       "default",
		with("default: review", "default: approval"):                   "default",
		with("expireAfter: 24h\n", ""):                                 "expireAfter: Use a time from 1h to 3650d",
		with("24h", "59m"):                                             "expireAfter",
		with("24h", "any"):                                             "expireAfter",
		head + "releaseToSelf: maybe\n":                                "wrong kind of value: `maybe`",
		head + "releaserInGroupCanDownload: 'true'\n":                  "wrong kind of value",
		head + "releaseToSelf:\n":                                      "a value is missing",

		rule("to: {group: [x]}, action: deny"):                                        "field group is not a setting here",
		rule("from: {users: true}, action: deny"):                                     "field users is not a setting here",
		rule("to: {destinations: [central]}, action: automatic"):                      "rules[0].action: Use release, review or deny.",
		rule("to: {destinations: [central]}"):                                         "rules[0].action",
		rule("from: {}" + toAll):                                                      "rules[0].from: Name the groups",
		rule("from: {groups: []}" + toAll):                                            "rules[0].from.groups: The list is empty",
		rule("from: " + toAll):                                                        "a value is missing",
		rule("from: {groups: }" + toAll):                                              "a value is missing",
		rule("from: [staff]" + toAll):                                                 "wrong kind of value: a list",
		rule("from: {}, action: deny"):                                                "rules[0].from",
		rule("to: {}, action: deny"):                                                  "rules[0].to: Name recipients or destinations",
		rule("to: {}, action: release"):                                               "rules[0].to: Name the audience",
		rule("to: {}, action: review"):                                                "rules[0].to: Name the audience",
		rule("to: , action: deny"):                                                    "a value is missing",
		rule("to: {uploader: false}, action: deny"):                                   "rules[0].to.uploader" + useTrue,
		rule("to: {users: false}, action: deny"):                                      "rules[0].to.users" + useTrue,
		rule("to: {groups: [x], users: false}, action: deny"):                         "rules[0].to.users" + useTrue,
		rule("to: {uploader: false, destinations: [a]}, action: release"):             "rules[0].to.uploader" + useTrue,
		rule("to: {uploader: true, users: false, destinations: [a]}, action: review"): "rules[0].to.users" + useTrue,
		rule("to: {users: maybe}, action: deny"):                                      "wrong kind of value: `maybe`",
		rule("to: {groups: []}, action: deny"):                                        "rules[0].to.groups: The list is empty",
		rule("to: {groups: [' ']}, action: deny"):                                     "rules[0].to.groups[0]",
		rule("to: {groups: [x, y, x]}, action: deny"):                                 "rules[0].to.groups[2]: This is in the list twice.",
		rule("to: {destinations: []}, action: deny"):                                  "rules[0].to.destinations",
		rule("action: review"):                                                        "rules[0].to.destinations",
		rule("to: {uploader: true}, action: release"):                                 "rules[0].to.destinations",
		rule("to: {destinations: [central]}, action: review"):                         "rules[0].to: Name the audience",
		rule("to: {destinations: [central]}, action: release"):                        "rules[0].to: Name the audience",
		head + "rules:\n  - {name: \"a\\0\", action: deny}\n":                         "line 5: a character is not allowed",
		head + "rules:\n  - name: a\n   action: deny\n":                               "line 6: did not find expected",
		head + "rules: [{action: deny}]\n":                                            "rules[0].name",
		head + "rules: [{name: a, action: deny}, {name: a, action: deny}]\n":          "rules[1].name",
	} {
		p, err := Parse(document)
		var invalid *InvalidError
		if p != nil || !errors.As(err, &invalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q in\n%s", err, want, document)
		}
	}
	// Everything that is wrong is named at once, and always in the same order.
	mixed := strings.NewReplacer("48h", "1", "unknown: deny", "unknown: x", "default: review", "default: x").Replace(both("0h"))
	for range 20 {
		_, err := Parse(mixed)
		var fields []string
		if invalid := (*InvalidError)(nil); errors.As(err, &invalid) {
			for _, p := range invalid.Problems {
				fields = append(fields, strings.TrimPrefix(p.Field, "scanners."))
			}
		}
		if got := strings.Join(fields, " "); got != "clamav.maxSignatureAge clamav.unknown second.maxSignatureAge second.unknown default" {
			t.Fatalf("order: %s", got)
		}
	}
}

func TestTimes(t *testing.T) {
	const long = 87600 * time.Hour
	for text, want := range map[string]time.Duration{
		"1d": 24 * time.Hour, "3d": 72 * time.Hour, "'3d'": 72 * time.Hour, "3650d": long,
		"36h": 36 * time.Hour, "90m": 90 * time.Minute, "1h30m": 90 * time.Minute, "87600h": long,
		"0": 0, "0d": 0, "0h": 0, "00d": 0, "03d": 0, "-1d": 0, "-1h": 0, "+1d": 0, "3651d": 0, "87601h": 0, "87600h0m1s": 0,
		"9999d": 0, "110000d": 0, "213505d": 0, "18446744073709551617d": 0, "9999999999h": 0, // a time cannot have so many
		"1d12h": 0, "12h1d": 0, "1.5d": 0, "3 d": 0, "3D": 0, "d": 0, "3": 0, "72": 0, "3 days": 0, "\"3d\\n\"": 0,
		"ignore": 0, "Any": 0, "off": 0, "false": 0, "''": 0, "{}": 0, "[]": 0, "any": -1,
	} {
		for _, setting := range []string{"maxSignatureAge: 48h", "maxResultAge: 72h", "expireAfter: 24h"} {
			name, _, _ := strings.Cut(setting, ":")
			valid := want > 0 || want < 0 && name != "expireAfter"
			p, err := Parse(strings.Replace(head, setting, name+": "+text, 1))
			if (err == nil) != valid || err != nil && (!strings.Contains(err.Error(), name+": Use a time") || strings.Contains(err.Error(), "; ")) {
				t.Errorf("%s: %s: %v", name, text, err)
			}
			if err != nil {
				continue
			}
			got := map[string]time.Duration{"maxSignatureAge": time.Duration(p.scanners[0].MaxSignatureAge), "maxResultAge": time.Duration(p.scanners[0].MaxResultAge), "expireAfter": p.ExpireAfter}[name]
			if got != want {
				t.Errorf("%s: %s is %s", name, text, got)
			}
		}
	}
}
