package policy

import (
	"errors"
	"strings"
	"testing"
)

const head = "scanners: {required: [clamav], maxEvidenceAge: 72h, maxSignatureAge: {clamav: 48h}}\nsuspicious: deny\nunknown: deny\ndefault: approval\nexpireAfter: 24h\n"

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
	parse(t, head+`rules:
  - name: never-external
    audienceGroups: [external]
    release: deny
  - {name: nobody else, release: deny}
  - name: staff-to-research
    uploaderGroups: [staff]
    audienceGroups: [research]
    uploader: true
    users: false
    destinations: [central, research-zone]
    release: automatic
  - {name: ask, users: true, destinations: [central], release: approval}
`)
	with := func(old, new string) string {
		if !strings.Contains(head, old) {
			t.Fatalf("%q is not in the document", old)
		}
		return strings.Replace(head, old, new, 1)
	}
	parse(t, with("48h", "ignore"))
	parse(t, strings.Replace(with("[clamav]", "[clamav, second]"), "48h", "48h, second: ignore", 1))
	parse(t, with("24h", "1h"))
	parse(t, with("24h", "87600h"))
	rule := func(fields string) string { return head + "rules: [{name: a, " + fields + "}]\n" }
	for document, want := range map[string]string{ // the field, or part of the message
		"":                              "empty",
		"# nothing\n":                   "empty",
		"null\n":                        "line 1: a value is missing",
		"default: [":                    "line 1",
		"- a\n":                         "line 1: wrong kind of value: a list",
		head + "---\n" + head:           "more than one document",
		head + "ruels: []\n":            "line 6: field ruels is not a setting here",
		head + "default: deny\n":        "line 6: mapping key",
		with("[clamav]", "[]"):          "scanners.required",
		with("required: [clamav],", ""): "scanners.required",
		with("[clamav]", "['']"):        "scanners.required[0]",
		with("[clamav]", "[~]"):         "a value is missing",
		with("[clamav]", `["a\0"]`):     "line 1: a character is not allowed",
		with("[clamav]", "[a, b, a]"):   "scanners.required[2]",
		with("72h", "72"):               "wrong kind of value: `72`. Use hours or minutes, for example 48h or 30m.",
		with("72h", "3d"):               "wrong kind of value: `3d`. Use hours or minutes",
		with("72h", "0s"):               "scanners.maxEvidenceAge",
		with("72h", "-1h"):              "scanners.maxEvidenceAge",
		with(", maxSignatureAge: {clamav: 48h}", ""):                           "scanners.maxSignatureAge.clamav",
		with("{clamav: 48h}", "48h"):                                           "line 1: wrong kind of value: `48h`", // for all scanners at once
		with("{clamav: 48h}", "{}"):                                            "scanners.maxSignatureAge.clamav",
		with("[clamav]", "[clamav, second]"):                                   "scanners.maxSignatureAge.second",
		with("{clamav: 48h}", "{clamav: 48h, second: 48h}"):                    "scanners.maxSignatureAge.second: This scanner is not in",
		with("{clamav: 48h}", "{clamav: 48h, clamav: ignore}"):                 "mapping key",
		with("{clamav: 48h}", "{clamav: }"):                                    "a value is missing",
		with("48h", "48"):                                                      "scanners.maxSignatureAge.clamav",
		with("48h", "0s"):                                                      "scanners.maxSignatureAge.clamav",
		with("48h", "-1h"):                                                     "scanners.maxSignatureAge.clamav",
		with("48h", "3d"):                                                      "scanners.maxSignatureAge.clamav",
		with("48h", "off"):                                                     "scanners.maxSignatureAge.clamav",
		with("48h", "false"):                                                   "scanners.maxSignatureAge.clamav",
		with("48h", "Ignore"):                                                  "scanners.maxSignatureAge.clamav",
		with("suspicious: deny", "suspicious: automatic"):                      "suspicious",
		with("suspicious: deny\n", ""):                                         "suspicious",
		with("unknown: deny", "unknown: approval"):                             "unknown",
		with("default: approval", "default: automatic"):                        "default",
		with("expireAfter: 24h\n", ""):                                         "expireAfter: Set a time from 1h to 87600h",
		with("24h", "0s"):                                                      "expireAfter",
		with("24h", "-1h"):                                                     "expireAfter",
		with("24h", "59m"):                                                     "expireAfter",
		with("24h", "87601h"):                                                  "expireAfter",
		with("24h", "24"):                                                      "wrong kind of value: `24`",
		with("default: approval", "default: Deny"):                             "default",
		rule("release: deny, audienceGroup: [x]"):                              "audienceGroup is not a setting here",
		rule("release: review, destinations: [central]"):                       "rules[0].release",
		rule("destinations: [central]"):                                        "rules[0].release",
		rule("release: deny, uploaderGroups: []"):                              "rules[0].uploaderGroups",
		rule("release: deny, uploaderGroups: "):                                "a value is missing",
		rule("release: deny, audienceGroups: [' ']"):                           "rules[0].audienceGroups[0]",
		rule("release: deny, destinations: []"):                                "rules[0].destinations",
		rule("release: approval"):                                              "rules[0].destinations",
		rule("release: automatic, uploader: true"):                             "rules[0].destinations",
		rule("release: approval, destinations: [central]"):                     "rules[0].audienceGroups",
		rule("release: automatic, destinations: [central]"):                    "rules[0].audienceGroups",
		rule("release: deny, users: maybe"):                                    "wrong kind of value: `maybe`",
		head + "rules:\n  - {name: \"a\\0\", release: deny}\n":                 "line 7: a character is not allowed",
		head + "rules: [{release: deny}]\n":                                    "rules[0].name",
		head + "rules: [{name: a, release: deny}, {name: a, release: deny}]\n": "rules[1].name",
	} {
		p, err := Parse(document)
		var invalid *InvalidError
		if p != nil || !errors.As(err, &invalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q in\n%s", err, want, document)
		}
	}
	// The messages always come in the same order: the required scanners, then the others.
	mixed := strings.Replace(with("[clamav]", "[z, clamav, a]"), "{clamav: 48h}", "{c: 1h, b: 1h}", 1)
	for range 20 {
		_, err := Parse(mixed)
		var fields []string
		if invalid := (*InvalidError)(nil); errors.As(err, &invalid) {
			for _, p := range invalid.Problems {
				fields = append(fields, strings.TrimPrefix(p.Field, "scanners.maxSignatureAge."))
			}
		}
		if got := strings.Join(fields, " "); got != "z clamav a b c" {
			t.Fatalf("order: %s", got)
		}
	}
	// Everything that is wrong is named at once.
	_, err := Parse(strings.NewReplacer("72h", "0s", "unknown: deny", "unknown: x").Replace(head))
	var invalid *InvalidError
	if !errors.As(err, &invalid) || len(invalid.Problems) != 2 {
		t.Errorf("two mistakes: got %v", err)
	}
}
