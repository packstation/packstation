package policy

import (
	"errors"
	"strings"
	"testing"
)

const head = "scanners: {required: [clamav], maxEvidenceAge: 72h, maxSignatureAge: 48h}\nsuspicious: deny\nunknown: deny\ndefault: approval\n"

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
    destinations: [main, research-zone]
    release: automatic
  - {name: ask, users: true, destinations: [main], release: approval}
`)
	with := func(old, new string) string {
		if !strings.Contains(head, old) {
			t.Fatalf("%q is not in the document", old)
		}
		return strings.Replace(head, old, new, 1)
	}
	rule := func(fields string) string { return head + "rules: [{name: a, " + fields + "}]\n" }
	for document, want := range map[string]string{ // the field, or part of the message
		"":                                 "empty",
		"# nothing\n":                      "empty",
		"null\n":                           "line 1: a value is missing",
		"default: [":                       "line 1",
		"- a\n":                            "line 1: wrong kind of value: a list",
		head + "---\n" + head:              "more than one document",
		head + "ruels: []\n":               "line 5: field ruels is not a setting here",
		head + "default: deny\n":           "line 5: mapping key",
		with("[clamav]", "[]"):             "scanners.required",
		with("required: [clamav],", ""):    "scanners.required",
		with("[clamav]", "['']"):           "scanners.required[0]",
		with("[clamav]", "[~]"):            "a value is missing",
		with("[clamav]", "[a, b, a]"):      "scanners.required[2]",
		with("72h", "72"):                  "wrong kind of value: `72`",
		with("72h", "3d"):                  "wrong kind of value: `3d`",
		with("72h", "0s"):                  "scanners.maxEvidenceAge",
		with("72h", "-1h"):                 "scanners.maxEvidenceAge",
		with(", maxSignatureAge: 48h", ""): "scanners.maxSignatureAge",
		with("suspicious: deny", "suspicious: automatic"):                      "suspicious",
		with("suspicious: deny\n", ""):                                         "suspicious",
		with("unknown: deny", "unknown: approval"):                             "unknown",
		with("default: approval", "default: automatic"):                        "default",
		with("default: approval", "default: Deny"):                             "default",
		rule("release: deny, audienceGroup: [x]"):                              "audienceGroup is not a setting here",
		rule("release: review, destinations: [main]"):                          "rules[0].release",
		rule("destinations: [main]"):                                           "rules[0].release",
		rule("release: deny, uploaderGroups: []"):                              "rules[0].uploaderGroups",
		rule("release: deny, uploaderGroups: "):                                "a value is missing",
		rule("release: deny, audienceGroups: [' ']"):                           "rules[0].audienceGroups[0]",
		rule("release: deny, destinations: []"):                                "rules[0].destinations",
		rule("release: approval"):                                              "rules[0].destinations",
		rule("release: automatic, uploader: true"):                             "rules[0].destinations",
		rule("release: approval, destinations: [main]"):                        "rules[0].audienceGroups",
		rule("release: automatic, destinations: [main]"):                       "rules[0].audienceGroups",
		rule("release: deny, users: maybe"):                                    "wrong kind of value: `maybe`",
		head + "rules: [{release: deny}]\n":                                    "rules[0].name",
		head + "rules: [{name: a, release: deny}, {name: a, release: deny}]\n": "rules[1].name",
	} {
		p, err := Parse(document)
		var invalid *InvalidError
		if p != nil || !errors.As(err, &invalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q in\n%s", err, want, document)
		}
	}
	// Everything that is wrong is named at once.
	_, err := Parse(strings.NewReplacer("72h", "0s", "unknown: deny", "unknown: x").Replace(head))
	var invalid *InvalidError
	if !errors.As(err, &invalid) || len(invalid.Problems) != 2 {
		t.Errorf("two mistakes: got %v", err)
	}
}
