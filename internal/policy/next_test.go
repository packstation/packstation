package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/database/dbtest"
)

func TestNext(t *testing.T) {
	again := Decision{Outcome: Indeterminate, Code: evidenceMissing, Unusable: []string{"clamav"}}
	for _, tt := range []struct {
		name    string
		d       Decision
		h       History
		want    Next
		because string // part of the reason
	}{
		{"automatic", Decision{Outcome: AllowAutomatic}, History{}, Release, ""},
		{"automatic after two new scans", Decision{Outcome: AllowAutomatic}, History{Rounds: 2}, Release, ""},
		{"automatic, before a restore", Decision{Outcome: AllowAutomatic}, History{Restored: true}, Wait, "older than the last restore"},
		{"automatic, from a provider that is not in use", Decision{Outcome: AllowAutomatic}, History{Away: true}, Wait, "was removed or changed"},
		{"automatic, released before", Decision{Outcome: AllowAutomatic}, History{Released: true}, Wait, "released before"},
		{"automatic, a person has decided", Decision{Outcome: AllowAutomatic}, History{Decided: true}, Wait, "A person has decided"},
		{"automatic, not needed any more", Decision{Outcome: AllowAutomatic}, History{Late: true}, Wait, "asked for is over, so a person decides"},
		{"deny, not needed any more", Decision{Outcome: Deny}, History{Late: true}, Reject, ""},
		{"automatic, refused content", Decision{Outcome: AllowAutomatic}, History{Refused: true}, Wait, "same content was refused before"},
		{"approval, refused content", Decision{Outcome: RequireApproval}, History{Refused: true}, Wait, ""},
		{"deny, refused content", Decision{Outcome: Deny}, History{Refused: true}, Reject, ""},
		{"approval", Decision{Outcome: RequireApproval}, History{Released: true, Decided: true}, Wait, ""},
		{"deny", Decision{Outcome: Deny}, History{Restored: true, Released: true, Decided: true}, Reject, ""},
		{"first", again, History{Decided: true, Released: true}, ScanAgain, ""},
		{"second", again, History{Rounds: 1}, ScanAgain, ""},
		{"third", again, History{Rounds: 2}, Fail, ""},
		{"and so on", again, History{Rounds: 3}, Fail, ""},
		{"nothing", Decision{}, History{}, Fail, ""},
	} {
		next, reason := tt.d.Next(tt.h)
		if next != tt.want || (reason == "") != (tt.because == "") || !strings.Contains(reason, tt.because) {
			t.Errorf("%s: %v %q, want %v %q", tt.name, next, reason, tt.want, tt.because)
		}
	}
}

func TestCheck(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO groups (id, name, display_name, seen, deleted_at) VALUES
		('grp_1', 'local:team', NULL, true, NULL), ('grp_2', 'local:gone', NULL, true, now()), ('grp_3', '5f0c', 'Research', true, NULL)`); err != nil {
		t.Fatal(err)
	}
	rule := func(groups string) string {
		return head + "rules:\n  - {name: r, from: {groups: [staff]}, to: {groups: [" + groups + "], destinations: [central]}, action: review}\n"
	}
	for _, document := range []string{
		First, rule("5f0c, 'local:team', 'local:everyone', nobody-was-here-yet, grp_ops"),
		head + "rules: [{name: \"Pr\u00fcfung: \u7814\u7a76 & more \u2764\ufe0f\", action: deny}]\n",
	} {
		if p, err := Check(t.Context(), db, document); err != nil || p == nil {
			t.Errorf("%v in\n%s", err, document)
		}
	}
	for document, want := range map[string]string{
		strings.Replace(head, "deny", "x", 1):                            "suspicious",
		strings.ReplaceAll(head, "clamav", "Clam"):                       "scanners.Clam: The name of a scanner has",
		strings.ReplaceAll(head, "clamav", "cl am"):                      "scanners.cl am: The name of a scanner has",
		rule("staff, 'local:none'"):                                      "rules[0].to.groups[1]: There is no such group of Packstation.",
		rule("'local:gone'"):                                             "rules[0].to.groups[0]: A deleted group had this name",
		rule("'local:Team'"):                                             "rules[0].to.groups[0]: After local:",
		rule("'service:bot'"):                                            "rules[0].to.groups[0]: A name that starts with",
		rule("research"):                                                 "rules[0].to.groups[0]: This is the display name",
		rule("grp_ABCDEFGHIJKLMNOPQRSTUVWXYZ"):                           "rules[0].to.groups[0]: This is an ID",
		strings.Replace(rule("staff"), "[staff]", "['local:none']", 1):   "rules[0].from.groups[0]",
		strings.Replace(rule("staff"), "[central]", "[central, lab]", 1): "rules[0].to.destinations[1]: There is no such destination.",
		strings.Replace(rule("staff"), "[central]", "['Central']", 1):    "rules[0].to.destinations[0]: There is no such destination.",
		head + "rules: [{name: a, action: deny}, {name: b, to: {destinations: [lab]}, action: deny}]\n": "rules[1].to.destinations[0]: There is no such destination.",
		"\xff\xfe" + First: "not UTF-8",
		head + "rules: [{name: !!binary AA==, action: deny}]\n":                           "rules[0].name: Use visible characters",
		head + "rules: [{name: ok, action: deny}, {name: !!binary Yf9i, action: deny}]\n": "rules[1].name: Use visible characters",
		head + "rules: [{name: \"a\\nb\", action: deny}]\n":                               "rules[0].name: Use visible characters",
		head + "rules: [{name: \"a\\u202eb\", action: deny}]\n":                           "rules[0].name: Use visible characters",
		strings.Replace(rule("staff"), "[staff]", "[a, !!binary AA==]", 1):                "rules[0].from.groups[1]: No group can have this name.",
		rule("!!binary Yf9i"):                               "rules[0].to.groups[0]: No group can have this name.",
		strings.ReplaceAll(head, "clamav", "!!binary AA=="): "The name of a scanner has",
	} {
		p, err := Check(t.Context(), db, document)
		var invalid *InvalidError
		if p != nil || !errors.As(err, &invalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q in\n%s", err, want, document)
		}
	}
}
