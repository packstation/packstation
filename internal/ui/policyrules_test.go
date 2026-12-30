package ui

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/policy"
)

const beforeRules = "scanners:\n  clamav: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: deny}\n"

// Rules that are valid, each written in another way.
var awkwardRules = map[string]string{
	"as in the guide": beforeRules + `rules:
  - name: never-external
    to:
      groups: [/external]
    action: deny
  - name: builds
    from:
      groups: [/build]
    to:
      groups: [/qa]
      destinations: [central]
    action: release
default: review
expireAfter: 1d
`,
	"comments everywhere": beforeRules + `rules: # in this order
  # General advice

  # Nothing leaves
  - name: never-external # asked for by security
    # who gets it
    to: # recipients
      # partners
      groups:
        - /external # partner A
        - "/partner b" # partner B
    action: deny # always
    # the end of never-external

  # Builds
  - name: builds
    from: {groups: [/build]} # the build servers
    to:
      groups: [/qa] # testers
      uploader: true
      destinations: [central]
    action: release # no person

  - name: rest
    to: {users: true, destinations: [central]}
    action: review
# Rules end here
default: review
expireAfter: 1d
`,
	"apostrophes and quotes in names": beforeRules + `rules:
  - name: o'brien's # it's Pat's
    from:
      groups:
        - o'brien # it's for Pat
        - "it's # no comment" # isn't it
        - 'say "x' # "quoted" isn't # twice
    to: {groups: [o'brien, the 'a]}	# it's Pat
    action: deny # don't
  - {name: d'accord, to: {groups: [l'an], destinations: [central]}, action: review} # c'est tout
default: review
expireAfter: 1d
`,
	"no indent, braces and another order": beforeRules + `default: review
expireAfter: 1d
rules:
- action: deny
  name: 'it''s denied'
- {name: "a, b", from: {groups: ["/x, y", '/z']}, to: {groups: ["#hash", local:lab], destinations: [central]}, action: review} # short
- to: {groups: [/external]}
  name: c
  action: deny
`,
}

// Written down by hand, so that these tests do not find comments in the way that the code does.
var allComments = []string{
	"# in this order", "# General advice", "# Nothing leaves", "# asked for by security", "# who gets it", "# recipients", "# partners", "# partner A",
	"# partner B", "# always", "# the end of never-external", "# Builds", "# the build servers", "# testers", "# no person", "# Rules end here",
	"# it's Pat's", "# it's for Pat", "# isn't it", `# "quoted" isn't # twice`, "# it's Pat", "# don't", "# c'est tout", "# short", "# none", "# The rest",
	"# Every file needs a clean scan and a person who releases it.",
	"# Top", "# all of them", "# ClamAV looks for malware", "# the main one", "# Signatures", "# every day", "# also archives", "# the end of clamav",
	"# About acme", "# a person looks", "# Windows installers", "# Rules follow", "# a name like a setting", "# for the rest", "# Bottom", "# it's short",
	"# f\u00fcr sp\u00e4ter", "# Ask the security team first",
}

func comments(document string) []string {
	var all []string
	for line := range strings.Lines(document) {
		line, found := strings.TrimSpace(line), ""
		for _, c := range allComments {
			if strings.HasSuffix(line, c) && len(c) > len(found) {
				found = c
			}
		}
		if found != "" {
			all = append(all, found)
		}
	}
	return all
}

func TestEveryCommentIsInTheList(t *testing.T) {
	for _, documents := range []map[string]string{awkward, awkwardRules} {
		for name, document := range documents {
			if lines := strings.Count(document, "#"); lines > 0 && len(comments(document)) == 0 {
				t.Errorf("%s: no comment found", name)
			}
			for line := range strings.Lines(document) {
				if strings.Contains(line, "#") && len(comments(line)) == 0 {
					t.Errorf("%s: this comment is not in the list: %s", name, line)
				}
			}
		}
	}
}

func rulesOf(t *testing.T, p *policyDoc) []ruleSettings {
	t.Helper()
	all, err := p.rules()
	if err != nil {
		t.Fatalf("%v\n%s", err, p)
	}
	return all
}

func sameRules(a, b []ruleSettings) bool {
	return slices.EqualFunc(a, b, func(x, y ruleSettings) bool { return x.same(y) })
}

func sorted(all []string) []string { return slices.Sorted(slices.Values(all)) }

// valid also checks that no comment is lost.
func valid(t *testing.T, what, before string, p *policyDoc) {
	t.Helper()
	if _, err := policy.Parse(p.String()); err != nil {
		t.Errorf("%s: %v\n%s", what, err, p)
	}
	if was, is := sorted(comments(before)), sorted(comments(p.String())); !slices.Equal(was, is) {
		t.Errorf("%s: comments\nwere %q\nare  %q\n%s", what, was, is, p)
	}
}

func TestReadRules(t *testing.T) {
	for name, document := range awkwardRules {
		if _, err := policy.Parse(document); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	want := []ruleSettings{
		{Name: "it's denied", Action: "deny"},
		{Name: "a, b", From: []string{"/x, y", "/z"}, Groups: []string{"#hash", "local:lab"}, Destinations: []string{"central"}, Action: "review"},
		{Name: "c", Groups: []string{"/external"}, Action: "deny"},
	}
	if got := rulesOf(t, policyText(t, awkwardRules["no indent, braces and another order"])); !sameRules(got, want) {
		t.Errorf("%+v", got)
	}
	if got := rulesOf(t, policyText(t, policy.First)); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

// Each rule gets many other settings. Only that rule changes, and what it says is what was asked for.
func TestChangeARule(t *testing.T) {
	groups := [][]string{nil, {"/a"}, {"/a", "local:b c", "ldap:CN=x,OU=y", "yes", "#1", `q"'\`, "für {alle}", "a: b", "-", "007"}}
	for name, document := range awkwardRules {
		was := rulesOf(t, policyText(t, document))
		for i, r := range was {
			var tries []ruleSettings
			for _, from := range groups {
				for _, to := range groups {
					for _, flags := range []bool{false, true} {
						tries = append(tries, ruleSettings{Name: r.Name, From: from, Groups: to, Users: flags, Uploader: flags, Action: "deny"})
						if to != nil || flags {
							tries = append(tries, ruleSettings{Name: "new, name: #1", From: from, Groups: to, Users: flags, Destinations: []string{"central"}, Action: "release", Uploader: flags})
						}
					}
				}
			}
			for _, to := range tries {
				p := policyText(t, document)
				if err := p.setRule(i, to); err != nil {
					// The rule starts with the setting that has to go.
					if !errors.Is(err, errOnlyYAML) || i != 2 || !strings.HasPrefix(name, "no indent") || !to.everybody() || p.String() != document {
						t.Errorf("%s, rule %d, %+v: %v", name, i, to, err)
					}
					continue
				}
				want := slices.Clone(was)
				want[i] = to
				if got := rulesOf(t, p); !sameRules(got, want) {
					t.Errorf("%s, rule %d: %+v", name, i, got)
				}
				valid(t, name, document, p)
			}
			p := policyText(t, document)
			if err := p.setRule(i, r); err != nil || p.String() != document {
				t.Errorf("%s: the same rule changed the document: %v\n%s", name, err, p)
			}
		}
	}
}

func TestOnlyTheChangedPartOfARule(t *testing.T) {
	document := awkwardRules["comments everywhere"]
	for _, c := range []struct {
		what        string
		rule        int
		change      func(*ruleSettings)
		gone, added []string
	}{
		{"name", 0, func(r *ruleSettings) { r.Name = "never" }, []string{"  - name: never-external # asked for by security"}, []string{"  - name: never # asked for by security"}},
		{"from in braces", 1, func(r *ruleSettings) { r.From = append(r.From, "/ci") }, []string{"    from: {groups: [/build]} # the build servers"}, []string{"    from: {groups: [/build, /ci]} # the build servers"}},
		{"a new from", 0, func(r *ruleSettings) { r.From = []string{"/x"} }, nil, []string{"    from:", "      groups: [/x]"}},
		{"no from", 1, func(r *ruleSettings) { r.From = nil }, []string{"    from: {groups: [/build]} # the build servers"}, []string{"    # the build servers"}},
		{"to", 1, func(r *ruleSettings) { r.Uploader = false }, []string{"      groups: [/qa] # testers", "      uploader: true"}, []string{"      # testers", "      groups: [/qa]"}},
		{"a list below each other", 0, func(r *ruleSettings) { r.Groups = r.Groups[:1] },
			[]string{"      groups:", "        - /external # partner A", `        - "/partner b" # partner B`}, []string{"      # partner A", "      # partner B", "      groups: [/external]"}},
	} {
		p := policyText(t, document)
		r := rulesOf(t, p)[c.rule]
		c.change(&r)
		if err := p.setRule(c.rule, r); err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		if gone, added := changed(document, p.String()); !slices.Equal(gone, c.gone) || !slices.Equal(added, c.added) {
			t.Errorf("%s:\ngone %q\nnew  %q", c.what, gone, added)
		}
		valid(t, c.what, document, p)
	}
}

// A # in a name is no comment, and an apostrophe in a name does not hide the comment behind it.
func TestCommentsBehindQuotes(t *testing.T) {
	document := awkwardRules["apostrophes and quotes in names"]
	p := policyText(t, document)
	r := rulesOf(t, p)[0]
	r.From, r.Groups = []string{"/x"}, nil
	r.Users = true
	if err := p.setRule(0, r); err != nil {
		t.Fatal(err)
	}
	want := []string{"      # it's for Pat", "      # isn't it", `      # "quoted" isn't # twice`, "      groups: [/x]", "    to: {users: true} # it's Pat"}
	if _, added := changed(document, p.String()); !slices.Equal(added, want) {
		t.Errorf("%q", added)
	}
}

func TestMoveRules(t *testing.T) {
	for name, document := range awkwardRules {
		was := rulesOf(t, policyText(t, document))
		for i := range was {
			for j := range was {
				p := policyText(t, document)
				if err := p.swapRules(i, j); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				want := slices.Clone(was)
				want[i], want[j] = want[j], want[i]
				if !sameRules(rulesOf(t, p), want) {
					t.Errorf("%s, %d and %d:\n%s", name, i, j, p)
				}
				valid(t, name, document, p)
				if err := p.swapRules(j, i); err != nil || p.String() != document {
					t.Errorf("%s, %d and %d back: %v\n%s", name, i, j, err, p)
				}
			}
		}
	}
	p := policyText(t, awkwardRules["comments everywhere"])
	if err := p.swapRules(1, 2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.String(), "    action: review\n\n  # Builds\n  - name: builds\n") && !strings.Contains(p.String(), "    action: review\n\n\n  # Builds") {
		t.Errorf("the comment did not move with its rule:\n%s", p)
	}
}

func TestAddAndRemoveRules(t *testing.T) {
	r := ruleSettings{Name: "new: one", From: []string{"/a, b"}, Groups: []string{"/c"}, Users: true, Uploader: true, Destinations: []string{"central"}, Action: "release"}
	documents := map[string]string{"no rules": policy.First, "an empty line above default": strings.Replace(policy.First, "default", "\n# The rest\ndefault", 1),
		"an empty list": beforeRules + "rules: [] # none\ndefault: review\nexpireAfter: 1d\n"}
	for name, document := range awkwardRules {
		documents[name] = document
	}
	for name, document := range documents {
		p := policyText(t, document)
		was := rulesOf(t, p)
		if err := p.addRule(r); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !sameRules(rulesOf(t, p), append(slices.Clone(was), r)) {
			t.Errorf("%s:\n%s", name, p)
		}
		valid(t, name, document, p)
		if err := p.removeRule(len(was)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := p.String(); got != document && len(was) > 0 {
			t.Errorf("%s, added and removed:\n%s", name, got)
		}
		for left := len(was); left > 0; left-- {
			if err := p.removeRule(0); err != nil || len(rulesOf(t, p)) != left-1 {
				t.Fatalf("%s: %v\n%s", name, err, p)
			}
			if _, err := policy.Parse(p.String()); err != nil {
				t.Errorf("%s: %v\n%s", name, err, p)
			}
		}
		if err := p.addRule(r); err != nil || !sameRules(rulesOf(t, p), []ruleSettings{r}) {
			t.Errorf("%s, the first rule again: %v\n%s", name, err, p)
		}
	}
}

func TestRulesOnlyAsYAML(t *testing.T) {
	end := "default: review\nexpireAfter: 1d\n"
	for name, rules := range map[string]string{
		"an empty from":    "rules:\n  - {name: a, from: {}, action: deny}\n",
		"an empty to":      "rules:\n  - {name: a, to: {}, action: deny}\n",
		"users is false":   "rules:\n  - {name: a, to: {users: false, groups: [/a]}, action: deny}\n",
		"no action":        "rules:\n  - name: a\n",
		"another setting":  "rules:\n  - {name: a, action: deny, if: x}\n",
		"no list":          "rules: a\n",
		"a rule is a word": "rules: [a]\n",
	} {
		p := policyText(t, beforeRules+rules+end)
		if all, err := p.rules(); !errors.Is(err, errOnlyYAML) {
			t.Errorf("%s: %+v, %v", name, all, err)
		}
	}
	// In brackets, rules can be read and not changed.
	document := beforeRules + "rules: [{name: a, action: deny}, {name: b, action: deny}]\n" + end
	for what, change := range map[string]func(*policyDoc) error{
		"add":    func(p *policyDoc) error { return p.addRule(ruleSettings{Name: "c", Action: "deny"}) },
		"remove": func(p *policyDoc) error { return p.removeRule(0) },
		"swap":   func(p *policyDoc) error { return p.swapRules(0, 1) },
		"from": func(p *policyDoc) error {
			return p.setRule(0, ruleSettings{Name: "a", From: []string{"/a"}, Action: "deny"})
		},
	} {
		p := policyText(t, document)
		if err := change(p); !errors.Is(err, errOnlyYAML) || p.String() != document {
			t.Errorf("%s: %v\n%s", what, err, p)
		}
	}
	for _, i := range []int{-1, 2} {
		p := policyText(t, document)
		if p.removeRule(i) == nil || p.setRule(i, ruleSettings{}) == nil || p.swapRules(0, i) == nil {
			t.Errorf("rule %d exists", i)
		}
	}
}
