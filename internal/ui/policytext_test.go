package ui

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/policy"
)

// Documents that are valid, each written in another way.
var awkward = map[string]string{
	"first policy": policy.First,
	"comments everywhere": `# Top
scanners: # all of them
  # ClamAV looks for malware
  clamav: # the main one
    # Signatures
    maxSignatureAge: 2d # every day
    maxResultAge: 90m   # short
    suspicious: deny
    unknown: deny # also archives
    # the end of clamav

  # About acme
  acme:
    maxSignatureAge: any

    maxResultAge: 90m
    suspicious: review # a person looks
    unknown: review
    unsupported: review # Windows installers
# Rules follow
rules:
  - name: suspicious # a name like a setting
    to: {groups: [/external]}
    action: deny
default: review # for the rest
expireAfter: 1d
# Bottom
`,
	"inline blocks": `scanners:
  clamav: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: deny} # short
  acme: {unsupported: deny, maxSignatureAge: any, maxResultAge: 3d, unknown: review, suspicious: review}
default: review
expireAfter: 1d
`,
	"inline block over several lines": `scanners:
  clamav: {
    maxSignatureAge: 2d, # every day
    maxResultAge: 3d,
    suspicious: deny,
    unknown: deny
  }
default: review
expireAfter: 1d
`,
	"quotes": `"scanners":
  'clamav':
    "maxSignatureAge": "2d"
    'maxResultAge': '3d' # it's short
    suspicious: "deny"
    unknown: 'deny'
"default": "review"
expireAfter: '1d'
`,
	"unusual order and spaces": `---
expireAfter:   36h
default:  deny


scanners:

      acme:
          unknown:    review
          suspicious:
              review
          maxResultAge: 1h30m
          maxSignatureAge: any

      clamav:
          suspicious: deny
          unknown: deny
          maxSignatureAge: 48h
          maxResultAge: 1h30m
rules: []
...
`,
	"JSON":                              `{"scanners": {"clamav": {"maxSignatureAge": "2d", "maxResultAge": "3d", "suspicious": "deny", "unknown": "deny"}}, "default": "review", "expireAfter": "1d"}`,
	"letters of others":                 "scanners:\n  clamav: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: deny} # für später\n  \"prüfer 漢字 😀\": {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: deny}\ndefault: review\nexpireAfter: 1d\n",
	"names that look like other values": "scanners:\n  0:\n    maxSignatureAge: 1d\n    maxResultAge: 1d\n    suspicious: deny\n    unknown: deny\n  \"yes\": {maxSignatureAge: 1d, maxResultAge: 1d, suspicious: deny, unknown: deny}\ndefault: review\nexpireAfter: 1d\n",
	"a comment about all scanners": `scanners:
  # Ask the security team first

  clamav:
    maxSignatureAge: 2d
    maxResultAge: 3d
    suspicious: deny
    unknown: deny

default: review
expireAfter: 1d
`,
	"no last line break": `scanners:
  clamav:
    maxSignatureAge: 2d
    maxResultAge: 3d
    suspicious: deny
    unknown: deny
default: review
expireAfter: 1d`,
}

func policyText(t *testing.T, document string) *policyDoc {
	t.Helper()
	p, err := readPolicyDoc(document)
	if err != nil {
		t.Fatalf("read: %v\n%s", err, document)
	}
	return p
}

// changed returns the lines that are only in one of the two.
func changed(from, to string) (gone, added []string) {
	for _, l := range diff(from, to) {
		switch l.Change {
		case "gone":
			gone = append(gone, l.Text)
		case "new":
			added = append(added, l.Text)
		}
	}
	return gone, added
}

func TestAwkwardPoliciesAreValid(t *testing.T) {
	for name, document := range awkward {
		if _, err := policy.Parse(document); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each setting of each document gets each other value. Only its own line changes, and every comment stays.
func TestOnlyTheLineOfASettingChanges(t *testing.T) {
	for name, document := range awkward {
		t.Run(name, func(t *testing.T) {
			read := policyText(t, document)
			if read.String() != document {
				t.Fatalf("reading changed it:\n%s", read)
			}
			try := func(what string, change func(*policyDoc) error, most int) {
				p := policyText(t, document)
				if err := change(p); err != nil {
					t.Errorf("%s: %v", what, err)
					return
				}
				gone, added := changed(document, p.String())
				if len(gone) > most || len(added) != 1 && len(gone) != 1 || len(added) > 1 {
					t.Errorf("%s: gone %q, new %q", what, gone, added)
				}
				if got := comments(p.String()); !slices.Equal(got, comments(document)) {
					t.Errorf("%s: comments are now %q", what, got)
				}
				if _, err := policy.Parse(p.String()); err != nil && !strings.Contains(err.Error(), "the same for all scanners") {
					t.Errorf("%s: %v\n%s", what, err, p)
				}
			}
			for _, s := range read.scanners() {
				for _, key := range []string{"suspicious", "unknown"} {
					other := map[string]string{"deny": "review", "review": "deny"}[read.get("scanners", s, key)]
					try(s+" "+key, func(p *policyDoc) error { return p.set(other, "scanners", s, key) }, 1)
				}
				for _, key := range []string{"maxSignatureAge", "maxResultAge"} {
					try(s+" "+key, func(p *policyDoc) error { return p.set("5d", "scanners", s, key) }, 1)
				}
				if had := read.get("scanners", s, "unsupported"); had == "" {
					try(s+" unsupported added", func(p *policyDoc) error { return p.setUnsupported(s, "review") }, 1)
				} else {
					try(s+" unsupported changed", func(p *policyDoc) error {
						return p.setUnsupported(s, map[string]string{"deny": "review", "review": "deny"}[had])
					}, 1)
					try(s+" unsupported removed", func(p *policyDoc) error { return p.setUnsupported(s, "") }, 1)
				}
			}
			try("default", func(p *policyDoc) error {
				return p.set(map[string]string{"deny": "review", "review": "deny"}[read.get("default")], "default")
			}, 1)
			try("expireAfter", func(p *policyDoc) error { return p.set("30d", "expireAfter") }, 1)
		})
	}
}

func TestASettingKeepsItsLine(t *testing.T) {
	for _, c := range []struct {
		document, scanner, key, value, gone, added string
	}{
		{"comments everywhere", "clamav", "maxSignatureAge", "any", "    maxSignatureAge: 2d # every day", "    maxSignatureAge: any # every day"},
		{"comments everywhere", "clamav", "maxResultAge", "3d", "    maxResultAge: 90m   # short", "    maxResultAge: 3d   # short"},
		{"quotes", "clamav", "maxResultAge", "4d", "    'maxResultAge': '3d' # it's short", "    'maxResultAge': '4d' # it's short"},
		{"quotes", "clamav", "suspicious", "review", `    suspicious: "deny"`, `    suspicious: "review"`},
		{"unusual order and spaces", "acme", "suspicious", "deny", "              review", "              deny"},
		{"inline block over several lines", "clamav", "maxSignatureAge", "7d", "    maxSignatureAge: 2d, # every day", "    maxSignatureAge: 7d, # every day"},
	} {
		p := policyText(t, awkward[c.document])
		if err := p.set(c.value, "scanners", c.scanner, c.key); err != nil {
			t.Fatal(err)
		}
		if gone, added := changed(awkward[c.document], p.String()); !slices.Equal(gone, []string{c.gone}) || !slices.Equal(added, []string{c.added}) {
			t.Errorf("%s, %s: gone %q, new %q", c.document, c.key, gone, added)
		}
	}
}

func TestUnsupported(t *testing.T) {
	p := policyText(t, awkward["comments everywhere"])
	if err := errors.Join(p.setUnsupported("clamav", "review"), p.setUnsupported("acme", "")); err != nil {
		t.Fatal(err)
	}
	gone, added := changed(awkward["comments everywhere"], p.String())
	if !slices.Equal(gone, []string{"    unsupported: review # Windows installers"}) || !slices.Equal(added, []string{"    unsupported: review", "    # Windows installers"}) {
		t.Errorf("gone %q, new %q", gone, added)
	}
	before := p.String()
	if err := p.setUnsupported("acme", ""); err != nil || p.String() != before {
		t.Errorf("removed twice: %v\n%s", err, p)
	}
}

// A scanner that is unticked and ticked again comes back with its settings and comments.
func TestAScannerComesBack(t *testing.T) {
	for name, document := range awkward {
		if name == "JSON" {
			continue // see TestOnlyAsYAML
		}
		order := policyText(t, document).scanners()
		for _, away := range append([][]string{slices.Clone(order)}, singles(order)...) {
			p, texts := policyText(t, document), map[string]string{}
			for _, s := range away {
				text, err := p.remove(s)
				if err != nil {
					t.Fatalf("%s: remove %s: %v", name, s, err)
				}
				texts[s] = text
				if slices.Contains(p.scanners(), s) {
					t.Fatalf("%s: %s is still there", name, s)
				}
			}
			if len(away) < len(order) {
				if _, err := policy.Parse(p.String()); err != nil {
					t.Errorf("%s without %q: %v", name, away, err)
				}
			}
			slices.Reverse(away)
			for _, s := range away {
				if err := p.restore(s, texts[s], order); err != nil {
					t.Fatalf("%s: restore %s: %v\n%s", name, s, err, p)
				}
			}
			if p.String() != document {
				t.Errorf("%s, %q came back as\n%s", name, away, p)
			}
			slices.Reverse(away)
		}
	}
}

func singles(all []string) [][]string {
	var one [][]string
	for _, s := range all {
		one = append(one, []string{s})
	}
	return one
}

func TestARemovedScannerTakesOnlyItsOwnComments(t *testing.T) {
	p := policyText(t, awkward["comments everywhere"])
	if _, err := p.remove("acme"); err != nil {
		t.Fatal(err)
	}
	for _, stays := range []string{"# the end of clamav", "# Rules follow", "# ClamAV looks for malware"} {
		if !strings.Contains(p.String(), stays) {
			t.Errorf("%q is gone", stays)
		}
	}
	if strings.Contains(p.String(), "# About acme") {
		t.Error("the comment about acme stayed")
	}
}

func TestAddAScanner(t *testing.T) {
	s := scannerSettings{Suspicious: "review", Unknown: "review", Signatures: age{Any: true}, Results: age{N: 3, Unit: "d"}}
	for name, document := range awkward {
		p := policyText(t, document)
		if err := p.add("passwords: all", s); err != nil {
			if name != "JSON" {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if gone, added := changed(document, p.String()); len(gone) > 0 || len(added) != 5 {
			t.Errorf("%s: gone %q, new %q", name, gone, added)
		}
		if all := p.scanners(); all[len(all)-1] != "passwords: all" {
			t.Errorf("%s: %q", name, all)
		}
		if got, err := p.settings("passwords: all"); err != nil || got != s {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	// Without any scanner, the first one starts the block again.
	p := policyText(t, policy.First)
	if _, err := p.remove("clamav"); err != nil {
		t.Fatal(err)
	}
	if err := p.add("acme", s); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Parse(p.String()); err != nil {
		t.Errorf("%v\n%s", err, p)
	}
}

func TestApplyWritesOnlyWhatIsDifferent(t *testing.T) {
	for name, document := range awkward {
		p := policyText(t, document)
		for _, s := range p.scanners() {
			now, err := p.settings(s)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := p.apply(s, now); err != nil || p.String() != document {
				t.Errorf("%s: the same settings of %s changed the document: %v\n%s", name, s, err, p)
			}
		}
	}
	p := policyText(t, awkward["comments everywhere"])
	s, _ := p.settings("clamav")
	if s.Results != (age{N: 90, Unit: "m"}) {
		t.Errorf("90m is %+v", s.Results)
	}
	s.Suspicious, s.Signatures = "review", age{N: 36, Unit: "h"}
	if err := p.apply("clamav", s); err != nil {
		t.Fatal(err)
	}
	if gone, added := changed(awkward["comments everywhere"], p.String()); len(gone) != 2 || !slices.Equal(added, []string{"    maxSignatureAge: 36h # every day", "    suspicious: review"}) {
		t.Errorf("gone %q, new %q", gone, added)
	}
}

func TestAges(t *testing.T) {
	for text, want := range map[string]age{
		"any": {Any: true}, "3d": {N: 3, Unit: "d"}, "48h": {N: 48, Unit: "h"}, "90m": {N: 90, Unit: "m"}, "1h30m": {N: 90, Unit: "m"},
		"1.5h": {N: 90, Unit: "m"}, "120m": {N: 2, Unit: "h"}, "3601s": {N: 3601, Unit: "s"}, "3650d": {N: 3650, Unit: "d"},
	} {
		if got, ok := readAge(text); !ok || got != want {
			t.Errorf("%s is %+v, %v", text, got, ok)
		}
	}
	for _, text := range []string{"", "0d", "0h", "-3h", "1d12h", "500ms", "3 d", "03d", "d", "3", "ANY"} {
		if got, ok := readAge(text); ok {
			t.Errorf("%q is %+v", text, got)
		}
	}
}

// What the form could change by mistake can only be edited as YAML.
func TestOnlyAsYAML(t *testing.T) {
	block := "\n    maxSignatureAge: 2d\n    maxResultAge: 3d\n    suspicious: deny\n    unknown: deny\n"
	end := "default: review\nexpireAfter: 1d\n"
	for name, document := range map[string]string{
		"an anchor for a block":   "scanners:\n  clamav: &c" + block + "  acme: *c\n" + end,
		"an anchor for a value":   "scanners:\n  clamav:\n    maxSignatureAge: &a 2d\n    maxResultAge: *a\n    suspicious: deny\n    unknown: deny\n" + end,
		"an anchor without use":   "scanners:\n  clamav: &c" + block + end,
		"a merge":                 "scanners:\n  clamav:\n    <<: {suspicious: deny, unknown: deny}\n    maxSignatureAge: 2d\n    maxResultAge: 3d\n" + end,
		"a tag":                   "scanners:\n  clamav:\n    maxSignatureAge: !!str 2d\n    maxResultAge: 3d\n    suspicious: deny\n    unknown: deny\n" + end,
		"other line breaks":       "# a\u2028b\nscanners:\n  clamav:" + block + end,
		"two documents":           "scanners:\n  clamav:" + block + end + "---\n" + end,
		"a setting twice":         "scanners:\n  clamav:" + block + "    unknown: review\n" + end,
		"no YAML":                 "scanners: [",
		"nothing":                 "",
		"a list":                  "- scanners",
		"scanners is not a block": "scanners: clamav\n" + end,
	} {
		p, err := readPolicyDoc(document)
		if err == nil {
			t.Errorf("%s was read:\n%s", name, p)
		} else if !errors.Is(err, errOnlyYAML) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for what, change := range map[string]func(*policyDoc) error{
		"a scanner of an inline list": func(p *policyDoc) error { _, err := p.remove("clamav"); return err },
		"a new one there":             func(p *policyDoc) error { return p.add("acme", scannerSettings{}) },
	} {
		p := policyText(t, awkward["JSON"])
		if err := change(p); !errors.Is(err, errOnlyYAML) || p.String() != awkward["JSON"] {
			t.Errorf("%s: %v\n%s", what, err, p)
		}
	}

	// A value over several lines.
	long := strings.Replace(policy.First, "suspicious: deny", "suspicious: >-\n      deny", 1)
	p := policyText(t, long)
	if err := p.set("review", "scanners", "clamav", "suspicious"); !errors.Is(err, errOnlyYAML) || p.String() != long {
		t.Errorf("a folded value: %v\n%s", err, p)
	}
}

// Everything in a form can come from somewhere else than the page. It never adds anything to the document.
func TestValuesCannotAddSettings(t *testing.T) {
	for _, value := range []string{"deny\nrules: []", "deny # x", "review, unsupported: deny", "&a deny", "*a", "", " ", "null", "[deny]", "\"deny"} {
		for name, document := range awkward {
			p := policyText(t, document)
			if err := p.set(value, "scanners", "clamav", "suspicious"); err == nil && p.get("scanners", "clamav", "suspicious") != value {
				t.Errorf("%s: %q gave\n%s", name, value, p)
			}
		}
		p := policyText(t, policy.First)
		if err := p.set(value, "scanners", "clamav", "suspicious"); err == nil {
			t.Errorf("%q was written:\n%s", value, p)
		} else if p.String() != policy.First {
			t.Errorf("%q was refused, and changed the document", value)
		}
	}
	for _, text := range []string{"  acme:\n    a: b\nrules: []\n", "  other:\n    a: b\n", "  acme:\n    a: b\n  other:\n    a: b\n", "", "  acme: *x\n", "rules: []"} {
		p := policyText(t, policy.First)
		if err := p.restore("acme", text, nil); err == nil || p.String() != policy.First {
			t.Errorf("%q came in: %v\n%s", text, err, p)
		}
	}
}

func TestFlag(t *testing.T) {
	const name, top = "releaseToSelf", "default: review\n"
	head := policy.First[:strings.Index(policy.First, "default:")] + top
	for what, tt := range map[string]struct {
		document string
		on       bool
		want     string // empty: only as YAML
	}{
		"missing and off":       {head + "expireAfter: 1d\n", false, head + "expireAfter: 1d\n"},
		"missing and on":        {head + "expireAfter: 1d # short\n# The end\n", true, head + "expireAfter: 1d # short\nreleaseToSelf: true\n# The end\n"},
		"without a last line":   {head + "expireAfter: 1d", true, head + "expireAfter: 1d\nreleaseToSelf: true"},
		"off":                   {head + "releaseToSelf: true # why\nexpireAfter: 1d\n", false, head + "releaseToSelf: false # why\nexpireAfter: 1d\n"},
		"on":                    {head + "releaseToSelf: false\nexpireAfter: 1d\n", true, head + "releaseToSelf: true\nexpireAfter: 1d\n"},
		"on already, as TRUE":   {head + "releaseToSelf: TRUE\nexpireAfter: 1d\n", true, head + "releaseToSelf: TRUE\nexpireAfter: 1d\n"},
		"off already, as False": {head + "releaseToSelf: False\nexpireAfter: 1d\n", false, head + "releaseToSelf: False\nexpireAfter: 1d\n"},
		"a word":                {head + "releaseToSelf: yes\nexpireAfter: 1d\n", true, ""},
		"a list":                {head + "releaseToSelf: [true]\nexpireAfter: 1d\n", false, ""},
		"no expireAfter":        {head, true, ""},
	} {
		p := policyText(t, tt.document)
		err := p.setFlag(name, tt.on)
		switch {
		case tt.want == "":
			if !errors.Is(err, errOnlyYAML) || p.String() != tt.document {
				t.Errorf("%s: %v\n%s", what, err, p)
			}
		case err != nil || p.String() != tt.want:
			t.Errorf("%s: %v\n%s", what, err, p)
		default:
			if got, err := policyText(t, p.String()).flag(name); err != nil || got != tt.on {
				t.Errorf("%s: read again: %v %v", what, got, err)
			}
		}
	}
}

func TestLongestRelease(t *testing.T) {
	head := policy.First[:strings.Index(policy.First, "default:")] + "default: review\nexpireAfter: 1d\n"
	never, month := age{Any: true}, age{N: 30, Unit: "d"}
	for what, tt := range map[string]struct {
		document string
		to       age
		want     string // empty: only as YAML
	}{
		"no limit already": {head, never, head},
		"added":            {head + "releaseToSelf: true\n", month, head + "maxExpireAfter: 30d\nreleaseToSelf: true\n"},
		"the same":         {head + "maxExpireAfter: '30d'\n", month, head + "maxExpireAfter: '30d'\n"},
		"changed":          {head + "maxExpireAfter: \"2d\" # short\n", month, head + "maxExpireAfter: \"30d\" # short\n"},
		"taken out":        {head + "maxExpireAfter: 2d\nreleaseToSelf: true\n", never, head + "releaseToSelf: true\n"},
		"as the last line": {head + "maxExpireAfter: 2d", never, strings.TrimSuffix(head, "\n")},
		"with a comment":   {head + "maxExpireAfter: 2d # short\n", never, head + "# short\n"},
		"any":              {head + "maxExpireAfter: any\n", month, ""},
		"empty":            {head + "maxExpireAfter:\n", never, ""},
		"not a time":       {head + "maxExpireAfter: long\n", month, ""},
		"a list":           {head + "maxExpireAfter: [2d]\n", never, ""},
	} {
		p := policyText(t, tt.document)
		err := p.setLongest(tt.to)
		if tt.want == "" {
			if !errors.Is(err, errOnlyYAML) || p.String() != tt.document {
				t.Errorf("%s: %v\n%s", what, err, p)
			}
			continue
		}
		if err != nil || p.String() != tt.want {
			t.Errorf("%s: %v\n%s", what, err, p)
		} else if got, err := policyText(t, p.String()).longest(); err != nil || got != tt.to {
			t.Errorf("%s: read again: %v %v", what, got, err)
		}
	}
}
