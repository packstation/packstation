package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// rewritten is the policy as another document that has to mean the same.
func rewritten(t *testing.T, p *Policy) string {
	t.Helper()
	age := func(s span) string {
		if s == anyAge {
			return "any"
		}
		return time.Duration(s).String()
	}
	scanners := map[string]any{}
	for _, s := range p.scanners {
		scanners[s.name] = map[string]any{"maxSignatureAge": age(s.MaxSignatureAge), "maxResultAge": age(s.MaxResultAge), "suspicious": s.Suspicious, "unknown": s.Unknown, "unsupported": *s.Unsupported}
	}
	var rules []any
	for _, r := range p.Rules {
		one, to := map[string]any{"name": r.Name, "action": r.Action}, map[string]any{}
		if r.UploaderGroups != nil {
			one["from"] = map[string]any{"groups": r.UploaderGroups}
		}
		if r.AudienceGroups != nil {
			to["groups"] = r.AudienceGroups
		}
		if r.Users {
			to["users"] = true
		}
		if r.Uploader {
			to["uploader"] = true
		}
		if r.Destinations != nil {
			to["destinations"] = r.Destinations
		}
		if len(to) > 0 {
			one["to"] = to
		}
		rules = append(rules, one)
	}
	all := map[string]any{"scanners": scanners, "default": p.Default, "expireAfter": p.ExpireAfter.String(), "releaseToSelf": p.ReleaseToSelf, "releaserInGroupCanDownload": p.ReleaserInGroupCanDownload}
	if rules != nil {
		all["rules"] = rules
	}
	if p.MaxExpireAfter != 0 {
		all["maxExpireAfter"] = p.MaxExpireAfter.String()
	}
	b, err := yaml.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Whatever the document is: Parse either says what is wrong, or returns a policy that is complete and limits everything that the
// document limits.
func FuzzParse(f *testing.F) {
	for _, document := range []string{
		First, "", "null\n", "default: [", head, head + "---\n" + head, both("any"),
		head + "maxExpireAfter: 30d\nreleaseToSelf: true\nreleaserInGroupCanDownload: false\n",
		head + "rules:\n  - name: never-external\n    to: {groups: [external]}\n    action: deny\n  - name: staff\n    from: {groups: [staff]}\n    to:\n      groups: [research]\n      uploader: true\n      destinations: [central, research-zone]\n    action: release\n",
		head + "rules: [{name: ask, to: {users: true, destinations: [central]}, action: review}, {name: all, action: deny}]\n",
		head + "rules: [{name: a, from: {groups: []}, action: deny}]\n", head + "rules: [{name: a, from: {}, action: deny}]\n",
		head + "rules: [{name: a, to: {users: false}, action: deny}]\n", head + "rules: [{name: \"a\\0\", action: deny}]\n", head + "rules: [{name: !!binary AA==, action: deny}]\n",
		head + "rules:\n  - &a {name: a, from: {groups: [x]}, action: deny}\n  - {<<: *a, name: b}\n",
		"scanners: {'9': &nine {maxSignatureAge: 1h, maxResultAge: 72h, suspicious: deny, unknown: deny, unsupported: review}, Z: *nine}\ndefault: deny\nexpireAfter: 90m\n",
	} {
		f.Add(document)
	}
	f.Fuzz(func(t *testing.T, document string) {
		p, err := Parse(document)
		if err != nil {
			var invalid *InvalidError
			if p != nil || !errors.As(err, &invalid) || len(invalid.Problems) == 0 {
				t.Fatalf("refused with %v and the policy %+v", err, p)
			}
			for _, one := range invalid.Problems {
				if one.Message == "" {
					t.Errorf("a problem without words: %+v", one)
				}
			}
			return
		}

		if p.ExpireAfter < time.Hour || p.ExpireAfter > maxSpan || p.MaxExpireAfter != 0 && p.MaxExpireAfter < p.ExpireAfter {
			t.Errorf("releases last %s, at most %s", p.ExpireAfter, p.MaxExpireAfter)
		}
		if p.Default != review && p.Default != deny {
			t.Errorf("default %q", p.Default)
		}
		if len(p.scanners) == 0 {
			t.Error("no scanner")
		}
		for _, s := range p.scanners {
			for _, says := range []string{s.Suspicious, s.Unknown, *s.Unsupported} {
				if says != review && says != deny {
					t.Errorf("scanner %q says %q", s.name, says)
				}
			}
			if s.MaxSignatureAge == 0 || s.MaxResultAge == 0 {
				t.Errorf("scanner %q has no ages", s.name)
			}
		}

		// Read once more without this package: a rule with from or to that lost its limit would apply to everybody.
		var plain struct {
			Rules []map[string]any `yaml:"rules"`
		}
		if err := yaml.Unmarshal([]byte(document), &plain); err != nil || len(plain.Rules) != len(p.Rules) {
			t.Fatalf("%d rules, want %d: %v", len(p.Rules), len(plain.Rules), err)
		}
		for i, r := range p.Rules {
			_, from := plain.Rules[i]["from"]
			says, to := plain.Rules[i]["to"].(map[string]any)
			if from != (len(r.UploaderGroups) > 0) || to != (r.namesAudience() || len(r.Destinations) > 0) || r.Users != (says["users"] == true) || r.Uploader != (says["uploader"] == true) {
				t.Errorf("rule %d limits something else than the document: %+v", i, r)
			}
			if r.Action != deny && (!r.namesAudience() || len(r.Destinations) == 0) {
				t.Errorf("rule %d permits what it does not name: %+v", i, r)
			}
			for _, name := range append(append(append([]string{r.Name}, r.UploaderGroups...), r.AudienceGroups...), r.Destinations...) {
				if strings.TrimSpace(name) == "" {
					t.Errorf("rule %d has the name %q", i, name)
				}
				if strings.Contains(name, "\x00") || !utf8.ValidString(name) {
					return // only Check refuses it, and it cannot be written in another way
				}
			}
		}

		again, err := Parse(rewritten(t, p))
		if err != nil || !reflect.DeepEqual(again, p) {
			t.Errorf("written again, it means something else: %v\nwas %+v\nis  %+v", err, p, again)
		}
	})
}
