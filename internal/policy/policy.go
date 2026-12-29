// Package policy reads the policy document and applies it: scan results and a request go in, an outcome and its reason
// come out.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// First is the policy a new installation starts with: every clean file waits for a person.
const First = `# Every file needs a clean scan and a person who releases it.
scanners:
  required: [clamav]
  maxEvidenceAge: 72h
  maxSignatureAge:
    clamav: 48h
suspicious: deny
unknown: deny
default: approval
expireAfter: 24h
`

// What a setting or a rule can say.
const (
	automatic = "automatic"
	approval  = "approval"
	review    = "review"
	deny      = "deny"
	ignore    = "ignore" // the age of signatures
)

const maxExpireAfter = 10 * 365 * 24 * time.Hour

// Policy is a valid policy document. Only Parse makes one.
type Policy struct {
	Scanners struct {
		Required        []string          `yaml:"required"`
		MaxEvidenceAge  time.Duration     `yaml:"maxEvidenceAge"`
		MaxSignatureAge map[string]string `yaml:"maxSignatureAge"` // by scanner, see signatureLimit
	} `yaml:"scanners"`
	Suspicious string `yaml:"suspicious"`
	Unknown    string `yaml:"unknown"`
	Rules      []rule `yaml:"rules"`
	Default    string `yaml:"default"`

	ExpireAfter time.Duration `yaml:"expireAfter"` // when a release ends, unless its releaser says something else
}

type rule struct {
	Name           string   `yaml:"name"`
	UploaderGroups []string `yaml:"uploaderGroups"`
	AudienceGroups []string `yaml:"audienceGroups"`
	Uploader       bool     `yaml:"uploader"`
	Users          bool     `yaml:"users"`
	Destinations   []string `yaml:"destinations"`
	Release        string   `yaml:"release"`
}

// namesAudience reports whether the rule is about certain audiences only.
func (r rule) namesAudience() bool { return len(r.AudienceGroups) > 0 || r.Uploader || r.Users }

// signatureLimit says how old the signatures of a scanner may be, and whether that is enforced. Without a usable entry,
// which Parse does not accept, it is enforced and no signatures are new enough.
func (p *Policy) signatureLimit(scanner string) (limit time.Duration, enforced bool) {
	value := p.Scanners.MaxSignatureAge[scanner]
	if value == ignore {
		return 0, false
	}
	limit, err := time.ParseDuration(value)
	if err != nil {
		return 0, true
	}
	return limit, true
}

// Groups returns the names of all groups in the rules.
func (p *Policy) Groups() []string {
	all := []string{}
	for _, r := range p.Rules {
		all = slices.Concat(all, r.UploaderGroups, r.AudienceGroups)
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// RulesByGroup returns the names of the rules for each group that they name, as uploaders or in the audience.
func (p *Policy) RulesByGroup() map[string][]string {
	rules := map[string][]string{}
	for _, r := range p.Rules {
		for _, g := range slices.Concat(r.UploaderGroups, r.AudienceGroups) {
			if !slices.Contains(rules[g], r.Name) {
				rules[g] = append(rules[g], r.Name)
			}
		}
	}
	return rules
}

// Problem is something wrong with a document. Field is a path such as rules[0].release, or empty.
type Problem struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// InvalidError says why a document is not a policy.
type InvalidError struct{ Problems []Problem }

func (e *InvalidError) Error() string {
	var all []string
	for _, p := range e.Problems {
		all = append(all, strings.TrimPrefix(p.Field+": "+p.Message, ": "))
	}
	return strings.Join(all, "; ")
}

// Parse reads a policy document. The error is an *InvalidError with everything that is wrong with it.
func Parse(document string) (*Policy, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return nil, notYAML(err)
	}
	var e InvalidError
	checkValues(&root, &e)

	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader([]byte(document)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); errors.Is(err, io.EOF) {
		return nil, &InvalidError{[]Problem{{Message: "The document is empty."}}}
	} else if err != nil {
		return nil, notYAML(err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		e.add("", "There is more than one document.")
	}
	p.check(&e)
	if len(e.Problems) > 0 {
		return nil, &e
	}
	return &p, nil
}

var goType = regexp.MustCompile(` (?:not found|already set) in type \S+`)

var yamlTypes = strings.NewReplacer("!!seq", "a list", "!!map", "a group of settings", "!!int ", "", "!!str ", "", "!!bool ", "", "!!float ", "", "!!timestamp ", "")

// notYAML turns the errors of the YAML library into problems. They name the line.
func notYAML(err error) error {
	var wrong *yaml.TypeError
	if !errors.As(err, &wrong) {
		return &InvalidError{[]Problem{{Message: strings.TrimPrefix(err.Error(), "yaml: ")}}}
	}
	var e InvalidError
	for _, message := range wrong.Errors {
		if goType.MatchString(message) {
			message = goType.ReplaceAllString(message, " is not a setting here")
		} else if before, goal, ok := strings.Cut(message, " into "); ok { // what follows is a type in this program
			message = yamlTypes.Replace(strings.Replace(before, "cannot unmarshal", "wrong kind of value:", 1))
			if goal == "time.Duration" {
				message += ". Use hours or minutes, for example 48h or 30m."
			}
		}
		e.add("", message)
	}
	return &e
}

func checkValues(n *yaml.Node, e *InvalidError) {
	switch {
	case n.Kind == yaml.ScalarNode && n.Tag == "!!null":
		// A name without a value would count as not given, and a rule without uploaderGroups applies to everybody.
		e.add("", fmt.Sprintf("line %d: a value is missing", n.Line))
	case strings.Contains(n.Value, "\x00"): // the database cannot store it, so no evaluation with this rule would work
		e.add("", fmt.Sprintf("line %d: a character is not allowed", n.Line))
	}
	for _, c := range n.Content {
		checkValues(c, e)
	}
}

func (e *InvalidError) add(field, message string) {
	e.Problems = append(e.Problems, Problem{field, message})
}

// Automatic reports whether a rule releases files without a person.
func (p *Policy) Automatic() bool {
	return slices.ContainsFunc(p.Rules, func(r rule) bool { return r.Release == automatic })
}

func (p *Policy) check(e *InvalidError) {
	oneOf := func(field, value string, allowed ...string) {
		if !slices.Contains(allowed, value) {
			e.add(field, "Use "+strings.Join(allowed[:len(allowed)-1], ", ")+" or "+allowed[len(allowed)-1]+".")
		}
	}
	list := func(field string, names []string) {
		if names != nil && len(names) == 0 {
			e.add(field, "The list is empty. Leave the setting out if it should not limit anything.")
		}
		for i, n := range names {
			if strings.TrimSpace(n) == "" {
				e.add(fmt.Sprintf("%s[%d]", field, i), "The name is empty.")
			} else if slices.Index(names, n) < i {
				e.add(fmt.Sprintf("%s[%d]", field, i), "This is in the list twice.")
			}
		}
	}
	if len(p.Scanners.Required) == 0 {
		e.add("scanners.required", "Name at least one scanner. Without one, files could be released unseen.")
	} else {
		list("scanners.required", p.Scanners.Required)
	}
	if p.Scanners.MaxEvidenceAge <= 0 {
		e.add("scanners.maxEvidenceAge", "Set a time such as 72h.")
	}
	for _, s := range p.Scanners.Required {
		if limit, enforced := p.signatureLimit(s); enforced && limit <= 0 {
			e.add("scanners.maxSignatureAge."+s, "Set a time such as 48h, or ignore.")
		}
	}
	for _, s := range slices.Sorted(maps.Keys(p.Scanners.MaxSignatureAge)) {
		if !slices.Contains(p.Scanners.Required, s) {
			e.add("scanners.maxSignatureAge."+s, "This scanner is not in scanners.required.")
		}
	}
	oneOf("suspicious", p.Suspicious, deny, review)
	oneOf("unknown", p.Unknown, deny, review)
	oneOf("default", p.Default, approval, deny)
	if p.ExpireAfter < time.Hour || p.ExpireAfter > maxExpireAfter {
		e.add("expireAfter", "Set a time from 1h to 87600h, such as 24h.")
	}
	names := map[string]bool{}
	for i, r := range p.Rules {
		at := fmt.Sprintf("rules[%d].", i)
		switch {
		case strings.TrimSpace(r.Name) == "":
			e.add(at+"name", "Every rule needs a name.")
		case names[r.Name]:
			e.add(at+"name", "Another rule has this name.")
		}
		names[r.Name] = true
		oneOf(at+"release", r.Release, automatic, approval, deny)
		list(at+"uploaderGroups", r.UploaderGroups)
		list(at+"audienceGroups", r.AudienceGroups)
		list(at+"destinations", r.Destinations)
		// A rule covers only what it lists. Without these, it would never apply to a request that names an audience.
		if r.Release != deny && r.Destinations == nil {
			e.add(at+"destinations", "Name the destinations this rule permits, such as central.")
		}
		if r.Release != deny && !r.namesAudience() {
			e.add(at+"audienceGroups", "Name the audience this rule permits: audienceGroups, uploader or users.")
		}
	}
}
