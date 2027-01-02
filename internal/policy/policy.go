// Package policy reads the policy document and applies it: scan results and a request go in, an outcome and its reason
// come out.
package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/packstation/packstation/internal/yamlline"
)

// First is the policy a new installation starts with: every clean file waits for a person.
const First = `# Every file needs a clean scan and a person who releases it.
scanners:
  clamav:
    maxSignatureAge: 2d
    maxResultAge: 3d
    suspicious: deny
    unknown: deny
default: review
expireAfter: 1d
`

// What a scanner, a rule or the default can say. Only a rule can say release.
const (
	release = "release"
	review  = "review"
	deny    = "deny"
)

// Policy is a valid policy document. Only Parse makes one.
type Policy struct {
	scanners []scanner // at least one, by name: the blocks in the document have no order
	Rules    []rule
	Default  string

	ExpireAfter    time.Duration // when a release ends, unless its releaser says something else
	MaxExpireAfter time.Duration // the latest end that a releaser can choose; 0: the policy has no limit

	ReleaseToSelf              bool // whether a releaser can name themselves as a user
	ReleaserInGroupCanDownload bool // whether a group in the audience counts for the releaser too
}

type scanner struct {
	name            string
	MaxSignatureAge span    `yaml:"maxSignatureAge"`
	MaxResultAge    span    `yaml:"maxResultAge"`
	Suspicious      string  `yaml:"suspicious"`
	Unknown         string  `yaml:"unknown"`
	Unsupported     *string `yaml:"unsupported"` // like Unknown if the document does not say it. Parse sets it in any case.
}

type rule struct {
	Name           string
	UploaderGroups []string // nil: all uploads
	AudienceGroups []string
	Uploader       bool
	Users          bool
	Destinations   []string
	Action         string
}

// written is a policy as it stands in the document.
type written struct {
	Scanners    map[string]scanner `yaml:"scanners"`
	Rules       []ruleEntry        `yaml:"rules"`
	Default     string             `yaml:"default"`
	ExpireAfter span               `yaml:"expireAfter"`

	MaxExpireAfter *span `yaml:"maxExpireAfter"` // nil: not in the document

	ReleaseToSelf              bool `yaml:"releaseToSelf"`
	ReleaserInGroupCanDownload bool `yaml:"releaserInGroupCanDownload"`
}

// From and To are pointers, because an empty one is not the same as none: without them, a rule applies to everybody.
type ruleEntry struct {
	Name   string `yaml:"name"`
	From   *from  `yaml:"from"`
	To     *to    `yaml:"to"`
	Action string `yaml:"action"`
}

type from struct {
	Groups []string `yaml:"groups"`
}

type to struct {
	Groups       []string `yaml:"groups"`
	Users        *bool    `yaml:"users"`
	Uploader     *bool    `yaml:"uploader"`
	Destinations []string `yaml:"destinations"`
}

// span is a time in the document. It is 0 if the value is not a time from more than 0 to maxSpan.
type span time.Duration

const (
	anyAge  span = -1 // no limit
	day          = 24 * time.Hour
	maxSpan      = 3650 * day

	spans = "Days are whole and stand alone, such as 3d. Otherwise use hours or minutes, such as 36h. At most 3650d."
)

// Period says how long d is, for people.
func Period(d time.Duration) string {
	for _, unit := range []struct {
		time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if n := d / unit.Duration; n > 0 && d%unit.Duration == 0 {
			if n == 1 {
				return "1 " + unit.name
			}
			return fmt.Sprintf("%d %ss", n, unit.name)
		}
	}
	return d.String()
}

var days = regexp.MustCompile(`^[1-9][0-9]{0,3}d$`) // so few digits that the nanoseconds fit into an int64

// UnmarshalYAML never returns an error: check names the setting, and the library would only name the line.
func (s *span) UnmarshalYAML(n *yaml.Node) error {
	*s = 0
	if n.Value == "any" {
		*s = anyAge
		return nil
	}
	d, err := time.ParseDuration(n.Value)
	if days.MatchString(n.Value) {
		var count int
		count, err = strconv.Atoi(strings.TrimSuffix(n.Value, "d"))
		d = time.Duration(count) * day
	}
	if err == nil && d > 0 && d <= maxSpan {
		*s = span(d)
	}
	return nil
}

// namesAudience reports whether the rule is about certain audiences only.
func (r rule) namesAudience() bool { return len(r.AudienceGroups) > 0 || r.Uploader || r.Users }

// Scanners returns the names of the scanners that have to scan every file, in order.
func (p *Policy) Scanners() []string {
	names := make([]string, len(p.scanners))
	for i, s := range p.scanners {
		names[i] = s.name
	}
	return names
}

// signatureLimit says how old the signatures of a scanner may be, and whether that is enforced. It is not for a scanner that
// the policy does not have.
func (p *Policy) signatureLimit(name string) (limit time.Duration, enforced bool) {
	i := slices.IndexFunc(p.scanners, func(s scanner) bool { return s.name == name })
	if i < 0 || p.scanners[i].MaxSignatureAge == anyAge {
		return 0, false
	}
	return time.Duration(p.scanners[i].MaxSignatureAge), true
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

// Problem is something wrong with a document. Field is a path such as rules[0].action, or empty.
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

// Readable returns the policy in force, or an empty one if there is none or it is damaged. It is for the settings that allow
// something: an empty policy allows nothing. It has no MaxExpireAfter either, so a release has to check that itself. It decides
// about no file.
func Readable(ctx context.Context, db Reader) (*Policy, error) {
	v, err := Current(ctx, db)
	if err != nil && !errors.Is(err, ErrNone) {
		return nil, err
	}
	if p, err := Parse(v.Document); err == nil {
		return p, nil
	}
	return &Policy{}, nil
}

// Parse reads a policy document. The error is an *InvalidError with everything that is wrong with it.
func Parse(document string) (*Policy, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return nil, notYAML(yamlline.Correct([]byte(document), err))
	}
	var e InvalidError
	checkValues(&root, &e)

	var d written
	dec := yaml.NewDecoder(bytes.NewReader([]byte(document)))
	dec.KnownFields(true)
	if err := dec.Decode(&d); errors.Is(err, io.EOF) {
		return nil, &InvalidError{[]Problem{{Message: "The document is empty."}}}
	} else if err != nil {
		return nil, notYAML(err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		e.add("", "There is more than one document.")
	}
	p := d.policy(&e)
	if len(e.Problems) > 0 {
		return nil, &e
	}
	return p, nil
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
		} else if before, _, ok := strings.Cut(message, " into "); ok { // what follows is a type in this program
			message = yamlTypes.Replace(strings.Replace(before, "cannot unmarshal", "wrong kind of value:", 1))
		}
		e.add("", message)
	}
	return &e
}

func checkValues(n *yaml.Node, e *InvalidError) {
	switch {
	case n.Kind == yaml.ScalarNode && n.Tag == "!!null":
		// A name without a value would count as not given, and a rule without from applies to everybody.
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

// Permits reports whether a release that starts now can end then.
func (p *Policy) Permits(now, end time.Time) bool {
	return p.MaxExpireAfter == 0 || !end.After(now.Add(p.MaxExpireAfter))
}

// Automatic reports whether a rule releases files without a person.
func (p *Policy) Automatic() bool {
	return slices.ContainsFunc(p.Rules, func(r rule) bool { return r.Action == release })
}

// policy returns the policy of the document, and adds everything that is wrong with it to e.
func (d *written) policy(e *InvalidError) *Policy {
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
	p := &Policy{Default: d.Default, ExpireAfter: time.Duration(d.ExpireAfter), ReleaseToSelf: d.ReleaseToSelf, ReleaserInGroupCanDownload: d.ReleaserInGroupCanDownload}
	if len(d.Scanners) == 0 {
		e.add("scanners", "Name at least one scanner. Without one, files could be released unseen.")
	}
	for _, name := range slices.Sorted(maps.Keys(d.Scanners)) {
		s, at := d.Scanners[name], "scanners."+name+"."
		s.name = name
		if s.Unsupported == nil {
			s.Unsupported = &s.Unknown
		} else {
			oneOf(at+"unsupported", *s.Unsupported, deny, review)
		}
		p.scanners = append(p.scanners, s)
		if strings.TrimSpace(name) == "" {
			e.add("scanners", "The name of a scanner is empty.")
		}
		if s.MaxSignatureAge == 0 {
			e.add(at+"maxSignatureAge", "Use a time such as 2d, or any. "+spans)
		}
		if s.MaxResultAge != anyAge && time.Duration(s.MaxResultAge) < time.Hour {
			e.add(at+"maxResultAge", "Use a time from 1h, such as 3d, or any. "+spans)
		}
		oneOf(at+"suspicious", s.Suspicious, deny, review)
		oneOf(at+"unknown", s.Unknown, deny, review)
	}
	oneOf("default", d.Default, review, deny)
	if p.ExpireAfter < time.Hour {
		e.add("expireAfter", "Use a time from 1h to 3650d, such as 1d. "+spans)
	}
	if d.MaxExpireAfter != nil {
		p.MaxExpireAfter = time.Duration(*d.MaxExpireAfter)
		if p.MaxExpireAfter < time.Hour {
			e.add("maxExpireAfter", "Use a time from 1h to 3650d, such as 30d, or leave the setting out. "+spans)
		} else if p.ExpireAfter > p.MaxExpireAfter {
			e.add("expireAfter", "Use at most "+Period(p.MaxExpireAfter)+", the value of maxExpireAfter.")
		}
	}
	names := map[string]bool{}
	for i, w := range d.Rules {
		at := fmt.Sprintf("rules[%d].", i)
		switch {
		case strings.TrimSpace(w.Name) == "":
			e.add(at+"name", "Every rule needs a name.")
		case names[w.Name]:
			e.add(at+"name", "Another rule has this name.")
		}
		names[w.Name] = true
		oneOf(at+"action", w.Action, release, review, deny)
		r := rule{Name: w.Name, Action: w.Action}
		if w.From != nil {
			r.UploaderGroups = w.From.Groups
			list(at+"from.groups", r.UploaderGroups)
			if r.UploaderGroups == nil {
				e.add(at+"from", "Name the groups. If the rule is for all uploads, leave from out.")
			}
		}
		if t := w.To; t != nil {
			r.AudienceGroups, r.Users, r.Uploader, r.Destinations = t.Groups, t.Users != nil, t.Uploader != nil, t.Destinations
			list(at+"to.groups", r.AudienceGroups)
			list(at+"to.destinations", r.Destinations)
			// With only this, the rule would name nobody, and so apply to everybody.
			if r.Users && !*t.Users {
				e.add(at+"to.users", "Use true, or leave the setting out.")
			}
			if r.Uploader && !*t.Uploader {
				e.add(at+"to.uploader", "Use true, or leave the setting out.")
			}
			if r.Action == deny && t.Groups == nil && !r.Users && !r.Uploader && r.Destinations == nil {
				e.add(at+"to", "Name recipients or destinations. If the rule denies all of them, leave to out.")
			}
		}
		// A rule covers only what it lists. Without these, it would never apply to a request that names an audience.
		if r.Action != deny && r.Destinations == nil {
			e.add(at+"to.destinations", "Name the destinations this rule permits, such as central.")
		}
		if r.Action != deny && !r.namesAudience() {
			e.add(at+"to", "Name the audience this rule permits: groups, users or uploader.")
		}
		p.Rules = append(p.Rules, r)
	}
	return p
}
