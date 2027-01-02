package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const policyAPI = "/api/v1/policy"

// yamlDocument is sent to the API as it is.
type yamlDocument string

// activePolicy is the policy in force.
type activePolicy struct {
	Version  string    `json:"version"`
	Document string    `json:"document"`
	SavedAt  time.Time `json:"saved_at"`
	SavedBy  *person   `json:"saved_by"`
	Evaluate int       `json:"files_to_evaluate"` // waiting files that it has not reached yet
	Scan     int       `json:"files_to_scan"`     // waiting files that it needs new results of
	NoWorker scanners  `json:"scanners_without_worker"`
	Unknown  unknown   `json:"unknown_groups"`

	NoMalware bool            `json:"no_malware_scanner"`
	Scanners  []policyScanner `json:"scanners"`

	Saved string      `json:"-"` // when
	Form  *policyForm `json:"-"` // the policy as settings, nil: as YAML
	Only  bool        `json:"-"` // there is only the YAML

	Longest string `json:"-"` // that a releaser can choose, empty: no limit
}

type scanners []string

// Any names them for a sentence that says "none of these".
func (s scanners) Any() string { return visible(strings.Join(s, " or ")) }

// unknown are the groups in deny rules that prevent all automatic releases.
type unknown []struct {
	Rule   string  `json:"rule"`
	Group  string  `json:"group"`  // as the rule names it
	Member *string `json:"member"` // the group of the directory, if Group is one of Packstation
	Reason string  `json:"reason"`
}

// unknownPart is what has the same reason, and so the same advice.
type unknownPart struct {
	Text   string
	Add    string // what to add under Groups, empty: that is not possible
	Change string
	Groups unknown
}

func (all unknown) Parts() []unknownPart {
	var parts []unknownPart
	for _, reason := range []string{"unknown", "previous_directory"} {
		p := unknownPart{Text: "A deny rule has an unknown group.", Add: "it", Change: "the rule"}
		inside := false // a group of Packstation
		for _, g := range all {
			if g.Reason == reason {
				p.Groups, inside = append(p.Groups, g), inside || g.Member != nil
			}
		}
		many := len(p.Groups) > 1
		switch {
		case len(p.Groups) == 0:
			continue
		case reason == "unknown" && many:
			p.Text, p.Add = "Deny rules have unknown groups.", "them"
		case reason != "unknown" && many:
			p.Text, p.Add = "Deny rules have groups of the previous directory.", ""
		case reason != "unknown":
			p.Text, p.Add = "A deny rule has a group of the previous directory.", ""
		}
		if many {
			p.Change = "the rules"
		}
		if inside {
			p.Change += " or the Packstation group"
		}
		parts = append(parts, p)
	}
	return parts
}

// FromInstallation reports whether nobody has changed the policy yet.
func (p activePolicy) FromInstallation() bool { return p.SavedBy == nil && p.Version == "policy-1" }

// Shown is the document with its invisible characters, which could hide a rule.
func (p activePolicy) Shown() string {
	lines := strings.Split(p.Document, "\n")
	for i := range lines {
		lines[i] = visible(lines[i])
	}
	return strings.Join(lines, "\n")
}

// Lasts is how long a release lasts if its releaser does not say it.
func (p activePolicy) Lasts() string { return releasesLast(p.Document) }

// Automatic says which rules release files without a person.
func (p activePolicy) Automatic() string { return automaticRules(p.Document) }

// Automatic is the same for the draft.
func (d *policyDraft) Automatic() string { return automaticRules(d.Document) }

func automaticRules(document string) string {
	var p struct {
		Rules []struct {
			Name   string `yaml:"name"`
			Action string `yaml:"action"`
		} `yaml:"rules"`
	}
	_ = yaml.Unmarshal([]byte(document), &p) // the API has accepted it
	var names []string
	for _, r := range p.Rules {
		if r.Action == "release" {
			names = append(names, visible(r.Name))
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "Rules that release files without a person: " + strings.Join(names, ", ")
}

// releasesLast reads that from a policy. It is empty if the policy does not say it in a way that the API accepts.
func releasesLast(document string) string {
	var p struct {
		For string `yaml:"expireAfter"`
	}
	if yaml.Unmarshal([]byte(document), &p) != nil {
		return ""
	}
	lasts, ok := readAge(p.For)
	if !ok || lasts.Any {
		return ""
	}
	if lasts.Unit == "d" {
		return lasts.words()
	}
	return period(lasts.duration())
}

// unix makes the line breaks of a policy comparable. Browsers send those of Windows, and so can a file that was saved with the API.
var unix = strings.NewReplacer("\r\n", "\n", "\r", "\n")

func (v *visit) policy() (*activePolicy, error) {
	if !v.me.can("policy:manage") {
		return nil, &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	p := &activePolicy{}
	err := v.call(http.MethodGet, policyAPI, nil, p)
	p.Document, p.Saved = unix.Replace(p.Document), v.stamp(p.SavedAt)
	return p, err
}

func (u *ui) showPolicy(v *visit) error {
	p, err := v.policy()
	if err != nil {
		return err
	}
	_, s, err := settingsOf(p.Document)
	if p.Only = err != nil; !p.Only && v.r.URL.Query().Get("as") != "yaml" {
		if !s.Longest.Any {
			p.Longest = s.Longest.words()
		}
		p.Form = &policyForm{Default: s.Default, Flags: s.flags(), Scanners: v.scannerRows(s, nil, p.Scanners, p.NoMalware, false)}
		p.Form.First, p.Form.Then = ruleRows(s.Rules)
	}
	return v.show(http.StatusOK, "policy", "Policy", p)
}

// effect is what a policy would do with the waiting files.
type effect struct {
	Outcomes struct {
		Released int `json:"ALLOW_AUTOMATIC"`
		Waiting  int `json:"REQUIRE_APPROVAL"`
		Rejected int `json:"DENY"`
	} `json:"outcomes"`
	ScanAgain int             `json:"scan_again"`
	NoWorker  scanners        `json:"scanners_without_worker"`
	Unknown   unknown         `json:"unknown_groups"`
	NoMalware bool            `json:"no_malware_scanner"`
	Scanners  []policyScanner `json:"scanners"`
	Files     struct {        // empty for somebody who cannot see files
		Rejected  []affected `json:"rejected"`
		Released  []affected `json:"released"`
		ScanAgain []affected `json:"scan_again"`
	} `json:"files"`
}

// affected is a file that the policy does something with.
type affected struct {
	ID       string    `json:"id"`
	Filename string    `json:"filename"`
	Created  time.Time `json:"created_at"`
	At       string    `json:"-"`
}

// count is a row of the preview. Before is the number that the person has seen, if it was another one.
type count struct {
	Name, Tone string
	N          int
	Before     *int
	Files      []affected // the oldest ones, as far as the person can see them
}

// Hidden reports whether the person can see files, but none of these.
func (c count) Hidden() bool { return c.N > 0 && c.Files != nil && len(c.Files) == 0 }

// More is how many files are not in the list. The person may not be able to see them.
func (c count) More() int { return c.N - len(c.Files) }

// Many reports whether there are so many links to files that somebody with a keyboard needs a way around them.
func (e effect) Many() bool {
	return len(e.Files.Rejected)+len(e.Files.Released)+len(e.Files.ScanAgain) > 10
}

func (e effect) Counts() []count {
	all := []count{
		{Name: "Rejected for good", Tone: "deny", N: e.Outcomes.Rejected, Files: e.Files.Rejected},
		{Name: "Released at once", Tone: "auto", N: e.Outcomes.Released, Files: e.Files.Released},
		{Name: "Wait for a releaser", N: e.Outcomes.Waiting},
	}
	if e.ScanAgain > 0 {
		all = append(all, count{Name: "Scanned again", N: e.ScanAgain, Files: e.Files.ScanAgain})
	}
	return all
}

// policyDraft is a policy that is not saved. It is only in the page, so every button sends all of it.
type policyDraft struct {
	Document string
	Start    string // the document that the draft was made from
	Now      *activePolicy
	Next     string

	Effect    *effect // nil without a preview of exactly this draft
	Asks      bool    // whether to save the draft
	Question  []count // the files that this rejects or releases
	Releases  string  // the rules that release files, if they may release other ones than before
	NotSaved  bool
	Refused   string
	Mistakes  []policyMistake
	Unchanged bool // the draft is what is in force already

	YAML     bool // the person edits the document
	Form     *policyForm
	OnlyYAML []string // what the form could not change
	NoForm   bool     // the form cannot show this document
	NoRight  string   // why this person cannot save it
	Changes  []string // in words, if both policies can be shown as settings
	Unused   []string // rules that are never used since this draft
	Told     []string // the same for what somebody else has changed

	typed   *typed
	follows bool // only the list of changes is asked for, see drafts.js
}

// policyMistake is about a setting. At is its field in the form.
type policyMistake struct{ Field, Rule, Text, At string }

func (d *policyDraft) Differs() bool { return d.Document != d.Now.Document }

// Overtaken reports whether somebody has changed the policy since the draft was started.
func (d *policyDraft) Overtaken() bool { return d.Start != d.Now.Document }

// By is who changed the policy in the meantime.
func (d *policyDraft) By() string {
	if d.Now.SavedBy == nil {
		return "Somebody else"
	}
	return d.Now.SavedBy.Full()
}

// Lasts is how long new releases will last, or empty if that stays as it is.
func (d *policyDraft) Lasts() string {
	if to := releasesLast(d.Document); to != d.Now.Lasts() {
		return to
	}
	return ""
}

func (d *policyDraft) Lines() int { return min(max(strings.Count(d.Document, "\n")+2, 12), 40) }

// Theirs is the policy in force, with what has changed since the draft was started.
func (d *policyDraft) Theirs() []diffLine { return diff(d.Start, d.Now.Document) }

// Seen is the number of files that the page shows as rejected or released.
func (d *policyDraft) Seen(tone string) int {
	for _, c := range d.Effect.Counts() {
		if c.Tone == tone {
			return c.N
		}
	}
	return 0
}

// Print is a fingerprint of what a preview was about. The page sends it back, so that nothing is saved without one.
func (d *policyDraft) Print() string {
	sum := sha256.Sum256([]byte(d.Now.Version + "\n" + d.Document))
	return hex.EncodeToString(sum[:])
}

func (u *ui) showPolicyDraft(v *visit) error {
	p, err := v.policy()
	if err != nil {
		return err
	}
	return v.drawPolicy(http.StatusOK, &policyDraft{Document: p.Document, Start: p.Document, Now: p})
}

func (v *visit) drawPolicy(status int, d *policyDraft) error {
	n, _ := strconv.Atoi(strings.TrimPrefix(d.Now.Version, "policy-"))
	d.Next = "policy-" + strconv.Itoa(n+1)
	quiet := d.Form == nil
	if !d.YAML && quiet {
		f, err := v.policyForm(d, d.typed)
		d.Form, d.YAML = f, err != nil
	}
	var rules []int
	var ages []string
	if d.Form != nil {
		if rules, ages = d.Form.unfinished(); quiet {
			d.Form.quiet()
		}
	}
	_, now, err1 := settingsOf(d.Now.Document)
	_, next, err2 := settingsOf(d.Document)
	_, start, err3 := settingsOf(d.Start)
	if err1 == nil && err2 == nil {
		d.Changes = append(now.compare(next, rules...), ages...)
		had := now.unused()
		d.Unused = slices.DeleteFunc(next.unused(), func(s string) bool { return slices.Contains(had, s) })
		if len(d.Changes) == 0 && d.Differs() {
			d.Changes = []string{"Only comments or the layout of the YAML"}
		}
	}
	if err1 == nil && err3 == nil && d.Overtaken() {
		d.Told = start.compare(now)
	}
	if names := automaticRules(d.Document); names != "" && !v.me.can("policy:automatic-release") {
		d.NoRight = names + ". Ask an administrator to save it"
	}
	if d.Form != nil {
		d.Form.find(d.Mistakes)
	}
	if d.follows {
		return v.write(status, "policy-edit", "changes", d)
	}
	return v.show(status, "policy-edit", "Change the policy", d)
}

// changePolicy does what a button of the draft says, previews the draft or saves it. A draft is only saved after a preview of the
// same text against the same policy. If it rejects or releases files, may release other ones from now on, may let malware through, or
// undoes what somebody else has just changed, the page asks once more.
func (u *ui) changePolicy(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	p, err := v.policy()
	if err != nil {
		return err
	}
	d := &policyDraft{Document: unix.Replace(in.Get("document")), Start: unix.Replace(in.Get("start")), Now: p, YAML: in.Get("as") == "yaml"}
	do := in.Get("do")
	d.follows = do == "changes"
	saves := do == "save" || do == "sure"
	if !d.YAML {
		if d.typed, err = v.takeForm(d, in, do); err != nil {
			return err
		}
	}
	if do == "fields" {
		_, _, err := settingsOf(d.Document)
		if d.YAML = err != nil; d.YAML { // either it has mistakes, or the fields cannot show it
			switch err := v.call(http.MethodPost, policyAPI+"/preview", yamlDocument(d.Document), &effect{}); {
			case err == nil:
				d.NoForm = true
			case d.refuse(err):
				return v.drawPolicy(http.StatusUnprocessableEntity, d)
			default:
				return err
			}
		}
	}
	if !d.YAML && (saves || do == "preview" || do == "yaml") {
		if d.Form, err = v.policyForm(d, d.typed); err != nil {
			return err
		}
		if d.Mistakes = d.Form.Mistakes(); len(d.Mistakes) > 0 {
			return v.drawPolicy(http.StatusUnprocessableEntity, d)
		}
		d.Form = nil // the preview knows more about the scanners
		d.YAML = do == "yaml"
	}
	// A new version with the same text as before needs no warning. The old preview is not about it, so there is a new one.
	if d.NotSaved = saves && in.Get("base") != p.Version && d.Overtaken(); d.NotSaved {
		return v.drawPolicy(http.StatusConflict, d)
	}
	if d.Unchanged = !d.Differs(); d.Unchanged || !saves && do != "preview" || len(d.OnlyYAML) > 0 {
		return v.drawPolicy(http.StatusOK, d)
	}

	seen := in.Get("previewed") == d.Print()
	look := func() error {
		d.Effect = &effect{}
		err := v.call(http.MethodPost, policyAPI+"/preview", yamlDocument(d.Document), d.Effect)
		for _, files := range [][]affected{d.Effect.Files.Rejected, d.Effect.Files.Released, d.Effect.Files.ScanAgain} {
			for i := range files {
				files[i].At = v.at(files[i].Created)
			}
		}
		return err
	}
	if err := look(); err != nil { // also before a save, because files keep arriving
		if d.Effect = nil; d.refuse(err) {
			return v.drawPolicy(http.StatusUnprocessableEntity, d)
		}
		return err
	}
	if do == "preview" || !seen {
		return v.drawPolicy(http.StatusOK, d)
	}
	more := d.Effect.NoMalware && in.Get("seen.malware") == ""
	for _, c := range d.Effect.Counts()[:2] {
		if before, err := strconv.Atoi(in.Get("seen." + c.Tone)); err == nil && before != c.N {
			more = more || c.N > before
			c.Before = &before
		}
		if c.N > 0 || c.Before != nil {
			d.Question = append(d.Question, c)
		}
	}
	_, now, err1 := settingsOf(p.Document)
	_, next, err2 := settingsOf(d.Document)
	if err1 != nil || err2 != nil || now.releasesOther(next) { // what the fields cannot show, nobody can compare
		d.Releases = d.Automatic()
	}
	if d.Asks = do != "sure" && (len(d.Question) > 0 || d.Releases != "" || d.Effect.NoMalware || d.Overtaken()) || more; d.Asks {
		return v.drawPolicy(http.StatusOK, d)
	}

	err = v.call(http.MethodPut, policyAPI+"?replaces="+url.QueryEscape(p.Version), yamlDocument(d.Document), nil)
	switch {
	case err == nil:
		return v.goTo("/policy")
	case isRefusal(err, "policy_outdated"): // in this moment
		if d.Now, err = v.policy(); err != nil {
			return err
		}
		d.Effect, d.Question = nil, nil
		if d.NotSaved = d.Overtaken(); d.NotSaved {
			return v.drawPolicy(http.StatusConflict, d)
		}
		if err = look(); err == nil {
			return v.drawPolicy(http.StatusOK, d)
		}
		return err
	case isRefusal(err, "automatic_release"):
		d.Refused = "Not saved. Your role does not allow automatic releases."
		return v.drawPolicy(http.StatusForbidden, d)
	case isRefusal(err, "unavailable"):
		d.Refused = "Nothing was saved. Try again."
		return v.drawPolicy(http.StatusServiceUnavailable, d)
	case d.refuse(err):
		d.Effect = nil
		return v.drawPolicy(http.StatusUnprocessableEntity, d)
	}
	return err
}

var ruleField = regexp.MustCompile(`^rules\[(\d+)\]\.?(\w*)`)

// refuse lists what the API does not accept. It counts rules from 0, so their names are added.
func (d *policyDraft) refuse(err error) bool {
	var no *refusal
	if !errors.As(err, &no) || no.Code != "invalid" {
		return false
	}
	var named struct {
		Rules []struct {
			Name string `yaml:"name"`
		} `yaml:"rules"`
	}
	_ = yaml.Unmarshal([]byte(d.Document), &named) // only for the names, the mistakes come from the API
	for _, f := range no.Fields {
		m := policyMistake{Field: f.Field, Text: f.Message}
		if at := ruleField.FindStringSubmatch(f.Field); at != nil {
			if n, err := strconv.Atoi(at[1]); err == nil && n < len(named.Rules) {
				m.Rule = named.Rules[n].Name
			}
		}
		d.Mistakes = append(d.Mistakes, m)
	}
	if len(d.Mistakes) == 0 {
		d.Refused = no.Message
	}
	return true
}

// diffLine is a line of a document. Change is "new", "gone" or empty.
type diffLine struct{ Text, Change string }

// diff marks what has changed between two documents, line by line.
func diff(from, to string) []diffLine {
	a, b := strings.Split(strings.TrimSuffix(from, "\n"), "\n"), strings.Split(strings.TrimSuffix(to, "\n"), "\n")
	var all []diffLine
	if len(a)*len(b) > 1<<20 { // both have about 1000 lines: too much work for a page
		for _, line := range b {
			all = append(all, diffLine{line, ""})
		}
		return all
	}
	same := make([][]int, len(a)+1) // how many lines the rests have in common
	for i := range same {
		same[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				same[i][j] = same[i+1][j+1] + 1
			} else {
				same[i][j] = max(same[i+1][j], same[i][j+1])
			}
		}
	}
	for i, j := 0, 0; i < len(a) || j < len(b); {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			all = append(all, diffLine{b[j], ""})
			i, j = i+1, j+1
		case i < len(a) && (j == len(b) || same[i+1][j] >= same[i][j+1]):
			all = append(all, diffLine{a[i], "gone"})
			i++
		default:
			all = append(all, diffLine{b[j], "new"})
			j++
		}
	}
	return all
}
