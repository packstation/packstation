package ui

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// policySettings is what a policy says, for a page without YAML.
type policySettings struct {
	Names   []string // of the scanners, in the order of the document
	Of      map[string]scannerSettings
	Rules   []ruleSettings
	Default string
	Lasts   age
	Longest age     // that a releaser can choose
	On      [2]bool // policyFlags
}

// policyFlags are the settings that are true or false.
var policyFlags = [2]policyFlag{
	{API: "releaseToSelf", Yes: "Releasers can release files to themselves", No: "Releasers cannot release files to themselves"},
	{API: "releaserInGroupCanDownload", Yes: "Releasers can download files that they release to their own groups",
		No: "Releasers cannot download files that they release to their own groups", Help: "Other members of the group are not affected"},
}

type policyFlag struct {
	API, Yes, No, Help string
	On                 bool
}

func (s *policySettings) flags() []policyFlag {
	all := policyFlags
	for i := range all {
		all[i].On = s.On[i]
	}
	return all[:]
}

func (p *policyDoc) all() (*policySettings, error) {
	s := &policySettings{Names: p.scanners(), Of: map[string]scannerSettings{}, Default: p.get("default")}
	for _, name := range s.Names {
		one, err := p.settings(name)
		if err != nil {
			return nil, err
		}
		s.Of[name] = one
	}
	var err error
	if s.Rules, err = p.rules(); err != nil {
		return nil, err
	}
	var known bool
	if s.Lasts, known = readAge(p.get("expireAfter")); !known || s.Lasts.Any || !slices.Contains([]string{"review", "deny"}, s.Default) {
		return nil, onlyYAML("default or expireAfter is missing or wrong")
	}
	if s.Longest, err = p.longest(); err != nil {
		return nil, err
	}
	for i, f := range policyFlags {
		if s.On[i], err = p.flag(f.API); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// settingsOf reads both at once. A document that the form cannot show has an error.
func settingsOf(document string) (*policyDoc, *policySettings, error) {
	p, err := readPolicyDoc(document)
	if err != nil {
		return nil, nil, err
	}
	s, err := p.all()
	return p, s, err
}

// policyScanner is what the API says about a scanner of the policy or of a worker.
type policyScanner struct {
	Name     string     `json:"name"`
	State    string     `json:"state"`
	Signed   *time.Time `json:"signature_time"`
	Workers  int        `json:"workers"`
	Ready    int        `json:"workers_ready"`
	Finds    *bool      `json:"finds_malware"` // nil: no worker has said it yet
	InPolicy bool       `json:"in_policy"`
}

// Undated is true only if it is certain.
func (k policyScanner) Undated() bool {
	return k.Signed == nil && (k.State == "ready" || k.State == "signatures_undated")
}

var scannerStates = map[string]string{
	"ready": "Ready", "signatures_too_old": "Signatures too old", "signatures_undated": "Its signatures have no date",
	"not_ready": "Not ready", "no_contact": "No contact", "no_worker": "No worker scans with it",
}

// scannerRow is a scanner on the page of the policy. What is typed is only in an open one.
type scannerRow struct {
	policyScanner
	N       int
	On      bool // in the policy
	Open    bool
	Focus   bool
	Known   bool // the API knows it
	Blind   bool // it has not shown that it finds malware, and no other one has
	Manages bool // the person can open the page of the workers

	scannerSettings
	SignaturesField, ResultsField *ageField
}

// Tone is that of the state.
func (r *scannerRow) Tone() string {
	switch {
	case r.State == "ready":
		return "ok"
	case r.On:
		return "wait"
	}
	return "closed"
}

func (r *scannerRow) Says() string {
	switch says := scannerStates[r.State]; {
	case r.State == "ready" && r.Ready < r.Workers:
		return strconv.Itoa(r.Ready) + " of " + strconv.Itoa(r.Workers) + " workers ready."
	case says == "" || r.State == "ready" || !r.On:
		return says
	case r.State == "no_worker":
		return says + ". Files wait until one does."
	default:
		return says + ", files wait."
	}
}

// Leads is the link from the state to its cause.
func (r *scannerRow) Leads() string {
	switch {
	case r.State == "ready" && r.Ready >= r.Workers || r.State != "ready" && !r.On:
		return ""
	case r.State == "no_worker":
		return "Add a worker"
	}
	return "Workers"
}

// Verdicts has each decision with the results that lead to it.
func (r *scannerRow) Verdicts() []string {
	var all []string
	said := []string{r.Suspicious, r.Unknown, cmp.Or(r.Unsupported, r.Unknown)}
	for i, word := range said {
		if slices.Contains(said[:i], word) {
			continue
		}
		var results []string
		for j, name := range []string{"suspicious", "not fully scanned", "unsupported format"} {
			if said[j] == word {
				results = append(results, name)
			}
		}
		all = append(all, outcomes[word]+": "+strings.Join(results, ", "))
	}
	return all
}

func (r *scannerRow) Ages() string {
	return "Signatures " + r.Signatures.old() + ", scan results " + r.Results.old()
}

var outcomes = map[string]string{"deny": "Reject", "review": "A releaser decides", "release": "Release automatically", "": "Same as Not fully scanned"}

var units = map[string]string{"d": "day", "h": "hour", "m": "minute", "s": "second"}

func (a age) words() string {
	unit := units[a.Unit]
	if a.N != 1 {
		unit += "s"
	}
	return strconv.Itoa(a.N) + " " + unit
}

func (a age) duration() time.Duration {
	return time.Duration(a.N) * map[string]time.Duration{"d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second}[a.Unit]
}

func (a age) old() string {
	if a.Any {
		return "of any age"
	}
	return "up to " + a.words() + " old"
}

// limit says it for a time that is not an age.
func (a age) limit() string {
	if a.Any {
		return "no limit"
	}
	return a.words()
}

const longestLabel = "Longest release"

// ageField is a time as it was typed.
type ageField struct {
	Name, Label string
	CanAny, Any bool
	NoLimit     bool // any time is called that
	Text, Unit  string
	Error       string
	Help        string
	Undated     bool // nobody can say how old they are
}

func (a age) field(name, label string, canAny bool) *ageField {
	f := &ageField{Name: name, Label: label, CanAny: canAny, Any: a.Any, Text: strconv.Itoa(a.N), Unit: a.Unit}
	if a.Any { // for whoever sets a limit
		f.Text, f.Unit = "2", "d"
	}
	return f
}

// Units offers minutes and seconds only for a time that has them.
func (f *ageField) Units() []kind {
	all := []kind{{"h", "hours"}, {"d", "days"}}
	if f.Unit == "m" || f.Unit == "s" {
		all = append([]kind{{f.Unit, units[f.Unit] + "s"}}, all...)
	}
	return all
}

const (
	helpSignatures = "Files wait while the signatures are older"
	helpResults    = "Files with older results are scanned again"
	helpLasts      = "Unless the releaser chooses another day"
	helpLongest    = "Also if the releaser chooses another day"
)

const longestAge = 3650 * 24 * time.Hour // that the policy accepts

func readAgeField(in url.Values, name, label string, canAny bool, least time.Duration) (*ageField, age) {
	f := &ageField{Name: name, Label: label, CanAny: canAny, Any: canAny && in.Get(name+".kind") == "any", Text: strings.TrimSpace(in.Get(name)), Unit: in.Get(name + ".unit")}
	if units[f.Unit] == "" {
		f.Unit = "d"
	}
	if f.Any {
		return f, age{Any: true}
	}
	n, err := strconv.Atoi(f.Text)
	one := age{N: 1, Unit: f.Unit}.duration()
	switch {
	case err != nil:
		f.Error = "Enter a whole number"
	case n < 1:
		f.Error = "Enter 1 or more"
	case n > int(longestAge/one):
		f.Error = "Enter at most " + strconv.Itoa(int(longestAge/one))
	case time.Duration(n)*one < least:
		f.Error = "Enter at least 1 hour"
	}
	return f, age{N: n, Unit: f.Unit}
}

// ruleRow is a rule on the page of the policy.
type ruleRow struct {
	ruleSettings
	N         int // in the document
	Open      bool
	Focus     string // up, down, name or row: where the focus goes
	First     bool   // it cannot move up
	Last      bool
	Automatic bool   // the person can choose this action
	Several   bool   // identity providers: an automatic release then needs groups
	Unused    string // see neverUsed

	Some, Only     bool // only uploads from these groups, only for these recipients
	FromBox, ToBox picker
	NameError      string
}

func (r *ruleRow) Denies() bool { return r.Action == ruleDenies }

// ruleAction is what a rule does, in the colors that the state of a file has afterwards. API is its value in the document.
type ruleAction struct {
	condition
	API string
}

func actionOf(value string) ruleAction {
	like := map[string]string{"deny": "REJECTED", "review": "PENDING_RELEASE", "release": "RELEASED"}[value]
	a := ruleAction{stateOf(like), value}
	a.Text = outcomes[value]
	return a
}

// Title is never empty.
func (r *ruleRow) Title() string { return cmp.Or(visible(r.Name), "New rule") }

// named is a part of a sentence. A value is the name of a group.
type named struct {
	Text  string
	Value bool
}

func (r ruleSettings) Uploads() []named { return groupsAsNamed(r.From) }

func (r ruleSettings) Audience() []named {
	all := groupsAsNamed(r.Groups)
	if r.Uploader {
		all = append(all, named{Text: "the uploader"})
	}
	if r.Users {
		all = append(all, named{Text: "any single user"})
	}
	return all
}

func groupsAsNamed(groups []string) []named {
	var all []named
	for _, g := range groups {
		all = append(all, named{visible(g), true})
	}
	return all
}

func orList(all []named, none string) string {
	var texts []string
	for _, n := range all {
		texts = append(texts, n.Text)
	}
	return cmp.Or(strings.Join(texts, " or "), none)
}

func groupBox(name, label string, groups []string) picker {
	p := picker{Name: name, Label: label, Finds: "groups", Offers: true}
	for _, g := range groups {
		p.Chosen = append(p.Chosen, entry{Group: true, ID: g, Title: visible(g)})
	}
	return p
}

// policyForm is the draft as settings. The draft itself is the document: every request puts what the form says into it.
type policyForm struct {
	Flags         []policyFlag
	Scanners      []*scannerRow
	First, Then   []*ruleRow // rules that reject are checked first
	Default       string
	Lasts         *ageField
	Longest       *ageField
	tooLong       string // the longest time, if releases last longer without a last day
	AddFocus      bool
	ScannersError string
	Manages       bool // the person can add a worker
}

// Rules reports whether there are any.
func (f *policyForm) Rules() bool { return len(f.First)+len(f.Then) > 0 }

// Mistakes has everything that is wrong, with the field where it stands.
func (f *policyForm) Mistakes() []policyMistake {
	var all []policyMistake
	add := func(at, text string) { all = append(all, policyMistake{At: at, Text: text}) }
	if !slices.ContainsFunc(f.Scanners, func(r *scannerRow) bool { return r.On }) {
		f.ScannersError = "Choose at least one scanner"
		add("on.0", f.ScannersError)
	}
	for _, r := range f.Scanners {
		for _, a := range []*ageField{r.SignaturesField, r.ResultsField} {
			if a != nil && a.Error != "" {
				add(a.Name, visible(r.Name)+", "+strings.ToLower(a.Label)+": "+lowerFirst(a.Error))
			}
		}
	}
	for _, r := range slices.Concat(f.First, f.Then) {
		for _, m := range []Mistake{{"name." + strconv.Itoa(r.N), r.NameError}, {r.FromBox.Name, r.FromBox.Error}, {r.ToBox.Name, r.ToBox.Error}} {
			if m.Text != "" {
				add(m.Field, r.Title()+": "+lowerFirst(m.Text))
			}
		}
	}
	if f.tooLong != "" {
		f.Lasts.Error = "Enter at most " + f.tooLong + ", the longest release"
	}
	for _, a := range []*ageField{f.Lasts, f.Longest} {
		if a.Error != "" {
			add(a.Name, a.Label+": "+lowerFirst(a.Error))
		}
	}
	return all
}

func lowerFirst(s string) string { return strings.ToLower(s[:1]) + s[1:] }

// typed is what a form says that is not in the document, because it is wrong or not complete.
type typed struct {
	scanners map[string]*scannerRow
	rules    []*ruleRow // one for each rule of the document, nil: it is closed
	lasts    *ageField
	longest  *ageField
	add      bool
}

// central is where the form lets a rule release to. For now there is nothing else.
var central = []string{"central"}

// takeForm puts what the form says into the draft, and then does what the button says, such as up.2.
func (v *visit) takeForm(d *policyDraft, in url.Values, do string) (*typed, error) {
	doc, _, err := settingsOf(d.Document)
	if err != nil {
		d.YAML = true
		return nil, nil //nolint:nilerr // the YAML mode shows what is wrong
	}
	t := &typed{scanners: map[string]*scannerRow{}}
	try := func(what string, err error) {
		if err != nil && !slices.Contains(d.OnlyYAML, what) {
			d.OnlyYAML = append(d.OnlyYAML, what)
		}
	}
	for n, name := range in["scanner"] {
		try(visible(name), t.takeScanner(doc, d.Start, in, name, "."+strconv.Itoa(n)))
	}
	if err := v.takeRules(doc, t, in, try); err != nil {
		return nil, err
	}
	if to := in.Get("default"); (to == "review" || to == "deny") && to != doc.get("default") {
		try("All other files", doc.set(to, "default"))
	}
	if in.Has("lasts") {
		now, _ := readAge(doc.get("expireAfter"))
		f, to := readAgeField(in, "lasts", "Releases last", false, time.Hour)
		if t.lasts = f; f.Error == "" && to != now {
			try("Releases last", doc.set(to.String(), "expireAfter"))
		}
	}
	if in.Has("longest") {
		f, to := readAgeField(in, "longest", longestLabel, true, time.Hour)
		if t.longest = f; f.Error == "" {
			try(longestLabel, doc.setLongest(to))
		}
	}
	for _, f := range policyFlags {
		if in.Has("flags") {
			try("Release", doc.setFlag(f.API, in.Has(f.API)))
		}
	}
	try(t.press(doc, do, in["scanner"]))
	d.Document = doc.String()
	return t, nil
}

// takeScanner reads the row with this number, such as .2.
func (t *typed) takeScanner(doc *policyDoc, start string, in url.Values, name, n string) error {
	had, on := slices.Contains(doc.scanners(), name), in.Has("on"+n)
	row := &scannerRow{Open: in.Has("open" + n)}
	switch {
	case !on && had:
		_, err := doc.remove(name)
		return err
	case !on:
		return nil
	case !had:
		row.Open, t.scanners[name] = true, row
		if was, err := readPolicyDoc(start); err == nil { // as it was before the tick was taken out
			order := was.scanners()
			if text, err := was.remove(name); err == nil {
				return doc.restore(name, text, order)
			}
		}
		s := scannerSettings{Suspicious: "review", Unknown: "review", Signatures: age{N: 2, Unit: "d"}, Results: age{N: 3, Unit: "d"}}
		if in.Has("undated" + n) {
			s.Signatures = age{Any: true}
		}
		return doc.add(name, s)
	case !row.Open:
		return nil
	}
	t.scanners[name] = row
	if !in.Has("suspicious" + n) {
		return nil
	}
	to := scannerSettings{Suspicious: verdict(in.Get("suspicious" + n)), Unknown: verdict(in.Get("unknown" + n))}
	if in.Get("unsupported"+n) != "" {
		to.Unsupported = verdict(in.Get("unsupported" + n))
	}
	row.SignaturesField, to.Signatures = readAgeField(in, "signatures"+n, "Signatures", true, 0)
	row.ResultsField, to.Results = readAgeField(in, "results"+n, "Scan results", true, time.Hour)
	now, err := doc.settings(name)
	if err != nil {
		return err
	}
	if row.SignaturesField.Error != "" {
		to.Signatures = now.Signatures
	}
	if row.ResultsField.Error != "" {
		to.Results = now.Results
	}
	return doc.apply(name, to)
}

// verdict is one of the two that the policy has for a result. Anything else asks a person.
func verdict(s string) string {
	if s == ruleDenies {
		return s
	}
	return "review"
}

func (v *visit) takeRules(doc *policyDoc, t *typed, in url.Values, try func(string, error)) error {
	rules, err := doc.rules()
	if err != nil {
		return err
	}
	t.rules = make([]*ruleRow, len(rules))
	var names []string
	for i, now := range rules {
		name := now.Name
		if typed, n := in["name."+strconv.Itoa(i)], strings.TrimSpace(now.Name); typed != nil && strings.TrimSpace(typed[0]) != n {
			name = strings.TrimSpace(typed[0])
		}
		names = append(names, name)
	}
	for i, now := range rules {
		n := strconv.Itoa(i)
		if !slices.Contains(in["rule"], n) {
			continue
		}
		r := &ruleRow{Open: true}
		t.rules[i] = r
		if !in.Has("action." + n) {
			continue
		}
		r.Name, r.Action = names[i], in.Get("action."+n)
		if !slices.Contains([]string{"release", "review", ruleDenies}, r.Action) {
			r.Action = now.Action
		}
		r.Some, r.Only = in.Get("uploads."+n) != "all", in.Get("audience."+n) != "all" || r.Action != ruleDenies // everybody only if the form says it
		r.Uploader, r.Users = in.Has("uploader."+n), in.Has("users."+n)
		r.FromBox, r.ToBox = groupBox("from."+n, "Uploader groups", nil), groupBox("to."+n, "Recipient groups", nil)
		for _, p := range []*picker{&r.FromBox, &r.ToBox} {
			if err := v.readPicker(p); err != nil {
				return err
			}
		}
		r.check(names)
		if r.mistaken() {
			continue
		}
		to := r.settings(now)
		try(r.Title(), doc.setRule(i, to))
	}
	return nil
}

func (r *ruleRow) mistaken() bool {
	return r.NameError != "" || r.FromBox.Error != "" || r.ToBox.Error != ""
}

// check finds what would be another rule than the one that the page shows: without a group, it would count for everybody.
func (r *ruleRow) check(names []string) {
	same := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return name != r.Name })
	if r.Name == "" {
		r.NameError = "Enter a name"
	} else if len(same) > 1 {
		r.NameError = "Another rule has this name"
	}
	if r.Some && len(r.FromBox.Chosen) == 0 && r.FromBox.Error == "" {
		r.FromBox.Error = "Choose a group"
	}
	if r.Only && len(r.ToBox.Chosen) == 0 && !r.Uploader && !r.Users && r.ToBox.Error == "" {
		r.ToBox.Error = "Choose at least one recipient"
	}
}

// settings are what the form says. now is the rule before.
func (r *ruleRow) settings(now ruleSettings) ruleSettings {
	groups := func(on bool, p picker) (all []string) {
		if on {
			for _, e := range p.Chosen {
				all = append(all, e.ID)
			}
		}
		return all
	}
	to := ruleSettings{Name: r.Name, Action: r.Action, From: groups(r.Some, r.FromBox), Groups: groups(r.Only, r.ToBox), Users: r.Only && r.Users, Uploader: r.Only && r.Uploader, Destinations: now.Destinations}
	switch was, is := now.Action == ruleDenies, r.Action == ruleDenies; {
	case is && !was:
		to.Destinations = nil // it rejects for all of them
	case was && !is:
		to.Destinations = central
	}
	return to
}

// press does what a button says. The first result names what cannot be changed.
func (t *typed) press(doc *policyDoc, do string, scanners []string) (string, error) {
	what, number, _ := strings.Cut(do, ".")
	if what == "add" {
		if err := doc.addRule(ruleSettings{Action: "review", Destinations: central}); err != nil {
			return "The list of rules", err
		}
		t.rules = append(t.rules, &ruleRow{Open: true, Focus: "name"})
		return "", nil
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 0 {
		return "", nil //nolint:nilerr // no button of this page, so nothing happens
	}
	if what == "scanner" {
		if n < len(scanners) {
			t.scanners[scanners[n]] = &scannerRow{Open: true, Focus: true}
		}
		return "", nil
	}
	rules, err := doc.rules()
	if err != nil || n >= len(rules) {
		return "", err
	}
	name := cmp.Or(visible(rules[n].Name), "New rule")
	focus := func(i int, where string) {
		if t.rules[i] == nil {
			t.rules[i] = &ruleRow{}
		}
		t.rules[i].Focus = where
	}
	switch what {
	case "edit":
		t.rules[n] = &ruleRow{Open: true, Focus: "name"}
	case "up", "down":
		step := map[string]int{"up": -1, "down": 1}[what]
		beyond := func(i int) int {
			for i += step; i >= 0 && i < len(rules) && rules[i].Action == ruleDenies; i += step { // those are in the other list
			}
			return i
		}
		to := beyond(n)
		if to < 0 || to >= len(rules) || rules[n].Action == ruleDenies {
			return "", nil
		}
		if err := doc.swapRules(n, to); err != nil {
			return name, err
		}
		t.rules[n], t.rules[to] = t.rules[to], t.rules[n]
		if end := beyond(to); end < 0 || end >= len(rules) {
			what = "row" // the button is off now
		}
		focus(to, what)
	case "remove":
		if err := doc.removeRule(n); err != nil {
			return name, err
		}
		if t.rules = slices.Delete(t.rules, n, n+1); len(t.rules) == 0 {
			t.add = true
		} else {
			focus(min(n, len(t.rules)-1), "row")
		}
	}
	return "", nil
}

// form shows the draft. t can be nil, then everything is closed.
func (v *visit) policyForm(d *policyDraft, t *typed) (*policyForm, error) {
	_, s, err := settingsOf(d.Document)
	if err != nil {
		return nil, err
	}
	if t == nil {
		t = &typed{}
	}
	known, blind := d.Now.Scanners, d.Now.NoMalware
	if d.Effect != nil {
		known, blind = d.Effect.Scanners, d.Effect.NoMalware
	}
	f := &policyForm{Default: s.Default, Flags: s.flags(), Lasts: t.lasts, AddFocus: t.add, Manages: v.me.can("components:manage")}
	if f.Lasts == nil || f.Lasts.Error == "" {
		f.Lasts = s.Lasts.field("lasts", "Releases last", false)
	}
	f.Lasts.Help = helpLasts
	if f.Longest = t.longest; f.Longest == nil || f.Longest.Error == "" {
		f.Longest = s.Longest.field("longest", longestLabel, true)
		if s.Longest.Any {
			f.Longest.Text = "30"
		} else if f.Lasts.Error == "" && s.Lasts.duration() > s.Longest.duration() {
			f.tooLong = s.Longest.words()
		}
	}
	f.Longest.Help, f.Longest.NoLimit = helpLongest, true
	var names []string
	if _, start, err := settingsOf(d.Start); err == nil {
		names = start.Names // a scanner without its tick stays where it was
	}
	f.Scanners = v.scannerRows(s, names, known, blind, true)
	for _, r := range f.Scanners {
		was := t.scanners[r.Name]
		if was == nil || !r.On {
			continue
		}
		if was.Open {
			r.open()
		}
		r.Focus = was.Focus
		if was.SignaturesField != nil && was.SignaturesField.Error != "" {
			was.SignaturesField.Help, was.SignaturesField.Undated = helpSignatures, r.Undated()
			r.SignaturesField = was.SignaturesField
		}
		if was.ResultsField != nil && was.ResultsField.Error != "" {
			was.ResultsField.Help = helpResults
			r.ResultsField = was.ResultsField
		}
	}
	f.First, f.Then = ruleRows(s.Rules)
	for _, r := range slices.Concat(f.First, f.Then) {
		r.Several = len(v.Providers) > 1
		r.Automatic = r.Action == "release" || v.me.can("policy:automatic-release")
		if r.N >= len(t.rules) || t.rules[r.N] == nil {
			continue
		}
		was, n := t.rules[r.N], strconv.Itoa(r.N)
		if r.Focus = was.Focus; was.Open {
			r.open()
		}
		if was.mistaken() { // the document does not have it
			r.ruleSettings, r.Some, r.Only, r.FromBox, r.ToBox = was.ruleSettings, was.Some, was.Only, was.FromBox, was.ToBox
			r.FromBox.Name, r.ToBox.Name = "from."+n, "to."+n // it may have moved
			r.NameError = was.NameError
		}
	}
	for _, r := range slices.Concat(f.First, f.Then) {
		r.FromBox.Offers, r.ToBox.Offers = v.me.can("access:manage"), v.me.can("access:manage") // others have to type something
	}
	return f, nil
}

func (r *scannerRow) open() {
	n := "." + strconv.Itoa(r.N)
	r.Open = true
	r.SignaturesField, r.ResultsField = r.Signatures.field("signatures"+n, "Signatures", true), r.Results.field("results"+n, "Scan results", true)
	r.SignaturesField.Help, r.SignaturesField.Undated, r.ResultsField.Help = helpSignatures, r.Undated(), helpResults
}

func (r *ruleRow) open() {
	n := strconv.Itoa(r.N)
	r.Open = true
	r.Some, r.Only = len(r.From) > 0, len(r.Groups) > 0 || r.Uploader || r.Users || !r.Denies()
	r.FromBox, r.ToBox = groupBox("from."+n, "Uploader groups", r.From), groupBox("to."+n, "Recipient groups", r.Groups)
}

// find opens what the API does not accept, and says in the words of the page where it stands.
func (f *policyForm) find(mistakes []policyMistake) {
	for i := range mistakes {
		m := &mistakes[i]
		for _, r := range f.Scanners {
			setting, ok := strings.CutPrefix(m.Field, "scanners."+r.Name+".")
			if what := map[string][2]string{"suspicious": {"suspicious", "suspicious"}, "unknown": {"unknown", "not fully scanned"}, "unsupported": {"unsupported", "unsupported format"},
				"maxSignatureAge": {"signatures", "signatures"}, "maxResultAge": {"results", "scan results"}}[setting]; ok && what[0] != "" && r.On {
				if !r.Open {
					r.open()
				}
				m.At, m.Text, m.Field = what[0]+"."+strconv.Itoa(r.N), visible(r.Name)+", "+what[1]+": "+m.Text, ""
			}
		}
		at := ruleField.FindStringSubmatch(m.Field)
		if at == nil {
			continue
		}
		for _, r := range slices.Concat(f.First, f.Then) {
			if n := strconv.Itoa(r.N); n == at[1] {
				if !r.Open {
					r.open()
				}
				if at[2] == "name" {
					r.NameError = m.Text
				}
				m.At, m.Text, m.Field, m.Rule = "name."+n, r.Title()+": "+m.Text, "", ""
			}
		}
	}
}

// quiet takes out the mistakes, until somebody wants to see what the draft would do.
func (f *policyForm) quiet() {
	for _, r := range f.Scanners {
		for _, a := range []*ageField{r.SignaturesField, r.ResultsField} {
			if a != nil {
				a.Error = ""
			}
		}
	}
	for _, r := range slices.Concat(f.First, f.Then) {
		r.NameError, r.FromBox.Error, r.ToBox.Error = "", "", ""
	}
	f.Lasts.Error, f.Longest.Error = "", ""
}

// scannerRows has the scanners of the policy in its order, and then those that only workers have, if others.
func (v *visit) scannerRows(s *policySettings, order []string, known []policyScanner, blind, others bool) []*scannerRow {
	var names []string
	add := func(name string) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, name := range slices.Concat(order, s.Names) {
		add(name)
	}
	if others {
		for _, k := range known {
			add(k.Name)
		}
	}
	var rows []*scannerRow
	for n, name := range names {
		set, on := s.Of[name]
		r := &scannerRow{policyScanner: policyScanner{Name: name}, N: n, On: on, scannerSettings: set, Manages: v.me.can("components:manage")}
		if i := slices.IndexFunc(known, func(k policyScanner) bool { return k.Name == name }); i >= 0 {
			r.policyScanner, r.Known = known[i], true
			r.Blind = blind && on && r.Finds != nil && !*r.Finds
		}
		rows = append(rows, r)
	}
	return rows
}

// ruleRows splits the rules into the two lists of the page. The order counts only in the second one.
func ruleRows(rules []ruleSettings) (first, then []*ruleRow) {
	for i, r := range rules {
		row := &ruleRow{ruleSettings: r, N: i}
		if row.Denies() {
			first = append(first, row)
		} else {
			then = append(then, row)
		}
		row.Unused = neverUsed(rules, i)
	}
	if len(then) > 0 {
		then[0].First, then[len(then)-1].Last = true, true
	}
	return first, then
}

// complete is false for a rule that has just been added.
func (r ruleSettings) complete() bool {
	return r.Name != "" && (r.Action == ruleDenies || r.namesAudience())
}

// neverUsed says that another rule matches whenever rule n would, so that n never decides anything. It is empty if that is not
// certain. It goes by the names of the groups. Several rules that cover n only together are not found.
func neverUsed(rules []ruleSettings, n int) string {
	r := rules[n]
	if !r.complete() {
		return ""
	}
	for i, b := range rules {
		// The rules that reject come first, wherever they stand.
		if first := b.Action == ruleDenies && r.Action != ruleDenies || i < n && (b.Action == ruleDenies || r.Action != ruleDenies); !first || !b.covers(r) {
			continue
		}
		by := cmp.Or(visible(b.Name), "New rule") + " matches first"
		// Files without recipients, and those whose uploader has groups that are not known, are about r all the same.
		if r.Action == ruleReviews && (b.Action == ruleReleases || b.Action == ruleDenies && b.namesAudience()) {
			return "Almost never used, " + by
		}
		return "Never used, " + by
	}
	return ""
}

// covers reports whether b matches every file with recipients that r matches. A rule that rejects needs only one of the
// recipients and destinations, any other rule needs all of them.
func (b ruleSettings) covers(r ruleSettings) bool {
	within := func(part, all []string) bool {
		return !slices.ContainsFunc(part, func(s string) bool { return !slices.Contains(all, s) })
	}
	if b.From != nil && (r.From == nil || !within(r.From, b.From)) { // not everybody is in the group everyone
		return false
	}
	// A rule that rejects also counts through its groups: while one of them is unknown, nothing is released automatically.
	if r.Action == ruleDenies && !within(slices.Concat(r.From, r.Groups), slices.Concat(b.From, b.Groups)) {
		return false
	}
	if b.Action != ruleDenies || b.Destinations != nil {
		if r.Destinations == nil || !within(r.Destinations, b.Destinations) {
			return false
		}
	}
	if b.Action == ruleDenies && !b.namesAudience() {
		return true
	}
	return r.namesAudience() && within(r.Groups, b.Groups) && (b.Users || !r.Users) && (b.Uploader || !r.Uploader)
}

func (r ruleSettings) namesAudience() bool { return len(r.Groups) > 0 || r.Users || r.Uploader }

// unused are the rules for which neverUsed says something.
func (s *policySettings) unused() (all []string) {
	for i, r := range s.Rules {
		if why := neverUsed(s.Rules, i); why != "" {
			all = append(all, cmp.Or(visible(r.Name), "New rule")+" is "+strings.ToLower(why[:1])+why[1:])
		}
	}
	return all
}

// unfinished are the rules, by their number, and the ages whose fields say something that is not in the draft.
func (f *policyForm) unfinished() (rules []int, ages []string) {
	for _, r := range slices.Concat(f.First, f.Then) {
		if r.mistaken() {
			rules = append(rules, r.N)
		}
	}
	for _, r := range f.Scanners {
		for _, a := range []*ageField{r.SignaturesField, r.ResultsField} {
			if a != nil && a.Error != "" {
				ages = append(ages, visible(r.Name)+", "+strings.ToLower(a.Label)+notComplete)
			}
		}
	}
	for _, a := range []*ageField{f.Lasts, f.Longest} {
		if a.Error != "" && (a != f.Lasts || f.tooLong == "") { // one that is too long is in the draft
			ages = append(ages, a.Label+notComplete)
		}
	}
	return rules, ages
}

const notComplete = ": not complete yet"

// compare says in words what another policy changes. The rules with the numbers in unfinished are not complete.
func (s *policySettings) compare(to *policySettings, unfinished ...int) []string {
	var all []string
	add := func(text string) { all = append(all, text) }
	differs := func(what, was, is string) {
		if was != is {
			add(what + ": " + is + " (was " + was + ")")
		}
	}
	for _, name := range to.Names {
		was, had := s.Of[name]
		is, shown := to.Of[name], visible(name)
		if !had {
			add(shown + ": required")
			continue
		}
		differs(shown+", suspicious", outcomes[was.Suspicious], outcomes[is.Suspicious])
		unknown := shown + ", not fully scanned"
		if was.Unsupported == "" && is.Unsupported == "" {
			unknown += " and unsupported format"
		}
		differs(unknown, outcomes[was.Unknown], outcomes[is.Unknown])
		differs(shown+", unsupported format", outcomes[was.Unsupported], outcomes[is.Unsupported])
		differs(shown+", signatures", was.Signatures.old(), is.Signatures.old())
		differs(shown+", scan results", was.Results.old(), is.Results.old())
	}
	for _, name := range s.Names {
		if _, has := to.Of[name]; !has {
			add(visible(name) + ": not required any more")
		}
	}

	find := func(rules []ruleSettings, name string) int {
		return slices.IndexFunc(rules, func(r ruleSettings) bool { return r.Name == name })
	}
	names := map[string]string{} // the old name of a rule by its new one
	var gone, added []string
	for _, r := range s.Rules {
		if find(to.Rules, r.Name) < 0 {
			gone = append(gone, r.Name)
		}
	}
	for _, r := range to.Rules {
		if find(s.Rules, r.Name) >= 0 {
			names[r.Name] = r.Name
		} else {
			added = append(added, r.Name)
		}
	}
	for i, name := range added {
		if len(gone) == len(added) { // they have other names now. If one is another rule after all, its changes are in the list too.
			names[name] = gone[i]
		}
	}
	who := func(r ruleSettings) string {
		return ", from " + orList(r.Uploads(), "everyone") + " for " + orList(r.Audience(), "anyone")
	}
	// place says what a list of rules shows without these words: for whom the rule is, and when it counts.
	place := func(i int) string {
		says := who(to.Rules[i])
		counts := func(r ruleSettings) bool { return r.Action != ruleDenies }
		title := func(r ruleSettings) string { return cmp.Or(visible(r.Name), "New rule") }
		if !counts(to.Rules[i]) {
			return says
		}
		if next := slices.IndexFunc(to.Rules[i+1:], counts); next >= 0 {
			return says + ", before " + title(to.Rules[i+1+next])
		}
		for _, r := range slices.Backward(to.Rules[:i]) {
			if counts(r) {
				return says + ", after " + title(r)
			}
		}
		return says
	}
	kept := map[string]bool{}
	var before, after, order []string // the rules in both whose order counts, by their old name, and order by the new one
	for i, r := range to.Rules {
		old, had := names[r.Name]
		title := cmp.Or(visible(r.Name), "New rule")
		open := slices.Contains(unfinished, i) || !r.complete()
		switch {
		case !had && open:
			add(strings.TrimSuffix("New rule: "+visible(r.Name), ": ") + notComplete)
			continue
		case !had:
			add(strings.TrimSuffix("New rule: "+visible(r.Name), ": ") + " (" + r.does() + ")" + place(i))
			continue
		}
		kept[old] = true
		was := s.Rules[find(s.Rules, old)]
		if old != r.Name {
			add(title + ": new name (was " + visible(old) + ")")
		}
		if open {
			add(title + notComplete)
			r = was // what the draft has is not what the fields say
		}
		if was.Action != r.Action {
			where := who(r)
			if was.Action == ruleDenies {
				where = place(i)
			}
			add(title + ": " + r.does() + " (was " + was.does() + ")" + where)
		}
		differs(title+", uploads from", orList(was.Uploads(), "everyone"), orList(r.Uploads(), "everyone"))
		differs(title+", for", orList(was.Audience(), "anyone"), orList(r.Audience(), "anyone"))
		if !slices.Equal(was.Destinations, r.Destinations) && was.Action == r.Action {
			differs(title+", destinations", orList(groupsAsNamed(was.Destinations), "all"), orList(groupsAsNamed(r.Destinations), "all"))
		}
		if r.Action != ruleDenies && was.Action != ruleDenies {
			after, order = append(after, old), append(order, title)
		}
	}
	for _, r := range s.Rules {
		if !kept[r.Name] {
			add(visible(r.Name) + ": removed (was " + r.does() + who(r) + ")")
		} else if slices.Contains(after, r.Name) {
			before = append(before, r.Name)
		}
	}
	if !slices.Equal(before, after) {
		add("Order of the rules: " + strings.Join(order, ", "))
	}
	others := "All other files"
	if len(to.Rules) == 0 {
		others = "All files"
	}
	differs(others, outcomes[s.Default], outcomes[to.Default])
	differs("Releases last", s.Lasts.words(), to.Lasts.words())
	differs(longestLabel, s.Longest.limit(), to.Longest.limit())
	for i, f := range policyFlags {
		if s.On[i] != to.On[i] {
			add(map[bool]string{true: f.Yes, false: f.No}[to.On[i]])
		}
	}
	return all
}

// releasesOther reports whether a rule that releases files may release other ones than before. It does not look for the reason,
// because a rule or scanner that is gone can be one too.
func (s *policySettings) releasesOther(to *policySettings) bool {
	unnamed := func(rules []ruleSettings) []ruleSettings {
		rules = slices.Clone(rules)
		for i := range rules {
			rules[i].Name = ""
		}
		return rules
	}
	return !deepEqual(s.Of, to.Of) || !deepEqual(unnamed(s.Rules), unnamed(to.Rules))
}

func (r ruleSettings) does() string { return outcomes[r.Action] }
