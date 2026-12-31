package ui

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ruleSettings is a rule of the policy.
type ruleSettings struct {
	Name         string
	From         []string // groups of the uploader, nil: all uploads
	Groups       []string // of the audience
	Users        bool
	Uploader     bool
	Destinations []string
	Action       string // release, review or deny
}

const (
	ruleDenies   = "deny"
	ruleReviews  = "review"
	ruleReleases = "release"
)

// everybody reports whether the rule limits neither the audience nor the destination.
func (r ruleSettings) everybody() bool {
	return len(r.Groups) == 0 && !r.Users && !r.Uploader && len(r.Destinations) == 0
}

func (r ruleSettings) same(o ruleSettings) bool {
	return r.Name == o.Name && r.Action == o.Action && slices.Equal(r.From, o.From) && r.sameTo(o)
}

func (r ruleSettings) sameTo(o ruleSettings) bool {
	return slices.Equal(r.Groups, o.Groups) && r.Users == o.Users && r.Uploader == o.Uploader && slices.Equal(r.Destinations, o.Destinations)
}

// says is what the document says with this rule, see meaning.
func (r ruleSettings) says() map[string]any {
	all := map[string]any{"name": r.Name, "action": r.Action}
	if len(r.From) > 0 {
		all["from"] = map[string]any{"groups": anyOf(r.From)}
	}
	if !r.everybody() {
		all["to"] = r.saysTo()
	}
	return all
}

func (r ruleSettings) saysTo() map[string]any {
	to := map[string]any{}
	if len(r.Groups) > 0 {
		to["groups"] = anyOf(r.Groups)
	}
	if r.Users {
		to["users"] = [2]string{"!!bool", "true"}
	}
	if r.Uploader {
		to["uploader"] = [2]string{"!!bool", "true"}
	}
	if len(r.Destinations) > 0 {
		to["destinations"] = anyOf(r.Destinations)
	}
	return to
}

func anyOf(names []string) []any {
	all := []any{}
	for _, n := range names {
		all = append(all, n)
	}
	return all
}

// from and to are the lines below these names. In braces, they follow each other with a comma.
func (r ruleSettings) from() []string { return []string{"groups: " + listed(r.From)} }

func (r ruleSettings) to() []string {
	var all []string
	if len(r.Groups) > 0 {
		all = append(all, "groups: "+listed(r.Groups))
	}
	if r.Users {
		all = append(all, "users: true")
	}
	if r.Uploader {
		all = append(all, "uploader: true")
	}
	if len(r.Destinations) > 0 {
		all = append(all, "destinations: "+listed(r.Destinations))
	}
	return all
}

func (r ruleSettings) lines() []string {
	all := []string{"name: " + word(r.Name)}
	further := func(name string, lines []string) {
		all = append(all, name+":")
		for _, line := range lines {
			all = append(all, "  "+line)
		}
	}
	if len(r.From) > 0 {
		further("from", r.from())
	}
	if !r.everybody() {
		further("to", r.to())
	}
	return append(all, "action: "+word(r.Action))
}

func listed(names []string) string {
	var all []string
	for _, n := range names {
		all = append(all, word(n))
	}
	return "[" + strings.Join(all, ", ") + "]"
}

var plainWord = regexp.MustCompile(`^[\pL/_][\pL\pN/_.@-]*(?:[ :][\pL\pN/_.@-]+)*$`)

var yesOrNo = regexp.MustCompile(`^(?i:y|n|yes|no|on|off)$`) // other programs than this one read them as true and false

// word writes any text as a value, with quotes if it needs them.
func word(s string) string {
	var back any
	if plainWord.MatchString(s) && !yesOrNo.MatchString(s) && yaml.Unmarshal([]byte(s), &back) == nil && back == any(s) {
		return s
	}
	var quoted bytes.Buffer
	enc := json.NewEncoder(&quoted) // YAML reads the texts of JSON
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.ReplaceAll(strings.TrimSuffix(quoted.String(), "\n"), "\u0085", `\u0085`)
}

// setText changes a value that can be any text.
func (p *policyDoc) setText(n *yaml.Node, value string, meant func(says map[string]any)) error {
	line, from, to, err := p.written(n)
	if err != nil {
		return err
	}
	text := word(value)
	switch quoted := strings.HasPrefix(text, `"`); {
	case n.Value == "": // a new rule: its quotes are nobody's choice
	case n.Style == yaml.SingleQuotedStyle && !quoted:
		text = "'" + text + "'"
	case n.Style == yaml.DoubleQuotedStyle && !quoted:
		text = `"` + text + `"`
	}
	return p.become(p.with(line, from, to, text), meant)
}

// rules returns the rules in the order of the document.
func (p *policyDoc) rules() ([]ruleSettings, error) {
	n := p.node("rules")
	if n == nil {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, onlyYAML("the rules are no list")
	}
	var all []ruleSettings
	for i, one := range n.Content {
		var r struct {
			Name string `yaml:"name"`
			From *struct {
				Groups []string `yaml:"groups"`
			} `yaml:"from"`
			To struct {
				Groups       []string `yaml:"groups"`
				Users        bool     `yaml:"users"`
				Uploader     bool     `yaml:"uploader"`
				Destinations []string `yaml:"destinations"`
			} `yaml:"to"`
			Action string `yaml:"action"`
		}
		if err := one.Decode(&r); err != nil {
			return nil, onlyYAML(err.Error())
		}
		s := ruleSettings{Name: r.Name, Groups: r.To.Groups, Users: r.To.Users, Uploader: r.To.Uploader, Destinations: r.To.Destinations, Action: r.Action}
		if r.From != nil {
			s.From = r.From.Groups
		}
		if !slices.Contains([]string{"release", "review", ruleDenies}, s.Action) || !deepEqual(rulesIn(p.says)[i], s.says()) {
			return nil, onlyYAML("a rule has a setting that is wrong or missing") // such as an empty from, which is not the same as none
		}
		all = append(all, s)
	}
	return all, nil
}

func rulesIn(says map[string]any) []any {
	all, _ := says["rules"].([]any)
	return all
}

// ruleBlock returns a rule and how far in its dash stands. Rules in brackets can only be edited as YAML.
func (p *policyDoc) ruleBlock(i int) (rule *yaml.Node, in int, err error) {
	all := p.node("rules")
	if all == nil || all.Kind != yaml.SequenceNode || i < 0 || i >= len(all.Content) {
		return nil, 0, onlyYAML("no such rule")
	}
	rule, in = all.Content[i], all.Column-1
	if line := p.lines[rule.Line-1]; all.Style&yaml.FlowStyle != 0 || rule.Kind != yaml.MappingNode || indent(line) != in || !strings.HasPrefix(line[in:], "- ") {
		return nil, 0, onlyYAML("the rules are not in lines of their own")
	}
	return rule, in, nil
}

// ruleSpan returns the lines of a rule, with the comments directly above it.
func (p *policyDoc) ruleSpan(i int) (from, to int, err error) {
	rule, in, err := p.ruleBlock(i)
	if err != nil {
		return 0, 0, err
	}
	block, at := p.entry("rules")
	from, to = p.around(rule.Line-1, in, block.Content[at].Line)
	return from, to, nil
}

func (p *policyDoc) removeRule(i int) error {
	from, to, err := p.ruleSpan(i)
	if err != nil {
		return err
	}
	count := len(p.node("rules").Content)
	from, to = p.withBlank(from, to, i == 0 && count > 1)
	lines := slices.Delete(slices.Clone(p.lines), from, to)
	if count == 1 {
		if lines, err = p.emptied(lines, "rules", "[]"); err != nil {
			return err
		}
	}
	return p.become(lines, func(says map[string]any) { says["rules"] = slices.Delete(rulesIn(says), i, i+1) })
}

// swapRules lets two rules change places, each with its comments. Empty lines stay where they are.
func (p *policyDoc) swapRules(i, j int) error {
	if i > j {
		i, j = j, i
	}
	from, to, err := p.ruleSpan(i)
	if err != nil {
		return err
	}
	after, end, err := p.ruleSpan(j)
	if err != nil || i == j {
		return err
	}
	lines := slices.Concat(p.lines[:from], p.lines[after:end], p.lines[to:after], p.lines[from:to], p.lines[end:])
	return p.become(lines, func(says map[string]any) {
		all := rulesIn(says)
		all[i], all[j] = all[j], all[i]
	})
}

// addRule writes a new rule behind the others.
func (p *policyDoc) addRule(r ruleSettings) error {
	in, all := 2, p.node("rules")
	lines, at := slices.Clone(p.lines), 0
	switch {
	case all == nil: // above default, where the guide has it
		n, in := p.root, p.root.Column-1
		if n.Style&yaml.FlowStyle != 0 {
			return onlyYAML("the policy is not in lines")
		}
		block, k := p.entry("default")
		if k < 0 {
			return onlyYAML("no default")
		}
		if at, _ = p.around(block.Content[k].Line-1, in, 0); at > 0 && isBlank(lines[at-1]) {
			at-- // not between the empty line and default
		}
		lines, at = slices.Insert(lines, at, strings.Repeat(" ", in)+"rules:"), at+1
	case len(all.Content) == 0:
		var err error
		if lines, at, err = p.filled(all, "]"); err != nil {
			return err
		}
	default:
		_, to, err := p.ruleSpan(len(all.Content) - 1)
		if err != nil {
			return err
		}
		in, at = all.Column-1, to
	}
	text := further(r.lines(), in+2)
	text[0] = strings.Repeat(" ", in) + "- " + strings.TrimLeft(text[0], " ")
	return p.become(slices.Insert(lines, at, text...), func(says map[string]any) { says["rules"] = append(rulesIn(says), r.says()) })
}

func further(lines []string, in int) []string {
	var all []string
	for _, line := range lines {
		all = append(all, strings.Repeat(" ", in)+line)
	}
	return all
}

// setRule writes what is different in a rule: its name, its action, from or to. The others stay as they are written.
func (p *policyDoc) setRule(i int, r ruleSettings) error {
	all, err := p.rules()
	if err != nil {
		return err
	}
	if i < 0 || i >= len(all) {
		return onlyYAML("no such rule")
	}
	now, before := all[i], *p
	in := func(says map[string]any) map[string]any {
		one, _ := rulesIn(says)[i].(map[string]any)
		return one
	}
	part := func(name string) *yaml.Node { return valueIn(p.node("rules").Content[i], name) }
	if r.Name != now.Name {
		err = p.setText(part("name"), r.Name, func(says map[string]any) { in(says)["name"] = r.Name })
	}
	if err == nil && r.Action != now.Action {
		err = p.setText(part("action"), r.Action, func(says map[string]any) { in(says)["action"] = r.Action })
	}
	if err == nil && !slices.Equal(r.From, now.From) {
		var lines []string
		if len(r.From) > 0 {
			lines = r.from()
		}
		err = p.setPart(i, "from", "name", lines, func(says map[string]any) {
			if delete(in(says), "from"); lines != nil {
				in(says)["from"] = r.says()["from"]
			}
		})
	}
	if err == nil && !r.sameTo(now) {
		behind := "from"
		if part("from") == nil {
			behind = "name"
		}
		err = p.setPart(i, "to", behind, r.to(), func(says map[string]any) {
			if delete(in(says), "to"); !r.everybody() {
				in(says)["to"] = r.saysTo()
			}
		})
	}
	if err != nil {
		*p = before // all of it or nothing
	}
	return err
}

func entryIn(block *yaml.Node, name string) int {
	for k := 0; k < len(block.Content); k += 2 {
		if block.Content[k].Value == name {
			return k
		}
	}
	return -1
}

func valueIn(block *yaml.Node, name string) *yaml.Node {
	if k := entryIn(block, name); k >= 0 {
		return block.Content[k+1]
	}
	return nil
}

// setPart writes from or to of a rule anew. Without it, it comes behind another setting. Without lines, it goes. Every comment
// that stood in it stays, in lines of its own.
func (p *policyDoc) setPart(i int, name, behind string, lines []string, meant func(says map[string]any)) error {
	rule, _, err := p.ruleBlock(i)
	if err != nil {
		return err
	}
	if rule.Style&yaml.FlowStyle != 0 {
		return p.setInBraces(rule, name, behind, lines, meant)
	}
	k := entryIn(rule, name)
	in := rule.Column - 1
	if k < 0 {
		n := rule.Content[entryIn(rule, behind)]
		_, at := p.around(n.Line-1, in, n.Line-1)
		text := further(append([]string{name + ":"}, further(lines, 2)...), in)
		return p.become(slices.Insert(slices.Clone(p.lines), at, text...), meant)
	}
	key, old := rule.Content[k], rule.Content[k+1]
	first := key.Line - 1
	_, to := p.around(first, in, first)
	if len(lines) == 0 && indent(p.lines[first]) != in {
		return onlyYAML("the rule starts with it")
	}
	_, _, end, err := p.written(key)
	if err != nil {
		return err
	}
	head, rest := p.lines[first][:end], strings.TrimLeft(p.lines[first][end:], " ")
	rest, isValue := strings.CutPrefix(rest, ":")
	if !isValue {
		return onlyYAML("written in an unusual way")
	}
	step, comments := 2, []string(nil)
	if old.Style&yaml.FlowStyle == 0 {
		step = max(old.Column-1-in, 1)
		if old.Line-1 == first {
			return onlyYAML("written in an unusual way")
		}
	}
	c, err := p.commentOn(first, key, old)
	if err != nil {
		return err
	}
	if c != "" {
		if old.Style&yaml.FlowStyle != 0 || len(lines) == 0 {
			comments = append(comments, c)
			rest = ""
		}
	} else {
		rest = ""
	}
	for line := first + 1; line < to; line++ {
		if c, err = p.commentOn(line, old); err != nil {
			return err
		}
		if c != "" {
			comments = append(comments, c)
		}
	}
	var text []string
	switch {
	case len(lines) == 0:
		text = further(comments, in)
	case old.Style&yaml.FlowStyle != 0 && to == first+1: // it stays on its line
		line := head + ": {" + strings.Join(lines, ", ") + "}"
		if len(comments) > 0 {
			line += " " + comments[0]
		}
		text = []string{line}
	default:
		text = append([]string{strings.TrimRight(head+":"+rest, " ")}, append(further(comments, in+step), further(lines, in+step)...)...)
	}
	return p.become(slices.Replace(slices.Clone(p.lines), first, to, text...), meant)
}

// commentOn returns the comment of a line that has these nodes. It starts behind the last value there. A # before that, or an
// apostrophe, belongs to a value.
func (p *policyDoc) commentOn(line int, nodes ...*yaml.Node) (string, error) {
	from := 0
	for len(nodes) > 0 {
		n := nodes[0]
		if nodes = append(nodes[1:], n.Content...); n.Kind != yaml.ScalarNode {
			continue
		}
		at, _, to, err := p.written(n)
		if err != nil {
			return "", err
		}
		if at == line {
			from = max(from, to)
		}
	}
	rest := p.lines[line][from:]
	for at, c := range rest {
		if c == '#' && (from+at == 0 || at > 0 && strings.ContainsRune(" \t", rune(rest[at-1]))) {
			return strings.TrimRight(rest[at:], " "), nil
		}
	}
	return "", nil
}

// setInBraces is setPart for a rule such as {name: a, to: {users: true}}.
func (p *policyDoc) setInBraces(rule *yaml.Node, name, behind string, lines []string, meant func(says map[string]any)) error {
	text := name + ": {" + strings.Join(lines, ", ") + "}"
	k := entryIn(rule, name)
	if k < 0 {
		n := rule.Content[entryIn(rule, behind)+1]
		line, end, err := p.end(n)
		if err != nil {
			return err
		}
		return p.become(p.with(line, end, end, ", "+text), meant)
	}
	line, from := p.place(rule.Content[k])
	last, end, err := p.end(rule.Content[k+1])
	if err != nil {
		return err
	}
	if last != line {
		return onlyYAML("a value over several lines")
	}
	if len(lines) > 0 {
		return p.become(p.with(line, from, end, text), meant)
	}
	return p.become(p.without(line, from, end), meant)
}

// end returns where a value ends that is on one line.
func (p *policyDoc) end(n *yaml.Node) (line, to int, err error) {
	if n.Kind == yaml.ScalarNode {
		line, _, to, err = p.written(n)
		return line, to, err
	}
	line, to = p.place(n)
	to++ // the bracket
	if len(n.Content) > 0 {
		var last int
		if last, to, err = p.end(n.Content[len(n.Content)-1]); err != nil {
			return 0, 0, err
		}
		if last != line {
			return 0, 0, onlyYAML("a value over several lines")
		}
	}
	rest := strings.TrimLeft(p.lines[line][to:], " ,")
	if n.Style&yaml.FlowStyle == 0 || !strings.HasPrefix(rest, "}") && !strings.HasPrefix(rest, "]") {
		return 0, 0, onlyYAML("a value over several lines")
	}
	return line, len(p.lines[line]) - len(rest) + 1, nil
}
