package ui

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// policyDoc is a policy document that a form changes. Only the lines of a changed setting change: comments, the order and the
// way that everything else is written stay.
//
// It puts text into the document at the places that the YAML library names. After each change it reads the document again. If
// that says anything else than the change should have done, the change is taken back. So a document that is written in a way
// that nobody thought of can only be edited as YAML, and is never damaged.
type policyDoc struct {
	lines []string
	root  *yaml.Node
	says  map[string]any
}

// errOnlyYAML is for what the form cannot change without a risk for the rest of the document.
var errOnlyYAML = errors.New("only possible as YAML")

func onlyYAML(why string) error { return fmt.Errorf("%w: %s", errOnlyYAML, why) }

func readPolicyDoc(document string) (*policyDoc, error) {
	// YAML also ends a line at these characters. Then the numbers of the lines would be others than here.
	if strings.ContainsAny(document, "\r\u0085\u2028\u2029\ufeff") {
		return nil, onlyYAML("unusual line breaks")
	}
	var root yaml.Node
	dec := yaml.NewDecoder(strings.NewReader(document))
	if err := dec.Decode(&root); err != nil {
		return nil, onlyYAML(err.Error())
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, onlyYAML("more than one document")
	}
	p := &policyDoc{lines: strings.Split(document, "\n"), root: root.Content[0]}
	says, err := meaning(p.root)
	if err != nil {
		return nil, err
	}
	p.says, _ = says.(map[string]any)
	if n := p.node("scanners"); n == nil || n.Kind != yaml.MappingNode {
		return nil, onlyYAML("no block with scanners")
	}
	return p, nil
}

// meaning returns what a node says, without how it is written. A name is a text here, also 0 or yes. Anchors are refused,
// because one change would change several places, and so are tags and a setting that is there twice.
func meaning(n *yaml.Node) (any, error) {
	if n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 || n.Tag == "!!merge" {
		return nil, onlyYAML("anchors or tags")
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!str" {
			return n.Value, nil
		}
		return [2]string{n.Tag, n.Value}, nil
	case yaml.SequenceNode:
		all := []any{}
		for _, c := range n.Content {
			one, err := meaning(c)
			if err != nil {
				return nil, err
			}
			all = append(all, one)
		}
		return all, nil
	case yaml.MappingNode:
		all := map[string]any{}
		for i := 0; i < len(n.Content); i += 2 {
			name := n.Content[i]
			if _, err := meaning(name); err != nil {
				return nil, err
			}
			if _, twice := all[name.Value]; twice || name.Kind != yaml.ScalarNode {
				return nil, onlyYAML("a setting is there twice")
			}
			value, err := meaning(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			all[name.Value] = value
		}
		return all, nil
	}
	return nil, onlyYAML("anchors or tags") // an alias
}

func (p *policyDoc) String() string { return strings.Join(p.lines, "\n") }

// entry returns the place of a setting in its block, and the block. at is -1 if there is no such setting.
func (p *policyDoc) entry(path ...string) (block *yaml.Node, at int) {
	n := p.root
	for i, name := range path {
		if n.Kind != yaml.MappingNode {
			return nil, -1
		}
		at = -1
		for k := 0; k < len(n.Content); k += 2 {
			if n.Content[k].Value == name {
				at = k
			}
		}
		if at < 0 || i == len(path)-1 {
			return n, at
		}
		n = n.Content[at+1]
	}
	return nil, -1
}

func (p *policyDoc) node(path ...string) *yaml.Node {
	block, at := p.entry(path...)
	if at < 0 {
		return nil
	}
	return block.Content[at+1]
}

// get returns the value of a setting, or nothing if it is not there.
func (p *policyDoc) get(path ...string) string {
	if n := p.node(path...); n != nil && n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}

// scanners returns the names in the order of the document.
func (p *policyDoc) scanners() []string {
	var names []string
	all := p.node("scanners").Content
	for i := 0; i < len(all); i += 2 {
		names = append(names, all[i].Value)
	}
	return names
}

// become puts lines in the place of the document if they say what is meant, and nothing else.
func (p *policyDoc) become(lines []string, meant func(says map[string]any)) error {
	next, err := readPolicyDoc(strings.Join(lines, "\n"))
	if err != nil {
		return err
	}
	says, err := meaning(p.root) // a copy that can be changed
	if err != nil {
		return err
	}
	want, _ := says.(map[string]any)
	meant(want)
	if !deepEqual(next.says, want) {
		return onlyYAML("written in an unusual way")
	}
	*p = *next
	return nil
}

func deepEqual(a, b any) bool { return reflect.DeepEqual(a, b) }

// place returns where a node starts: its line, and the byte in it. The library counts characters.
func (p *policyDoc) place(n *yaml.Node) (line, from int) {
	line = n.Line - 1
	for range n.Column - 1 {
		_, size := utf8.DecodeRuneInString(p.lines[line][from:])
		from += size
	}
	return line, from
}

// written returns where a name or a value stands. It has to be on one line.
func (p *policyDoc) written(n *yaml.Node) (line, from, to int, err error) {
	line, from = p.place(n)
	rest := p.lines[line][from:]
	switch n.Style {
	case 0:
		if n.Value != "" && strings.HasPrefix(rest, n.Value) {
			return line, from, from + len(n.Value), nil
		}
	case yaml.DoubleQuotedStyle, yaml.SingleQuotedStyle:
		if at := inQuotes.FindString(rest); at != "" {
			return line, from, from + len(at), nil
		}
	}
	return 0, 0, 0, onlyYAML("a value over several lines")
}

var inQuotes = regexp.MustCompile(`^(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')`)

// like writes a word with the quotes that another one has.
func like(n *yaml.Node, word string) string {
	switch n.Style {
	case yaml.DoubleQuotedStyle:
		return `"` + word + `"`
	case yaml.SingleQuotedStyle:
		return "'" + word + "'"
	}
	return word
}

// with returns the document with another text between two places of a line.
func (p *policyDoc) with(line, from, to int, text string) []string {
	lines := slices.Clone(p.lines)
	lines[line] = lines[line][:from] + text + lines[line][to:]
	return lines
}

// set changes a setting that is there.
func (p *policyDoc) set(value string, path ...string) error {
	n := p.node(path...)
	if n == nil || n.Kind != yaml.ScalarNode {
		return onlyYAML("no " + path[len(path)-1])
	}
	if n.Value == value {
		return nil
	}
	line, from, to, err := p.written(n)
	if err != nil {
		return err
	}
	return p.become(p.with(line, from, to, like(n, value)), func(says map[string]any) {
		for _, name := range path[:len(path)-1] {
			says, _ = says[name].(map[string]any)
		}
		says[path[len(path)-1]] = value
	})
}

// flag reads a setting that is true or false, and false if it is not there.
func (p *policyDoc) flag(name string) (bool, error) {
	n := p.node(name)
	if n == nil {
		return false, nil
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		return false, onlyYAML(name + " is neither true nor false")
	}
	return strings.EqualFold(n.Value, "true"), nil
}

// setFlag changes such a setting. One that is not there is added below expireAfter, but only if it becomes true.
func (p *policyDoc) setFlag(name string, on bool) error {
	now, err := p.flag(name)
	if err != nil || now == on {
		return err
	}
	word := strconv.FormatBool(on)
	means := func(says map[string]any) { says[name] = [2]string{"!!bool", word} }
	if n := p.node(name); n != nil {
		line, from, to, err := p.written(n)
		if err != nil {
			return err
		}
		return p.become(p.with(line, from, to, word), means)
	}
	return p.addBelowExpireAfter(name+": "+word, means)
}

func (p *policyDoc) addBelowExpireAfter(text string, means func(map[string]any)) error {
	block, at := p.entry("expireAfter")
	if at < 0 || block.Style&yaml.FlowStyle != 0 {
		return onlyYAML("no expireAfter in a line of its own")
	}
	line, _, _, err := p.written(block.Content[at+1])
	if err != nil {
		return err
	}
	return p.become(slices.Insert(slices.Clone(p.lines), line+1, strings.Repeat(" ", block.Content[at].Column-1)+text), means)
}

const maxExpireAfter = "maxExpireAfter"

// longest reads how long a release can last. Without the setting, that is any time.
func (p *policyDoc) longest() (age, error) {
	if p.node(maxExpireAfter) == nil {
		return age{Any: true}, nil
	}
	a, known := readAge(p.get(maxExpireAfter))
	if !known || a.Any {
		return age{}, onlyYAML(maxExpireAfter + " is wrong")
	}
	return a, nil
}

// setLongest changes that, and takes the setting out for any time.
func (p *policyDoc) setLongest(to age) error {
	now, err := p.longest()
	if err != nil || now == to {
		return err
	}
	block, at := p.entry(maxExpireAfter)
	switch {
	case to.Any:
		return p.takeOut(block, at, func(says map[string]any) { delete(says, maxExpireAfter) })
	case at >= 0:
		return p.set(to.String(), maxExpireAfter)
	}
	return p.addBelowExpireAfter(maxExpireAfter+": "+to.String(), func(says map[string]any) { says[maxExpireAfter] = to.String() })
}

const unsupported = "unsupported"

// setUnsupported changes the only setting of a scanner that can be missing. Empty takes it out.
func (p *policyDoc) setUnsupported(scanner, value string) error {
	block, at := p.entry("scanners", scanner, unsupported)
	switch {
	case value == "" && at < 0:
		return nil
	case value == "":
		return p.takeOut(block, at, func(says map[string]any) { delete(settingsIn(says, scanner), unsupported) })
	case at >= 0:
		return p.set(value, "scanners", scanner, unsupported)
	}
	block, at = p.entry("scanners", scanner, "unknown")
	if at < 0 {
		return onlyYAML("no unknown")
	}
	name, before := block.Content[at], block.Content[at+1]
	line, _, to, err := p.written(before)
	if err != nil {
		return err
	}
	text := like(name, unsupported) + ": " + like(before, value)
	var lines []string
	if block.Style&yaml.FlowStyle != 0 {
		lines = p.with(line, to, to, ", "+text)
	} else {
		lines = slices.Insert(slices.Clone(p.lines), line+1, strings.Repeat(" ", name.Column-1)+text)
	}
	return p.become(lines, func(says map[string]any) { settingsIn(says, scanner)[unsupported] = value })
}

func settingsIn(says map[string]any, scanner string) map[string]any {
	all, _ := says["scanners"].(map[string]any)
	one, _ := all[scanner].(map[string]any)
	return one
}

// takeOut removes a setting. A comment behind it stays, on a line of its own.
func (p *policyDoc) takeOut(block *yaml.Node, at int, means func(map[string]any)) error {
	line, from := p.place(block.Content[at])
	last, _, to, err := p.written(block.Content[at+1])
	if err != nil {
		return err
	}
	if last != line {
		return onlyYAML("a value on the next line")
	}
	before, after := p.lines[line][:from], p.lines[line][to:]
	lines := slices.Clone(p.lines)
	switch {
	case block.Style&yaml.FlowStyle != 0:
		lines = p.without(line, from, to)
	case strings.TrimSpace(after) != "":
		lines[line] = before + strings.TrimLeft(after, " ")
	default:
		lines = slices.Delete(lines, line, line+1)
	}
	return p.become(lines, means)
}

// without returns the document without a setting in braces, and without its comma.
func (p *policyDoc) without(line, from, to int) []string {
	before, after := p.lines[line][:from], p.lines[line][to:]
	if rest, found := strings.CutPrefix(strings.TrimLeft(after, " "), ","); found {
		after = strings.TrimLeft(rest, " ")
	} else {
		before = strings.TrimSuffix(strings.TrimRight(before, " "), ",")
	}
	lines := slices.Clone(p.lines)
	lines[line] = before + after
	return lines
}

// Scanners

func isComment(line string) bool { return strings.HasPrefix(strings.TrimLeft(line, " "), "#") }
func isBlank(line string) bool   { return strings.TrimSpace(line) == "" }
func indent(line string) int     { return len(line) - len(strings.TrimLeft(line, " ")) }

// around returns the lines of an entry that starts in line at and stands in characters from the left: from the comments directly
// above it, but not above line first, up to the last line that is further in.
func (p *policyDoc) around(at, in, first int) (from, to int) {
	from, to = at, at+1
	for from > first && isComment(p.lines[from-1]) && indent(p.lines[from-1]) == in {
		from--
	}
	for n, line := range p.lines[at+1:] {
		inside := !isBlank(line) && (indent(line) > in || indent(line) == in && strings.HasPrefix(line[in:], "}"))
		if inside {
			to = at + n + 2
		} else if !isBlank(line) && !isComment(line) {
			break
		}
	}
	return from, to
}

func (p *policyDoc) span(i int) (from, to int) {
	block, at := p.entry("scanners")
	name := block.Content[at+1].Content[2*i]
	return p.around(name.Line-1, name.Column-1, block.Content[at].Line)
}

// withBlank adds the empty lines between two entries: those below the first one, and those above any other.
func (p *policyDoc) withBlank(from, to int, below bool) (int, int) {
	for below && isBlank(p.lines[to]) {
		to++
	}
	for !below && isBlank(p.lines[from-1]) {
		from--
	}
	return from, to
}

// emptied writes {} or [] behind the name of a list that has lost its last entry. Without a value it would be a mistake.
func (p *policyDoc) emptied(lines []string, name, nothing string) ([]string, error) {
	block, at := p.entry(name)
	line, _, end, err := p.written(block.Content[at])
	if err != nil || !strings.HasPrefix(lines[line][end:], ":") {
		return nil, onlyYAML("written in an unusual way")
	}
	lines[line] = lines[line][:end+1] + " " + nothing + lines[line][end+1:]
	return lines, nil
}

// filled takes {} or [] away again, and returns where the first entry starts.
func (p *policyDoc) filled(n *yaml.Node, closes string) (lines []string, at int, err error) {
	lines = slices.Clone(p.lines)
	line, from := p.place(n)
	end := strings.Index(lines[line][from:], closes)
	if end < 0 {
		return nil, 0, onlyYAML("written in an unusual way")
	}
	lines[line] = strings.TrimSuffix(lines[line][:from], " ") + lines[line][from+end+1:]
	for at = line + 1; at < len(lines) && isComment(lines[at]) && indent(lines[at]) > 0; at++ { // about all of them
	}
	return lines, at, nil
}

// remove takes a scanner out and returns its lines, for restore.
func (p *policyDoc) remove(scanner string) (string, error) {
	all, names := p.node("scanners"), p.scanners()
	i := slices.Index(names, scanner)
	if i < 0 || all.Style&yaml.FlowStyle != 0 {
		return "", onlyYAML("the scanners are not in lines of their own")
	}
	from, to := p.span(i)
	from, to = p.withBlank(from, to, i == 0 && len(names) > 1)
	text := strings.Join(p.lines[from:to], "\n")
	lines := slices.Delete(slices.Clone(p.lines), from, to)
	if len(names) == 1 {
		var err error
		if lines, err = p.emptied(lines, "scanners", "{}"); err != nil {
			return "", err
		}
	}
	return text, p.become(lines, func(says map[string]any) {
		blocks, _ := says["scanners"].(map[string]any)
		delete(blocks, scanner)
	})
}

// restore puts a scanner back that remove has taken out. order has the names as they stood in the document at the start.
func (p *policyDoc) restore(scanner, text string, order []string) error {
	var root yaml.Node // the text can come from anywhere, so it is read alone first
	if err := yaml.Unmarshal([]byte(text), &root); err != nil || len(root.Content) != 1 {
		return onlyYAML("this is not the scanner")
	}
	says, err := meaning(root.Content[0])
	if err != nil {
		return err
	}
	alone, _ := says.(map[string]any)
	if len(alone) != 1 || alone[scanner] == nil {
		return onlyYAML("this is not the scanner")
	}
	all, names := p.node("scanners"), p.scanners()
	lines, at := slices.Clone(p.lines), 0
	switch {
	case slices.Contains(names, scanner):
		return onlyYAML("the scanner is there already")
	case len(names) == 0:
		if lines, at, err = p.filled(all, "}"); err != nil {
			return err
		}
	case all.Style&yaml.FlowStyle != 0:
		return onlyYAML("the scanners are not in lines of their own")
	default:
		before := len(names) - 1 // a new one comes last
		if own := slices.Index(order, scanner); own >= 0 {
			for before = -1; own > 0 && before < 0; own-- {
				before = slices.Index(names, order[own-1])
			}
		}
		if before < 0 {
			at, _ = p.span(0)
		} else {
			_, at = p.span(before)
		}
	}
	lines = slices.Insert(lines, at, strings.Split(text, "\n")...)
	return p.become(lines, func(says map[string]any) {
		blocks, _ := says["scanners"].(map[string]any)
		blocks[scanner] = alone[scanner]
	})
}

// add writes a new scanner behind the others, as far in as they are.
func (p *policyDoc) add(scanner string, s scannerSettings) error {
	in, step := 2, 2
	if all := p.node("scanners"); len(all.Content) > 0 {
		in = all.Content[0].Column - 1
		if one := all.Content[1]; one.Style&yaml.FlowStyle == 0 && len(one.Content) > 0 {
			step = one.Content[0].Column - 1 - in
		}
	}
	name, err := yaml.Marshal(scanner) // with quotes if it needs them
	if err != nil {
		return onlyYAML(err.Error())
	}
	text := strings.Repeat(" ", in) + string(bytes.TrimSpace(name)) + ":"
	for _, line := range s.lines() {
		text += "\n" + strings.Repeat(" ", in+max(step, 1)) + line[0] + ": " + line[1]
	}
	return p.restore(scanner, text, nil)
}

// scannerSettings is what the policy says about a scanner. Unsupported can be empty: it is then as Unknown.
type scannerSettings struct {
	Suspicious, Unknown, Unsupported string
	Signatures, Results              age
}

func (s scannerSettings) lines() [][2]string {
	all := [][2]string{{"maxSignatureAge", s.Signatures.String()}, {"maxResultAge", s.Results.String()}, {"suspicious", s.Suspicious}, {"unknown", s.Unknown}}
	if s.Unsupported != "" {
		all = append(all, [2]string{unsupported, s.Unsupported})
	}
	return all
}

func (p *policyDoc) settings(scanner string) (scannerSettings, error) {
	get := func(key string) string { return p.get("scanners", scanner, key) }
	s := scannerSettings{Suspicious: get("suspicious"), Unknown: get("unknown"), Unsupported: get(unsupported)}
	var known [2]bool
	s.Signatures, known[0] = readAge(get("maxSignatureAge"))
	s.Results, known[1] = readAge(get("maxResultAge"))
	if !known[0] || !known[1] || s.Suspicious == "" || s.Unknown == "" {
		return s, onlyYAML("a setting of " + scanner + " is missing or wrong")
	}
	return s, nil
}

// apply writes the settings of a scanner that are different. What means the same stays as it is written: 1h30m is 90 minutes.
func (p *policyDoc) apply(scanner string, to scannerSettings) error {
	now, err := p.settings(scanner)
	if err != nil {
		return err
	}
	had := maps.Collect(pairs(now.lines()))
	before := *p
	for key, value := range pairs(to.lines()) {
		if key != unsupported && value != had[key] {
			err = errors.Join(err, p.set(value, "scanners", scanner, key))
		}
	}
	if err = errors.Join(err, p.setUnsupported(scanner, to.Unsupported)); err != nil {
		*p = before // all of it or nothing
	}
	return err
}

func pairs(all [][2]string) func(func(string, string) bool) {
	return func(yield func(string, string) bool) {
		for _, one := range all {
			if !yield(one[0], one[1]) {
				return
			}
		}
	}
}

// age is a time of the policy as a form shows it: a number and its unit, d, h, m or s.
type age struct {
	Any  bool // no limit
	N    int
	Unit string
}

func (a age) String() string {
	if a.Any {
		return "any"
	}
	return strconv.Itoa(a.N) + a.Unit
}

var wholeDays = regexp.MustCompile(`^([1-9][0-9]{0,3})d$`)

// readAge never rounds. It is false for what the policy does not accept, and for parts of a second.
func readAge(text string) (age, bool) {
	if text == "any" {
		return age{Any: true}, true
	}
	if m := wholeDays.FindStringSubmatch(text); m != nil {
		n, err := strconv.Atoi(m[1])
		return age{N: n, Unit: "d"}, err == nil
	}
	d, err := time.ParseDuration(text)
	if err != nil || d <= 0 || d%time.Second != 0 {
		return age{}, false
	}
	switch {
	case d%time.Hour == 0:
		return age{N: int(d / time.Hour), Unit: "h"}, true
	case d%time.Minute == 0:
		return age{N: int(d / time.Minute), Unit: "m"}, true
	}
	return age{N: int(d / time.Second), Unit: "s"}, true
}
