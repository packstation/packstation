package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/policy"
)

func addPolicies(add func(document string)) {
	for _, documents := range []map[string]string{awkward, awkwardRules, {"three": threeScanners, "first": policy.First}} {
		for _, name := range slices.Sorted(maps.Keys(documents)) { // the same order in every run
			add(documents[name])
		}
	}
	add(strings.Replace(threeScanners, "expireAfter: 1d\n", "expireAfter: 1h30m # short\nmaxExpireAfter: 14d\nreleaseToSelf: true\nreleaserInGroupCanDownload: false\n", 1))
}

func samePolicy(a, b *policy.Policy) bool {
	if len(a.Rules) == 0 && len(b.Rules) == 0 {
		a.Rules, b.Rules = nil, nil
	}
	return reflect.DeepEqual(a, b)
}

// possible reports whether the policy accepts rules with these names. The page checks it before it changes anything.
func possible(rules []ruleSettings) bool {
	var names []string
	for _, r := range rules {
		names = append(names, r.Name)
		for _, list := range [][]string{r.From, r.Groups} {
			if slices.ContainsFunc(list, func(s string) bool { return strings.TrimSpace(s) == "" || strings.Contains(s, "\x00") }) || len(slices.Compact(slices.Sorted(slices.Values(list)))) != len(list) {
				return false
			}
		}
		if strings.TrimSpace(r.Name) == "" || strings.Contains(r.Name, "\x00") || !r.complete() {
			return false
		}
	}
	return len(slices.Compact(slices.Sorted(slices.Values(names)))) == len(names)
}

// withComments has one in every place where a change could lose it. The from of the last rule can't be changed in the form.
const withComments = `scanners: # c1.
  clamav: {maxSignatureAge: 2d, maxResultAge: 3d, suspicious: deny, unknown: review} # c2.
rules: # c3.
  # c4.
  - name: a # c5.
    from: {groups: [x]} # c6.
    # c7.
    to: {groups: [y], destinations: [central]} # c8.
    action: review # c9.
  - name: b
    from: # c10.
      groups: # c11.
        - x # c12.
    to: # c13.
      # c14.
      groups: [y] # c15.
      destinations: [central] # c16.
    action: release
  - {name: c, from: {groups: [ x,
      y ]}, action: deny} # c17.
default: review # c18.
expireAfter: 1d # c19.
# c20.
`

// The form shows the policy as it is in force. A change does what it says and nothing else, or it is refused and the document stays
// as it was. The policy package says what the documents mean.
func FuzzPolicyDocument(f *testing.F) {
	n := byte(0)
	add := func(document string) {
		for what := range byte(15) {
			f.Add(document, what, n, n/3, []string{"new", "a, b: #1", "it's \"x\"", "007", "/x"}[n%5])
			n++
		}
	}
	addPolicies(add)
	for range 3 { // so that each change meets each rule
		add(withComments)
		n++
	}
	f.Fuzz(changeThePolicy)
}

// changeThePolicy does one change, such as what a button or a field of the form does.
func changeThePolicy(t *testing.T, document string, what, i, j byte, text string) {
	doc, shown, err := settingsOf(document)
	want, invalid := policy.Parse(document)
	if err != nil || invalid != nil {
		return // both only have to survive it
	}
	if shown.Default != want.Default || shown.Lasts.duration() != want.ExpireAfter || !shown.Longest.Any && shown.Longest.duration() != want.MaxExpireAfter || shown.Longest.Any != (want.MaxExpireAfter == 0) ||
		shown.On != [2]bool{want.ReleaseToSelf, want.ReleaserInGroupCanDownload} || !slices.Equal(sorted(shown.Names), want.Scanners()) || len(shown.Rules) != len(want.Rules) {
		t.Fatalf("the form shows another policy: %+v\n%+v", shown, want)
	}
	rules := shown.Rules
	for k, r := range rules {
		is := want.Rules[k]
		if !r.same(ruleSettings{is.Name, is.UploaderGroups, is.AudienceGroups, is.Users, is.Uploader, is.Destinations, is.Action}) {
			t.Fatalf("the form shows another rule: %+v\n%+v", r, is)
		}
	}
	put := func(k int, r ruleSettings) {
		rules[k] = r
		w := &want.Rules[k]
		w.Name, w.UploaderGroups, w.AudienceGroups, w.Users, w.Uploader, w.Destinations, w.Action = r.Name, r.From, r.Groups, r.Users, r.Uploader, r.Destinations, r.Action
	}
	rows := []string{"deny", "review"}
	length := age{N: 1 + int(i), Unit: "d"}
	switch what %= 15; what {
	case 0, 1, 2, 3, 4, 5, 6, 7, 14:
		if len(rules) == 0 {
			return
		}
		k := int(i) % len(rules)
		r := rules[k]
		switch what {
		case 0:
			r.Name = text
		case 1:
			r.From = append(slices.Clone(r.From), text)
		case 2:
			r.Groups = append([]string{text}, r.Groups...)
		case 3:
			r.From = nil
		case 4:
			r.Users, r.Uploader = !r.Users, r.Uploader != (j%2 == 0)
		case 5:
			r.Groups, r.Users, r.Uploader, r.Destinations, r.Action = nil, false, false, nil, ruleDenies
		case 14: // what somebody can type before the page sees any of it
			r.Name, r.From, r.Users = text, append([]string{text}, r.From...), !r.Users
		case 6:
			rules = slices.Delete(rules, k, k+1)
			want.Rules = slices.Delete(want.Rules, k, k+1)
			err = doc.removeRule(k)
		case 7:
			other := int(j) % len(rules)
			rules[k], rules[other] = rules[other], rules[k]
			want.Rules[k], want.Rules[other] = want.Rules[other], want.Rules[k]
			err = doc.swapRules(k, other)
		}
		if what != 6 && what != 7 {
			put(k, r)
			err = doc.setRule(k, r)
		}
	case 8:
		r := ruleSettings{Name: text, Groups: []string{"/new"}, Destinations: central, Action: ruleReviews}
		rules, want.Rules = append(rules, r), slices.Grow(want.Rules, 1)[:len(want.Rules)+1]
		put(len(rules)-1, r)
		err = doc.addRule(r)
	case 9:
		want.Default = rows[i%2]
		err = doc.set(want.Default, "default")
	case 10:
		if want.MaxExpireAfter != 0 && length.duration() > want.MaxExpireAfter {
			return
		}
		want.ExpireAfter = length.duration()
		err = doc.set(length.String(), "expireAfter")
	case 11:
		if j%2 == 0 {
			length, want.MaxExpireAfter = age{Any: true}, 0
		} else if want.MaxExpireAfter = length.duration(); want.MaxExpireAfter < want.ExpireAfter {
			return
		}
		err = doc.setLongest(length)
	case 12:
		want.ReleaseToSelf = !want.ReleaseToSelf
		err = doc.setFlag(policyFlags[0].API, want.ReleaseToSelf)
	case 13: // a scanner goes and comes back, or another one comes and goes
		order := doc.scanners()
		one := order[int(i)%len(order)]
		if j%2 == 0 {
			var gone string
			if gone, err = doc.remove(one); err == nil {
				err = doc.restore(one, gone, order)
			}
		} else if !slices.Contains(order, text) {
			if err = doc.add(text, shown.Of[one]); err == nil {
				_, err = doc.remove(text)
			}
		}
		if err != nil {
			if !errors.Is(err, errOnlyYAML) {
				t.Fatal(err)
			}
			return // these are two changes, so the first one may stay
		}
	}
	if err != nil {
		if !errors.Is(err, errOnlyYAML) || doc.String() != document {
			t.Fatalf("change %d was refused with %v, and the document is now\n%s", what, err, doc)
		}
		return
	}
	for _, mark := range marks.FindAllString(document, -1) { // a rule goes with its comments, everything else keeps them
		if what != 6 && !strings.Contains(doc.String(), mark) {
			t.Fatalf("change %d of %d with %q loses the comment %s\n%s\nwas\n%s", what, i, text, mark, doc, document)
		}
	}
	got, err := policy.Parse(doc.String())
	if err != nil {
		if possible(rules) {
			t.Fatalf("change %d: %v\n%s", what, err, doc)
		}
		return
	}
	if !samePolicy(got, want) {
		t.Fatalf("change %d of %d with %q\n%s\ngot  %+v\nwant %+v", what, i, text, doc, got, want)
	}
}

// marks are the comments of a layout. Each is there once.
var marks = regexp.MustCompile(`# c[0-9]+[.]`)

// layout writes a policy in one of many ways that all are YAML. Each byte is a decision, and without more of them the plain way
// is taken.
type layout struct {
	decisions []byte
	comments  int
	plain     bool // the next block starts without a comment
	used      map[string]bool
}

func (l *layout) pick(n int) int {
	if len(l.decisions) == 0 {
		return 0
	}
	one := int(l.decisions[0]) % n
	l.decisions = l.decisions[1:]
	return one
}

func (l *layout) one(all ...string) string { return all[l.pick(len(all))] }

var awkwardNames = []string{"staff", "/external", "o'brien", "a, b", "#hash", "x #y", "yes", "007", "a: b", "-", "- a", "[x]", "{y}", `say "x"`, `back\slash`, "f\u00fcr", "\u6f22\u5b57 \U0001f600", "null", "~", "1.5", "0x1f",
	"2026-01-01", "!tag", "&a", "*a", "<<", "%", "@x", "`x", "tab\there", " before", "after ", "rules", "default", "name", `a'b"c`, "}", "]", ",", "?", "|", ">", "a\u202eb", "to", "action: deny", "''", `\"`, "a:", ":b", "b#c"}

// name returns another one each time.
func (l *layout) name() string {
	for i := l.pick(len(awkwardNames)); ; i++ {
		name := awkwardNames[i%len(awkwardNames)]
		if i >= len(awkwardNames) {
			name += strconv.Itoa(i)
		}
		if !l.used[name] {
			l.used[name] = true
			return name
		}
	}
}

// value writes a text plain, or in quotes if that would be something else.
func (l *layout) value(s string) string {
	switch l.pick(3) {
	case 0:
		var back map[string][]any
		if yaml.Unmarshal([]byte("a: ["+s+"]"), &back) == nil && len(back["a"]) == 1 && back["a"][0] == any(s) && yaml.Unmarshal([]byte("a:\n- "+s+" # b"), &back) == nil && back["a"][0] == any(s) {
			return s
		}
	case 1:
		if !strings.Contains(s, "\t") {
			return "'" + strings.ReplaceAll(s, "'", "''") + "'"
		}
	}
	quoted, _ := json.Marshal(s)
	return string(quoted)
}

func (l *layout) comment() string {
	if l.pick(3) != 1 {
		return ""
	}
	l.comments++
	return l.one(" ", "  ", "\t") + "# c" + strconv.Itoa(l.comments) + "." + l.one("", " it's", ` say "x"`, " a: b", " # twice", " }", " - x")
}

// between are lines that say nothing.
func (l *layout) between(in int) string {
	switch l.pick(6) {
	case 1:
		return "\n"
	case 2, 3:
		l.comments++
		return strings.Repeat(" ", l.pick(2)*in) + "# c" + strconv.Itoa(l.comments) + ".\n" + l.one("", "\n")
	}
	return ""
}

func (l *layout) shuffled(all []string) []string {
	for i := range all {
		j := i + l.pick(len(all)-i)
		all[i], all[j] = all[j], all[i]
	}
	return all
}

func (l *layout) list(names []string, in int) string {
	var all []string
	for _, n := range names {
		all = append(all, l.value(n))
	}
	switch l.pick(4) {
	case 1:
		text := l.comment()
		in += l.pick(3)
		for _, one := range all {
			text += "\n" + strings.Repeat(" ", in) + "- " + one + l.comment()
		}
		return text
	case 2:
		return " [ " + strings.Join(all, " , ") + l.one(" ]", ", ]") + l.comment()
	}
	return " [" + strings.Join(all, ", ") + "]" + l.comment()
}

// block writes settings below each other, or in braces. Those that end with a line break have further lines.
func (l *layout) block(in int, flat bool, settings map[string]func(in int, flat bool) string, names ...string) string {
	step := 1 + (l.pick(4)+1)%4
	if flat || l.pick(3) == 1 {
		l.plain = false
		var all []string
		for _, n := range l.shuffled(names) {
			all = append(all, l.value(n)+":"+settings[n](0, true))
		}
		return l.one(" ", "   ") + "{" + l.one("", " ") + strings.Join(all, l.one(", ", ",", " , ")) + l.one("}", " }", ", }")
	}
	text := "\n"
	starts := l.plain && l.pick(12) != 5
	if l.plain = false; !starts {
		text = l.comment() + text
	}
	for i, n := range l.shuffled(names) {
		one := settings[n](in+step, false)
		if i > 0 || !starts {
			text += l.between(in + step)
		}
		text += strings.Repeat(" ", in+step) + l.value(n) + ":" + one + l.comment1(one) + "\n"
	}
	return strings.TrimSuffix(text, "\n")
}

// comment1 is a comment behind a value that has none and stands on one line.
func (l *layout) comment1(value string) string {
	if strings.ContainsAny(value, "\n#") {
		return ""
	}
	return l.comment()
}

func (l *layout) document() string {
	l.used = map[string]bool{}
	word := func(all ...string) func(int, bool) string {
		return func(in int, flat bool) string {
			if !flat && l.pick(12) == 5 {
				return "\n" + strings.Repeat(" ", in+1) + l.value(l.one(all...))
			}
			return l.one(" ", "  ") + l.value(l.one(all...))
		}
	}
	names := func() func(int, bool) string {
		var all []string
		for range 1 + l.pick(3) {
			all = append(all, l.name())
		}
		return func(in int, flat bool) string {
			if flat {
				for i, n := range all {
					all[i] = l.value(n)
				}
				return " [" + strings.Join(all, ", ") + "]"
			}
			return l.list(all, in)
		}
	}
	scanner := func(in int, flat bool) string {
		settings := []string{"maxSignatureAge", "maxResultAge", "suspicious", "unknown", "unsupported"}[:4+l.pick(2)]
		return l.block(in, flat, map[string]func(int, bool) string{"maxSignatureAge": word("2d", "any", "36h", "1h30m"), "maxResultAge": word("3d", "any", "90m", "1h0m"),
			"suspicious": word("deny", "review"), "unknown": word("deny", "review"), "unsupported": word("review", "deny")}, settings...)
	}
	yes := func(int, bool) string { return l.one(" true", "  true", " true", " true", " true", " true", " True") }
	from := func(in int, flat bool) string {
		return l.block(in, flat, map[string]func(int, bool) string{"groups": names()}, "groups")
	}

	parts := map[string]string{"default": "default:" + word("review", "deny")(0, false) + l.comment() + "\n", "expireAfter": "expireAfter:" + word("1d", "36h", "90m", "1h30m")(0, false) + l.comment() + "\n"}
	order := []string{"scanners", "rules", "default", "expireAfter"}
	for _, more := range []string{"maxExpireAfter: 30d", "releaseToSelf: true", "releaserInGroupCanDownload: false"} {
		if l.pick(3) == 1 {
			parts[more] = more + l.comment() + "\n"
			order = append(order, more)
		}
	}
	scanners, called := map[string]func(int, bool) string{}, []string{}
	for range 1 + l.pick(3) {
		name := l.name()
		scanners[name], called = scanner, append(called, name)
	}
	parts["scanners"] = l.value("scanners") + ":" + l.block(0, false, scanners, called...) + "\n"

	var rules strings.Builder
	in := l.pick(4)
	for range l.pick(4) {
		action := l.one("deny", "review", "release")
		to := []string{"groups", "uploader", "users"}[:1+l.pick(3)]
		if action != "deny" || l.pick(2) == 1 {
			to = append(to, "destinations")
		}
		name := l.name()
		settings := map[string]func(int, bool) string{"name": word(name), "action": word(action), "from": from, "to": func(in int, flat bool) string {
			return l.block(in, flat, map[string]func(int, bool) string{"groups": names(), "uploader": yes, "users": yes, "destinations": func(int, bool) string { return " [central]" }}, to...)
		}}
		has := []string{"name", "action", "to", "from"}[:3+l.pick(2)]
		if action == "deny" && l.pick(4) == 1 {
			has = []string{"name", "action"}
		}
		l.plain = true
		rule := l.block(in, false, settings, has...)
		rules.WriteString(l.between(in) + strings.Repeat(" ", in) + "-")
		if start := strings.TrimLeft(rule, "\n "); strings.HasPrefix(rule, "\n") && !strings.HasPrefix(start, "#") {
			deep := len(rule) - len(start) - strings.LastIndex(rule[:len(rule)-len(start)], "\n") - 1
			rules.WriteString(strings.Repeat(" ", deep-in-1) + start + "\n")
		} else {
			rules.WriteString(rule + "\n")
		}
	}
	if parts["rules"] = l.value("rules") + ":" + l.comment() + "\n" + rules.String(); rules.Len() == 0 {
		parts["rules"] = l.one("", "rules: []\n", "rules: [ ] # c0.\n")
	}
	text := l.one("", "", "---\n") + l.between(0)
	for _, name := range l.shuffled(order) {
		text += parts[name] + l.between(0)
	}
	if l.pick(6) == 1 {
		text = strings.TrimSuffix(text, "\n")
	}
	return text
}

// The same for documents that are always YAML: every decision of the layout is one of the bytes.
func FuzzPolicyLayout(f *testing.F) {
	random := rand.NewChaCha8([32]byte{}) // the same in every run
	for what := range byte(150) {
		decisions, more := make([]byte, 160), make([]byte, 3)
		_, _ = random.Read(decisions)
		_, _ = random.Read(more)
		f.Add(decisions, what, more[0], more[1], awkwardNames[int(more[2])%len(awkwardNames)])
	}
	f.Fuzz(func(t *testing.T, decisions []byte, what, i, j byte, text string) {
		changeThePolicy(t, (&layout{decisions: decisions}).document(), what, i, j, text)
	})
}

// fromBrowser is what a browser sends for this button: line breaks as CR LF, and none from a field for one line.
func fromBrowser(in url.Values, line ...string) url.Values {
	for name, all := range in {
		for i, value := range all {
			value = unix.Replace(value)
			if slices.ContainsFunc(line, func(start string) bool { return strings.HasPrefix(name, start) }) {
				value = strings.ReplaceAll(value, "\n", "")
			}
			all[i] = strings.ReplaceAll(value, "\n", "\r\n")
		}
	}
	return in
}

// Every rule and scanner is opened and nothing is typed. The document then comes back from the page as it was, to the last space.
func FuzzPolicyForm(f *testing.F) {
	addPolicies(func(document string) { f.Add(document) })
	f.Fuzz(func(t *testing.T, document string) {
		_, shown, err := settingsOf(document)
		if _, invalid := policy.Parse(document); err != nil || invalid != nil || len(shown.Rules)+len(shown.Names) > 8 {
			return
		}
		h, _, _ := aForm(t, fullAdmin, document)
		page := ask(h, "GET", editForm)
		for i := range shown.Rules {
			page = send(h, editForm, fromBrowser(filled(t, page, "edit."+strconv.Itoa(i)), "name."))
		}
		for i := range shown.Names {
			page = send(h, editForm, fromBrowser(filled(t, page, "scanner."+strconv.Itoa(i)), "name."))
		}
		page = send(h, editForm, fromBrowser(filled(t, page, "show"), "name."))
		if got := drafted(t, page); page.Code != 200 || got != document {
			t.Errorf("status %d, the document is now\n%q\nbut was\n%q", page.Code, got, document)
		}
	})
}

// accepted are answers to a form, as a script sends them: once all that it can say, and once only what is required.
func accepted(all []question) []map[string]any {
	most := 1
	for _, q := range all {
		most = max(most, len(q.Choices))
	}
	var sets []map[string]any
	for n := range most + 1 {
		one := map[string]any{}
		for _, q := range all {
			switch {
			case n == most && !q.Required:
			case q.Type == "choice":
				one[q.ID] = q.Choices[n%len(q.Choices)]
			case q.Type == "yes_no":
				one[q.ID] = true
			case q.Type == "date":
				one[q.ID] = "2026-12-31"
			default:
				one[q.ID] = "CHG-1"
			}
		}
		sets = append(sets, one)
	}
	return sets
}

func asForm(all []question) compliance.Form {
	var f compliance.Form
	for _, q := range all {
		f.Fields = append(f.Fields, compliance.Field{ID: q.ID, Label: q.Label, Type: q.Type, Choices: q.Choices, Required: q.Required})
	}
	return f
}

// savable reports whether these questions can be a form.
func savable(d *draft) bool {
	d.check()
	return len(d.Mistakes()) == 0 && !slices.ContainsFunc(d.Rows, func(r *draftRow) bool {
		return r.ID == "" || !slices.ContainsFunc(kinds, func(k kind) bool { return k.ID == r.Type })
	})
}

// If a script that fills in the old form would fail after a draft is saved, the page says so before. The package that checks the
// answers knows whether it fails. A draft that is read from the page and sent again is the same.
func FuzzDraft(f *testing.F) {
	was := aDraft("show", nil).Encode()
	for _, change := range []map[string]string{nil, {"row": "0"}, {"row": "2|1|0"}, {"type.0": "text"}, {"type.1": "date"}, {"required.2": "yes"}, {"choices.0": "Public\nTop"}, {"choices.0": "Internal\nPublic"}, {"label.2": ""},
		{"row": "0|1|2|3", "new.3": "yes", "label.3": "\u00dcber 18 %", "type.3": "yes_no", "required.3": "yes"}, {"id.1": "class"}, {"label.0": " Class\u202e "}} {
		for _, do := range []string{"show", "up.1", "down.0", "edit.2", "remove.0", "add", "up.99", "down.-1"} {
			f.Add(was, aDraft("show", change).Encode(), do)
		}
	}
	f.Fuzz(func(t *testing.T, was, is, do string) {
		before, err1 := url.ParseQuery(was)
		after, err2 := url.ParseQuery(is)
		if err1 != nil || err2 != nil {
			return
		}
		old, d := readDraft(parcelForm, before), readDraft(parcelForm, after)
		if len(d.Rows) > mostQuestion {
			t.Fatalf("%d questions", len(d.Rows))
		}
		texts := d.questions()
		if d.change(do); len(d.Rows) > mostQuestion {
			t.Fatalf("%d questions after %q", len(d.Rows), do)
		}
		for _, q := range d.questions() {
			if q.Label != "" && !slices.ContainsFunc(texts, func(o question) bool { return reflect.DeepEqual(o, q) }) {
				t.Errorf("%q changed a question to %+v", do, q)
			}
		}

		again := url.Values{}
		for i, r := range d.Rows {
			n := "." + strconv.Itoa(i)
			again.Add("row", strconv.Itoa(i))
			for name, value := range map[string]string{"id": r.ID, "label": r.Label, "help": r.Help, "type": r.Type, "choices": r.Lines} {
				again.Set(name+n, value)
			}
			if r.Required {
				again.Set("required"+n, "yes")
			}
		}
		if back := readDraft(parcelForm, again).questions(); !reflect.DeepEqual(back, d.questions()) {
			t.Errorf("sent again, the draft is\n%+v\nbut was\n%+v", back, d.questions())
		}

		if !savable(old) || !savable(d) {
			return
		}
		d.compare(&askedForm{Of: parcelForm, Questions: old.questions()})
		now, then, fails := asForm(d.questions()), asForm(old.questions()), ""
		for _, answers := range accepted(old.questions()) {
			if _, err := then.Declare("", answers); err != nil {
				return // a choice that nobody can see is no answer
			}
			if _, err := now.Declare("", answers); err != nil {
				fails = err.Error()
			}
		}
		if fails != "" && len(d.Breaking) == 0 {
			t.Errorf("the page does not say that a script fails with: %s\n%+v\n%+v", fails, old.questions(), d.questions())
		}
		if d.Differs() == reflect.DeepEqual(old.questions(), d.questions()) {
			t.Errorf("differs: %t\n%+v\n%+v", d.Differs(), old.questions(), d.questions())
		}
	})
}

// A form that was saved on this page goes back to it and comes back without a change.
func FuzzFormOnThePage(f *testing.F) {
	f.Add(aDraft("", nil).Encode())
	f.Add(aDraft("", map[string]string{"help.0": "One <b>two</b>", "choices.0": "a, b\n<b>\n\u202e"}).Encode())
	f.Fuzz(func(t *testing.T, form string) {
		in, err := url.ParseQuery(form)
		if err != nil {
			return
		}
		d := readDraft(parcelForm, fromBrowser(in, "label.", "help."))
		all := fmt.Sprint(in)
		if len(d.Rows) == 0 || len(d.Rows) > 5 || !savable(d) || !utf8.ValidString(all) || strings.Contains(all, "\x00") {
			return // no form has such characters, and no page
		}
		fields, err := json.Marshal(d.questions())
		if err != nil {
			t.Fatal(err)
		}
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anOfficer, theForm: `200 {"version":"form-4",` + saved4 + `,"fields":` + string(fields) + `}`})
		page := filled(t, ask(h, "GET", "/compliance/edit"), "show")
		back := readDraft(parcelForm, fromBrowser(page))
		if back.compare(&askedForm{Of: parcelForm, Questions: d.questions()}); back.Differs() {
			t.Errorf("%+v %+v\n%+v\n%+v", back.Breaking, back.Other, d.questions(), back.questions())
		}
	})
}

// Written down by hand, so that this test does not ask the same tables as the code: line breaks and other control characters, and
// those that are invisible or turn the text around.
var unseen = [][2]rune{{0, 0x1f}, {0x7f, 0x9f}, {0xad, 0xad}, {0x600, 0x605}, {0x61c, 0x61c}, {0x180e, 0x180e}, {0x200b, 0x200f}, {0x2028, 0x202e}, {0x2060, 0x2064}, {0x2066, 0x206f}, {0xfeff, 0xfeff}, {0xfff9, 0xfffb}, {0xe0001, 0xe0001}, {0xe0020, 0xe007f}}

func FuzzVisible(f *testing.F) {
	for _, s := range []string{"", "report.pdf", "invoice\u202efdp.exe", "a\r\nb\x00\x1b[31m", "f\u00fcr \u6f22\u5b57 \U0001f600", "\u200b\u200d\ufeff", "[U+202E]", "\xff\xe2\x80", "\u2066x\u2069\u2028", "\U000e0041"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := visible(s)
		hidden := func(r rune) bool {
			return slices.ContainsFunc(unseen, func(span [2]rune) bool { return r >= span[0] && r <= span[1] })
		}
		if at := strings.IndexFunc(got, hidden); at >= 0 {
			t.Errorf("%q comes back with something invisible at %d: %q", s, at, got)
		}
		if again := visible(got); again != got {
			t.Errorf("a second time, %q becomes %q", got, again)
		}
		if utf8.ValidString(s) && !strings.ContainsFunc(s, hidden) && !strings.Contains(got, "[U+") && got != s {
			t.Errorf("%q becomes %q", s, got)
		}
	})
}
