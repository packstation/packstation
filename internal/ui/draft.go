package ui

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const mostQuestion = 50 // in a form

// formPage shows the form in force.
type formPage struct {
	*askedForm
	Saved string // when
}

func (u *ui) showQuestions(of *formOf) func(*visit) error {
	return func(v *visit) error {
		f, err := v.formToChange(of)
		if err != nil {
			return err
		}
		return v.show(http.StatusOK, "compliance", of.Title, formPage{f, u.stamp(f.SavedAt)})
	}
}

func (v *visit) formToChange(of *formOf) (*askedForm, error) {
	if !v.me.can("forms:manage") {
		return nil, &refusal{Status: http.StatusForbidden, Code: "forbidden"}
	}
	return v.asked(of)
}

type kind struct{ ID, Name string }

var kinds = []kind{{"choice", "One of a list"}, {"yes_no", "Yes or no"}, {"text", "Text"}, {"date", "Date"}}

// Kind says how a question is answered.
func (q question) Kind() string {
	what := map[string]string{"yes_no": "Yes or no", "text": "Text", "date": "Date", "reason": "Text"}[q.Type]
	if q.Type == "choice" {
		var names []string
		for _, c := range q.Choices {
			names = append(names, visible(c))
		}
		what = "One of " + cmp.Or(strings.Join(names, ", "), "a list")
	}
	if q.Required {
		return what + ", required"
	}
	return what + ", optional"
}

// draft is a form that is not saved. It is only in the page, so every button sends all of it.
type draft struct {
	Of       *formOf
	Reason   bool // is required
	Rows     []*draftRow
	Base     string // the version it is compared with, and replaces
	Next     string
	Title    string // of the message
	Changed  string // who has saved another form since
	Own      bool   // it was the same person, for example in another tab
	Refused  string
	Breaking []edit // what automation has to follow
	Other    []edit
	Unseen   bool // not saved, because the page has not shown yet what is breaking
	AddFocus bool
}

type draftRow struct {
	question
	N          int
	New        bool // only the ID of a new question can be set
	Open       bool
	First      bool
	Last       bool
	Focus      string // up, down, label or row: where the focus goes
	LabelError string
	HelpError  string
	KindError  string
	Lines      string // the choices as typed
	LinesError string
	IDError    string
}

func (r *draftRow) Field(name string) string { return fmt.Sprintf("%s.%d", name, r.N) }

func (r *draftRow) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"label", r.LabelError}, {"help", r.HelpError}, {"type", r.KindError}, {"choices", r.LinesError}, {"id", r.IDError}} {
		if m.Text == "" {
			continue
		}
		name := visible(r.Label)
		if name == "" {
			name = "Question " + strconv.Itoa(r.N+1)
		}
		all = append(all, Mistake{r.Field(m.Field), name + ": " + m.Text})
	}
	return all
}

func (d *draft) Mistakes() []Mistake {
	var all []Mistake
	for _, r := range d.Rows {
		all = append(all, r.Mistakes()...)
	}
	return all
}

func (d *draft) Full() bool { return len(d.Rows) >= mostQuestion }

func (d *draft) questions() []question {
	all := []question{}
	for _, r := range d.Rows {
		all = append(all, r.question)
	}
	return all
}

// Preview has everything that the form will ask, as people see it.
func (d *draft) Preview() []question { return withReason(d.Of, d.Reason, d.ready()) }

// ready leaves out the questions that have no text yet.
func (d *draft) ready() []question {
	return slices.DeleteFunc(d.questions(), func(q question) bool { return q.Label == "" })
}

// edit is one difference between two forms. ID is the question that it is about.
type edit struct{ Text, ID string }

// Print is what the page sends back for a change that it has shown.
func (e edit) Print() string { return e.Text + " " + e.ID }

// compare sets what saving the draft would change. A script that sends the old answers fails after the breaking ones.
func (d *draft) compare(f *askedForm) {
	now := d.ready()
	find := func(all []question, id string) *question {
		i := slices.IndexFunc(all, func(q question) bool { return q.ID == id })
		if i < 0 {
			return nil
		}
		return &all[i]
	}
	d.Breaking, d.Other = nil, nil
	breaks := func(text, id string) { d.Breaking = append(d.Breaking, edit{text, id}) }
	other := func(text, id string) { d.Other = append(d.Other, edit{text, id}) }
	if d.Of.Reason && d.Reason && !f.Reason {
		breaks("The reason is required", "")
	} else if d.Of.Reason && !d.Reason && f.Reason {
		other("The reason is optional", "")
	}
	var was, is []string // the questions that are in both, in their order
	for _, q := range now {
		old := find(f.Questions, q.ID)
		if old == nil {
			if q.Required {
				breaks("New required question", q.ID)
			} else {
				other("New question", q.ID)
			}
			continue
		}
		is = append(is, q.ID)
		if q.Type != old.Type {
			breaks("Another kind of answer to", q.ID)
		} else {
			for _, c := range old.Choices {
				if !slices.Contains(q.Choices, c) {
					breaks(`Removed choice "`+visible(c)+`" in`, q.ID)
				}
			}
			for _, c := range q.Choices {
				if !slices.Contains(old.Choices, c) {
					other(`New choice "`+visible(c)+`" in`, q.ID)
				}
			}
			if a, b := slices.Sorted(slices.Values(old.Choices)), slices.Sorted(slices.Values(q.Choices)); slices.Equal(a, b) && !slices.Equal(old.Choices, q.Choices) {
				other("Other order of the choices in", q.ID)
			}
		}
		if q.Required && !old.Required {
			breaks("Now required", q.ID)
		} else if !q.Required && old.Required {
			other("Now optional", q.ID)
		}
		if q.Label != old.Label || asTyped(q.Help) != asTyped(old.Help) {
			other("Other wording of", q.ID)
		}
	}
	for _, q := range f.Questions {
		if find(now, q.ID) == nil {
			breaks("Removed", q.ID)
		} else {
			was = append(was, q.ID)
		}
	}
	if !slices.Equal(was, is) {
		other("Other order of the questions", "")
	}
}

// Differs reports whether there is something to save.
func (d *draft) Differs() bool { return len(d.Breaking)+len(d.Other) > 0 }

var notInID = regexp.MustCompile(`[^a-z0-9]+`)

// newID makes an ID from the text of a question.
func (d *draft) newID(label string) string {
	label = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss").Replace(strings.ToLower(label))
	id := strings.Trim(notInID.ReplaceAllString(label, "_"), "_")
	id = strings.TrimRight(id[:min(len(id), 40)], "_")
	if id == "" || id[0] < 'a' {
		id = strings.TrimRight("question_"+id, "_")
	}
	taken := func(id string) bool { return slices.ContainsFunc(d.Rows, func(r *draftRow) bool { return r.ID == id }) }
	name := id
	for n := 2; taken(id); n++ {
		id = name + "_" + strconv.Itoa(n)
	}
	return id
}

func newDraft(f *askedForm) *draft {
	d := &draft{Of: f.Of, Reason: f.Reason}
	for _, q := range f.Questions {
		d.Rows = append(d.Rows, &draftRow{question: q})
	}
	return d
}

// asTyped is a text as it comes back from the page. The API can save other line breaks, and spaces around it.
func asTyped(s string) string { return strings.TrimSpace(unix.Replace(s)) }

// readDraft takes the draft from the page.
func readDraft(of *formOf, in url.Values) *draft {
	d := &draft{Of: of, Reason: in.Has("reason_required")}
	for _, n := range in["row"][:min(len(in["row"]), mostQuestion)] {
		text := func(name string) string { return asTyped(in.Get(name + "." + n)) }
		r := &draftRow{New: in.Has("new." + n), Open: in.Has("open." + n)}
		r.question = question{ID: text("id"), Label: text("label"), Help: text("help"), Type: text("type"), Required: in.Has("required." + n)}
		for line := range strings.Lines(unix.Replace(in.Get("choices." + n))) {
			if line = strings.TrimSpace(line); line != "" {
				r.Choices = append(r.Choices, line)
			}
		}
		r.Lines = strings.Join(r.Choices, "\n") // it stays while another kind of answer is chosen
		if r.Type != "choice" {
			r.Choices = nil
		}
		d.Rows = append(d.Rows, r)
	}
	for _, r := range d.Rows {
		if r.New && r.ID == "" && r.Label != "" {
			r.ID = d.newID(r.Label)
		}
	}
	return d
}

// change does what a button of the draft says, such as up.2.
func (d *draft) change(do string) {
	what, number, _ := strings.Cut(do, ".")
	if what == "add" && !d.Full() {
		d.only(&draftRow{question: question{Type: "choice", Required: true}, New: true})
		return
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 0 || n >= len(d.Rows) {
		return
	}
	switch r := d.Rows[n]; what {
	case "up", "down":
		to := n + map[string]int{"up": -1, "down": 1}[what]
		if to >= 0 && to < len(d.Rows) {
			d.Rows[n], d.Rows[to] = d.Rows[to], r
			if r.Focus = what; to == 0 && what == "up" || to == len(d.Rows)-1 && what == "down" {
				r.Focus = "row" // the button is off now
			}
		}
	case "edit":
		d.Rows = slices.Delete(d.Rows, n, n+1)
		d.only(r)
		copy(d.Rows[n+1:], d.Rows[n:])
		d.Rows[n] = r
	case "remove":
		if d.Rows = slices.Delete(d.Rows, n, n+1); len(d.Rows) == 0 {
			d.AddFocus = true
		} else {
			d.Rows[min(n, len(d.Rows)-1)].Focus = "row"
		}
	}
}

// only opens one question, puts it at the end, and closes the others.
func (d *draft) only(r *draftRow) {
	for _, other := range d.Rows {
		other.Open = false
	}
	r.Open, r.Focus = true, "label"
	d.Rows = append(d.Rows, r)
}

// check finds what the API would refuse, in words that fit the page.
func (d *draft) check() {
	seen := map[string]bool{}
	for _, r := range d.Rows {
		if r.Label == "" {
			r.LabelError = "Enter a question"
		}
		if r.Type == "choice" && len(r.Choices) == 0 {
			r.LinesError = "Enter at least one choice"
		}
		for i, c := range r.Choices {
			if slices.Contains(r.Choices[:i], c) {
				r.LinesError = `"` + visible(c) + `" is in the list twice`
			}
		}
		if r.ID != "" && seen[r.ID] {
			r.IDError = "Another question has this ID"
		}
		seen[r.ID] = true
	}
}

var fieldOfForm = regexp.MustCompile(`^fields\[(\d+)\]\.(\w+)`)

// refuse puts what the API says to the questions.
func (d *draft) refuse(err error) bool {
	for name, text := range invalidFields(err) {
		m := fieldOfForm.FindStringSubmatch(name)
		if m == nil {
			d.Refused = text
			continue
		}
		n, _ := strconv.Atoi(m[1])
		if n >= len(d.Rows) {
			continue
		}
		switch r := d.Rows[n]; m[2] {
		case "label":
			r.LabelError = text
		case "help":
			r.HelpError = text
		case "choices":
			r.LinesError = text
		case "id":
			r.IDError = text
		default:
			r.KindError = text
		}
	}
	return d.Refused != "" || len(d.Mistakes()) > 0
}

func (u *ui) showDraft(of *formOf) func(*visit) error {
	return func(v *visit) error {
		f, err := v.formToChange(of)
		if err != nil {
			return err
		}
		d := newDraft(f)
		if len(d.Rows) == 0 && !of.Reason {
			d.change("add")
		}
		return v.drawDraft(http.StatusOK, d, f)
	}
}

func (v *visit) drawDraft(status int, d *draft, f *askedForm) error {
	d.compare(f)
	d.Base = f.Version
	n, _ := strconv.Atoi(strings.TrimPrefix(f.Version, d.Of.version))
	d.Next = d.Of.version + strconv.Itoa(n+1)
	for i, r := range d.Rows {
		r.N, r.First, r.Last = i, i == 0, i == len(d.Rows)-1
		r.Open = r.Open || len(r.Mistakes()) > 0
		if r.Lines == "" {
			r.Lines = strings.Join(r.Choices, "\n")
		}
	}
	return v.show(status, "compliance-edit", "Change the "+d.Of.Title, d)
}

func (u *ui) changeDraft(of *formOf) func(*visit) error {
	return func(v *visit) error { return v.changeDraft(of) }
}

func (v *visit) changeDraft(of *formOf) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f, err := v.formToChange(of)
	if err != nil {
		return err
	}
	d, do := readDraft(of, in), in.Get("do")
	outdated := func(title string) error {
		d.Title, d.Changed = title, "Somebody else"
		if f.SavedBy != nil {
			d.Changed, d.Own = f.SavedBy.Full(), f.SavedBy.ID == v.me.ID
		}
		return v.drawDraft(http.StatusConflict, d, f)
	}
	if do == "changes" { // see drafts.js
		d.compare(f)
		return v.write(http.StatusOK, "compliance-edit", "follows", d)
	}
	if do != "save" {
		if d.change(do); in.Get("base") != f.Version {
			return outdated("")
		}
		return v.drawDraft(http.StatusOK, d, f)
	}
	if in.Get("base") != f.Version { // the draft was compared with another form
		return outdated("Not saved, ")
	}
	if d.check(); len(d.Mistakes()) > 0 {
		return v.drawDraft(http.StatusUnprocessableEntity, d, f)
	}
	d.compare(f)
	if d.Unseen = slices.ContainsFunc(d.Breaking, func(e edit) bool { return !slices.Contains(in["seen"], e.Print()) }); d.Unseen {
		return v.drawDraft(http.StatusOK, d, f)
	}
	fields := []map[string]any{}
	for _, q := range d.questions() {
		field := map[string]any{"id": q.ID, "label": q.Label, "type": q.Type, "required": q.Required}
		if q.Help != "" {
			field["help"] = q.Help
		}
		if q.Type == "choice" {
			field["choices"] = q.Choices
		}
		fields = append(fields, field)
	}
	request := map[string]any{"fields": fields}
	if of.Reason {
		request["reason_required"] = d.Reason
	}
	err = v.call(http.MethodPut, of.api+"?replaces="+url.QueryEscape(f.Version), request, nil)
	switch {
	case err == nil:
		return v.goTo(of.Path)
	case isRefusal(err, "form_outdated"): // in this moment
		if f, err = v.asked(of); err != nil {
			return err
		}
		return outdated("Not saved, ")
	case d.refuse(err):
		return v.drawDraft(http.StatusUnprocessableEntity, d, f)
	}
	return err
}
