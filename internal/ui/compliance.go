package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// formOf is one of the two forms with questions.
type formOf struct {
	Title, Path string
	Reason      bool // it asks for a reason too
	Note        string

	api, version string
}

var (
	parcelForm   = &formOf{Title: "Parcel Form", Path: "/compliance", api: "/api/v1/compliance-form", version: "form-", Note: "Policy does not look at the answers, also when it releases a file on its own."}
	approvalForm = &formOf{Title: "Approval Form", Path: "/approval", api: "/api/v1/approval-form", version: "approval-", Note: "Automatic releases ask nobody", Reason: true}
)

// askedForm has the questions that an uploader answers about a file, or a releaser about a release.
type askedForm struct {
	Of        *formOf    `json:"-"`
	Reason    bool       `json:"reason_required"`
	Version   string     `json:"version"`
	Questions []question `json:"fields"`
	SavedAt   time.Time  `json:"saved_at"`
	SavedBy   *person    `json:"saved_by"` // nil for the first form, and for those who cannot change it
	Changed   bool       `json:"-"`        // since the page was opened
	Error     string     `json:"-"`        // about all answers together
}

type question struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Help     string   `json:"help"`
	Type     string   `json:"type"`
	Choices  []string `json:"choices"`
	Required bool     `json:"required"`
	Answer   string   `json:"-"` // as in the form of the page
	Error    string   `json:"-"`
}

// Name is the name of the field on the page, and its ID.
func (q question) Name() string { return "answer." + q.ID }

// Print is a fingerprint of the question as people read it. The page sends it back with the answer.
func (q question) Print() (string, error) {
	b, err := json.Marshal([]any{q.Label, q.Help, q.Type, q.Choices})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), err
}

func (v *visit) asked(of *formOf) (*askedForm, error) {
	f := &askedForm{Of: of}
	return f, v.call(http.MethodGet, of.api, nil, f)
}

// withReason puts the reason before the questions, as people see them.
func withReason(of *formOf, required bool, all []question) []question {
	if !of.Reason {
		return all
	}
	return append([]question{{Label: "Reason", Type: "reason", Required: required}}, all...)
}

// Asks is everything that the form asks.
func (f *askedForm) Asks() []question { return withReason(f.Of, f.Reason, f.Questions) }

// read takes the answers from the page. If the form has changed since, only the answers to the same questions stay:
// a yes to "Contains personal data?" is wrong for "Free of personal data?".
func (f *askedForm) read(in url.Values) {
	other := in.Get("form_version") != f.Version
	f.Changed = f.Changed || other
	for i := range f.Questions {
		q := &f.Questions[i]
		if other {
			was := in.Get("print." + q.ID)
			if now, err := q.Print(); err != nil || was != now {
				q.Answer, q.Error = "", "This question has changed"
				if was == "" {
					q.Error = "This question is new"
				}
				continue
			}
		}
		q.Answer, q.Error = strings.TrimSpace(in.Get(q.Name())), ""
		switch _, err := time.Parse(time.DateOnly, q.Answer); {
		case q.Type == "choice" && !slices.Contains(q.Choices, q.Answer), q.Type == "yes_no" && q.Answer != "yes" && q.Answer != "no":
			q.Answer = ""
		case q.Type == "date" && q.Answer != "" && err != nil:
			q.Error = "Enter a day such as 2026-01-31"
		}
		if q.Required && q.Answer == "" {
			q.Error = map[string]string{"choice": "Choose an answer", "yes_no": "Choose yes or no", "date": "Enter a day"}[q.Type]
			if q.Error == "" {
				q.Error = "Enter an answer"
			}
		}
	}
}

// request is what the API gets. The version makes sure that nobody answers a question that has changed since.
func (f *askedForm) request() map[string]any {
	answers := map[string]any{}
	for _, q := range f.Questions {
		switch {
		case q.Answer == "":
		case q.Type == "yes_no":
			answers[q.ID] = q.Answer == "yes"
		default:
			answers[q.ID] = q.Answer
		}
	}
	return map[string]any{"form_version": f.Version, "answers": answers}
}

// refuse adds what the API says about an answer.
func (f *askedForm) refuse(field, text string) {
	if field == "compliance.answers" {
		f.Error = text
	}
	for i := range f.Questions {
		if field == "compliance.answers."+f.Questions[i].ID {
			f.Questions[i].Error = text
		}
	}
}

func (f *askedForm) mistakes() []Mistake {
	var all []Mistake
	if f.Error != "" {
		all = append(all, Mistake{"compliance", f.Error})
	}
	for _, q := range f.Questions {
		if q.Error != "" {
			name := visible(q.Label)
			if !strings.HasSuffix(name, "?") {
				name += ":"
			}
			all = append(all, Mistake{q.Name(), name + " " + q.Error})
		}
	}
	return all
}
