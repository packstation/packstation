package ui

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// uploadForm creates a submission. The file is sent afterwards, by the script of the page.
type uploadForm struct {
	Name      string // of the file
	FileError string
	Self      bool
	WhoError  string
	Own       []ownGroup // none if there are too many for checkboxes
	Groups    picker
	Asked     *askedForm
	Max       string
	Taken     *taken
}

// ownGroup is a checkbox for a group of the person who uploads.
type ownGroup struct {
	entry
	On bool
}

const mostOwn = 5 // checkboxes. With more groups, the search box offers them.

// split takes the own groups out of those that were chosen, because they have checkboxes.
func (f *uploadForm) split(own []entry) {
	f.Own = nil
	if f.Groups.Offers = len(own) > mostOwn; f.Groups.Offers || len(own) == 0 {
		return
	}
	f.Groups.Label = "Other groups"
	for _, g := range own {
		same := func(e entry) bool { return e.ID == g.ID }
		g.Kind = ""
		f.Own = append(f.Own, ownGroup{g, slices.ContainsFunc(f.Groups.Chosen, same)})
		f.Groups.Chosen = slices.DeleteFunc(f.Groups.Chosen, same)
	}
}

// taken says that a user has as many open submissions as possible.
type taken struct{ Used, Max int64 }

func (f *uploadForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"file", f.FileError}, {"self", f.WhoError}, {f.Groups.Name, f.Groups.Error}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return append(all, f.Asked.mistakes()...)
}

func (u *ui) newUploadForm(v *visit) (*uploadForm, error) {
	asked, err := v.asked(parcelForm)
	return &uploadForm{Self: true, Asked: asked, Max: round(u.MaxBytes), Groups: picker{Name: "groups", Label: "Groups", Finds: "audience"}}, err
}

// round is the size without zeros at the end. Limits are round numbers.
func round(n int64) string { return strings.NewReplacer(".00 ", " ", ".0 ", " ").Replace(size(n)) }

const uploadTitle = "Upload a file"

func (u *ui) showUploadForm(v *visit) error {
	if err := v.me.need("submissions:create"); err != nil {
		return err
	}
	f, err := u.newUploadForm(v)
	if err != nil {
		return err
	}
	if id := v.r.URL.Query().Get("from"); id != "" {
		var old file
		if err := v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(id), nil, &old); err != nil {
			return err
		}
		f.request(old)
	}
	f.split(v.ownGroups())
	return v.show(http.StatusOK, "upload-new", uploadTitle, f)
}

// request fills the form with what was asked for with an earlier file.
func (f *uploadForm) request(from file) {
	a := from.Audience
	if a == nil {
		return
	}
	f.Self = a.Uploader
	for _, g := range a.Groups {
		f.Groups.Chosen = append(f.Groups.Chosen, entry{Group: true, ID: g.Name, Title: g.title()})
	}
}

func (u *ui) createFile(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	f, err := u.newUploadForm(v)
	if err != nil {
		return err
	}
	f.Asked.read(in)
	f.Name, f.Self = in.Get("filename"), in.Has("self")
	if err := v.readPicker(&f.Groups); err != nil {
		return err
	}
	if n, _ := strconv.ParseInt(in.Get("size"), 10, 64); f.Name == "" {
		f.FileError = "Choose a file"
	} else if n > u.MaxBytes {
		f.FileError = size(n) + " is too large"
	}
	if !f.Self && len(f.Groups.Chosen) == 0 && f.Groups.Error == "" {
		f.WhoError = "Choose yourself or a group"
	}
	groups := []string{}
	for _, e := range f.Groups.Chosen {
		if !slices.Contains(groups, e.ID) {
			groups = append(groups, e.ID)
		}
	}
	f.split(v.ownGroups())
	again := func(status int) error { return v.show(status, "upload-new", uploadTitle, f) }
	switch {
	case f.Asked.Changed:
		return again(http.StatusConflict)
	case len(f.Mistakes()) > 0:
		return again(http.StatusUnprocessableEntity)
	}

	var created file
	err = v.call(http.MethodPost, "/api/v1/submissions", map[string]any{
		"filename": f.Name, "requested_audience": map[string]any{"uploader": f.Self, "groups": groups},
		"compliance": f.Asked.request(),
	}, &created)
	if err == nil {
		return v.goTo(created.Address() + "/upload")
	}
	if no := (*refusal)(nil); errors.As(err, &no) && no.Code == "limit_reached" {
		f.Taken = &taken{no.Limit.Used, no.Limit.Max}
		return again(http.StatusTooManyRequests)
	}
	if isRefusal(err, "form_outdated") { // in this moment
		if f.Asked, err = v.asked(parcelForm); err != nil {
			return err
		}
		f.Asked.read(in)
		f.Asked.Changed = true
		return again(http.StatusConflict)
	}
	for name, text := range invalidFields(err) {
		f.Asked.refuse(name, text)
		switch {
		case name == "filename":
			f.FileError = "Rename the file. " + text
		case strings.HasPrefix(name, "requested_audience"):
			f.Groups.Error = text
		}
	}
	if len(f.Mistakes()) == 0 {
		return err
	}
	return again(http.StatusUnprocessableEntity)
}

type uploadPage struct {
	file
	Max, Until string
}

// showUpload sends the file of a submission that has none yet. It is also where an upload that broke off starts again.
func (u *ui) showUpload(v *visit) error {
	var f file
	if err := v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(v.r.PathValue("id")), nil, &f); err != nil {
		return err
	}
	if f.Upload == nil || f.Uploader.ID != v.me.ID {
		return v.goTo(f.Address())
	}
	if err := v.me.need("submissions:create"); err != nil {
		return err
	}
	return v.show(http.StatusOK, "upload", uploadTitle, uploadPage{f, round(u.MaxBytes), u.at(f.Upload.ExpiresAt, u.Now()) + f.Upload.ExpiresAt.In(u.Zone).Format(" MST")})
}
