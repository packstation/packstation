package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// uploadForm creates a submission. The file is sent afterwards, by the script of the page.
type uploadForm struct {
	Name      string // of the file
	FileError string
	For       picker // "Me" is the entry that is no group
	Asked     *askedForm
	Max       string
	Taken     *taken
}

// taken says that a user has as many open submissions as possible.
type taken struct{ Used, Max int64 }

func (f *uploadForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{"file", f.FileError}, {f.For.Name, f.For.Error}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	return append(all, f.Asked.mistakes()...)
}

func (u *ui) newUploadForm(v *visit) (*uploadForm, error) {
	asked, err := v.asked(parcelForm)
	return &uploadForm{Asked: asked, Max: round(u.MaxBytes), For: picker{Name: "for", Label: "For", Finds: "audience", Hint: "Search for a person or group", Offers: true}}, err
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
	if f.For.Chosen, err = v.audience(v.r.URL.Query().Get("from")); err != nil {
		return err
	}
	return v.show(http.StatusOK, "upload-new", uploadTitle, f)
}

// audience is who the file with this ID was for, or only the person who asks.
func (v *visit) audience(from string) ([]entry, error) {
	mine := v.audienceOfMine()
	if from == "" {
		return mine[:1], nil
	}
	var old file
	if err := v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(from), nil, &old); err != nil {
		return nil, err
	}
	if old.Audience == nil {
		return mine[:1], nil
	}
	var all []entry
	if old.Audience.Uploader {
		all = mine[:1:1]
	}
	for _, g := range old.Audience.Groups {
		all = append(all, known(mine, entry{Group: true, ID: g.Name, Title: g.title(), Kind: "Group"}))
	}
	for _, p := range old.Audience.Users { // the form checks them when it is sent
		all = append(all, p.entry())
	}
	return all, nil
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
	f.Name = in.Get("filename")
	if err := v.readPicker(&f.For); err != nil {
		return err
	}
	if n, _ := strconv.ParseInt(in.Get("size"), 10, 64); f.Name == "" {
		f.FileError = "Choose a file"
	} else if n > u.MaxBytes {
		f.FileError = size(n) + " is too large"
	}
	if len(f.For.Chosen) == 0 && f.For.Error == "" {
		f.For.Error = "Choose a person or a group"
	}
	self, users, groups := false, []string{}, []string{}
	for _, e := range f.For.Chosen {
		switch {
		case e.Group:
			groups = append(groups, e.ID)
		case e.ID == v.me.ID:
			self = true
		default:
			users = append(users, e.ID)
		}
	}
	again := func(status int) error { return v.show(status, "upload-new", uploadTitle, f) }
	switch {
	case f.Asked.Changed:
		return again(http.StatusConflict)
	case len(f.Mistakes()) > 0:
		return again(http.StatusUnprocessableEntity)
	}

	var created file
	err = v.call(http.MethodPost, "/api/v1/submissions", map[string]any{
		"filename": f.Name, "requested_audience": map[string]any{"uploader": self, "users": users, "groups": groups},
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
			f.For.Error = text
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
	return v.show(http.StatusOK, "upload", uploadTitle, uploadPage{f, round(u.MaxBytes), u.stamp(f.Upload.ExpiresAt)})
}
