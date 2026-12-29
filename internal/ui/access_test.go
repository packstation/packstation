package ui

import "testing"

func TestSourceOfAUser(t *testing.T) {
	const sso, id, previous = "https://sso", "S-1-5-21-1-2-3", "S-1-5-21-4-5-6"
	directory := func(source string) bool { return source == id }
	for name, tt := range map[string]struct {
		Options
		want map[string]string
	}{
		"one provider":  {Options{Providers: map[string]string{sso: "Company"}}, map[string]string{sso: "", "local": "Local", id: id}},
		"one directory": {Options{DirectoryName: "Directory", IsDirectory: directory}, map[string]string{id: "", previous: previous, sso: sso, "local": "Local"}},
		"both":          {Options{Providers: map[string]string{sso: "Company"}, DirectoryName: "Directory", IsDirectory: directory}, map[string]string{sso: "Company", id: "Directory", previous: previous, "": ""}},
	} {
		for source, want := range tt.want {
			if got := (&ui{Options: tt.Options}).mark(source); got != want {
				t.Errorf("%s: %q is %q, want %q", name, source, got, want)
			}
		}
	}
}
