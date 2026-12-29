package cli

import (
	"reflect"
	"testing"

	"github.com/packstation/packstation/internal/config"
)

// Every setting of the files has an effect. Without a value, some of them delete files at once.
func TestFiles(t *testing.T) {
	var u config.Uploads
	settings := reflect.ValueOf(&u).Elem()
	for i := range settings.NumField() {
		settings.Field(i).SetInt(int64(i + 1))
	}
	submissions, releases := files(u)
	for i := range settings.NumField() {
		name := settings.Type().Field(i).Name
		if got := reflect.ValueOf(submissions).Elem().FieldByName(name); !got.IsValid() || got.Int() != int64(i+1) {
			t.Errorf("%s is %v, want %d", name, got, i+1)
		}
	}
	if releases.KeepEnded != u.KeepFinished || releases.KeepMalware != u.KeepMalware {
		t.Errorf("releases: %s and %s, want %s and %s", releases.KeepEnded, releases.KeepMalware, u.KeepFinished, u.KeepMalware)
	}
}
