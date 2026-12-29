package ui

import (
	"net/http"
	"time"
)

// restoreMode is on after the database was restored from a backup. Then only admins can work.
const restoreMode = "restore_mode"

// paused are permissions that nobody can use in restore mode.
var paused = []string{"submissions:create", "submissions:retry", "submissions:release", "releases:confirm-all"}

type restorePage struct {
	At   string // of the restore that the person has seen
	Back string
}

// askRestored asks whether restore mode shall end.
func (u *ui) askRestored(v *visit) error {
	back := ownPath(v.r.URL.Query().Get("from"))
	var now struct {
		Restoring bool      `json:"restoring"`
		At        time.Time `json:"restored_at"`
	}
	if err := v.call(http.MethodGet, "/api/v1/restore", nil, &now); err != nil {
		return err
	}
	if !now.Restoring {
		return v.goTo(back)
	}
	return v.show(http.StatusOK, "restore", "End restore mode", restorePage{now.At.Format(time.RFC3339Nano), back})
}

func (u *ui) endRestore(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	if err := v.call(http.MethodPost, "/api/v1/restore/finish", map[string]string{"restored_at": in.Get("restored_at")}, nil); err != nil {
		return err
	}
	return v.goTo(ownPath(in.Get("from")))
}
