package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/restore"
)

func (a *api) readRestore(w http.ResponseWriter, r *http.Request, _ caller) error {
	m, err := restore.Read(r.Context(), a.DB)
	if err != nil {
		return err
	}
	write(w, http.StatusOK, m)
	return nil
}

func (a *api) finishRestore(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		RestoredAt time.Time `json:"restored_at"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.RestoredAt.IsZero() {
		return invalid(field{"restored_at", "This is required."})
	}
	// Without a store, everything that starts now would fail.
	ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()
	if err := a.Ready(ctx); err != nil {
		a.Log.Warn("restore mode stays on, because Packstation is not ready", "error", err)
		return unavailable()
	}
	var m restore.Mode
	err := a.change(r, c, func(tx pgx.Tx) (err error) {
		m, err = restore.Finish(r.Context(), tx, in.RestoredAt, c.source)
		return err
	})
	if errors.Is(err, restore.ErrNotRestoring) {
		return &problem{status: http.StatusConflict, code: "state_conflict", message: "Restore mode is off, or the database was restored again."}
	}
	if err != nil {
		return err
	}
	write(w, http.StatusOK, m)
	return nil
}
