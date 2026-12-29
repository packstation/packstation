package lookup

import (
	"errors"
	"log/slog"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/metrics"
)

// The reasons in the metric.
const (
	noAnswer       = "no_answer"
	searchAccount  = "search_account"
	otherDirectory = "other_directory"
	noGroups       = "no_groups"
	storing        = "database"

	// These are about the entry of one user, and the lookups of others still work.
	attribute  = "attribute"
	otherGroup = "group_of_other_directory"
)

func reasonOf(err error) string {
	var other *directory.OtherError
	var value *directory.AttributeError
	var store *storeError
	switch {
	case errors.Is(err, access.ErrOtherDirectory):
		return otherGroup
	case errors.As(err, &store):
		return storing
	case errors.Is(err, errNoGroups):
		return noGroups
	case errors.As(err, &value):
		return attribute
	case errors.Is(err, directory.ErrSearchAccount):
		return searchAccount
	case errors.As(err, &other):
		return otherDirectory
	}
	return noAnswer
}

func (m *Lookups) count(reason string, n int) {
	m.Errors.Add(metrics.Labels("source", m.Name, "reason", reason), n)
}

// failed counts an error and logs it, but the same problem only once an hour: every user has it.
func (m *Lookups) failed(user string, err error) {
	reason := reasonOf(err)
	m.count(reason, 1)
	if at, ok := m.logged[reason]; ok && m.now().Sub(at) < reminder {
		return
	}
	m.logged[reason] = m.now()
	attributes := []any{"source", m.Name, "reason", reason, "user_id", user, "error", err}
	var other *access.OtherDirectoryError
	if errors.As(err, &other) {
		m.Log.Error("users in a group of the previous directory cannot use Packstation. If only some groups are from there, leave them out with groupFilter. If this directory is a copy of the previous one, see the guide.",
			append(attributes, "group", other.Group, "previous", other.Directory, "directory", m.ID)...)
		return
	}
	m.Log.Warn("cannot look up users in the directory", attributes...)
}

// works logs that a problem of the directory is over. One that is only about some users can still be there.
func (m *Lookups) works() {
	var over []string
	for _, reason := range []string{noAnswer, searchAccount, otherDirectory, noGroups, storing} {
		if _, ok := m.logged[reason]; ok {
			over = append(over, reason)
			delete(m.logged, reason)
		}
	}
	if len(over) > 0 {
		m.Log.Info("lookups in the directory work again", slog.String("source", m.Name), slog.Any("reasons", over))
	}
}
