package ui

import "errors"

// names are shown in a sentence: A, B and C.
type names []string

func (n names) String() string { return list(n) }

// part is one of the requests that save a form with several things.
type part struct {
	Name string // of what it saves, as the page shows it
	Send func() error
}

// several is what the requests of a form have changed. After a mistake in the middle, the page has to say it exactly.
type several struct {
	Saved, Had, Left names
	Why              string // the first of Left was not saved
}

// allSaved is the notice after a form with several things was saved.
type allSaved struct {
	What           string // was done, such as "Assigned"
	New, Had, Gone names
}

// saveAll sends one request after the other and stops at the first mistake. That something is there already is none: the caller
// decides what it means if nothing else is new.
func saveAll(parts []part) (several, error) {
	var s several
	for i, one := range parts {
		err := one.Send()
		if err == nil {
			s.Saved = append(s.Saved, one.Name)
			continue
		}
		if isRefusal(err, "already_exists") {
			s.Had = append(s.Had, one.Name)
			continue
		}
		for _, left := range parts[i:] {
			s.Left = append(s.Left, left.Name)
		}
		s.Why = "This did not work"
		if no := (*refusal)(nil); errors.As(err, &no) && no.Message != "" {
			s.Why = no.Message
		}
		return s, err
	}
	return s, nil
}
