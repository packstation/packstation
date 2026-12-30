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
	There            []bool // for each part, in the same order: it was there already. Two of them can have the same name.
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
	s := several{There: make([]bool, len(parts))}
	for i, one := range parts {
		err := one.Send()
		if err == nil {
			s.Saved = append(s.Saved, one.Name)
			continue
		}
		if isRefusal(err, "already_exists") {
			s.Had, s.There[i] = append(s.Had, one.Name), true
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
