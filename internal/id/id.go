// Package id makes the IDs of records.
package id

import (
	"crypto/rand"
	"regexp"
)

var form = regexp.MustCompile(`^[a-z]{3}_[A-Z2-7]{26}$`)

// New returns a random ID with a prefix that says what it names, such as sub_ or rel_.
func New(prefix string) string { return prefix + "_" + rand.Text() }

// Is reports whether s has the form of an ID from New.
func Is(s string) bool { return form.MatchString(s) }
