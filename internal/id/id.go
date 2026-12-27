// Package id makes the IDs of records.
package id

import "crypto/rand"

// New returns a random ID with a prefix that says what it names, such as sub_ or rel_.
func New(prefix string) string { return prefix + "_" + rand.Text() }
