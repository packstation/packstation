// Package scanner has what all scanners have in common. The worker decides with it, and does not know their programs.
package scanner

import "time"

// The verdicts. A file that could not be scanned has none, but an error.
const (
	Clean      = "CLEAN"
	Malicious  = "MALICIOUS"
	Suspicious = "SUSPICIOUS"
	Unknown    = "UNKNOWN" // not all of it was scanned
)

// Version is what an engine scans with.
type Version struct {
	Engine        string
	Signatures    string    // or rules
	SignatureTime time.Time // zero: the engine does not say
}

// Result is what an engine says about a file.
type Result struct {
	Verdict  string
	Findings []string // the names that the engine gives to what it found
	Gaps     []string // what was not scanned, for people. Every Unknown has one.
}

// InputError means that the file could not be read. The engine is not the reason.
type InputError struct{ Err error }

func (e *InputError) Error() string { return "read file: " + e.Err.Error() }

// Unwrap returns the reason.
func (e *InputError) Unwrap() error { return e.Err }

// ConnectionError means that the engine could not be reached, or that it has gone before it had an answer. Sent means that
// it had the whole file. Then this file can be the reason.
type ConnectionError struct {
	Err  error
	Sent bool
}

func (e *ConnectionError) Error() string { return e.Err.Error() }

// Unwrap returns the reason.
func (e *ConnectionError) Unwrap() error { return e.Err }

// TimeError means that the engine has stopped at its own time limit.
type TimeError struct{ Err error }

func (e *TimeError) Error() string { return e.Err.Error() }

// Unwrap returns the reason.
func (e *TimeError) Unwrap() error { return e.Err }

// PublicError is any other failure with a text for the owner of the file. The text contains nothing about the network.
type PublicError struct {
	Err     error
	Message string
}

func (e *PublicError) Error() string { return e.Err.Error() }

// Unwrap returns the reason.
func (e *PublicError) Unwrap() error { return e.Err }
