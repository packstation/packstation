package network

import (
	"errors"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0/8": "10.0.0.0/8", "10.1.2.3/8": "10.0.0.0/8", "192.0.2.5": "192.0.2.5/32", "2001:db8::1": "2001:db8::1/128", "2001:db8::1/32": "2001:db8::/32",
		"::ffff:10.0.0.0/104": "10.0.0.0/8", "::ffff:10.0.0.1": "10.0.0.1/32", "0.0.0.0/0": "0.0.0.0/0", "::/0": "::/0",
	} {
		if got, err := Parse(in); err != nil || got.String() != want {
			t.Errorf("%s: got %s, %v, want %s", in, got, err, want)
		}
	}
	for in, want := range map[string]error{
		"": ErrInvalid, "host": ErrInvalid, "10.0.0.0/33": ErrInvalid, "10.0.0": ErrInvalid, "fe80::1%eth0": ErrInvalid, "10.0.0.1:80": ErrInvalid, "::ffff:0.0.0.0/90": ErrMixed,
	} {
		if got, err := Parse(in); !errors.Is(err, want) {
			t.Errorf("%s: got %s, %v, want %v", in, got, err, want)
		}
	}
}
