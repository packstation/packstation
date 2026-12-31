package network

import (
	"errors"
	"net/netip"
	"testing"
)

// FuzzParse compares the network with the bits of what was written, for any address.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"10.0.0.0/8", "10.1.2.3/8", "192.0.2.5", "2001:db8::1", "2001:db8::1/32", "::ffff:10.0.0.0/104", "::ffff:10.0.0.1", "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96", "::ffff:0.0.0.0/90",
		"", "host", "10.0.0.0/33", "10.0.0.0/08", "10.0.0", "010.0.0.1", "fe80::1%eth0", "fe80::1%eth0/64", "10.0.0.1:80", "::/129", " 10.0.0.1", "10.0.0.0/-1", "0:0:0:0:0:ffff:a00:0/104",
	} {
		f.Add(s, []byte{10: 0xff, 11: 0xff, 12: 10, 15: 1})
	}
	f.Fuzz(func(t *testing.T, s string, address []byte) {
		got, err := Parse(s)
		if err != nil {
			if got.IsValid() || !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrMixed) {
				t.Fatalf("%q is refused with %v, but there is %s", s, err, got)
			}
			return
		}
		if again, err := Parse(got.String()); err != nil || again != got || got.Masked() != got || got.Addr().Is4In6() || got.Addr().Zone() != "" {
			t.Fatalf("%q is %s, and that is %s, %v", s, got, again, err)
		}
		written, err := netip.ParsePrefix(s)
		if err != nil {
			one := netip.MustParseAddr(s)
			if one.Zone() != "" { // it is only an address on one computer
				t.Fatalf("%q is %s", s, got)
			}
			written = netip.PrefixFrom(one, one.BitLen())
		}
		bits := written.Bits()
		if written.Addr().Is4() {
			bits += 96
		}
		var other [16]byte
		copy(other[:], address)
		for _, a := range []netip.Addr{netip.AddrFrom16(other).Unmap(), written.Addr().Unmap()} {
			if a.Is4() != got.Addr().Is4() {
				continue
			}
			if want := sameBits(a.As16(), written.Addr().As16(), bits); got.Contains(a) != want {
				t.Fatalf("%q is %s: %s is in it: %t, want %t", s, got, a, !want, want)
			}
		}
	})
}

func sameBits(a, b [16]byte, n int) bool {
	for i := range n {
		if (a[i/8]^b[i/8])>>(7-i%8)&1 != 0 {
			return false
		}
	}
	return true
}
