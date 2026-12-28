// Package network reads addresses and networks that people write.
package network

import (
	"errors"
	"net/netip"
)

var (
	// ErrInvalid means that a text is neither an address nor a network.
	ErrInvalid = errors.New("not an address or a network such as 10.0.0.0/8")
	// ErrMixed means that a network has IPv4 and IPv6 addresses.
	ErrMixed = errors.New("it mixes IPv4 and IPv6 addresses, name them separately")
)

// Parse reads 10.0.0.0/8, or 10.0.0.5 as a network with one address.
func Parse(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, ErrInvalid
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Addr().Is4In6() { // ::ffff:10.0.0.0/104 is 10.0.0.0/8, which is how addresses are compared
		if p.Bits() < 96 {
			return netip.Prefix{}, ErrMixed
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}
