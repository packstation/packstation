package id

import "testing"

func TestIs(t *testing.T) {
	const random = "K5XJDQ7RZT2WNVH3MBYCPLF6GA"
	for s, want := range map[string]bool{
		New("grp"): true, New("usr"): true, "grp_" + random: true,
		"grp_ops": false, "grp_" + random[1:]: false, "grp_" + random + "A": false, "group_" + random: false, "GRP_" + random: false,
		random: false, " grp_" + random: false, "grp_" + random + "\n": false, "": false,
	} {
		if Is(s) != want {
			t.Errorf("%q: %v, want %v", s, !want, want)
		}
	}
}
