package policy

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/component"
)

// Everything that a policy and the workers can say about one scanner, in any order of the workers.
func TestKnownScanners(t *testing.T) {
	const h = time.Hour
	ago := func(age time.Duration) *time.Time { at := now.Add(-age); return &at }
	finds := func(b bool) *bool { return &b }
	worker := func(heard time.Duration, said *component.Said) component.Component {
		w := component.Component{State: "joined", UsedAt: ago(heard), Scanners: []string{"clamav"}}
		if said != nil {
			w.Said = map[string]component.Said{"clamav": *said}
		}
		return w
	}
	ready := worker(0, &component.Said{Works: true, Signatures: ago(5 * h), Malware: finds(true)})
	readyToo := worker(0, &component.Said{Works: true, Signatures: ago(2 * h), Malware: finds(true)})
	noVirus := worker(0, &component.Said{Works: true, Signatures: ago(9 * h), Malware: finds(false)})
	old := worker(0, &component.Said{Works: true, Signatures: ago(50 * h), Malware: finds(true)})
	older := worker(0, &component.Said{Works: true, Signatures: ago(90 * h)})
	undated := worker(0, &component.Said{Works: true})
	down := worker(0, &component.Said{Signatures: ago(h)})
	silent := worker(0, nil)
	gone := worker(4*time.Minute, &component.Said{Works: true, Signatures: ago(3 * h), Malware: finds(false)})
	waiting := component.Component{State: "waiting", Scanners: []string{"clamav"}}
	expired := component.Component{State: "expired", UsedAt: ago(0), Scanners: []string{"clamav"}, Said: ready.Said}
	other := component.Component{State: "joined", UsedAt: ago(0), Scanners: []string{"acme"}, Said: map[string]component.Said{"acme": {Works: true}}}

	for name, tt := range map[string]struct {
		workers       []component.Component
		want          string // with a limit of 48 hours
		withoutPolicy string // if the policy does not name it, and if it is different
	}{
		"no worker":                 {nil, "no_worker <nil> 0/0 <nil>", "nothing"},
		"only another scanner":      {[]component.Component{other}, "no_worker <nil> 0/0 <nil>", "nothing"},
		"ready":                     {[]component.Component{ready}, "ready 5h0m0s 1/1 true", ""},
		"the newest of two":         {[]component.Component{ready, readyToo}, "ready 2h0m0s 2/2 true", ""},
		"one finds no malware":      {[]component.Component{ready, noVirus}, "ready 5h0m0s 2/2 false", ""},
		"too old":                   {[]component.Component{old}, "signatures_too_old 50h0m0s 1/0 true", "ready 50h0m0s 1/1 true"},
		"both too old":              {[]component.Component{older, old}, "signatures_too_old 50h0m0s 2/0 true", "ready 50h0m0s 2/2 true"},
		"undated":                   {[]component.Component{undated}, "signatures_undated <nil> 1/0 <nil>", "ready <nil> 1/1 <nil>"},
		"undated and too old":       {[]component.Component{undated, older}, "signatures_too_old 90h0m0s 2/0 <nil>", "ready 90h0m0s 2/2 <nil>"},
		"undated and down":          {[]component.Component{undated, down}, "signatures_undated <nil> 2/0 <nil>", "ready <nil> 2/1 <nil>"},
		"down":                      {[]component.Component{down}, "not_ready 1h0m0s 1/0 <nil>", ""},
		"nothing said yet":          {[]component.Component{silent}, "not_ready <nil> 1/0 <nil>", ""},
		"down, the other is ready":  {[]component.Component{down, ready}, "ready 5h0m0s 2/1 true", ""},
		"gone":                      {[]component.Component{gone}, "no_contact 3h0m0s 1/0 false", ""},
		"gone, the other is ready":  {[]component.Component{gone, ready}, "ready 5h0m0s 2/1 true", ""},
		"gone, the other is down":   {[]component.Component{gone, down}, "not_ready 1h0m0s 2/0 <nil>", ""},
		"never joined":              {[]component.Component{waiting}, "no_contact <nil> 1/0 <nil>", ""},
		"its certificate has ended": {[]component.Component{expired}, "no_contact 5h0m0s 1/0 true", ""},
	} {
		show := func(k KnownScanner) string {
			var age any
			if k.Signatures != nil {
				age = now.Sub(*k.Signatures)
			}
			var malware any
			if k.Malware != nil {
				malware = *k.Malware
			}
			return fmt.Sprintf("%s %v %d/%d %v", k.State, age, k.Workers, k.WorkersReady, malware)
		}
		for range 2 {
			slices.Reverse(tt.workers)
			for _, inPolicy := range []bool{true, false} {
				document, want := head, tt.want
				if !inPolicy {
					document = "scanners: {zz: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: deny, unknown: deny}}\ndefault: review\nexpireAfter: 24h\n"
					if tt.withoutPolicy != "" {
						want = tt.withoutPolicy
					}
				}
				got := "nothing"
				for _, k := range parse(t, document).knownScanners(tt.workers, now) {
					if k.Name == "clamav" {
						if got = show(k); k.InPolicy != inPolicy {
							t.Errorf("%s: in the policy: %v", name, k.InPolicy)
						}
					}
				}
				if got != want {
					t.Errorf("%s, in the policy %v: %s, want %s", name, inPolicy, got, want)
				}
			}
		}
	}
}

func TestKnownScannersByName(t *testing.T) {
	p := parse(t, both("48h")) // clamav and second
	workers := []component.Component{{Scanners: []string{"zeta", "clamav"}}, {Scanners: []string{"acme", "zeta"}}}
	var got []string
	all := p.knownScanners(workers, now)
	for _, k := range all {
		got = append(got, fmt.Sprint(k.Name, " ", k.InPolicy, " ", k.Workers))
	}
	if want := []string{"acme false 1", "clamav true 1", "second true 0", "zeta false 2"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := WithoutWorker(all); !slices.Equal(got, []string{"second"}) {
		t.Errorf("without a worker: %q", got)
	}
}
