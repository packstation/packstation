package attempts

import (
	"fmt"
	"testing"
	"time"
)

func TestAttempts(t *testing.T) {
	now := time.Unix(1e9, 0)
	a := NewMemory(func() time.Time { return now })
	try := func(name, ip string, want time.Duration) {
		t.Helper()
		if got := a.Waiting(Strangers(name, ip)); got != want {
			t.Errorf("%s from %s has to wait %v, want %v", name, ip, got, want)
		}
		if got := a.Begin(Strangers(name, ip)); got != want {
			t.Errorf("%s from %s: Begin says %v, want %v", name, ip, got, want)
		}
	}
	for range 5 {
		try("jane", "10.0.0.1", 0)
	}
	for _, wait := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 320 * time.Second, 640 * time.Second, 15 * time.Minute, 15 * time.Minute} {
		try("jane", "10.0.0.1", wait)
		try("jane", "::ffff:10.0.0.1", wait)
		now = now.Add(wait - time.Second)
		try("jane", "10.0.0.1", time.Second)
		now = now.Add(time.Second)
		try("jane", "10.0.0.1", 0)
	}
	try("jane", "10.0.0.2", 0)
	try("eve", "10.0.0.1", 0)
	now = now.Add(maxWait + forgetAfter + time.Second)
	for range 5 {
		try("jane", "10.0.0.1", 0)
	}

	for i := range 5 {
		try("v6", fmt.Sprintf("2001:db8:1:2:%d::1", i), 0)
	}
	try("v6", "2001:db8:1:2::9", 5*time.Second)
	try("v6", "2001:db8:1:3::1", 0)

	for range 4 {
		try("kim", "10.0.0.3", 0)
	}
	try("kim", "10.0.0.3", 0)
	a.Succeeded(Strangers("kim", "10.0.0.3"))
	for range 5 {
		try("kim", "10.0.0.3", 0)
	}

	// From many networks, more attempts are free, because a stranger could keep somebody out this way.
	for i := range 50 {
		try("bob", fmt.Sprintf("10.1.%d.1", i), 0)
	}
	try("bob", "10.2.0.1", 5*time.Second)
	now = now.Add(5 * time.Second)
	try("bob", "10.2.0.1", 0)
	a.Succeeded(Strangers("bob", "10.2.0.1"))
	if f := a.all[Strangers("bob", "")[1].key]; f.n != freeAttemptsAll {
		t.Errorf("after a sign-in, %d attempts from other networks count, want %d", f.n, freeAttemptsAll)
	}
	try("bob", "10.2.0.1", 0) // a sign-in that worked leaves no wait
	try("bob", "10.3.0.1", 10*time.Second)

	// One password for many usernames.
	for i := range 100 {
		try(fmt.Sprint("user-", i), "10.4.0.1", 0)
	}
	try("another", "10.4.0.1", 5*time.Second)
	try("another", "10.4.0.2", 0)
	now = now.Add(5 * time.Second)
	for range 3 { // colleagues who can sign in
		try("ada", "10.4.0.1", 0)
		a.Succeeded(Strangers("ada", "10.4.0.1"))
	}
	try("eve", "10.4.0.1", 0)
	try("ada", "10.4.0.1", 10*time.Second)

	// Sign-ins that work do not keep old failed ones alive.
	now = now.Add(time.Minute)
	for range 3 {
		now = now.Add(forgetAfter / 2)
		a.Begin(Strangers("ada", "10.4.0.1"))
		a.Succeeded(Strangers("ada", "10.4.0.1"))
	}
	if a.Begin(Strangers("ada", "10.4.0.1")); a.all[Strangers("ada", "10.4.0.1")[2].key].n != 1 {
		t.Error("failed attempts from this network still count")
	}

	// A server that could not check an attempt takes it back.
	for range 20 {
		try("lea", "10.5.0.1", 0)
		a.Undo(Strangers("lea", "10.5.0.1"))
	}
	for range 5 {
		try("lea", "10.5.0.1", 0)
	}
	a.Undo(Strangers("lea", "10.5.0.1"))
	try("lea", "10.5.0.1", 0)

	// A few passwords an hour lead to a wait, too.
	for i := range 50 {
		if i%10 == 0 {
			now = now.Add(forgetAfter + time.Second)
		}
		try("slow", fmt.Sprintf("10.6.%d.1", i%10), 0)
	}
	try("slow", "10.7.0.1", 5*time.Second)
	now = now.Add(24 * time.Hour)
	try("slow", "10.7.0.1", 0)
	if n := a.all[Strangers("slow", "")[1].key].n; n != 51 {
		t.Errorf("%d attempts for a username count within 24 hours, want 51", n)
	}
	try("few", "10.8.0.1", 0)
	now = now.Add(forgetAfter + time.Second)
	try("few", "10.8.0.2", 0)
	if n := a.all[Strangers("few", "")[1].key].n; n != 1 {
		t.Errorf("%d attempts for a username with few of them count after an hour, want 1", n)
	}
	now = now.Add(24*time.Hour + time.Hour)
	a.Begin(Strangers("last", "10.0.0.1"))
	if len(a.all) != 3 {
		t.Errorf("%d counters were kept", len(a.all)-3)
	}
}

// Somebody with many networks cannot fill the memory. Then nobody loses a counter, and nobody is kept out.
func TestAttemptsFromTooManyNetworks(t *testing.T) {
	now := time.Unix(1e9, 0)
	a := NewMemory(func() time.Time { return now })
	try := func(what string, all []Limit, want bool) {
		t.Helper()
		if wait := a.Begin(all); wait > 0 == want {
			t.Errorf("%s: %v", what, wait)
		}
	}
	for range Free {
		try("before", Strangers("jane", "10.0.0.1"), true)
	}
	fill := func(n int) {
		for i := len(a.all); i < n; i++ {
			a.all[keyOf("test", fmt.Sprint(i))] = &failed{n: 1, until: now}
		}
	}
	fill(maxCounted)
	try("somebody who has to wait", Strangers("jane", "10.0.0.1"), false)
	for i := range freeAttemptsNetwork {
		try("another network", Strangers(fmt.Sprint("user-", i), "10.0.0.2"), true)
	}
	try("a network that has tried many names", Strangers("another", "10.0.0.2"), false)
	if n := len(a.all) - maxCounted; n != 1+freeAttemptsNetwork {
		t.Errorf("%d new counters, want one for the network and one for each username", n)
	}
	a.Succeeded(Strangers("eve", "10.0.0.3"))
	a.Undo(Strangers("eve", "10.0.0.3"))

	fill(2 * maxCounted)
	try("still somebody who has to wait", Strangers("jane", "10.0.0.1"), false)
	try("a new network", Strangers("jane", "10.0.0.4"), true) // jane has a counter already
	if len(a.all) != 2*maxCounted {
		t.Errorf("%d counters", len(a.all))
	}
	for range Free {
		try("a known browser", Known("b"), true)
	}
	try("a known browser with a limit", Known("b"), false)

	now = now.Add(maxWait + forgetAfter + time.Second)
	try("later", Strangers("jane", "10.0.0.1"), true)
	if len(a.all) != 3 {
		t.Errorf("%d counters are left", len(a.all))
	}
}

// Whoever has filled the memory from many networks gets no more attempts for one username than with an empty one.
func TestAttemptsForOneUsernameWithAFullMemory(t *testing.T) {
	checked := map[int]int{}
	for _, full := range []int{0, maxCounted, 2 * maxCounted} {
		now := time.Unix(1e9, 0)
		a := NewMemory(func() time.Time { return now })
		for i := range full {
			a.all[keyOf("test", fmt.Sprint(i))] = &failed{n: 1, until: now}
		}
		a.swept = now.Add(2 * time.Hour) // they all stay
		for i := range 5 * 3600 {
			if i%5 == 0 {
				now = now.Add(time.Second)
			}
			if a.Begin(Strangers("jane", fmt.Sprintf("2001:db8:1:%x::1", i))) == 0 {
				checked[full]++
			}
		}
	}
	if n := checked[0]; n < freeAttemptsAll || n > freeAttemptsAll+20 || checked[maxCounted] > n || checked[2*maxCounted] > n {
		t.Errorf("passwords that were checked in an hour, by the number of counters before: %v", checked)
	}
}

func TestNumberOfCountersForUsernames(t *testing.T) {
	all := map[key]bool{}
	for i := range 300_000 {
		all[Strangers(fmt.Sprint("user-", i), "")[1].key] = true
	}
	if len(all) > 1<<16 || len(all) < 1<<16-2000 {
		t.Errorf("%d counters for 300,000 usernames", len(all))
	}
}
