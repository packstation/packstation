package component

import (
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"
)

var start = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

// history is a registration together with every certificate that was issued for it.
type history struct {
	*testing.T
	c   Certificates
	now time.Time
	ids byte
}

func (h *history) issue(number, join int64) Certificate {
	h.ids++
	return Certificate{Number: number, Join: join, Fingerprint: Fingerprint{h.ids}}
}

func (h *history) join() Certificate {
	n, j := h.c.NextJoin(h.now)
	cert := h.issue(n, j)
	h.c.Joined(cert)
	return cert
}

func (h *history) renew() Certificate {
	n, j := h.c.NextRenewal(h.now)
	cert := h.issue(n, j)
	h.c.Renewal(cert)
	return cert
}

func (h *history) use(what string, cert Certificate, want bool) {
	h.Helper()
	before := h.c
	ok, changed := h.c.Use(cert, h.now)
	if ok != want {
		h.Errorf("%s: %v", what, ok)
	}
	if changed != (before != h.c) || !ok && changed {
		h.Errorf("%s: changed %v", what, changed)
	}
}

func TestRenewal(t *testing.T) {
	h := &history{T: t, now: start}
	h.use("before the first join", h.issue(0, 0), false)
	first := h.join()
	h.use("first", first, true)
	lost, second := h.renew(), h.renew()
	h.use("a renewal that was cancelled by the next one", lost, false)
	h.use("the first, while the renewal is not used", first, true)
	h.now = h.now.Add(24 * time.Hour)
	h.use("the first, a day later", first, true)
	h.use("the renewal", second, true)
	if h.c.Renewed != nil {
		t.Error("the renewal was used, but still counts as not used")
	}
	h.now = h.now.Add(Overlap - time.Second)
	h.use("the renewal again", second, true) // it does not make the ten minutes longer
	h.use("the previous one within the ten minutes", first, true)
	h.now = h.now.Add(time.Second)
	h.use("the previous one after them", first, false)
	third := h.renew()
	h.use("the renewal of the renewal", third, true)
	h.use("the one before the previous one", first, false)
	h.use("the previous one", second, true)
}

func TestJoinAgain(t *testing.T) {
	h := &history{T: t, now: start}
	first := h.join()
	current := h.renew()
	h.use("a renewal", current, true)
	h.use("the previous one within the ten minutes", first, true)
	renewed := h.renew()
	second := h.join()
	for _, old := range []Certificate{first, current, renewed} {
		h.use("from before the join", old, false)
	}
	h.use("from the join", second, true)
}

func TestOtherCertificates(t *testing.T) {
	h := &history{T: t, now: start}
	first := h.join()
	h.use("the same number, but another certificate", h.issue(first.Number, first.Join), false)
	h.renew()
	h.use("the number of the renewal, but another certificate", h.issue(h.c.Last, first.Join), false)
}

// restore continues with the certificates from a backup. That takes some time.
func (h *history) restore(backup Certificates) {
	h.c = backup
	h.now = h.now.Add(5 * time.Millisecond)
}

func TestRestore(t *testing.T) {
	h := &history{T: t, now: start}
	first := h.join()
	backup := h.c
	second := h.renew()
	h.use("second", second, true)
	third := h.renew()
	h.use("third", third, true)

	h.restore(backup)
	h.use("the newest one, which the backup does not know", third, true)
	h.use("an older one that the backup does not know", second, false)
	h.use("the one in the backup, within the ten minutes", first, true)
	h.now = h.now.Add(Overlap)
	h.use("the one in the backup, after them", first, false)

	fourth := h.renew()
	if fourth.Number <= third.Number {
		t.Errorf("the number %d may be used twice", fourth.Number)
	}
	h.use("a renewal after the restore", fourth, true)
	h.use("the one before", third, true)
}

func TestRestoreAndJoin(t *testing.T) {
	h := &history{T: t, now: start}
	h.join()
	backup := h.c
	second := h.renew()
	h.use("second", second, true)

	// The component joins again after the restore. Nothing from before can push it out.
	h.restore(backup)
	joined := h.join()
	h.use("from before the restore", second, false)
	h.use("from the join", joined, true)

	// It joined again before the restore. Its older certificate ends without the ten minutes.
	h.restore(backup)
	h.join()
	joined = h.renew()
	h.restore(backup)
	h.use("from before the join, which the backup does not know", second, true)
	h.use("from the join", joined, true)
	h.use("from before the join", second, false)
}

// The backup is from the ten minutes in which two certificates work. A join that it does not know ends both.
func TestRestoreDuringTheOverlap(t *testing.T) {
	h := &history{T: t, now: start}
	first := h.join()
	second := h.renew()
	h.use("second", second, true)
	backup := h.c
	joined := h.join()
	h.restore(backup)
	h.use("first", first, true)
	h.use("from the join", joined, true)
	h.use("first, after the join", first, false)
	h.use("second, after the join", second, false)
}

// The component joined again because its certificate was stolen, but the backup is from before that. The copy renews
// first and gets a higher number. The certificate from the join wins anyway, and the copy ends with its first use.
func TestCopyRenewsAfterARestore(t *testing.T) {
	for _, usedFirst := range []bool{false, true} {
		h := &history{T: t, now: start}
		stolen := h.join()
		backup := h.c
		joined := h.join()
		h.restore(backup)
		copied := h.renew()
		if usedFirst {
			h.use("the renewed copy, before the component calls", copied, true)
		}
		h.use("from the join", joined, true)
		h.use("the renewed copy", copied, false)
		h.use("the stolen one", stolen, false)
		if h.c.Last < copied.Number {
			h.Errorf("the number %d of the copy can be given out again", copied.Number)
		}
		next := h.renew()
		h.use("the renewal of the component", next, true)
		h.use("the renewed copy, after it", copied, false)
	}
}

// After a restore, somebody renews an older certificate of the same join first. That can be the component or a copy, and
// nothing tells them apart. The other one is refused, which is recorded, and joins again.
func TestTheFirstRenewalAfterARestoreWins(t *testing.T) {
	h := &history{T: t, now: start}
	h.join()
	backup := h.c
	second := h.renew()
	h.restore(backup)
	renewed := h.renew()
	h.use("one that the backup does not know", second, false)
	h.use("the renewal", renewed, true)
	h.use("from a join", h.join(), true)
	h.use("the renewal, after the join", renewed, false)
}

// The CA was replaced, but the key of the old one was stolen, and the thief can choose the numbers.
func TestEndedCertificates(t *testing.T) {
	h := &history{T: t, now: start}
	old := h.join()
	h.c = Certificates{Last: h.c.Last, Ended: true}
	h.use("from before", old, false)
	h.use("a forged one", h.issue(old.Number+50, old.Number+50), false)
	joined := h.join()
	h.use("from the next join", joined, true)
	h.use("a renewal after it", h.renew(), true)
}

// The backup is from before the first join. That looks the same, but the certificate is good.
func TestRestoreFromBeforeTheFirstJoin(t *testing.T) {
	h := &history{T: t, now: start}
	backup := h.c
	first := h.join()
	h.restore(backup)
	h.use("from the first join", first, true)
}

func TestFingerprintText(t *testing.T) {
	var f Fingerprint
	text, _ := Fingerprint{1, 2, 31: 3}.MarshalText()
	if err := f.UnmarshalText(text); err != nil || f != (Fingerprint{1, 2, 31: 3}) {
		t.Errorf("%s: %v, %v", text, f, err)
	}
	for _, bad := range []string{"", "01", string(text) + "00", "x" + string(text[1:])} {
		if err := f.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

func TestCancelledRenewalAfterARestore(t *testing.T) {
	h := &history{T: t, now: start}
	h.join()
	backup := h.c
	h.restore(backup)
	cancelled, used := h.renew(), h.renew()
	h.use("cancelled after the restore", cancelled, false)
	h.use("the one that counts", used, true)
}

// A copy from before a join has got a higher number than the join, because the database forgot both.
func TestTwoRestores(t *testing.T) {
	h := &history{T: t, now: start}
	stolen := h.join()
	backup := h.c
	copied := h.renew()
	h.use("the renewed copy", copied, true)
	h.restore(backup)
	joined := h.join()
	h.restore(backup)
	h.use("from the join", joined, true)
	for _, old := range []Certificate{stolen, copied} {
		h.use("from before the join", old, false)
	}
}

// Numbers from a clock that was ahead do not come again after it was set right.
func TestClockSetBack(t *testing.T) {
	h := &history{T: t, now: start.AddDate(1, 0, 0)}
	first := h.join()
	h.now = start
	second := h.renew()
	if second.Number != first.Number+1 {
		t.Errorf("%d comes after %d", second.Number, first.Number)
	}
	h.use("the renewal", second, true)
	h.use("from a join", h.join(), true)
}

// Many random histories of a component and a thief who copies its certificates, with lost answers and restores.
// After the first use of a join, nothing from before it works, and without the thief the component is never locked out.
func TestRandomHistories(t *testing.T) {
	type owned struct {
		Certificate
		joined int // counts the joins in their true order, which the code cannot know
	}
	uses := 0
	for seed := range uint64(100_000) {
		r := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // the same histories every time
		var c Certificates
		var backups []Certificates
		var mine *owned
		var stolen []owned
		now, id, joins, used, thief := start, uint32(0), 0, 0, false
		issue := func(number, join int64, joined int) owned {
			id++
			o := owned{Certificate{Number: number, Join: join}, joined}
			binary.BigEndian.PutUint32(o.Fingerprint[:], id)
			return o
		}
		renew := func(o owned) owned {
			number, join := c.NextRenewal(now)
			n := issue(number, join, o.joined)
			c.Renewal(n.Certificate)
			return n
		}
		call := func() bool {
			ok, _ := c.Use(mine.Certificate, now)
			if ok {
				uses++
				used = max(used, mine.joined)
			} else if !thief {
				t.Fatalf("history %d: locked out without a thief: %+v", seed, c)
			}
			return ok
		}
		for range 14 {
			now = now.Add(time.Duration(r.IntN(3)) * time.Millisecond) // often the same one
			switch r.IntN(9) {
			case 0:
				number, join := c.NextJoin(now)
				joins++
				o := issue(number, join, joins)
				c.Joined(o.Certificate)
				mine, used = &o, joins
			case 1, 2:
				if mine != nil && call() && *c.Current == mine.Certificate {
					if o := renew(*mine); r.IntN(3) > 0 { // else the answer is lost
						mine = &o
					}
				}
			case 3:
				backups = append(backups, c)
			case 4:
				if len(backups) > 0 {
					c, used = backups[r.IntN(len(backups))], 0
					now = now.Add(5 * time.Millisecond)
				}
			case 5:
				if mine != nil {
					stolen = append(stolen, *mine)
				}
			case 6, 7:
				if len(stolen) == 0 {
					continue
				}
				o := stolen[r.IntN(len(stolen))]
				if ok, _ := c.Use(o.Certificate, now); !ok {
					continue
				}
				thief = true
				if o.joined < used {
					t.Fatalf("history %d: a copy from before a join works after it: %+v", seed, c)
				}
				if *c.Current == o.Certificate {
					stolen = append(stolen, renew(o))
				}
			case 8:
				now = now.Add(Overlap)
				if mine != nil {
					call()
				}
			}
		}
	}
	if uses < 100_000 {
		t.Errorf("the component was accepted only %d times, so this tests nothing", uses)
	}
}
