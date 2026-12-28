package component

import (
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
	n, j := h.c.NextJoin()
	cert := h.issue(n, j)
	h.c.Joined(cert)
	return cert
}

func (h *history) renew() Certificate {
	n, j := h.c.NextRenewal()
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

// restore continues with the certificates from a backup, as packstation restored does.
func (h *history) restore(backup Certificates) {
	backup.ForgottenAfter = backup.Last
	backup.Last += 1000
	backup.ForgottenTo = backup.Last
	h.c = backup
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
	if fourth.Number <= third.Number+100 {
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
	h.c = backup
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
		next := h.renew()
		h.use("the renewal of the component", next, true)
		h.use("the renewed copy, after it", copied, false)
	}
}

// A renewal that was not used yet stays valid if an older certificate from the same join turns up after a restore.
func TestRenewalOutlastsAForgottenCertificate(t *testing.T) {
	h := &history{T: t, now: start}
	h.join()
	backup := h.c
	second := h.renew()
	h.restore(backup)
	renewed := h.renew()
	h.use("one that the backup does not know", second, true)
	h.use("the renewal", renewed, true)
}

func TestLastForgottenNumber(t *testing.T) {
	h := &history{T: t, now: start}
	first := h.join()
	h.restore(h.c)
	h.renew()
	h.use("the last number that can be forgotten", h.issue(h.c.ForgottenTo, first.Join), true)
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

// A backup was restored, but packstation restored was not run.
func TestRestoreWithoutSayingSo(t *testing.T) {
	h := &history{T: t, now: start}
	h.join()
	backup := h.c
	h.renew()
	third := h.renew()
	h.c = backup
	h.use("a number that was never given out", third, true)
	if next := h.renew(); next.Number <= third.Number {
		t.Errorf("the number %d was given out twice", next.Number)
	}
}
