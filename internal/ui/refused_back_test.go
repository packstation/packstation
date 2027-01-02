package ui

import (
	"net/http"
	"strings"
	"testing"
)

// A release is refused, so the form stands at the address it was sent to. Then something fails that the form cannot show. The way
// back leads to the form and not to a page that does not exist.
func TestBackToRefusedForm(t *testing.T) {
	answers := releaseAnswers()
	h, _, _ := newUI(t, answers)
	in := aRelease(map[string]string{"audience_chosen": "", "reason": "Checked by hand"})
	if w := send(h, "/files/sub_1/release", in); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), ">Checked by hand</textarea>") {
		t.Errorf("status %d, or the reason is gone", w.Code)
	}

	for what, want := range map[string]string{
		"release": "/files/sub_1?release#release", "reject": "/files/sub_1?reject", "revoke": "/files/sub_1?revoke",
		"withdraw": "/files/sub_1?withdraw", "confirm": "/files/sub_1?confirm", "retry": "/files/sub_1",
	} {
		w := ask(h, "GET", "/files/sub_1/"+what)
		if got := w.Header().Get("Location"); w.Code != http.StatusSeeOther || got != want {
			t.Errorf("%s: %d, leads to %q", what, w.Code, got)
		}
	}
	if got := ask(h, "GET", "/files/..%2F..%2Fevil.example/release").Header().Get("Location"); got != "/files/..%2F..%2Fevil.example?release#release" {
		t.Errorf("leads to %q", got)
	}
}
