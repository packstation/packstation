package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCheckFileModifiedAt(t *testing.T) {
	if wrong := checkFileModifiedAt(nil); len(wrong) != 0 {
		t.Fatalf("nil: %v", wrong)
	}
	for name, tt := range map[string]struct {
		raw  string
		want string // empty: expect a field error
	}{
		"past":                 {"1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z"},
		"far future":           {"2500-06-15T12:00:00Z", "2500-06-15T12:00:00Z"},
		"offset normalized":    {"2026-12-20T14:30:00+02:00", "2026-12-20T12:30:00Z"},
		"year 1 boundary":      {"0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z"},
		"year 9999 boundary":   {"9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"},
		"offset into year 1":   {"0000-12-31T20:00:00-05:00", "0001-01-01T01:00:00Z"},
		"year 0":               {"0000-01-01T00:00:00Z", ""},
		"offset into year 0":   {"0001-01-01T00:00:00+05:00", ""},
		"offset into year 10k": {"9999-12-31T23:59:59-10:00", ""},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := time.Parse(time.RFC3339Nano, tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			wrong := checkFileModifiedAt(&parsed)
			if tt.want == "" {
				if len(wrong) != 1 || wrong[0].Field != "file_modified_at" {
					t.Fatalf("got %v, want a field error on file_modified_at", wrong)
				}
				return
			}
			if len(wrong) != 0 {
				t.Fatalf("got %v, want no error", wrong)
			}
			if got := parsed.Format(time.RFC3339Nano); got != tt.want || parsed.Location() != time.UTC {
				t.Errorf("got %s (%s), want %s (UTC)", got, parsed.Location(), tt.want)
			}
		})
	}
}

func TestFileModifiedAt(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	call(t, s, "ada:staff", "GET", "/api/v1/me", "")

	post := func(body string, headers ...string) answer {
		t.Helper()
		return call(t, s, "ada:staff", "POST", submissions, body, headers...)
	}

	for name, value := range map[string]string{
		"not a time":      `"yesterday"`,
		"number":          `12345`,
		"year 0":          `"0000-01-01T00:00:00Z"`,
		"five digit year": `"9999-12-31T23:59:59-10:00"`,
	} {
		a := post(fmt.Sprintf(`{"filename":"a.zip","file_modified_at":%s}`, value), "Idempotency-Key", "k")
		if expect(t, name, a, 422, "invalid"); fieldsOf(a) != "file_modified_at" {
			t.Errorf("%s: %s", name, a.Body)
		}
	}
	if n := s.value("SELECT count(*) FROM submissions"); n != "0" {
		t.Fatalf("%s files were registered", n)
	}

	// Past, future, offset (stored as UTC), null, and omitted all work.
	upload := func(body string, want any, headers ...string) string {
		t.Helper()
		a := post(body, headers...)
		expect(t, "create "+body, a, 201, "")
		if got, ok := a.body["file_modified_at"]; !ok || got != want {
			t.Fatalf("create %s: got %v (%t), want %v", body, got, ok, want)
		}
		id := text(a, "id")
		put := call(t, s, "ada:staff", "PUT", contentOf(id), "data")
		expect(t, "upload "+id, put, 200, "")
		if got, ok := put.body["file_modified_at"]; !ok || got != want {
			t.Errorf("upload %s: got %v (%t), want %v", id, got, ok, want)
		}
		return id
	}

	withDate := upload(fmt.Sprintf(`{"filename":"offset.zip","requested_audience":%s,"file_modified_at":"2026-12-20T14:30:00+02:00"}`, toStaff), "2026-12-20T12:30:00Z")
	past := upload(fmt.Sprintf(`{"filename":"old.zip","requested_audience":%s,"file_modified_at":"1999-12-31T23:59:59Z"}`, toStaff), "1999-12-31T23:59:59Z")
	future := upload(fmt.Sprintf(`{"filename":"future.zip","requested_audience":%s,"file_modified_at":"2099-05-01T12:00:00Z"}`, toStaff), "2099-05-01T12:00:00Z")
	withNull := upload(fmt.Sprintf(`{"filename":"null.zip","requested_audience":%s,"file_modified_at":null}`, toStaff), nil)
	omitted := upload(fmt.Sprintf(`{"filename":"none.zip","requested_audience":%s}`, toStaff), nil)

	wantByID := map[string]any{
		withDate: "2026-12-20T12:30:00Z",
		past:     "1999-12-31T23:59:59Z",
		future:   "2099-05-01T12:00:00Z",
		withNull: nil,
		omitted:  nil,
	}

	// Visible on single and list submission endpoints for both uploader and releaser.
	for _, who := range []string{"ada:staff", "bob:leads"} {
		for id, want := range wantByID {
			if got, ok := s.read(who, id)["file_modified_at"]; !ok || got != want {
				t.Errorf("%s read %s: got %v (%t), want %v", who, id, got, ok, want)
			}
		}
		for _, item := range call(t, s, who, "GET", submissions, "").items() {
			one := item.(map[string]any)
			id := one["id"].(string)
			if want, known := wantByID[id]; known {
				if got, ok := one["file_modified_at"]; !ok || got != want {
					t.Errorf("%s list %s: got %v (%t), want %v", who, id, got, ok, want)
				}
			}
		}
	}

	// Not recorded in audit_events.details.
	if got := s.value("SELECT coalesce(details::text, '') FROM audit_events WHERE submission_id = $1 AND action = 'submission.create'", withDate); strings.Contains(got, "file_modified_at") {
		t.Errorf("audit details unexpectedly contain file_modified_at: %s", got)
	}

	// Released files expose file_modified_at to recipients on single and list release endpoints.
	for range 5 {
		s.scan("CLEAN")
	}
	for _, id := range []string{withDate, withNull} {
		expect(t, "release "+id, s.release("bob:leads", id, toStaff, ""), 202, "")
		s.copied(id, "RELEASED")
	}
	relWithDate, relWithNull := s.newest(withDate), s.newest(withNull)
	wantRelease := map[string]any{relWithDate: "2026-12-20T12:30:00Z", relWithNull: nil}
	for relID, want := range wantRelease {
		a := call(t, s, "eve:staff", "GET", releases+"/"+relID, "")
		expect(t, "recipient read "+relID, a, 200, "")
		if got, ok := a.body["file_modified_at"]; !ok || got != want {
			t.Errorf("recipient read %s: got %v (%t), want %v", relID, got, ok, want)
		}
	}
	for _, item := range call(t, s, "eve:staff", "GET", releases+"?received=true", "").items() {
		one := item.(map[string]any)
		relID := one["id"].(string)
		if want, known := wantRelease[relID]; known {
			if got, ok := one["file_modified_at"]; !ok || got != want {
				t.Errorf("recipient list %s: got %v (%t), want %v", relID, got, ok, want)
			}
		}
	}

	// Idempotency-Key: same body replays 201; another date or missing date returns 409; earlier 422s did not consume "k".
	bodyA := `{"filename":"idem.zip","file_modified_at":"2026-12-20T12:30:00Z"}`
	first := post(bodyA, "Idempotency-Key", "k")
	expect(t, "first with key", first, 201, "")
	again := post(bodyA, "Idempotency-Key", "k")
	if again.Code != 201 || text(again, "id") != text(first, "id") || again.body["file_modified_at"] != "2026-12-20T12:30:00Z" {
		t.Errorf("replay: %d %s", again.Code, again.Body)
	}
	expect(t, "another date", post(`{"filename":"idem.zip","file_modified_at":"2026-12-21T12:30:00Z"}`, "Idempotency-Key", "k"), 409, "idempotency_key_reused")
	expect(t, "without date", post(`{"filename":"idem.zip"}`, "Idempotency-Key", "k"), 409, "idempotency_key_reused")
}
