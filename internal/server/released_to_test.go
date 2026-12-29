package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The uploader sees for whom their file was released, but no other user by name, and only they see it.
func TestReleasedTo(t *testing.T) {
	s := newScanning(t)
	ada, eve, kim := s.user("ada:staff"), s.user("eve:staff"), s.user("kim:other")
	expect(t, "display name", call(t, s, admin, "POST", "/api/v1/groups", `{"name":"lab/7","display_name":"Laboratory"}`), 201, "")
	// got returns released_to of a file in the list and by itself, which have to be the same.
	got := func(who, submission string) string {
		t.Helper()
		one, there := s.read(who, submission)["released_to"]
		var listed any
		a := call(t, s, who, "GET", submissions, "")
		for _, item := range a.body["items"].([]any) {
			if item := item.(map[string]any); item["id"] == submission {
				listed = item["released_to"]
				if _, too := item["released_to"]; too != there {
					t.Errorf("%s: in the list %t, by itself %t", who, too, there)
				}
			}
		}
		if fmt.Sprint(one) != fmt.Sprint(listed) {
			t.Errorf("%s: %v, but in the list %v", who, one, listed)
		}
		if !there {
			return "missing"
		}
		return shownTo(one)
	}

	waiting := s.waiting("CLEAN")
	if who, other := got("ada:staff", waiting), got("bob:leads", waiting); who != "null" || other != "missing" {
		t.Errorf("before the release: %s, for a releaser %s", who, other)
	}

	for i, tt := range []struct{ audience, want string }{
		{`{"uploader":true}`, "uploader"},
		{`{"groups":["staff","lab/7"]}`, "staff Laboratory"}, // ada is in staff, and the group says so
		{fmt.Sprintf(`{"users":[%q]}`, ada), "uploader"},
		{fmt.Sprintf(`{"users":[%q,%q]}`, eve, kim), "2 others"},
		{fmt.Sprintf(`{"uploader":true,"users":[%q,%q,%q],"groups":["staff"]}`, ada, eve, kim), "uploader staff 2 others"},
	} {
		release, id := s.publish(fmt.Sprint("file-", i), "data", tt.audience, "")
		if who := got("ada:staff", id); who != tt.want {
			t.Errorf("%s: %s, want %s", tt.audience, who, tt.want)
		}
		if other := got("bob:leads", id); other != "missing" {
			t.Errorf("%s: a releaser gets %s", tt.audience, other)
		}
		for _, path := range []string{submissions, submissions + "/" + id, releases} {
			if text := call(t, s, "ada:staff", "GET", path, "").Body.String(); strings.Contains(text, eve) || strings.Contains(text, kim) || strings.Contains(text, `"eve"`) {
				t.Errorf("%s names others: %s", path, text)
			}
		}
		// The release has the same for the uploader, if they are in its audience, and nothing for others.
		a := call(t, s, "ada:staff", "GET", releases+"/"+release, "")
		if tt.want == "2 others" {
			expect(t, "release for others", a, 404, "not_found")
		} else if to := shownTo(a.body["released_to"]); a.Code != 200 || to != tt.want || a.body["audience"] != nil {
			t.Errorf("%s: release %d %s, want %s", tt.audience, a.Code, to, tt.want)
		}
		if a := call(t, s, "bob:leads", "GET", releases+"/"+release, ""); a.Code != 200 || a.body["audience"] == nil || strings.Contains(a.Body.String(), "released_to") {
			t.Errorf("%s: releaser %d %s", tt.audience, a.Code, a.Body)
		}
	}
	other, _ := s.publish("b", "data", toStaff, "")
	if a := call(t, s, "eve:staff", "GET", releases+"/"+other, ""); a.Code != 200 || strings.Contains(a.Body.String(), "released_to") {
		t.Errorf("recipient: %d %s", a.Code, a.Body)
	}
}

// It is about the newest release, whatever its status is.
func TestReleasedToAfterTheEnd(t *testing.T) {
	s := newScanning(t)
	to := func(submission string) string { return shownTo(s.read("ada:staff", submission)["released_to"]) }
	first, id := s.expired()
	if got := to(id); got != "staff" {
		t.Errorf("expired: %s", got)
	}
	expect(t, "release again", s.again("bob:leads", id, `{"groups":["leads"]}`, ""), 202, "")
	if got := to(id); got != "staff" {
		t.Errorf("before the copy is ready: %s", got)
	}
	s.copied(id, "RELEASED")
	if got := to(id); got != "leads" {
		t.Errorf("released again: %s", got)
	}
	if a := call(t, s, "ada:staff", "GET", releases+"/"+first, ""); shownTo(a.body["released_to"]) != "staff" {
		t.Errorf("the first release: %d %s", a.Code, a.Body)
	}
	s.finish(s.restore())
	if got := to(id); got != "leads" {
		t.Errorf("paused: %s", got)
	}
	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+s.newest(id)+"/revoke", `{"reason":"No"}`), 200, "")
	if got := to(id); got != "leads" {
		t.Errorf("revoked: %s", got)
	}
}

func shownTo(field any) string {
	if field == nil {
		return "null"
	}
	var to struct {
		Uploader bool `json:"uploader"`
		Groups   []struct {
			Name    string  `json:"name"`
			Display *string `json:"display_name"`
		} `json:"groups"`
		Others int `json:"other_people"`
	}
	data, _ := json.Marshal(field)
	if err := json.Unmarshal(data, &to); err != nil {
		return err.Error()
	}
	var parts []string
	if to.Uploader {
		parts = append(parts, "uploader")
	}
	for _, g := range to.Groups {
		if g.Display != nil {
			g.Name = *g.Display
		}
		parts = append(parts, g.Name)
	}
	if to.Others > 0 {
		parts = append(parts, fmt.Sprint(to.Others, " others"))
	}
	return strings.Join(parts, " ")
}
