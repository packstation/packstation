package ui

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// A user and a group can have the same name. If it was only typed, the page asks which one is meant, wherever both can be chosen.
func TestUserAndGroupWithOneName(t *testing.T) {
	const group, ask = `200 {"items":[{"name":"bo","display_name":null,"seen":true}],"next_cursor":null}`, "Choose one from the list"
	username, called := grants(`{"id":"usr_3","name":"Bo Smith","username":"bo","source":"https://sso"}`), grants(`{"id":"usr_3","name":"Bo","username":"b.smith","source":"https://sso"}`)

	for name, users := range map[string]string{"username": username, "name": called, "only the group": noGrants} {
		alone := users == noGrants

		answers := releaseAnswers()
		answers[findGroups], answers[findUsers] = group, users
		h, f, _ := newUI(t, answers)
		w := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience": "bo", "audience_chosen": ""}))
		body := sent(t, f, releaseIt)
		if (w.Code == http.StatusSeeOther) != alone || (body != nil) != alone || strings.Contains(text(w), ask) == alone {
			t.Errorf("release, %s: %d, sent %v", name, w.Code, body)
		}
		if got, _ := json.Marshal(body["audience"]); alone && string(got) != `{"groups":["bo"],"uploader":false,"users":[]}` {
			t.Errorf("release, %s: sent %s", name, got)
		}

		const members = "/api/v1/groups/grp_1/members"
		h, f, _ = newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, "GET /api/v1/groups/grp_1": "200 " + teamGroup + `,"used_by":[]}`, "GET " + members: noGrants, listGrants: noGrants,
			"POST " + members: "201 {}", findGroups: group, findUsers: users,
		})
		w = send(h, "/access/groups/grp_1/members", values(t, "who=bo"))
		if got := f.changes(); (got != "") != alone || strings.Contains(text(w), ask) == alone || alone && !strings.Contains(got, `{"group":"bo"}`) {
			t.Errorf("group, %s: %d, sent %q", name, w.Code, got)
		}

		h, f = assignUI(t, noGrants)
		f.answers[findGroups], f.answers[findUsers] = group, users
		w = assigned(t, h, "role=releaser&limit=some&from=bo")
		if got := f.changes(); (got != "") != alone || strings.Contains(text(w), ask) == alone || alone && !strings.Contains(got, `"bo"`) {
			t.Errorf("role, %s: %d, sent %q", name, w.Code, got)
		}
	}
}

// The rule for releases to the releaser and the evaluation change while the form is open. The form comes back with the new rule.
func TestReleaseToSelfChangesMeanwhile(t *testing.T) {
	for name, c := range map[string]struct{ before, after [2]string }{
		"both off":     {[2]string{"true", "true"}, [2]string{"false", "false"}},
		"both on":      {[2]string{"false", "false"}, [2]string{"true", "true"}},
		"only by name": {[2]string{"false", "true"}, [2]string{"true", "false"}},
		"only groups":  {[2]string{"true", "false"}, [2]string{"false", "true"}},
	} {
		answers := allowing(c.before[0], c.before[1])
		h, f, _ := newUI(t, answers)
		page := ask(h, "GET", "/files/sub_1?release").Body.String()
		in := aRelease(nil)
		in["audience_chosen"] = []string{pickedGroup("research")}
		if c.before[0] == "true" {
			has(t, name, page, `data-title="Rob"`)
			in["audience_chosen"] = append(in["audience_chosen"], `{"id":"usr_9","title":"Rob"}`)
		}
		answers[oneFile] = strings.NewReplacer("evl_1", "evl_2", "policy-17", "policy-18").Replace(allowing(c.after[0], c.after[1])[oneFile])
		w := send(h, "/files/sub_1/release", in)
		if w.Code != http.StatusConflict || sent(t, f, releaseIt) != nil {
			t.Errorf("%s: status %d", name, w.Code)
		}
		page = w.Body.String()
		has(t, name, page, "the policy has changed", `data-title="Research"`)
		for part, want := range map[string]bool{`data-in="others"`: c.after[0] == "false", itself: c.after[0] == "false", "data-not-by-group": c.after[1] == "false"} {
			if strings.Contains(page, part) != want {
				t.Errorf("%s: %s is there: %v", name, part, !want)
			}
		}
	}
}
