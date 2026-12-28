package acceptance

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

func TestTheAuditTrailCannotBeChanged(t *testing.T) {
	newPerson(t, "auditor") // leaves an event
	events := call(t, admin, "GET", "/api/v1/events", nil).want(t, http.StatusOK).items()
	if len(events) == 0 {
		t.Fatal("a new grant leaves no event")
	}
	id, _ := events[0].(map[string]any)["id"].(string)
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, path := range []string{"/api/v1/events", "/api/v1/events/" + id} {
			if r := send(t, admin.token(), method, path, map[string]any{}); r.status != http.StatusNotFound && r.status != http.StatusMethodNotAllowed {
				t.Errorf("%s %s answers %d", method, path, r.status)
			}
		}
	}
}

func TestEveryActionIsRecordedWithThePersonWhoDidIt(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	recipient := member(group)
	events := func(who person, query string) int {
		t.Helper()
		return len(call(t, admin, "GET", "/api/v1/events?limit=200&actor_id="+who.id(t)+"&"+query, nil).want(t, http.StatusOK).items())
	}
	recorded := func(what string, who person, query string, act func()) {
		t.Helper()
		before := events(who, query)
		act()
		if events(who, query) == before {
			t.Errorf("%s leaves no event with this person", what)
		}
	}
	ready := func() string {
		id := upload(t, uploader, content(verdictClean))
		reach(t, releaser, id, "PENDING_RELEASE")
		return id
	}

	recorded("a new submission", uploader, "result=ok", func() { create(t, uploader, "a.pdf") })
	first, second, third := ready(), ready(), ready()
	recorded("a release", releaser, "result=ok&submission_id="+first, func() {
		release(t, releaser, first, audience(group)).want(t, http.StatusAccepted)
	})
	recorded("a rejection", releaser, "result=ok&submission_id="+second, func() {
		call(t, releaser, "POST", "/api/v1/submissions/"+second+"/reject", map[string]any{"reason": "No"}).want(t, http.StatusOK)
	})
	recorded("a cancellation", uploader, "result=ok&submission_id="+third, func() {
		call(t, uploader, "POST", "/api/v1/submissions/"+third+"/cancel", nil).want(t, http.StatusOK)
	})
	rel := reach(t, releaser, first, "RELEASED").str("release_id")
	recorded("a download", recipient, "release_id="+rel, func() { download(t, recipient, rel).want(t, http.StatusOK) })
	recorded("a refused download", releaser, "result=refused&release_id="+rel, func() { download(t, releaser, rel).want(t, http.StatusForbidden) })
	recorded("a revocation", releaser, "result=ok&release_id="+rel, func() {
		call(t, releaser, "POST", "/api/v1/releases/"+rel+"/revoke", map[string]any{"reason": "No"}).want(t, http.StatusOK)
	})
}

// A grant can be deleted. Afterwards only the audit trail says who had which role.
func TestTheAuditTrailSaysWhoGotWhichRole(t *testing.T) {
	boss, group := newPerson(t, "admin"), unique("group")
	id := call(t, boss, "POST", "/api/v1/grants", map[string]any{"role": "releaser", "group": group}).want(t, http.StatusCreated).str("id")
	call(t, boss, "DELETE", "/api/v1/grants/"+id, nil).want(t, http.StatusNoContent)
	events := call(t, admin, "GET", "/api/v1/events?actor_id="+boss.id(t), nil).want(t, http.StatusOK).items()
	if len(events) != 2 {
		t.Fatalf("%d events for a new and a deleted grant, want 2", len(events))
	}
	for _, e := range events {
		details, _ := e.(map[string]any)["details"].(map[string]any)
		if details["role"] != "releaser" || details["group"] != group {
			t.Errorf("the event does not name role and group: %v", e)
		}
	}
}

func TestAnAuditorFindsOutWhoDidWhatFromWhere(t *testing.T) {
	uploader, auditor := newPerson(t, "submitter"), newPerson(t, "auditor")
	name := unique("contract") + ".pdf"
	// Anyone can send this header. It counts only when it comes from a proxy that the configuration names.
	id := call(t, uploader, "POST", "/api/v1/submissions", map[string]any{"filename": name}, "X-Forwarded-For", "203.0.113.9").want(t, http.StatusCreated).str("id")

	found := call(t, auditor, "GET", "/api/v1/users?q="+url.QueryEscape(uploader.name), nil).want(t, http.StatusOK).items()
	if len(found) != 1 || found[0].(map[string]any)["id"] != uploader.id(t) {
		t.Fatalf("the auditor searched for %s and found %v", uploader.name, found)
	}
	events := call(t, auditor, "GET", "/api/v1/events?actor_id="+uploader.id(t)+"&submission_id="+id, nil).want(t, http.StatusOK).items()
	if len(events) != 1 {
		t.Fatalf("%d events for a new submission, want 1", len(events))
	}
	e := events[0].(map[string]any)
	if e["filename"] != name || e["client_id"] != clientID {
		t.Errorf("the event does not say which file and which application: %v", e)
	}
	if ip, _ := e["source_ip"].(string); !net.ParseIP(ip).IsLoopback() {
		t.Errorf("source_ip is %q, want the address of this computer", ip)
	}
}

func TestAnEventNamesTheUserItIsAbout(t *testing.T) {
	need(t, "getEvent", "addGroupMember")
	boss, auditor, someone := newPerson(t, "admin"), newPerson(t, "auditor"), newPerson(t, "submitter")
	group := call(t, boss, "POST", "/api/v1/groups", map[string]any{"name": "local:" + unique("team")}).want(t, http.StatusCreated).str("id")
	call(t, boss, "POST", "/api/v1/groups/"+group+"/members", map[string]any{"user_id": someone.id(t)}).want(t, http.StatusCreated)
	call(t, boss, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "user_id": someone.id(t)}).want(t, http.StatusCreated)

	for _, action := range []string{"group.add_member", "grant.create"} {
		events := call(t, auditor, "GET", "/api/v1/events?actor_id="+boss.id(t)+"&action="+action, nil).want(t, http.StatusOK).items()
		if len(events) != 1 {
			t.Fatalf("%s: %d events, want 1", action, len(events))
		}
		listed, _ := events[0].(map[string]any)
		id, _ := listed["id"].(string)
		one := call(t, auditor, "GET", "/api/v1/events/"+id, nil).want(t, http.StatusOK)
		if one.str("about.id") != someone.id(t) || one.str("about.name") != someone.name {
			t.Errorf("%s is about %v, want %s", action, one.at("about"), someone.name)
		}
		got := map[string]any{}
		if err := json.Unmarshal(one.body, &got); err != nil || !reflect.DeepEqual(got, listed) {
			t.Errorf("%s: alone it is %v, in the list %v", action, got, listed)
		}
		call(t, newPerson(t, "submitter"), "GET", "/api/v1/events/"+id, nil).want(t, http.StatusForbidden)
	}
}
