package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/database/dbtest"
)

const (
	toSelfAllowed  = "releaseToSelf: true\n"
	inGroupAllowed = "releaserInGroupCanDownload: true\n"
)

func toUsers(ids ...string) string { return fmt.Sprintf(`{"users":["%s"]}`, strings.Join(ids, `","`)) }

// gets checks that somebody can download a release, or that they cannot. The two lists have to say the same.
func (s scanning) gets(what, who, id string, want bool) {
	s.Helper()
	got := call(s.T, s, who, "GET", download(id), "").Code
	listed := strings.Contains(names(call(s.T, s, who, "GET", releases+"?received=true", ""), "id"), id)
	active := strings.Contains(names(call(s.T, s, who, "GET", releases+"?downloadable=true", ""), "id"), id)
	if got == 200 != want || got != 200 && got != 403 && got != 404 || listed != want || active != want {
		s.Errorf("%s, %s: download %d, received %t, downloadable %t, want %t", what, who, got, listed, active, want)
	}
	if one := call(s.T, s, who, "GET", releases+"/"+id, ""); one.Code == 200 && one.body["downloadable"] != want {
		s.Errorf("%s, %s: the release says downloadable: %v", what, who, one.body["downloadable"])
	}
}

func (s scanning) newRelease(who, file, audience string) (id string) {
	s.Helper()
	expect(s.T, "release", s.release(who, file, audience, ""), 202, "")
	s.copied(file, "RELEASED")
	return s.newest(file)
}

// Without the setting, nobody can name themselves, whatever their role is.
func TestReleaseToSelf(t *testing.T) {
	s := newScanning(t)
	s.grant(s.ownRole(), "self", "")
	s.grant("security_officer", "guard", "")
	bob, eve, root, sam := s.user("bob:leads"), s.user("eve:staff"), s.user(admin), s.user("sam:guard")
	twin := s.user("twin:other")
	signIn(t, s.db, "bob", "bob@example.org")
	signIn(t, s.db, "twin", "Bob@example.org")
	robot := newAccount(t, s, "robot")
	s.exec("UPDATE service_accounts SET responsible_users = $1", []string{bob})

	file := s.waiting("CLEAN")
	for name, tt := range map[string]struct{ who, audience, fields, users string }{
		"the account":           {"bob:leads", toUsers(eve, bob), "audience.users[1]", bob},
		"with a group":          {"bob:leads", fmt.Sprintf(`{"groups":["staff","leads"],"users":[%q]}`, bob), "audience.users[0]", bob},
		"the same address":      {"bob:leads", toUsers(twin), "audience.users[0]", twin},
		"a service account":     {"bob:leads", toUsers(robot, eve), "audience.users[0]", robot},
		"an admin":              {admin, toUsers(root), "audience.users[0]", root},
		"a security officer":    {"sam:guard", toUsers(sam), "audience.users[0]", sam},
		"with own uploads":      {"bob:self", toUsers(bob), "audience.users[0]", bob}, // the file is not one
		"the address, reversed": {"twin:leads", toUsers(bob), "audience.users[0]", bob},
	} {
		a := s.release(tt.who, file, tt.audience, "")
		expect(t, name, a, 422, "release_to_self")
		if got := fieldsOf(a); got != tt.fields {
			t.Errorf("%s: fields %q, want %q", name, got, tt.fields)
		}
		if got := s.value("SELECT concat_ws(' ', action, result, details->'release_to_self'->>0, jsonb_array_length(details->'release_to_self'), evaluation_id IS NOT NULL) FROM audit_events WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1", file); got != "submission.release refused "+tt.users+" 1 t" {
			t.Errorf("%s: event %s", name, got)
		}
		if got := s.state(file); got != "PENDING_RELEASE" {
			t.Fatalf("%s: %s", name, got)
		}
	}
	if f := s.read("bob:leads", file); f["release_to_self"] != false || f["releaser_in_group_can_download"] != false {
		t.Errorf("the form: %v %v", f["release_to_self"], f["releaser_in_group_can_download"])
	}
	if f := s.read("ada:staff", file); f["release_to_self"] != nil || f["releaser_in_group_can_download"] != nil {
		t.Errorf("for the uploader: %v %v", f["release_to_self"], f["releaser_in_group_can_download"])
	}
	s.gets("somebody else", "eve:staff", s.newRelease("bob:leads", file, toUsers(eve)), true)

	// The setting for groups changes nothing here, and this one nothing for groups.
	s.policy(byHand + inGroupAllowed)
	file = s.waiting("CLEAN")
	expect(t, "with the other setting", s.release("bob:leads", file, toUsers(bob), ""), 422, "release_to_self")
	s.policy(byHand + toSelfAllowed)
	file = s.waiting("CLEAN")
	if f := s.read("bob:leads", file); f["release_to_self"] != true || f["releaser_in_group_can_download"] != false {
		t.Errorf("the form: %v %v", f["release_to_self"], f["releaser_in_group_can_download"])
	}
	id := s.newRelease("bob:leads", file, fmt.Sprintf(`{"groups":["leads"],"users":[%q]}`, bob))
	s.gets("named, and in the group", "bob:leads", id, true)
	s.gets("only in the group, with the same address", "twin:leads", id, false)
	s.gets("somebody else in the group", "kim:leads", id, true)
}

// A release to a group is for all of its members except the one who released it.
func TestReleaserInGroup(t *testing.T) {
	s := newScanning(t)
	signIn(t, s.db, "bob", "bob@example.org")
	signIn(t, s.db, "twin", "bob@example.org")
	bob := s.user("bob:leads")
	robot := newAccount(t, s, "robot")
	_, token := newToken(t, s, robot, "")
	s.exec("UPDATE service_accounts SET responsible_users = $1", []string{bob})
	team := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:team"}`), "id")
	for _, member := range []string{`{"group":"leads"}`, fmt.Sprintf(`{"user_id":%q}`, robot)} {
		expect(t, "member", call(t, s, admin, "POST", "/api/v1/groups/"+team+"/members", member), 201, "")
	}

	var all []string
	for _, group := range []string{"leads", "local:team", "local:everyone"} {
		id := s.newRelease("bob:leads", s.waiting("CLEAN"), fmt.Sprintf(`{"groups":[%q]}`, group))
		all = append(all, id)
		s.gets(group, "kim:leads", id, true)
		s.gets(group, "bob:leads", id, false)
		s.gets(group, "twin:leads", id, false)
	}
	s.gets("a service account", token, all[1], false)
	s.grant("security_officer", "guard", "")
	id := s.newRelease("sam:guard", s.waiting("CLEAN"), `{"groups":["guard"]}`)
	s.gets("a security officer", "sam:guard", id, false)
	s.gets("somebody else", "tom:guard", id, true)

	// What is left out takes no place on a page.
	s.grant("releaser", "staff", "")
	other := s.newRelease("eve:staff", s.waiting("CLEAN"), `{"groups":["leads"]}`)
	for range 3 { // more than the server reads for a page with one release
		s.newRelease("bob:leads", s.waiting("CLEAN"), `{"groups":["leads"]}`)
	}
	for _, query := range []string{"?received=true", "?downloadable=true", "?received=true&current=true"} {
		if got := names(call(t, s, "bob:leads", "GET", releases+query+"&limit=1", ""), "id"); got != other {
			t.Errorf("%s: the first page has %q, want %s", query, got, other)
		}
	}

	// The same for those that have ended, in the order in which they were released.
	ended := s.waiting("CLEAN")
	other = s.newRelease("eve:staff", ended, `{"groups":["leads"]}`)
	files := []string{ended}
	for range 3 {
		ended = s.waiting("CLEAN")
		s.newRelease("bob:leads", ended, `{"groups":["leads"]}`)
		files = append(files, ended)
	}
	for _, file := range files {
		s.over(file)
	}
	if n, err := s.releases.Expire(t.Context()); n != 4 || err != nil {
		t.Fatalf("%d expired, %v", n, err)
	}
	for _, query := range []string{"?received=true", "?received=true&current=true"} {
		if got := names(call(t, s, "bob:leads", "GET", releases+query+"&status=expired&limit=1", ""), "id"); got != other {
			t.Errorf("expired, %s: the first page has %q, want %s", query, got, other)
		}
	}

	// It is decided at the release. The policy, the role and the groups can change later.
	s.policy(byHand + inGroupAllowed + toSelfAllowed)
	s.exec("DELETE FROM grants WHERE group_name = 'leads'")
	for _, id := range all {
		s.gets("without the role", "bob:leads", id, false)
		s.gets("without the role", "twin:leads", id, false)
		s.gets("without the role", "kim:leads", id, true)
	}
	s.gets("a service account, without the role", token, all[1], false)
	signIn(t, s.db, "late", "bob@example.org") // the first sign-in of this account
	s.gets("a new account", "late:leads", all[0], false)
	s.exec("UPDATE service_accounts SET responsible_users = $1", []string{s.user("kim:leads")})
	s.gets("a service account of somebody else", token, all[1], true)

	s.grant("releaser", "leads", "")
	id = s.newRelease("bob:leads", s.waiting("CLEAN"), `{"groups":["leads"]}`)
	s.policy(byHand)
	s.gets("with the setting", "bob:leads", id, true)
	s.gets("with the setting", "twin:leads", id, true)
}

// Whoever may release an own upload can also have it. That is not so if the file only could be theirs.
func TestReleaseOwnUploadToSelf(t *testing.T) {
	for reason, tt := range map[string]struct {
		change func(s scanning, file string)
		own    bool
	}{
		"account": {func(s scanning, file string) {
			dbtest.AsOwner(s.T, s.db, "UPDATE submissions SET uploader = $1 WHERE id = $2", s.user("bob:leads"), file)
		}, true},
		"same_address": {func(s scanning, _ string) {
			signIn(s.T, s.db, "ada", "bob@example.org")
		}, true},
		"source_not_in_use": {func(s scanning, _ string) {
			dbtest.AsOwner(s.T, s.db, "UPDATE users SET issuer = 'https://old' WHERE name = 'ada'")
		}, false},
		"service_account_not_confirmed": {func(s scanning, file string) {
			robot := newAccount(s.T, s, "robot")
			dbtest.AsOwner(s.T, s.db, "UPDATE submissions SET uploader = $1, uploader_groups = '{}' WHERE id = $2", robot, file)
			s.exec("UPDATE service_accounts SET confirmed_at = 'infinity'")
		}, false},
		"no_address": {func(s scanning, _ string) {
			s.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('https://other', 'other:', '')")
			dbtest.AsOwner(s.T, s.db, "UPDATE users SET issuer = 'https://other' WHERE name = 'ada'")
		}, false},
	} {
		t.Run(reason, func(t *testing.T) {
			s := newScanning(t)
			s.grant(s.ownRole(), "self", "")
			const who = "bob:leads,self"
			signIn(t, s.db, "bob", "bob@example.org")
			bob := s.user(who)
			file := s.waiting("CLEAN")
			tt.change(s, file)
			f := s.read(who, file)
			if f["own_upload_reason"] != reason || f["release_to_self"] != tt.own || f["releaser_in_group_can_download"] != tt.own {
				t.Fatalf("%v, to self %v, in a group %v", f["own_upload_reason"], f["release_to_self"], f["releaser_in_group_can_download"])
			}
			if f := s.read("bob:leads", file); f["release_to_self"] != false || f["releaser_in_group_can_download"] != false {
				t.Errorf("without the permission: to self %v, in a group %v", f["release_to_self"], f["releaser_in_group_can_download"])
			}
			if !tt.own {
				expect(t, "to self", s.release(who, file, toUsers(bob), ""), 422, "release_to_self")
			}
			s.gets("in the group", who, s.newRelease(who, file, `{"groups":["leads"]}`), tt.own)
			if tt.own {
				s.over(file)
				expect(t, "to self", s.again(who, file, toUsers(bob), ""), 202, "")
				s.copied(file, "RELEASED")
				s.gets("named", who, s.newest(file), true)
			}
		})
	}
}

// The uploader can be another account of the releaser, although the file counts as an own upload for another reason.
func TestReleaseToTheUploaderAsSelf(t *testing.T) {
	s := newScanning(t)
	s.grant(s.ownRole(), "self", "")
	signIn(t, s.db, "bob", "bob@example.org")
	file := s.waiting("CLEAN")
	signIn(t, s.db, "ada", "bob@example.org")
	dbtest.AsOwner(t, s.db, "UPDATE users SET issuer = 'https://old' WHERE name = 'ada'")
	a := s.release("bob:leads,self", file, `{"uploader":true}`, "")
	if expect(t, "to the uploader", a, 422, "release_to_self"); fieldsOf(a) != "audience.uploader" {
		t.Errorf("fields: %s", fieldsOf(a))
	}
}

// The field confirmable says what the answer to a confirmation will be, in the list and for one release.
func TestConfirmable(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand + toSelfAllowed)
	bob, eve := s.user("bob:leads"), s.user("eve:staff")
	twin := s.user("twin:other")
	signIn(t, s.db, "bob", "bob@example.org")
	signIn(t, s.db, "twin", "bob@example.org")
	robot := newAccount(t, s, "robot")
	s.exec("UPDATE service_accounts SET responsible_users = $1", []string{bob})
	s.grant(s.ownRole(), "self", "")
	audiences := map[string]string{
		"the account": toUsers(eve, bob), "the same address": toUsers(twin), "a service account": toUsers(robot), "somebody else": toUsers(eve), "a group": `{"groups":["leads"]}`,
	}
	ids := map[string]string{}
	for name, audience := range audiences {
		ids[name] = s.newRelease("bob:leads", s.waiting("CLEAN"), audience)
	}
	s.finish(s.restore())
	check := func(what, who, policy, toBob string) {
		t.Helper()
		s.policy(byHand + policy)
		for name, id := range ids {
			want := name == "somebody else" || name == "a group" || toBob == ""
			listed := false
			for _, item := range call(t, s, who, "GET", releases+"?status=paused", "").items() {
				if item := item.(map[string]any); item["id"] == id {
					listed = item["confirmable"] == true
				}
			}
			one := call(t, s, who, "GET", releases+"/"+id, "").body["confirmable"]
			a := call(t, s, who, "POST", confirm(id), `{"reason":"Checked"}`)
			if one != want || listed != want || want && a.Code != 200 || !want && (a.Code != 422 || a.body["code"] != toBob) {
				t.Errorf("%s, %s: confirmable %v, in the list %v, and the answer is %d %v", what, name, one, listed, a.Code, a.body["code"])
			}
			if a.Code == 200 && a.body["confirmable"] != false {
				t.Errorf("%s, %s: still confirmable after that", what, name)
			}
		}
		s.exec("UPDATE releases SET status = 'paused'")
	}
	check("not allowed", "bob:leads", "", "release_to_self")
	check("the role for own uploads, but not an own upload", "bob:leads,self", "", "release_to_self")
	check("allowed", "bob:leads", toSelfAllowed, "")
	check("another releaser", "kim:leads", "", "")
	signIn(t, s.db, "ada", "bob@example.org")
	check("an own upload", "bob:leads,self", "", "")
}

// After a restore, the rules are those for a release.
func TestConfirmReleaseToSelf(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand + toSelfAllowed)
	bob, root := s.user("bob:leads"), s.user(admin)
	id := s.newRelease("bob:leads", s.waiting("CLEAN"), toUsers(bob, root))
	ofGroup := s.newRelease("bob:leads", s.waiting("CLEAN"), `{"groups":["leads"]}`)
	waiting := s.waiting("CLEAN")
	s.policy(byHand)
	at := s.restore()
	s.finish(at)
	s.policy(toSelfAllowed + inGroupAllowed + "scanners: 3\n")
	expect(t, "with a damaged policy", call(t, s, "bob:leads", "POST", confirm(id), `{}`), 422, "release_to_self")
	if f := s.read("bob:leads", waiting); f["release_to_self"] != false || f["releaser_in_group_can_download"] != false {
		t.Errorf("with a damaged policy: to self %v, in a group %v", f["release_to_self"], f["releaser_in_group_can_download"])
	}
	s.policy(byHand)
	expect(t, "for oneself", call(t, s, "bob:leads", "POST", confirm(id), `{}`), 422, "release_to_self")
	if got := s.value("SELECT concat_ws(' ', action, result, details->'release_to_self'->>0, release_id) FROM audit_events ORDER BY seq DESC LIMIT 1"); got != "release.confirm refused "+bob+" "+id {
		t.Errorf("event: %s", got)
	}
	s.confirmAll(admin, at, "1 0 1") // root is named in the first one, which counts as an own one
	if a, b := s.status(id), s.status(ofGroup); a != "paused RELEASED" || b != "active RELEASED" {
		t.Errorf("after confirming all: %s, %s", a, b)
	}
	expect(t, "somebody else", call(t, s, "kim:leads", "POST", confirm(id), `{}`), 200, "")
	s.gets("the confirmation changes no audience", "bob:leads", id, true)
	s.gets("the confirmation changes no audience", "bob:leads", ofGroup, false)
}
