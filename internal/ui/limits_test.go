package ui

import (
	"slices"
	"strings"
	"testing"
)

// A limit counts only for the permissions in its entry. Each button of a file asks for its own one: it goes with a limit on
// this permission alone, and stays with a limit on all others.
func TestLimitOfOnePermission(t *testing.T) {
	const (
		own  = `,"own_upload":true`
		sam0 = `,"id":"rel_0","released_at":"2026-12-14T12:40:00Z","expires_at":"2026-12-24T22:59:00Z","released_by":{"id":"usr_5","name":"Sam"}`
	)
	all := []string{"releases:read", "releases:revoke", "submissions:read", "submissions:reject", "submissions:release", "submissions:release-own", "submissions:retry"}
	// The file is from Ada, who was in no group.
	limited := func(permissions ...string) string {
		return `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["` + strings.Join(all, `","`) + `"],"limits":[{"permissions":["` + strings.Join(permissions, `","`) +
			`"],"uploads_from":{"groups":[{"id":"grp_2","name":"finance","display_name":null}],"users":[]}}]}`
	}
	waiting := func(rest string) map[string]string {
		answers := releaseAnswers()
		answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", evaluated("evl_1", "default", "policy-17")+askedFor+rest)
		return answers
	}
	failed := releaseAnswers()
	failed[oneFile] = "200 " + sub("sub_1", "INSPECTION_FAILED", "a.bin", notOwn)
	earlier := expiredAnswers()
	earlier[itsReleases] = grants(rel("expired", forOps+"1"+hasEnded), rel("expired", forOps+"14"+sam0))
	for name, c := range map[string]struct {
		permission string
		answers    map[string]string
		button     string
	}{
		"release":          {"submissions:release", waiting(notOwn), `href="/files/sub_1?release#release"`},
		"release own":      {"submissions:release-own", waiting(own), `href="/files/sub_1?release#release"`},
		"reject":           {"submissions:reject", waiting(notOwn), `href="/files/sub_1?reject`},
		"scan again":       {"submissions:retry", failed, `action="/files/sub_1/retry"`},
		"revoke":           {"releases:revoke", revokeAnswers("1"), `href="/files/sub_1?revoke"`},
		"earlier releases": {"releases:read", earlier, "<h2>Earlier release</h2>"},
	} {
		others := slices.DeleteFunc(slices.Clone(all), func(p string) bool { return p == c.permission })
		for who, want := range map[string]bool{limited(c.permission): false, limited(others...): true} {
			if c.permission == "submissions:release-own" && want { // it needs the right to release this file too
				who = limited(slices.DeleteFunc(others, func(p string) bool { return p == "submissions:release" })...)
			}
			c.answers["GET /api/v1/me"] = who
			h, _, _ := newUI(t, c.answers)
			if got := strings.Contains(ask(h, "GET", "/files/sub_1").Body.String(), c.button); got != want {
				t.Errorf("%s: %t, want %t, for %s", name, got, want, who)
			}
		}
	}

	// Somebody else has to release an own upload that the right for own uploads does not cover.
	answers := waiting(own)
	for who, want := range map[string]bool{limited("submissions:release-own"): true, limited("submissions:read"): false} {
		answers["GET /api/v1/me"] = who
		h, _, _ := newUI(t, answers)
		if got := strings.Contains(text(ask(h, "GET", "/files/sub_1")), "Someone else has to release your file"); got != want {
			t.Errorf("a notice: %t, want %t, for %s", got, want, who)
		}
	}

	// Only who may release own uploads at all reads for which ones.
	const which = "You can only release your own uploads from "
	for who, want := range map[string]bool{limited("submissions:release-own"): true, strings.Replace(limited("submissions:release-own"), `"submissions:release-own",`, "", 1): false} {
		answers["GET /api/v1/me"] = who
		h, _, _ := newUI(t, answers)
		page := text(ask(h, "GET", "/files/sub_1"))
		has(t, who, page, "Someone else has to release your file")
		if got := strings.Contains(page, which); got != want {
			t.Errorf("which own uploads: %t, want %t, for %s", got, want, who)
		}
	}
}

func TestUploadsOfAPermission(t *testing.T) {
	limitFor := func(permission, group, user string) string {
		return `{"permissions":["` + permission + `"],"uploads_from":{"groups":[{"id":"grp_1","name":"` + group + `"}],"users":[{"id":"` + user + `","name":"` + user + `"}]}}`
	}
	me := func(limits ...string) string {
		return `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read","submissions:release","submissions:release-own"],"limits":[` + strings.Join(limits, ",") + `]}`
	}
	for name, c := range map[string]struct{ me, from, empty string }{
		"none":        {me(), "", "No file matches"},
		"of reading":  {me(limitFor("submissions:read", "finance", "bo")), "", "No file matches"},
		"of own":      {me(limitFor("submissions:release-own", "finance", "bo")), "", "No file matches"},
		"of releases": {me(limitFor("submissions:read", "lab", "eve"), limitFor("submissions:release", "finance", "bo")), "Uploads from finance and bo Waiting", "No file that you can release matches"},
		"two, with something in common": {
			me(limitFor("submissions:release", "finance", "bo"), limitFor("submissions:release", "finance", "eve"), limitFor("submissions:release", "ops", "bo")),
			"Uploads from finance, ops, bo and eve Waiting", "No file that you can release matches",
		},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, counts: someCount, "GET /api/v1/submissions": noGrants})
		page := text(ask(h, "GET", "/queue/all?file=zz"))
		has(t, name, page, c.empty)
		if c.from == "" {
			hasNot(t, name, page, "Uploads from")
		} else {
			has(t, name, page, c.from)
		}
	}
}
