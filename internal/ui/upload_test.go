package ui

import (
	"net/http"
	"strings"
	"testing"
)

const (
	newFile  = "POST /api/v1/submissions"
	aGroup   = `{"id":"grp_1","name":"research","display_name":"Research","seen":true}`
	research = `{"group":true,"id":"research","title":"Research"}`
)

func toUpload(rest string) string {
	return sub("sub_1", "RECEIVING", "data.zip", `,"object":null,"upload":{"path":"/api/v1/submissions/sub_1/content","max_bytes":2000000000,"expires_at":"2026-12-28T13:00:00Z"}`+rest)
}

func TestUploadForm(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, myFiles: noGrants})
	has(t, "list", ask(h, "GET", "/files").Body.String(), `href="/files/new">Upload a file`)
	w := ask(h, "GET", "/files/new")
	has(t, "form", text(w), "Uploads need JavaScript", "Choose a file Up to 2 GB", "Me", "Groups")
	has(t, "form", w.Body.String(), `name="self" checked`, `data-in="audience"`, `type="submit" hidden>Upload<`, "/upload.js")
	hasNot(t, "form", w.Body.String(), `aria-invalid`, "Not uploaded</strong><ul>")

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": strings.Replace(aSubmitter, `"submissions:create",`, "", 1), myFiles: noGrants})
	hasNot(t, "without the permission", ask(h, "GET", "/files").Body.String(), "/files/new")
	if w := ask(h, "GET", "/files/new"); w.Code != http.StatusForbidden {
		t.Errorf("form without the permission: %d", w.Code)
	}
}

func TestUploadNewVersion(t *testing.T) {
	const toGroup = `,"requested_audience":{"uploader":false,"users":[],"groups":[{"id":"grp_1","name":"research","display_name":"Research"}]}`
	const button = `href="/files/new?from=sub_1">Upload a new version`
	rejected := sub("sub_1", "REJECTED", "data.zip", toGroup)
	for name, c := range map[string]struct {
		me, file string
		button   bool
	}{
		"rejected":               {aSubmitter, rejected, true},
		"no audience":            {aSubmitter, sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":null`), true},
		"audience with a user":   {aSubmitter, sub("sub_1", "REJECTED", "data.zip", ""), false},
		"waiting":                {aSubmitter, sub("sub_1", "PENDING_RELEASE", "data.zip", toGroup), false},
		"of somebody":            {aReleaser, rejected, false},
		"without the permission": {strings.Replace(aSubmitter, `"submissions:create",`, "", 1), rejected, false},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneFile: "200 " + c.file, itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants})
		w := ask(h, "GET", "/files/sub_1")
		if got := strings.Contains(w.Body.String(), button); w.Code != http.StatusOK || got != c.button {
			t.Errorf("%s: %d, button %v", name, w.Code, got)
		}
	}

	answers := map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + rejected}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/new?from=sub_1")
	has(t, "form", w.Body.String(), `name="self"><span>Me`, `name="groups_chosen"`, `data-title="Research"`, `name="filename" autocomplete="off">`)
	hasNot(t, "form", w.Body.String(), "data.zip")
	answers[oneFile] = "200 " + sub("sub_1", "REJECTED", "data.zip", `,"requested_audience":null`)
	w = ask(h, "GET", "/files/new?from=sub_1")
	has(t, "no audience", w.Body.String(), `name="self" checked`)
	hasNot(t, "no audience", w.Body.String(), "groups_chosen")
	answers[oneFile] = `404 {"code":"not_found","message":"x"}`
	if w := ask(h, "GET", "/files/new?from=sub_1"); w.Code != http.StatusNotFound {
		t.Errorf("unknown file: %d", w.Code)
	}
}

func TestCreateFile(t *testing.T) {
	const file = "filename=data.zip&size=1000"
	for name, c := range map[string]struct {
		form, answer string
		status       int
		want         string // in the request if it worked, else on the page
	}{
		"for the uploader":    {file + "&self=on", "201 " + toUpload(""), 303, `{"filename":"data.zip","requested_audience":{"groups":[],"uploader":true}}`},
		"for a group":         {file + "&groups_chosen=" + research, "201 " + toUpload(""), 303, `{"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":false}}`},
		"typed group":         {file + "&groups=Research", "201 " + toUpload(""), 303, `{"filename":"data.zip","requested_audience":{"groups":["research"],"uploader":false}}`},
		"nothing":             {"", "", 422, "Not uploaded Choose a file Choose yourself or a group"},
		"too large":           {"filename=data.zip&size=3400000000&self=on", "", 422, "3.40 GB is too large"},
		"unknown group":       {file + "&groups=nope", "", 422, `Not found: &#34;nope&#34;`},
		"filename":            {file + "&self=on", `422 {"code":"invalid","fields":[{"field":"filename","message":"No <b>."}]}`, 422, "Rename the file. No &lt;b&gt;."},
		"group is gone":       {file + "&groups_chosen=" + research, `422 {"code":"invalid","fields":[{"field":"requested_audience.groups[0]","message":"There is no such group."}]}`, 422, "There is no such group."},
		"too many open files": {file + "&self=on", `429 {"code":"limit_reached","limit":{"name":"open_submissions","max":20,"used":20}}`, 429, "Not uploaded, 20 of your 20 places are taken"},
		"no permission":       {file + "&self=on", "403 " + refused, 403, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, newFile: c.answer, "GET /api/v1/groups?limit=200&q=Research": grants(aGroup), "GET /api/v1/groups?limit=200&q=nope": noGrants})
			w := send(h, "/files/new", values(t, c.form))
			if w.Code != c.status {
				t.Fatalf("status %d, want %d: %s", w.Code, c.status, text(w))
			}
			if c.status != http.StatusSeeOther {
				has(t, "page", text(w), c.want)
				return
			}
			if to := w.Header().Get("Location"); to != "/files/sub_1/upload" {
				t.Errorf("sent to %q", to)
			}
			if got := f.bodies[len(f.bodies)-1]; got != c.want {
				t.Errorf("request %s, want %s", got, c.want)
			}
		})
	}
}

func TestShowUpload(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + toUpload(""), itsHistory: grants(started)}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/sub_1/upload")
	has(t, "page", text(w), "Uploads need JavaScript", "data.zip", "Choose the same file again before 14:00", "Cancel upload")
	has(t, "page", w.Body.String(), `data-to="/api/v1/submissions/sub_1/content"`, `data-file="/files/sub_1"`, `action="/files/sub_1/withdraw"`)
	for _, code := range []string{"too_large", "state_conflict", "upload_in_progress", "quarantine_bytes", "running_uploads", "storage_full", "busy", "signed_out", "failed"} {
		has(t, "answers", w.Body.String(), `<template data-answer="`+code+`">`)
	}
	has(t, "file", ask(h, "GET", "/files/sub_1").Body.String(), `href="/files/sub_1/upload">Choose the file`)

	for name, answer := range map[string]string{
		"complete":    sub("sub_1", "QUARANTINED", "data.zip", `,"upload":null`),
		"of somebody": toUpload(`,"uploader":{"id":"usr_9","name":"Cy","source":"local"}`),
	} {
		answers[oneFile] = "200 " + answer
		if w := ask(h, "GET", "/files/sub_1/upload"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/files/sub_1" {
			t.Errorf("%s: %d to %q", name, w.Code, w.Header().Get("Location"))
		}
	}
	hasNot(t, "file of somebody", ask(h, "GET", "/files/sub_1").Body.String(), "/upload")
}

func TestFindAudience(t *testing.T) {
	all := strings.Replace(aGroup, "research", "local:everyone", 1)
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, "GET /api/v1/groups?limit=200&q=re": grants(aGroup, all)})
	page := ask(h, "GET", "/access/find?in=audience&q=re").Body.String()
	has(t, "found", page, `data-title="Research"`, "local:everyone")
	hasNot(t, "found", page, `data-title="re"`) // a group that is not known cannot get a file
	for _, r := range f.got {
		if strings.HasSuffix(r.URL.Path, "/grants") || strings.HasSuffix(r.URL.Path, "/users") {
			t.Errorf("asked for %s, which a submitter cannot read", r.URL.Path)
		}
	}
}
