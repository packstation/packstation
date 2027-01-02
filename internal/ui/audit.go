package ui

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// action is a kind of event and what the page calls it.
type action struct{ ID, Name string }

type actionGroup struct {
	Name    string
	Actions []action
}

// actions lists what can happen today. An action that is missing here is shown with its ID.
var actions = []actionGroup{
	{"Files", []action{
		{"submission.create", "Upload started"},
		{"submission.store", "Upload"},
		{"submission.inspect", "Scan started"},
		{"submission.scan", "Scan result"},
		{"submission.fail_inspection", "Scan failed"},
		{"submission.inspect_again", "New scan"},
		{"submission.evaluate", "Policy check"},
		{"submission.hold", "Waiting for release"},
		{"submission.release", "Release"},
		{"submission.release_again", "Release again"},
		{"submission.fail_release", "Release failed"},
		{"submission.reject", "Reject"},
		{"submission.retry", "Retry"},
		{"submission.cancel", "Cancel"},
	}},
	{"Releases", []action{
		{"release.create", "Available"},
		{"release.download", "Download"},
		{"release.revoke", "Revoke"},
		{"release.expire", "Expired"},
		{"release.pause", "Paused after a restore"},
		{"release.confirm", "Confirmed after a restore"},
		{"release.file_missing", "File missing"},
	}},
	{"User Management", []action{
		{"grant.create", "Role granted"},
		{"grant.update", "Assignment changed"},
		{"grant.delete", "Role revoked"},
		{"role.create", "Role added"},
		{"role.update", "Role changed"},
		{"role.delete", "Role deleted"},
		{"group.create", "Group added"},
		{"group.update", "Group renamed"},
		{"group.delete", "Group deleted"},
		{"group.add_member", "Member added"},
		{"group.remove_member", "Member removed"},
		{"service_account.create", "Account added"},
		{"service_account.update", "Account changed"},
		{"service_account.disable", "Account off"},
		{"service_account.confirm", "Account confirmed"},
		{"token.create", "Token created"},
		{"token.revoke", "Token revoked"},
		{"local_user.create", "Local user added"},
		{"local_user.update", "Local user changed"},
		{"local_user.setup_code", "New setup code"},
		{"local_user.setup", "Account set up"},
		{"user.block", "User blocked"},
		{"user.unblock", "User unblocked"},
		{"user.reset_failed_sign_ins", "Failed sign-ins reset"},
		{"directory.test", "Directory tested"},
		{"directory.retry_search_account", "Search account tried again"},
		{"user.add_email", "New email address"},
		{"session.create", "Sign-in"},
		{"session.end", "Sign-out"},
	}},
	{"System", []action{
		{"policy.save", "Policy saved"},
		{"form.save", "Form saved"},
		{"component.create", "Worker added"},
		{"component.token", "New join token"},
		{"component.join", "Worker joined"},
		{"component.connect", "Worker connection"},
		{"component.delete", "Worker removed"},
		{"ca.request", "CA signing requested"},
		{"ca.import", "Signed CA imported"},
		{"ca.renew", "CA renewed"},
		{"ca.replace", "New CA for workers"},
		{"instance.restore", "Restored from backup"},
		{"instance.finish_restore", "Restore mode ended"},
		{"instance.move", "Database moved"},
		{"identity_provider.move", "Identity provider moved"},
		{"identity_provider.replace", "Identity provider replaced"},
	}},
}

// lookups are what somebody only looked at. They are events if they were refused.
var lookups = map[string]string{
	"submission.list": "Files opened", "submission.read": "File opened", "submission.read_history": "File opened", "submission.read_inspections": "File opened", "scan.list": "Scans opened",
	"release.list": "Releases opened", "release.read": "Release opened",
	"user.list": "Users opened", "user.read_access": "User opened", "local_user.list": "Users opened", "local_user.read": "User opened",
	"group.list": "Groups opened", "group.search_directory": "LDAP groups opened", "group.read": "Group opened", "group.list_members": "Group opened", "grant.list": "Roles opened", "role.list": "Roles opened", "role.read": "Role opened",
	"service_account.list": "Service accounts opened", "service_account.read": "Service account opened", "token.list": "Service account opened",
	"statistics.read": "Statistics opened", "component.list": "Workers opened", "component.read": "Worker opened", "component.list_scans": "Worker opened", "form.read": "Form opened",
	"policy.read": "Policy opened", "policy.preview": "Policy preview", "job.take": "Work for a worker",
	"event.list": "Audit opened", "event.read": "Event opened", "instance.read": "Restore mode opened", "sign_in_source.list": "Sign-in opened",
}

func actionName(id string) string {
	for _, g := range actions {
		for _, a := range g.Actions {
			if a.ID == id {
				return a.Name
			}
		}
	}
	return cmp.Or(lookups[id], id)
}

var stateNames = map[string]string{
	"RECEIVING": "Uploading", "QUARANTINED": "Waiting for scan", "INSPECTING": "Scanning", "INSPECTION_FAILED": "Scan failed",
	"EVALUATING": "Checking policy", "PENDING_RELEASE": "Waiting for release", "RELEASING": "Releasing", "RELEASE_FAILED": "Release failed",
	"RELEASED": "Released", "REJECTED": "Rejected", "CANCELLED": "Cancelled", "REVOKED": "Revoked", "EXPIRED": "Expired",
}

type event struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Actor struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Name     string `json:"name"`
		Username string `json:"username"` // at that time
		Source   source `json:"source"`
	} `json:"actor"`
	Action       string `json:"action"`
	Result       string `json:"result"`
	SubmissionID string `json:"submission_id"`
	ReleaseID    string `json:"release_id"`
	Digest       struct {
		Value string `json:"value"`
	} `json:"digest"`
	Filename   string `json:"filename"`
	OldState   string `json:"old_state"`
	NewState   string `json:"new_state"`
	Compliance *struct {
		Version string `json:"form_version"`
		Answers []struct {
			Label string `json:"label"`
			Value any    `json:"value"`
		} `json:"answers"`
	} `json:"compliance"`
	Details  map[string]any `json:"details"`
	About    *person        `json:"about"` // the user that the event as a whole is about
	Users    []person       `json:"users"` // all that the details name with an ID
	Reason   string         `json:"reason"`
	Request  string         `json:"correlation_id"`
	SourceIP string         `json:"source_ip"`
	ClientID string         `json:"client_id"`

	Link  string `json:"-"` // opens or closes it
	Open  bool   `json:"-"`
	Shows bool   `json:"-"` // it is open, and this person can open the page of its file
}

// Who is the name of the actor.
func (e event) Who() string {
	switch {
	case e.Actor.Name != "" || e.Actor.Username != "":
		return visible(cmp.Or(e.Actor.Name, e.Actor.Username))
	case e.Actor.Type == "system":
		return "Packstation"
	}
	return "Unknown"
}

// Login is the username of the actor.
func (e event) Login() string {
	return person{Name: e.Who(), Username: e.Actor.Username}.Login()
}

// Kind tells actors that are no users apart, whatever they are called.
func (e event) Kind() string {
	if e.Actor.Type == "user" {
		return e.Actor.Source.Mark
	}
	return map[string]string{"operator": "Packstation CLI", "worker": "Worker", "substation": "Substation"}[e.Actor.Type]
}

// What is the action, with its result unless that is a success or part of the name.
func (e event) What() string {
	name := actionName(e.Action)
	if e.Action == "release.download" && e.Result == "ok" { // each one has two events
		switch e.text("step") {
		case "start":
			return "Download started"
		case "end":
			return "Download finished"
		}
	}
	if e.Result == "ok" || strings.HasSuffix(name, " "+e.Result) {
		return name
	}
	return name + ", " + e.Result
}

func (e event) text(key string) string { s, _ := e.Details[key].(string); return s }

// whom is the user that the event is about, with the ID if there is no name.
func (e event) whom() string {
	if e.About == nil || e.About.Name == "" {
		return cmp.Or(e.text("user_id"), e.text("member_user_id"))
	}
	return e.About.Full()
}

// Setting is what an event is about that is not about a file.
func (e event) Setting() string {
	if strings.HasPrefix(e.Action, "instance.") {
		return "" // a restore also names a policy
	}
	if name := e.text("role"); name != "" {
		for _, r := range defaultRoles() {
			if r.ID == name {
				name = r.Name
			}
		}
		if called := e.text("role_name"); called != "" { // only of a custom role. Who reads this may not list them.
			name = visible(called)
		}
		if strings.HasPrefix(e.Action, "role.") {
			return name // the role itself, not who has it
		}
		to := e.text("group")
		if to == everyone {
			to = group{Name: to}.title()
		}
		if to == "" {
			to = e.whom()
		}
		if e.Action == "grant.delete" {
			return name + " from " + to
		}
		return name + " to " + to
	}
	if member := cmp.Or(e.text("member_group"), e.whom()); strings.HasPrefix(e.Action, "group.") && member != "" {
		if e.Action == "group.remove_member" {
			return member + " from " + e.text("group")
		}
		return member + " to " + e.text("group")
	}
	if name, username := e.text("name"), e.text("username"); name != "" && username != "" {
		return name + " (" + username + ")"
	}
	for _, key := range []string{"display_name", "group", "name", "policy_version", "form_version"} {
		if s := e.text(key); s != "" {
			return s
		}
	}
	return e.whom()
}

type fact struct {
	Name, Value string
	ID          bool      // something to copy, not to read
	Lines, More []entryOf // of a list, and the rest of a long one. A name can have a comma, so each one has its own line.
}

// entryOf is an entry of a list. Several users can have the same name, so they also have their ID. It stands alone if there is no name.
type entryOf struct{ Name, ID string }

// severalUsers are the details with a list of user IDs, and what the page calls them.
var severalUsers = map[string]string{"member_user_ids": "Members", "responsible_user_ids": "Responsible", "blocked_user_ids": "Blocked users", "release_to_self": "Belongs to the releaser"}

// listed returns the entries of a detail, and whether it is a list, with the names of users. Only these keys have the ID of a user:
// a group can have any name, also one that looks like an ID.
func (u *ui) listed(key string, v any, names map[string]string) ([]entryOf, bool) {
	var all []entryOf
	_, ok := v.([]any)
	add := func(v any, change func(string) entryOf) {
		some, _ := v.([]any)
		for _, one := range some {
			if s := u.detail(one); s != "" {
				all = append(all, change(s))
			}
		}
	}
	users := func(v any) { // by name, those without one at the end
		first := len(all)
		add(v, func(id string) entryOf { return entryOf{names[id], id} })
		slices.SortFunc(all[first:], func(a, b entryOf) int {
			if (a.Name == "") != (b.Name == "") {
				return strings.Compare(b.Name, a.Name)
			}
			return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
		})
	}
	switch which, _ := v.(map[string]any); {
	case key == "audience" || key == "uploads_from":
		ok = true
		if which["uploader"] == true {
			all = append(all, entryOf{Name: "Uploader"})
		}
		add(which["groups"], func(s string) entryOf { return entryOf{Name: group{Name: s}.title()} })
		users(which["users"])
		if some, _ := which["groups"].([]any); slices.Contains(some, any(everyone)) { // first, so that a long list does not hide it
			title := entryOf{Name: group{Name: everyone}.title()}
			at := slices.Index(all, title)
			all = slices.Insert(slices.Delete(all, at, at+1), 0, title)
		}
	case severalUsers[key] != "":
		users(v)
	case key == "permissions" || key == "permissions_added" || key == "permissions_removed":
		var ids []string
		some, _ := v.([]any)
		for _, id := range some {
			ids = append(ids, u.detail(id))
		}
		for _, p := range flat(ids) { // in the order of the pages
			all = append(all, entryOf{Name: p.Text})
		}
	case key == "same_address_as":
		ok = true
		users([]any{v})
	default:
		add(v, func(s string) entryOf { return entryOf{Name: s} })
	}
	return all, ok
}

// File is the page of the file that the event is about.
func (e event) File() string { return file{ID: e.SubmissionID}.Address() }

// Worker is the address of all that a worker did, from an event by it or about it. It works after the worker is removed.
func (e event) Worker() string {
	id, name := e.Actor.ID, e.Actor.Name
	if strings.HasPrefix(e.Action, "component.") {
		id, name = e.text("component_id"), e.text("name")
	} else if e.Actor.Type != "worker" {
		return ""
	}
	return auditBy(id, name)
}

// Facts is what an opened event shows besides its row.
func (e event) Facts(u *ui) []fact {
	var facts []fact
	add := func(name, value string, id bool) {
		if value != "" {
			facts = append(facts, fact{Name: name, Value: value, ID: id})
		}
	}
	switch from, to := stateNames[e.OldState], stateNames[e.NewState]; {
	case from != "" && to != "":
		add("State", from+", then "+to, false)
	case to != "":
		add("State", to, false)
	}
	if e.Compliance != nil {
		for _, a := range e.Compliance.Answers {
			if a.Value != nil {
				add(a.Label, u.detail(a.Value), false)
			}
		}
		add("Form", e.Compliance.Version, true)
	}
	if e.About != nil && e.text("username") == "" { // otherwise the name is there already
		add("User", e.whom(), false)
	}
	details := e.changed()
	keys := make([]string, 0, len(details))
	for key := range details {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	names := map[string]string{}
	for _, n := range e.Users {
		if n.Name != "" {
			names[n.ID] = n.Full()
		}
	}
	for _, key := range keys {
		if all, ok := u.listed(key, details[key], names); ok {
			if len(all) == 0 {
				continue
			}
			f := fact{Name: factName(key), Lines: all}
			if len(all) > shortList+1 {
				f.Lines, f.More = all[:shortList], all[shortList:]
			}
			facts = append(facts, f)
			continue
		}
		value := u.detail(details[key])
		if key == "expires_at" && details[key] == nil {
			value = "No end"
		}
		add(factName(key), value, strings.HasSuffix(key, "_id") || strings.HasSuffix(key, "_version"))
	}
	add("Submission", e.SubmissionID, true)
	add("Release", e.ReleaseID, true)
	add("Address", e.SourceIP, true)
	add("Client", e.ClientID, true)
	add("Event", e.ID, true)
	add("Request", e.Request, true)
	return facts
}

// changed are the details. For a custom role, they say which permissions are new and which are gone, and leave out what is as before.
func (e event) changed() map[string]any {
	before, ok := e.Details["permissions_before"].([]any)
	if !ok {
		return e.Details
	}
	details, after := maps.Clone(e.Details), []any{}
	if all, ok := e.Details["permissions"].([]any); ok {
		after = all
	}
	without := func(all, some []any) []any {
		return slices.DeleteFunc(slices.Clone(all), func(p any) bool { return slices.Contains(some, p) })
	}
	delete(details, "permissions_before")
	details["permissions_added"], details["permissions_removed"] = without(after, before), without(before, after)
	for _, key := range []string{"role_name", "description"} {
		if details[key] == details[key+"_before"] {
			delete(details, key+"_before")
		}
	}
	return details
}

func factName(key string) string {
	if key == "audience" {
		return "For"
	}
	if key == "requested_expires_at" {
		return "Requested until"
	}
	if name := severalUsers[key]; name != "" {
		return name
	}
	name := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSuffix(key, "_at"), "_id", " ID"), "_", " ")
	return strings.ToUpper(name[:1]) + name[1:]
}

// detail writes a value from the API in words.
func (u *ui) detail(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case bool:
		if v {
			return "Yes"
		}
		return "No"
	case string:
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return u.until(t)
		}
		return v
	case []any:
		var all []string
		for _, one := range v {
			all = append(all, u.detail(one))
		}
		return strings.Join(all, ", ")
	case map[string]any:
		var all []string
		for _, one := range v {
			if s := u.detail(one); s != "" {
				all = append(all, s)
			}
		}
		slices.Sort(all)
		return strings.Join(all, ", ")
	}
	return fmt.Sprint(v)
}

// visible writes characters that have no picture as [U+202E]. Some turn the text around, so that a program looks like a
// document.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			fmt.Fprintf(&b, "[U+%04X]", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// fileFilter is the filter of the API for what a person has typed: part of a filename, or a SHA-256 as the pages show it.
func fileFilter(text string) (name, value string) {
	if digest := strings.ReplaceAll(text, " ", ""); sha256Pattern.MatchString(digest) {
		return "digest", strings.ToLower(digest)
	}
	return "filename", text
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type user struct {
	person
	Email string `json:"email"`

	Link string `json:"-"`
}

type auditDay struct {
	Name   string
	Events []event
}

type auditPage struct {
	Actions             []actionGroup
	Search              map[string]string // what is in the fields
	Searching           bool              // so there is something to clear
	Filters             int               // how many of those behind More filters are set
	File                string            // the page shows the events of this file only
	OneFile             bool
	Opens               bool   // this person can open the page of every file
	Address             string // of the page of the one file, if this person can open it
	Results             []action
	People              []user // several people match the name
	MorePeople          bool
	Days                []auditDay
	Older, Newest, Zone string
}

// The fields of the search. The rest of the address says which part of the result is shown.
var auditFields = []string{"file", "actor", "action", "result", "since", "until"}

// canOpen reports whether this person can open the page of a file. It only asks for those who can open some files: the API records
// everybody else as refused.
func (v *visit) canOpen(id string) bool {
	if id == "" || !v.me.has("submissions:read") && !v.me.has("submissions:read-own") {
		return false
	}
	return v.call(http.MethodGet, "/api/v1/submissions/"+url.PathEscape(id), nil, nil) == nil
}

func (u *ui) showAudit(v *visit) error {
	in := v.r.URL.Query()
	page := auditPage{Actions: actions, Results: []action{{"ok", "Done"}, {"refused", "Refused"}, {"failed", "Failed"}}, Search: map[string]string{}, OneFile: in.Get("submission") != "", Opens: v.me.can("submissions:read") && v.me.from("submissions:read") == nil, Zone: u.Zone.String()}
	for _, name := range auditFields {
		page.Search[name] = strings.TrimSpace(in.Get(name))
		page.Searching = page.Searching || page.Search[name] != ""
	}
	listed := func(g actionGroup) bool {
		return slices.ContainsFunc(g.Actions, func(a action) bool { return a.ID == page.Search["action"] })
	}
	if a := page.Search["action"]; a != "" && !slices.ContainsFunc(actions, listed) { // a link to it still shows what it filters by
		page.Actions = append(slices.Clone(actions), actionGroup{"Other", []action{{a, actionName(a)}}})
	}
	for _, name := range []string{"action", "result", "since", "until"} {
		if page.Search[name] != "" {
			page.Filters++
		}
	}
	q := url.Values{"limit": {"50"}}
	set := func(name, value string) {
		if value != "" {
			q.Set(name, value)
		}
	}
	set("action", page.Search["action"])
	set("result", page.Search["result"])
	set("submission_id", in.Get("submission"))
	set("cursor", in.Get("cursor"))
	set(fileFilter(page.Search["file"]))
	set("since", u.startOf(page.Search["since"], 0))
	set("until", u.startOf(page.Search["until"], 1)) // the last day counts as a whole

	if name := page.Search["actor"]; name != "" {
		id, err := v.findActor(&page, name, in)
		if err != nil {
			return err
		}
		if id == "" {
			return v.show(http.StatusOK, "audit", "Audit", page)
		}
		set("actor_id", id)
	}

	var found struct {
		Items []event `json:"items"`
		Next  *string `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, "/api/v1/events?"+q.Encode(), nil, &found); err != nil {
		return err
	}
	for _, e := range found.Items {
		if page.OneFile && page.File == "" {
			page.File = e.Filename
		}
		e.Open = e.ID == in.Get("event")
		e.Shows = e.Open && !page.OneFile && e.SubmissionID != "" && (page.Opens || v.canOpen(e.SubmissionID))
		opened := e.ID
		if e.Open {
			opened = ""
		}
		e.Link = auditLink(in, "event", opened) + "#" + e.ID
		day := u.day(e.Time)
		if n := len(page.Days); n == 0 || page.Days[n-1].Name != day {
			page.Days = append(page.Days, auditDay{Name: day})
		}
		last := &page.Days[len(page.Days)-1]
		last.Events = append(last.Events, e)
	}
	if page.OneFile && len(found.Items) > 0 && (page.Opens || v.canOpen(found.Items[0].SubmissionID)) {
		page.Address = found.Items[0].File()
	}
	in.Del("event")
	if found.Next != nil {
		page.Older = auditLink(in, "cursor", *found.Next)
	}
	if in.Get("cursor") != "" {
		page.Newest = auditLink(in, "cursor", "")
	}
	return v.show(http.StatusOK, "audit", "Audit", page)
}

// startOf returns the start of a day from a date field, some days later. Anything else goes to the API as it is, which
// then says what is wrong with it.
func (u *ui) startOf(date string, later int) string {
	t, err := time.ParseInLocation(time.DateOnly, date, u.Zone)
	if err != nil {
		return date
	}
	return t.AddDate(0, 0, later).Format(time.RFC3339)
}

// findActor returns the ID of the user with this name. If several match, the page asks which one is meant.
func (v *visit) findActor(page *auditPage, name string, in url.Values) (string, error) {
	if id := in.Get("actor_id"); id != "" && in.Get("actor_name") == name {
		page.Search["actor_id"] = id
		return id, nil
	}
	var found struct {
		Items []user  `json:"items"`
		Next  *string `json:"next_cursor"`
	}
	if err := v.call(http.MethodGet, "/api/v1/users?"+url.Values{"q": {name}, "limit": {"20"}}.Encode(), nil, &found); err != nil {
		return "", err
	}
	if len(found.Items) == 1 {
		return found.Items[0].ID, nil
	}
	same := slices.DeleteFunc(slices.Clone(found.Items), func(p user) bool { return !strings.EqualFold(p.Username, name) && !strings.EqualFold(p.Name, name) })
	if len(same) == 1 && strings.EqualFold(same[0].Username, name) { // if another one has it as a name, the page asks
		return same[0].ID, nil
	}
	for _, p := range found.Items {
		one, called := url.Values{}, strings.TrimSpace(cmp.Or(p.Username, p.Name))
		for _, field := range auditFields {
			if s := page.Search[field]; s != "" {
				one.Set(field, s)
			}
		}
		one.Set("actor", called)
		one.Set("actor_name", called)
		p.Link = auditLink(one, "actor_id", p.ID)
		page.People = append(page.People, p)
	}
	page.MorePeople = found.Next != nil
	return "", nil
}

// auditBy is the address of this page with all events by one user or worker.
func auditBy(id, name string) string {
	if id == "" || name == "" {
		return ""
	}
	return auditLink(url.Values{"actor": {name}, "actor_name": {name}}, "actor_id", id)
}

// auditLink is the address of this page with one value changed. An empty value is left out.
func auditLink(in url.Values, name, value string) string {
	q := url.Values{}
	for k, values := range in {
		if k != name && len(values) > 0 && values[0] != "" {
			q.Set(k, values[0])
		}
	}
	if value != "" {
		q.Set(name, value)
	}
	if len(q) == 0 {
		return "/audit"
	}
	return "/audit?" + q.Encode()
}
