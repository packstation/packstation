package ui

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// releaseForm is the last step of a releaser: who gets the file, and until when.
type releaseForm struct {
	Evaluation  string // what the releaser has seen
	Policy      string // the version of the policy then
	After       string // the newest release then, empty if there was none
	People      picker
	ByOthers    bool   // it was asked for the releaser too, who cannot release it to themselves
	Until, Last string // Last is the last day that can be chosen
	First       string // today
	Filled      string // the day that the form has filled in
	FilledFrom  string // where this day comes from
	FilledLate  bool   // see TooLate, for this day
	ByUploader  bool   // it is the day that the uploader has asked for
	Over        string // what to say if that end is over, so that somebody has to choose another day
	Asks        string // when the release should end, if the uploader has asked for that
	Default     string // how long a release lasts by the policy
	DefaultDay  string // on which it would end
	Limit       string // how long a release can last at most, if the policy says it
	OnlyFilled  bool   // no other day ends within the limit
	Late        string // the first day after which the file cannot be released again
	UntilError  string
	Zone        string
	NeedsReason bool
	Reason      string
	ReasonError string
	Asked       *askedForm // the questions of the approval form
	Refused     string     // why nothing was released
	Blocks      string     // whom the policy does not allow, one name on each line
	Details     string
}

func (f *releaseForm) Mistakes() []Mistake {
	var all []Mistake
	for _, m := range []Mistake{{f.People.Name, f.People.Error}, {"until", f.UntilError}, {"reason", f.ReasonError}} {
		if m.Text != "" {
			all = append(all, m)
		}
	}
	if f.Asked != nil {
		all = append(all, f.Asked.mistakes()...)
	}
	return all
}

const maxYears = 10 // that the API accepts until a release ends

// TooLate reports whether the file will have left quarantine by the end of the release.
func (f *releaseForm) TooLate() bool {
	if f.Untouched() {
		return f.FilledLate
	}
	return f.UntilError == "" && f.Until >= f.Late
}

// Longer reports whether the end of the day that somebody has chosen is later than the end by the policy, which is during DefaultDay.
func (f *releaseForm) Longer() bool {
	return f.Default != "" && !f.Untouched() && f.UntilError == "" && f.Until >= f.DefaultDay
}

// Untouched reports whether nobody has chosen another day than the one that was filled in. Then the release ends at the exact time of
// the policy or of the uploader, which can be earlier than the end of that day.
func (f *releaseForm) Untouched() bool { return f.Until == "" || f.Until == f.Filled }

// fill sets the day on which the release ends if nobody chooses another one, and says where it comes from. A day that somebody has
// chosen stays. If the default has become the same day since, the form still knows that it was chosen.
func (f *releaseForm) fill(day, from string, late bool) {
	f.FilledFrom, f.FilledLate = from, late
	switch {
	case f.Untouched():
		f.Until, f.Filled = day, day
	case f.Until != day:
		f.Filled = day
	}
}

// Correct says what is wrong with the last day, also before the form was sent.
func (f *releaseForm) Correct() string {
	if f.UntilError == "" && f.Untouched() {
		return f.Over
	}
	return f.UntilError
}

// lastOf is the day at whose end, or during which, something stops.
func (u *ui) lastOf(end time.Time) string {
	return end.Add(-time.Nanosecond).In(u.Zone).Format(time.DateOnly)
}

// wish says until when the uploader has asked for a release, if it ends at another time.
func (v *visit) wish(f file, end time.Time) string {
	if f.AskedUntil == nil || v.until(*f.AskedUntil) == v.until(end) {
		return ""
	}
	who := "The uploader"
	if f.Uploader.ID == v.me.ID {
		who = "You"
	}
	return who + " asked for " + v.until(*f.AskedUntil)
}

// ends fills in the last day. What the uploader has asked for counts if it is earlier than the end by the policy. Only a person
// makes a release longer than that.
func (u *ui) ends(form *releaseForm, f file) {
	now, asked := u.Now().In(u.Zone), f.AskedUntil
	form.Over, form.ByUploader, form.Asks = "", false, ""
	if f.Evaluation.EndsAfter <= 0 {
		form.fill("", "", false) // a day that is not sent must not stand there
		return
	}
	lasts := time.Duration(f.Evaluation.EndsAfter) * time.Second
	form.Default, form.DefaultDay = period(lasts), now.Add(lasts).Format(time.DateOnly)
	last := form.Last
	if longest := f.Evaluation.LongestEnd; longest != nil {
		limit := time.Duration(*longest) * time.Second
		form.Limit, last = period(limit), now.Add(limit).AddDate(0, 0, -1).Format(time.DateOnly) // it ends as a whole within the limit
	}
	form.OnlyFilled = last < now.Format(time.DateOnly)
	switch {
	case asked != nil && !asked.After(now) && !form.OnlyFilled:
		day := u.lastOf(*asked)
		form.Over, form.Asks = "This day has passed. Choose another day", u.until(*asked)
		if day == now.Format(time.DateOnly) { // its end is still possible, so it must count as chosen
			form.Over, day = "This time is over. Choose a day", ""
		}
		form.fill(day, "", false)
	case asked != nil && asked.After(now) && asked.Before(now.Add(lasts)):
		form.ByUploader, form.Asks = true, u.until(*asked)
		from := "Requested by the uploader"
		if !u.wholeDay(*asked) { // the field only shows the day
			from += ", until " + asked.In(u.Zone).Format(clockFormat)
		}
		form.fill(u.lastOf(*asked), from, !asked.Before(now.Add(u.KeepFinished)))
	default:
		if asked != nil && !asked.Equal(now.Add(lasts)) {
			form.Asks = u.until(*asked)
		}
		form.fill(form.DefaultDay, form.Default+" after the release, from the policy", lasts >= u.KeepFinished)
	}
	form.Last = max(last, form.Filled) // the day that is filled in is always possible, because its exact time is sent
}

// newUsers says why somebody can be missing in a search.
const newUsers = "New users can be missing until their first sign-in"

func (u *ui) newReleaseForm(v *visit) *releaseForm {
	return &releaseForm{
		People: picker{Name: "audience", Label: "For", Finds: "readers", Hint: "Search for a person or group", Help: newUsers, Offers: true},
		Zone:   u.Zone.String(),
		First:  u.Now().In(u.Zone).Format(time.DateOnly),
		Last:   u.Now().In(u.Zone).AddDate(maxYears, 0, -1).Format(time.DateOnly), // it counts as a whole
		Late:   u.Now().Add(u.KeepFinished - 1).In(u.Zone).Format(time.DateOnly),
	}
}

// start fills the form with an audience: what the uploader has asked for, or that of the release before.
func (f *releaseForm) start(a *audience, m *me) {
	if a == nil {
		return
	}
	if a.Uploader && f.People.Uploader != nil {
		f.People.Chosen = append(f.People.Chosen, *f.People.Uploader)
	}
	for _, g := range a.Groups {
		f.People.Chosen = append(f.People.Chosen, entry{Group: true, ID: g.Name, Title: g.title(), Kind: "Group", Mine: m.in(g.Name)})
	}
	for _, p := range a.Users {
		e := p.entry()
		e.Email = visible(p.Email)
		f.People.Chosen = append(f.People.Chosen, e)
	}
	if f.People.Uploader != nil {
		f.People.Chosen = f.People.Uploader.in(f.People.Chosen)
	}
}

// about says which file the form releases, before anybody is chosen.
func (f *releaseForm) about(now file, m *me) {
	f.People.File, f.People.Uploader = now.ID, now.uploaderEntry(m)
}

// limit applies what the policy says about a release to the releaser, or to a group with them. asked is whom it is for so far.
func (f file) limit(form *releaseForm, asked *audience, m *me) {
	form.People.NotByGroup = f.ByGroup != nil && !*f.ByGroup
	if f.ToSelf == nil || *f.ToSelf {
		return
	}
	form.People.Finds, form.People.Help = "others", "You can't choose yourself. "+newUsers
	form.ByOthers = asked.has(m)
	if form.Evaluation == "" { // nobody has changed it yet
		form.People.Chosen = slices.DeleteFunc(form.People.Chosen, func(e entry) bool { return !e.Group && e.ID == m.ID })
	}
}

// see notes what the page shows about the file, so that a release is only for that.
func (f *releaseForm) see(now file) {
	f.Evaluation, f.Policy, f.After = now.Evaluation.ID, now.Evaluation.Policy, now.newest()
	f.NeedsReason = f.NeedsReason || now.own() || slices.Contains([]string{"suspicious", "unknown", "unsupported"}, now.Evaluation.Reason.Code)
}

// canRelease reports whether this person can release the file now. The API decides, this is only for the buttons.
func (m *me) canRelease(f file, now time.Time) bool {
	return f.undecided() && !f.stale(now) && f.Evaluation != nil && m.can("submissions:release") && m.covers("submissions:release", f) &&
		f.OwnUpload != nil && (!f.own() || m.covers("submissions:release-own", f))
}

// undecided reports whether a person can release the file: it waits for that, or its release has expired.
func (f file) undecided() bool { return f.State == "PENDING_RELEASE" || f.AgainUntil != nil }

// stale reports whether an expired file needs a new scan before it can be released again.
func (f file) stale(now time.Time) bool {
	return f.AgainUntil != nil && f.Evaluation != nil && f.Evaluation.ValidUntil != nil && !now.Before(*f.Evaluation.ValidUntil)
}

// newest is the ID of the newest release, or empty.
func (f file) newest() string {
	if f.ReleaseID == nil {
		return ""
	}
	return *f.ReleaseID
}

// own reports whether the file counts as an upload of the person who asks, also through an account.
func (f file) own() bool { return f.OwnUpload != nil && *f.OwnUpload }

// away reports whether it counts as an own upload of everybody, because the identity provider of the uploader is not in use.
func (f file) away() bool { return f.own() && f.OwnReason == "source_not_in_use" }

// unclear reports whether it counts as an own upload of everybody, because an admin had not confirmed who is responsible for
// the service account.
func (f file) unclear() bool { return f.own() && f.OwnReason == "service_account_not_confirmed" }

// shared reports whether it counts as an own upload because an account with the same email address uploaded it.
func (f file) shared() bool { return f.own() && f.OwnReason == "same_address" }

// unknown reports whether it counts as an own upload because an account without an email address could be another one of
// the person who asks.
func (f file) unknown() bool { return f.own() && f.OwnReason == "no_address" }

// mine reports whether it is known to be an upload of the person who asks.
func (f file) mine() bool {
	return f.own() && !f.away() && !f.unclear() && !f.shared() && !f.unknown()
}

// ownUploads is in the sentences about it. The template "says" writes the name in italics.
const ownUploads = "permission Release own uploads"

// sentence is a text in which the name of the permission stands out.
type sentence struct{ Before, Name, After string }

func parts(text string) sentence {
	before, after, found := strings.Cut(text, ownUploads)
	if !found {
		return sentence{Before: text}
	}
	of, name, _ := strings.Cut(ownUploads, " ")
	return sentence{before + of + " ", name, after}
}

// whyNot says why an own upload was refused.
func (f file) whyNot(what string) string {
	switch {
	case f.away(), f.unclear():
		return "only someone with the " + ownUploads + " can " + what
	case f.shared():
		return "it belongs to an account with your email address, so someone else has to " + what
	case f.unknown():
		return "an email address is missing for the uploader or for you, so someone else has to " + what
	}
	return "this is treated as your own upload"
}

// NotMine says what is needed for a file that counts as an own upload although it is not known to be one. It is empty for others.
func (p filePage) NotMine() string {
	if !p.own() || p.mine() {
		return ""
	}
	what := "release this file"
	switch {
	case p.Released != nil && p.Released.Paused:
		what = "confirm this release"
	case p.AgainUntil != nil:
		what += " again"
	}
	why := p.whyNot(what)
	return strings.ToUpper(why[:1]) + why[1:]
}

func (m *me) canReject(f file) bool {
	return (f.undecided() || slices.Contains([]string{"INSPECTION_FAILED", "RELEASING", "RELEASE_FAILED"}, f.State)) && m.can("submissions:reject") && m.covers("submissions:reject", f)
}

// Misleading reports whether the name has characters that change how other programs show it.
func (p filePage) Misleading() bool { return visible(p.Name) != p.Name }

// scanRisk is the result of the scan, empty if it is good.
func (p filePage) scanRisk() string {
	if s := p.Scan(); s != nil && s.Tone != "ok" {
		return s.Text
	}
	return ""
}

// Risk is what a releaser has to know before anything else.
func (p filePage) Risk() string {
	name := "file"
	if p.mine() {
		name = "your own file"
	}
	switch scan := p.scanRisk(); {
	case scan != "":
		if p.mine() {
			scan += ", " + name
		}
		if p.Misleading() {
			scan += ", misleading name"
		}
		if p.RefusedBefore {
			scan += ", content was refused before"
		}
		return scan
	case p.RefusedBefore && p.Misleading():
		return "The same content was refused before, misleading name"
	case p.RefusedBefore:
		return "The same content was refused before"
	case p.Misleading():
		return "Release " + name + " with misleading name"
	case p.mine():
		return "Release " + name
	case p.away():
		return "The identity provider of the uploader was removed or changed"
	case p.unclear():
		return "The service account wasn't confirmed when this file was uploaded"
	case p.shared():
		return "The file belongs to an account with your email address"
	case p.unknown():
		return "An email address is missing for the uploader or for you"
	}
	return ""
}

// Go is the text of the button that releases the file.
func (p filePage) Go() string {
	switch {
	case p.mine():
		return "Release Your Own File"
	case p.Misleading() && p.scanRisk() == "" && !p.RefusedBefore:
		return "Release File with Misleading Name"
	case p.Risk() != "":
		return "Release Anyway"
	case p.AgainUntil != nil:
		return "Release Again"
	}
	return "Release File"
}

// period writes how long something lasts, in the largest unit that fits. Up to two days, that is hours.
func period(d time.Duration) string {
	n, unit := int(d.Minutes()), "minute"
	switch {
	case n >= 48*60 && n%(24*60) == 0:
		n, unit = n/(24*60), "day"
	case n%60 == 0:
		n, unit = n/60, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return strconv.Itoa(n) + " " + unit
}

// lastDay reads the day at whose end something stops. Without one, it does not stop.
func (u *ui) lastDay(day string) (end *time.Time, mistake string) {
	if day == "" {
		return nil, ""
	}
	t, err := time.ParseInLocation(time.DateOnly, day, u.Zone)
	if err != nil {
		return nil, "Enter a day such as 2026-12-31"
	}
	if t = t.AddDate(0, 0, 1); t.Year() > 9999 { // the last day counts as a whole, and the API reads four digits
		return nil, "Enter a day such as 2026-12-31"
	}
	if !t.After(u.Now()) {
		return nil, "This day has passed"
	}
	return &t, ""
}

func (u *ui) releaseFile(v *visit) error {
	if err := v.me.need("submissions:release"); err != nil {
		return err
	}
	in, err := v.form()
	if err != nil {
		return err
	}
	path := "/api/v1/submissions/" + url.PathEscape(v.r.PathValue("id"))
	var now file
	if err := v.call(http.MethodGet, path, nil, &now); err != nil {
		return err
	}
	f := u.newReleaseForm(v)
	f.Evaluation, f.Policy = in.Get("evaluation"), in.Get("policy")
	f.After = in.Get("after")
	f.Until, f.Filled, f.Reason = in.Get("until"), in.Get("filled"), strings.TrimSpace(in.Get("reason"))
	if f.Asked, err = v.asked(approvalForm); err != nil {
		return err
	}
	f.Asked.read(in)
	f.about(now, v.me)
	now.limit(f, now.Audience, v.me)
	if err := v.readPicker(&f.People); err != nil {
		return err
	}
	if !v.me.canRelease(now, u.Now()) || now.Evaluation.ID != f.Evaluation || now.newest() != f.After {
		return u.drawFile(v, http.StatusConflict, drawing{Form: f, Late: true})
	}
	f.see(now)
	f.NeedsReason = f.NeedsReason || f.Asked.Reason
	if f.Asked.Changed {
		f.Refused = questionsChanged
		return u.drawFile(v, http.StatusConflict, drawing{Form: f})
	}

	if len(f.People.Chosen) == 0 && f.People.Error == "" {
		f.People.Error = "Name a person or group"
	}
	shown := in.Get("filled_from")
	u.ends(f, now)
	var end *time.Time
	switch {
	case !f.Untouched():
		end, f.UntilError = u.lastDay(f.Until)
		if last, err := time.Parse(time.DateOnly, f.Last); err == nil && f.UntilError == "" && f.Limit != "" && f.Until > f.Last {
			// A day counts as a whole, so the day in 7 days is not within 7 days.
			f.UntilError = "The policy allows at most " + f.Limit + ", so the latest day is " + last.Format(dayFormat)
		}
	case f.Over != "":
		f.UntilError = f.Over
	case shown == "uploader" && !f.ByUploader:
		f.UntilError = "The last day has changed to the policy default"
	case shown == "uploader" && f.ByUploader:
		end = now.AskedUntil
	}
	if f.NeedsReason && f.Reason == "" {
		f.ReasonError = "Enter a reason"
	}
	if len(f.Mistakes()) > 0 {
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Form: f})
	}

	users, groups, uploader := []string{}, []string{}, false
	for _, e := range f.People.Chosen {
		switch {
		case e.Group:
			groups = append(groups, e.ID)
		case e.Uploader:
			uploader = true
		default:
			users = append(users, e.ID)
		}
	}
	request := map[string]any{
		"evaluation_id": f.Evaluation, "audience": map[string]any{"uploader": uploader, "users": users, "groups": groups},
		"destination": "central", "expires_at": end, "compliance": f.Asked.request(),
	}
	if f.Reason != "" {
		request["reason"] = f.Reason
	}
	if f.After != "" {
		request["after_release_id"] = f.After
	}
	err = v.call(http.MethodPost, path+"/release", request, nil)
	var no *refusal
	if err == nil {
		return v.goTo(now.Address())
	} else if !errors.As(err, &no) {
		return err
	}
	switch {
	case no.Code == "file_removed":
		return u.drawFile(v, no.Status, drawing{Problem: "Not released, " + removed})
	case no.Code == "form_outdated": // in this moment
		if f.Asked, err = v.asked(approvalForm); err != nil {
			return err
		}
		f.Asked.read(in)
		f.Refused = questionsChanged
	case no.Status == http.StatusConflict:
		return u.drawFile(v, no.Status, drawing{Form: f, Late: true})
	case no.Code == "own_upload":
		f.Refused = "Not released, " + now.whyNot("release this file")
	case no.Code == "policy_denied":
		f.denied(no)
	case no.Code == "release_to_self":
		f.toSelf(no, v.me)
	case no.Code == "invalid":
		f.invalid(no)
	default:
		return err
	}
	return u.drawFile(v, no.Status, drawing{Form: f})
}

// named returns the group or user that a field such as audience.groups[0] is about. The request has the groups and
// users in the order of the form.
func (f *releaseForm) named(field string) (named entry, ok bool) {
	kind, rest, _ := strings.Cut(strings.TrimPrefix(field, "audience."), "[")
	number, _, _ := strings.Cut(rest, "]")
	n, err := strconv.Atoi(number)
	if err != nil || kind != "groups" && kind != "users" {
		return entry{}, false
	}
	for _, e := range f.People.Chosen {
		if !e.Uploader && e.Group == (kind == "groups") { // the uploader has a field of their own
			if n == 0 {
				return e, true
			}
			n--
		}
	}
	return entry{}, false
}

// denied says whom the policy does not allow.
func (f *releaseForm) denied(no *refusal) {
	var blocked []string
	for _, wrong := range no.Fields {
		if e, ok := f.named(wrong.Field); ok {
			blocked = append(blocked, e.Full())
		} else if wrong.Field == "audience.uploader" {
			blocked = append(blocked, "the uploader")
		}
	}
	f.Refused = "Not released, the policy does not allow it"
	if len(blocked) > 0 {
		f.Refused, f.Blocks = "Not released, the policy blocks "+list(blocked), strings.Join(blocked, "\n")
	}
	if no.Rule != "" {
		f.Details = "Rule " + visible(no.Rule)
	}
}

// toSelf says who counts as the releaser, for example another account of theirs.
func (f *releaseForm) toSelf(no *refusal, m *me) {
	var same []string
	others, uploader, source := false, false, ""
	for _, wrong := range no.Fields {
		if e, ok := f.named(wrong.Field); ok {
			same, others, source = append(same, e.Full()), others || e.ID != m.ID, e.Source.ID
		} else if wrong.Field == "audience.uploader" {
			same, others, uploader = append(same, "the uploader"), true, true
		}
	}
	const include = " so only another releaser can release it to them"
	switch {
	case !others:
		f.People.Error = "You cannot release a file to yourself"
	case len(same) > 1:
		f.People.Error = "The accounts of " + list(same) + " belong to you," + include
	case uploader:
		f.People.Error = "The account of the uploader belongs to you," + include
	case source == "service":
		f.People.Error = "You are responsible for " + same[0] + "," + include
	case source != "": // the only way in which another user counts, see the API
		f.People.Error = same[0] + " has your email address," + include
	default:
		f.People.Error = "The account of " + same[0] + " belongs to you," + include
	}
}

func (f *releaseForm) invalid(no *refusal) {
	for _, wrong := range no.Fields {
		switch {
		case strings.HasPrefix(wrong.Field, "audience"):
			f.People.Error = wrong.Message
			if e, ok := f.named(wrong.Field); ok {
				f.People.Error = e.Full() + ": " + wrong.Message
			}
		case wrong.Field == "expires_at":
			f.UntilError = wrong.Message
		case wrong.Field == "reason":
			f.NeedsReason, f.ReasonError = true, wrong.Message
		default:
			f.Asked.refuse(wrong.Field, wrong.Message)
		}
	}
	if len(f.Mistakes()) == 0 {
		f.Refused, f.Details = "Not released", no.Message
	}
}

const questionsChanged = "Not released, the questions have changed"

const notWaiting = "Not rejected, the file is no longer waiting"

// removed is said when somebody wants to do something with an expired file that has left quarantine.
const removed = "the file has been deleted"

// late says why nothing was released although the page offered it: something has changed in the meantime. mine reports
// that this person did it, for example with a second click.
func (m *me) late(f file, last change, form *releaseForm, now time.Time) (problem, details string, mine bool) {
	who, mine := "Somebody else", false
	if last.User != nil {
		who, mine = last.User.Full(), last.User.ID == m.ID
	}
	switch f.State {
	case "PENDING_RELEASE", "EXPIRED":
		switch {
		case !f.undecided():
			return "Not released, " + removed, "", false
		case f.newest() != form.After:
			return "Not released, the file was released in the meantime", "", false
		case f.stale(now):
			return "Not released, the scan is too old", "", false
		case f.Evaluation == nil || f.Evaluation.ID == form.Evaluation:
			return "Not released", "Try again", false
		case f.Evaluation.Policy != form.Policy:
			return "Not released, the policy has changed", "", false
		}
		return "Not released, the file was scanned again", "", false
	case "QUARANTINED", "INSPECTING":
		return "Not released, a scan result was too old", "The file comes back to Shipments after the new scan", false
	case "EVALUATING", "INSPECTION_FAILED":
		return "Not released, the policy has changed", "", false
	case "REJECTED":
		if last.By == "policy" {
			return "Not released, the policy has changed", "", false
		}
		return "Not released, " + who + " has rejected the file", "", false
	case "CANCELLED":
		if last.By != "person" {
			return "Not released, the file was cancelled", last.Reason, false
		}
		return "Not released, the uploader has withdrawn the file", "", false
	}
	if mine && f.State == "RELEASED" { // with the Back button of the browser. A second click comes earlier.
		return "You have already released this file", "", false
	}
	return who + " released it first", "Your release was not sent", mine
}

// reasonForm is a question that needs a reason, before a file is rejected or a release revoked.
type reasonForm struct{ Reason, Error string }

func (u *ui) rejectFile(v *visit) error {
	in, err := v.form()
	if err != nil {
		return err
	}
	id := url.PathEscape(v.r.PathValue("id"))
	f := &reasonForm{Reason: strings.TrimSpace(in.Get("reason"))}
	if f.Reason == "" {
		f.Error = "Enter a reason"
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Reject: f})
	}
	err = v.call(http.MethodPost, "/api/v1/submissions/"+id+"/reject", map[string]string{"reason": f.Reason}, nil)
	if isRefusal(err, "file_removed") {
		return u.drawFile(v, http.StatusConflict, drawing{Problem: "Not rejected, " + removed})
	}
	if isRefusal(err, "state_conflict") {
		return u.drawFile(v, http.StatusConflict, drawing{Problem: notWaiting})
	}
	if text, ok := invalidFields(err)["reason"]; ok {
		f.Error = text
		return u.drawFile(v, http.StatusUnprocessableEntity, drawing{Reject: f})
	}
	if err != nil {
		return err
	}
	return v.goTo("/files/" + id)
}

// earlier is another upload of the same content.
type earlier struct {
	file
	Changed time.Time `json:"state_changed_at"`
}

// before lists the earlier uploads of the same content that this person can see, newest first.
func (v *visit) before(f file) ([]earlier, error) {
	if f.Object == nil || !v.me.can("submissions:read") {
		return nil, nil
	}
	var same struct {
		Items []earlier `json:"items"`
	}
	q := url.Values{"digest": {f.Object.Digest.Value}, "limit": {"200"}}
	if err := v.call(http.MethodGet, "/api/v1/submissions?"+q.Encode(), nil, &same); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(same.Items, func(a earlier) bool { return a.ID == f.ID || !a.CreatedAt.Before(f.CreatedAt) }), nil
}

// repeated is what the page says about the earlier uploads.
type repeated struct {
	Times string
	Bad   bool // one of them was refused
	Files []earlier
}

func repeats(before []earlier) *repeated {
	if len(before) == 0 {
		return nil
	}
	r := &repeated{Times: "once", Files: before[:min(len(before), 3)]}
	if len(before) > 1 {
		r.Times = strconv.Itoa(len(before)) + " times"
	}
	r.Bad = slices.ContainsFunc(before, earlier.bad)
	return r
}

func (a earlier) bad() bool { return a.State == "REJECTED" || a.State == "REVOKED" }

// What is the state in the middle of a sentence.
func (a earlier) What() string { return strings.ToLower(a.Condition().Text) }
