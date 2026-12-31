package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/workflow"
)

// Outcome is what a policy says about a file.
type Outcome string

// The outcomes.
const (
	AllowAutomatic  Outcome = "ALLOW_AUTOMATIC"
	RequireApproval Outcome = "REQUIRE_APPROVAL"
	Deny            Outcome = "DENY"
	Indeterminate   Outcome = "INDETERMINATE"
)

// Evidence is the result of one scan.
type Evidence struct {
	ID            string
	Scanner       string
	Verdict       string // CLEAN, MALICIOUS, SUSPICIOUS, UNKNOWN or UNSUPPORTED
	FinishedAt    time.Time
	SignatureTime *time.Time // nil: the scanner did not say how old its signatures are
	Gaps          bool       // the scanner did not look at all of the file
}

// Input is everything an outcome depends on, apart from the policy.
type Input struct {
	Evidence       []Evidence
	Uploader       string   // user ID
	UploaderGroups []string // at the time of the upload, those of Packstation included
	// UploaderGroupsUnknown means that UploaderGroups lacks those of the identity provider, because the token did not name them.
	UploaderGroupsUnknown bool
	// UploaderSources are the prefixes of the providers that these groups can be from, see access.UnknownSources, and Prefixes
	// those of all providers. Without them, it can be any group.
	UploaderSources, Prefixes []string
	// SeveralSources means that more than one provider is configured, see access.SeveralSources.
	SeveralSources bool
	// UnknownGroups are those of the policy that may not match everybody that they are meant for, see access.UnknownGroups.
	UnknownGroups []access.UnknownGroup
	// Members are those of the groups of Packstation that the request or the policy names, see Policy.Groups.
	Members      map[string]access.MemberList
	Audience     *workflow.Audience
	Destinations []string
	At           time.Time
}

// Reasons for an outcome.
const (
	malicious        = "malicious"
	evidenceMissing  = "evidence_missing"
	evidenceTooOld   = "evidence_too_old"
	signaturesTooOld = "signatures_too_old"
	unknown          = "unknown"
	suspicious       = "suspicious"
	unsupported      = "unsupported"
	byRule           = "rule"
	byDefault        = "default"

	uploaderGroupsUnknown = "uploader_groups_unknown"
	ruleForEveryone       = "rule_for_everyone"
	denyGroupUnknown      = "deny_group_unknown"
)

// Decision is an outcome and what decided it.
type Decision struct {
	Outcome    Outcome
	Code       string
	Scanner    string     // empty unless a scan result decided
	Rule       string     // empty unless a rule decided, would have released the file, or prevents that
	ValidUntil *time.Time // when the first required result becomes too old; nil if none does
	// Unusable are the scanners that have to scan the file again: their result is missing, too old, or made with signatures
	// that were too old. It is only set for Indeterminate, and then never empty.
	Unusable []string
}

// Evaluate applies the policy. The same input always gives the same decision. The first step that applies decides.
func (p *Policy) Evaluate(in Input) Decision {
	evidence := slices.Clone(in.Evidence) // in one order, so that the reason does not depend on the caller
	slices.SortStableFunc(evidence, func(a, b Evidence) int {
		return cmp.Or(cmp.Compare(a.Scanner, b.Scanner), b.FinishedAt.Compare(a.FinishedAt), cmp.Compare(a.ID, b.ID))
	})
	d := Decision{}
	decide := func(o Outcome, code, scanner, rule string) Decision {
		d.Outcome, d.Code, d.Scanner, d.Rule = o, code, scanner, rule
		return d
	}
	newest := func(scanner string) *Evidence {
		if i := slices.IndexFunc(evidence, func(e Evidence) bool { return e.Scanner == scanner }); i >= 0 {
			return &evidence[i]
		}
		return nil
	}
	for _, s := range p.scanners {
		if e := newest(s.name); e != nil && s.MaxResultAge != anyAge {
			if until := e.FinishedAt.Add(time.Duration(s.MaxResultAge)); d.ValidUntil == nil || until.Before(*d.ValidUntil) {
				d.ValidUntil = &until
			}
		}
	}

	for _, e := range evidence {
		if e.Verdict == "MALICIOUS" {
			return decide(Deny, malicious, e.Scanner, "")
		}
	}
	for _, s := range p.scanners {
		code := ""
		switch e := newest(s.name); {
		case e == nil:
			code = evidenceMissing
		case s.MaxResultAge != anyAge && !in.At.Before(e.FinishedAt.Add(time.Duration(s.MaxResultAge))):
			code = evidenceTooOld
		case p.ScannerState(s.name, true, e.SignatureTime, e.FinishedAt) != ScannerReady:
			code = signaturesTooOld
		default:
			continue
		}
		if d.Unusable = append(d.Unusable, s.name); d.Code == "" { // the first one is the reason
			decide(Indeterminate, code, s.name, "")
		}
	}
	if d.Unusable != nil {
		return d
	}
	// The strictest result decides, and all of them count, also earlier ones of the same scanner. If a person decides, the
	// reason is the most serious one, and the rules below can still deny, but not release automatically.
	for _, code := range []string{suspicious, unknown, unsupported} {
		for _, e := range evidence {
			switch {
			case !e.is(code):
			case p.setting(e.Scanner, code) != review:
				return decide(Deny, code, e.Scanner, "")
			case d.Code == "":
				decide(RequireApproval, code, e.Scanner, "")
			}
		}
	}

	// Whether a rule of this kind would apply if the uploader were in a group that is not known. Then there is no automatic
	// release. A releaser has to know about a deny rule in any case, because it is meant for them too.
	var canDeny, canAsk bool
	for _, r := range p.Rules {
		switch {
		case r.Action != deny || !r.denies(in):
		case r.appliesTo(in.UploaderGroups):
			return decide(Deny, byRule, "", r.Name)
		case r.canApplyTo(in):
			canDeny = true
		}
	}
	blind := p.blind(in.UnknownGroups)
	for _, r := range p.Rules {
		switch {
		case r.Action == deny || !r.covers(in):
			continue
		case !r.appliesTo(in.UploaderGroups):
			canAsk = canAsk || r.Action == review && r.canApplyTo(in)
			continue
		case d.Code != "":
			return d
		case canDeny || canAsk && r.Action == release:
			return decide(RequireApproval, uploaderGroupsUnknown, "", "")
		case r.Action == release && blind != nil:
			return decide(RequireApproval, denyGroupUnknown, "", blind.Name)
		case r.Action == release && in.SeveralSources && r.forEveryone():
			return decide(RequireApproval, ruleForEveryone, "", r.Name)
		case r.Action == release:
			return decide(AllowAutomatic, byRule, "", r.Name)
		default:
			return decide(RequireApproval, byRule, "", r.Name)
		}
	}
	switch {
	case p.Default == deny:
		return decide(Deny, byDefault, "", "")
	case d.Code != "":
		return d
	case canDeny:
		return decide(RequireApproval, uploaderGroupsUnknown, "", "")
	default:
		return decide(RequireApproval, byDefault, "", "")
	}
}

// is reports whether a result counts for a setting. Only CLEAN counts as clean: a verdict that this version does not know is
// an unknown one. So is a part that was not scanned, whatever was found in the rest.
func (e Evidence) is(code string) bool {
	switch code {
	case suspicious:
		return e.Verdict == "SUSPICIOUS"
	case unsupported:
		return e.Verdict == "UNSUPPORTED"
	}
	return e.Verdict != "UNSUPPORTED" && (e.Gaps || e.Verdict != "CLEAN" && e.Verdict != "SUSPICIOUS")
}

// setting says what happens to a file with such a result. A person decides about the result of a scanner that is not in the
// policy any more: nobody has said that it is final.
func (p *Policy) setting(name, code string) string {
	i := slices.IndexFunc(p.scanners, func(s scanner) bool { return s.name == name })
	if i < 0 {
		return review
	}
	switch s := p.scanners[i]; code {
	case suspicious:
		return s.Suspicious
	case unsupported:
		return *s.Unsupported
	default:
		return s.Unknown
	}
}

func (r *rule) names(group string) bool {
	return slices.Contains(r.UploaderGroups, group) || slices.Contains(r.AudienceGroups, group)
}

// blind returns the first deny rule with a group that is not known. The rule may not apply to somebody it is meant for, and
// nobody would notice. So no other rule releases a file until the group is known or the rule is changed.
func (p *Policy) blind(unknown []access.UnknownGroup) *rule {
	for i, r := range p.Rules {
		if r.Action == deny && slices.ContainsFunc(unknown, func(u access.UnknownGroup) bool { return r.names(u.Group) }) {
			return &p.Rules[i]
		}
	}
	return nil
}

func overlap(a, b []string) bool {
	return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
}

func within(part, all []string) bool {
	return !slices.ContainsFunc(part, func(s string) bool { return !slices.Contains(all, s) })
}

func (r rule) appliesTo(uploaderGroups []string) bool {
	return r.UploaderGroups == nil || overlap(r.UploaderGroups, uploaderGroups)
}

// forEveryone reports whether the rule applies to all people. With several providers, it never releases a file: the people of
// a new one would get that by themselves, and somebody who is denied could use their second account.
func (r rule) forEveryone() bool {
	return r.UploaderGroups == nil || slices.Contains(r.UploaderGroups, access.Everyone)
}

// canApplyTo reports whether the rule could apply if the token of the uploader had named the groups. A group of
// Packstation is not known either if it has such a group as a member. The groups of another provider do not count: the token
// cannot name them.
func (r rule) canApplyTo(in Input) bool {
	return in.UploaderGroupsUnknown && slices.ContainsFunc(r.UploaderGroups, func(g string) bool {
		m, known := in.members(g)
		return !known || slices.ContainsFunc(m.Groups, func(g string) bool {
			return len(in.UploaderSources) == 0 || slices.Contains(in.UploaderSources, access.SourceOf(g, in.Prefixes))
		})
	})
}

// audience returns what was asked for. An uploader who is named as a user is the uploader too: otherwise a rule about
// the uploader could be avoided.
func (in Input) audience() (a workflow.Audience, empty bool) {
	if in.Audience != nil {
		a = *in.Audience
	}
	a.Uploader = a.Uploader || slices.Contains(a.Users, in.Uploader)
	return a, !a.Uploader && len(a.Users) == 0 && len(a.Groups) == 0
}

// denies reports whether any part of the request is in the rule, whoever the uploader is. Asking for more never avoids
// it. A request always has a destination. If one is missing by mistake, every deny rule about destinations applies and
// no other rule does.
func (r rule) denies(in Input) bool {
	a, _ := in.audience()
	return (r.Destinations == nil || len(in.Destinations) == 0 || overlap(r.Destinations, in.Destinations)) &&
		(!r.namesAudience() || r.Uploader && a.Uploader || r.Users && len(a.Users) > 0 || in.sharesMembers(r.AudienceGroups, a.Groups))
}

// sharesMembers reports whether a group of the rule and a requested one are the same or have a member in common, as far
// as Packstation knows. Otherwise a denied group could be reached through another one.
func (in Input) sharesMembers(ofRule, requested []string) bool {
	return slices.ContainsFunc(ofRule, func(a string) bool {
		return slices.ContainsFunc(requested, func(b string) bool {
			if a == b {
				return true
			}
			x, knownX := in.members(a)
			y, knownY := in.members(b)
			return !knownX || !knownY || overlap(x.Users, y.Users) || overlap(x.Groups, y.Groups)
		})
	})
}

// members returns who is in a group. A group of the identity provider counts as its own member. It is not known for
// local:everyone, or if the caller left out a group of Packstation by mistake; then a deny rule applies.
func (in Input) members(group string) (access.MemberList, bool) {
	if !strings.HasPrefix(group, "local:") {
		return access.MemberList{Groups: []string{group}}, true
	}
	m, known := in.Members[group]
	return m, known
}

// covers reports whether everything in the request is in the rule, whoever the uploader is.
func (r rule) covers(in Input) bool {
	a, empty := in.audience()
	return len(in.Destinations) > 0 && within(in.Destinations, r.Destinations) &&
		(!a.Uploader || r.Uploader) && (len(a.Users) == 0 || r.Users) && within(a.Groups, r.AudienceGroups) &&
		(!empty || r.Action != release)
}

// ScannerState says whether a scan can start.
type ScannerState string

// The states of a scanner.
const (
	ScannerReady      ScannerState = "ready"
	ScannerNotReady   ScannerState = "not_ready"          // it is loading, down, or failed its test
	SignaturesTooOld  ScannerState = "signatures_too_old" // for the policy
	SignaturesUndated ScannerState = "signatures_undated" // it does not say how old they are, and the policy has a limit
)

// ScannerState says whether a scan that starts at this time could count, from what a worker says about its scanner. No
// signatures are too old for a scanner that the policy does not require.
func (p *Policy) ScannerState(scanner string, works bool, signatures *time.Time, at time.Time) ScannerState {
	limit, enforced := p.signatureLimit(scanner)
	switch {
	case !works:
		return ScannerNotReady
	case enforced && signatures == nil:
		return SignaturesUndated
	case enforced && at.Sub(*signatures) > limit:
		return SignaturesTooOld
	}
	return ScannerReady
}

// TooOld reports whether a new scan can lead to another outcome, because only the age of a result decided.
func (d Decision) TooOld() bool { return d.Code == evidenceTooOld }

// Next is what happens to a file after an evaluation for what its uploader has asked for.
type Next int

// The zero value is Fail, which releases nothing.
const (
	Fail      Next = iota // its inspection has failed
	ScanAgain             // it is scanned again
	Reject                // it is rejected for good
	Wait                  // it waits for a person
	Release               // a rule releases it
)

// History is what happened to a file before, as far as it decides what happens next.
type History struct {
	Refused  bool // see the constant Refused
	Restored bool // it is from before a restore. It can have been revoked since the backup.
	Released bool // there was a release
	Decided  bool // a person has released it before, even if the copy failed. They can have chosen fewer people than were requested.
	Away     bool // see access.Away
	Late     bool // the uploader does not need the release any more: the time that they asked for is over
	// Rounds is how many evaluations in a row before this one already asked for another scan, with the same settings of the
	// policy. Those for a release do not count: a person has started them.
	Rounds int
}

// maxRounds is how many times in a row a file is scanned again. Without a change of the policy, more would not help.
const maxRounds = 2

// Refused is the SQL for whether the content of a submission s was refused before, also in another one.
const Refused = "EXISTS (SELECT FROM objects o JOIN refused_contents r ON r.digest = o.digest WHERE o.submission_id = s.id)"

// ReadHistory is the SQL for the fields of a History except the last one, of a submission s.
var ReadHistory = Refused + `, s.before_restore, EXISTS (SELECT FROM releases WHERE submission_id = s.id),
	EXISTS (SELECT FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id WHERE v.submission_id = s.id AND a.releaser IS NOT NULL), ` + access.Away + `, coalesce(s.requested_expires_at <= clock_timestamp(), false)`

// Next says what happens to the file, and why if that is not in the Message.
func (d Decision) Next(h History) (next Next, reason string) {
	switch d.Outcome {
	case AllowAutomatic:
		switch {
		case h.Refused: // not who or where: the releaser may not see the other file
			return Wait, "The same content was refused before, so a person decides."
		case h.Restored:
			return Wait, "The file is older than the last restore, so a person has to release it."
		case h.Away:
			return Wait, "The identity provider of the uploader was removed or changed, so a person has to release it."
		case h.Released:
			return Wait, "The file was released before, so a person decides."
		case h.Decided:
			return Wait, "A person has decided about this file before, so a person decides again."
		case h.Late:
			return Wait, "The last day that the uploader asked for is over, so a person decides."
		}
		return Release, ""
	case RequireApproval:
		return Wait, ""
	case Deny:
		return Reject, ""
	}
	// A result is missing if the policy asks for another scanner than at the time of the scan. Signatures can become too old
	// during a scan; the next one starts only with newer ones.
	if d.Unusable != nil && h.Rounds < maxRounds {
		return ScanAgain, ""
	}
	return Fail, ""
}

// Rescan returns the scanners that scan a file again after so many rounds, see History. At first, it is only those without a
// usable result. While they scan, the result of another one can become too old, and they could take turns without end. So in
// the second round, every scanner with a limit scans again, and all these results are new.
func (p *Policy) Rescan(d Decision, rounds int) (names []string) {
	for _, s := range p.scanners {
		if slices.Contains(d.Unusable, s.name) || rounds > 0 && s.MaxResultAge != anyAge {
			names = append(names, s.name)
		}
	}
	return names
}

// AboutRequest reports whether the audience and destinations decided, and not the results of the scans.
func (d Decision) AboutRequest() bool { return d.Code == byRule || d.Code == byDefault }

// NeedsReason reports whether a person has to say why they release the file: a scanner did not find it clean.
func (d Decision) NeedsReason() bool {
	return d.Code == suspicious || d.Code == unknown || d.Code == unsupported
}

// ScanWarning is the code of the evaluation v if NeedsReason is true for it, and null otherwise.
const ScanWarning = "CASE WHEN v.reason_code IN ('" + suspicious + "', '" + unknown + "', '" + unsupported + "') THEN v.reason_code END"

// Blocked returns the parts of a denied audience that the policy denies also on their own. It is empty if only the
// combination is denied.
func (p *Policy) Blocked(in Input) (blocked workflow.Audience) {
	if in.Audience == nil {
		return blocked
	}
	all := *in.Audience
	denied := func(part workflow.Audience) bool {
		in.Audience = &part
		return p.Evaluate(in).Outcome == Deny
	}
	blocked.Uploader = all.Uploader && denied(workflow.Audience{Uploader: true})
	for _, u := range all.Users {
		if denied(workflow.Audience{Users: []string{u}}) {
			blocked.Users = append(blocked.Users, u)
		}
	}
	for _, g := range all.Groups {
		if denied(workflow.Audience{Groups: []string{g}}) {
			blocked.Groups = append(blocked.Groups, g)
		}
	}
	return blocked
}

// Message says what decided, for people. It does not name the rule, because uploaders read it too.
func (d Decision) Message() string {
	then := map[Outcome]string{
		AllowAutomatic: "The policy releases the file.", RequireApproval: "The policy requires a person to release the file.",
		Deny: "The policy does not allow the release.",
	}[d.Outcome] // nothing for Indeterminate: the reason says it all
	return strings.TrimSpace(map[string]string{
		malicious:        fmt.Sprintf("%s found malware.", d.Scanner),
		evidenceMissing:  fmt.Sprintf("The result of %s is missing.", d.Scanner),
		evidenceTooOld:   fmt.Sprintf("The result of %s is too old.", d.Scanner),
		signaturesTooOld: fmt.Sprintf("%s scanned the file with signatures that are too old.", d.Scanner),
		unknown:          fmt.Sprintf("%s did not scan all of the file.", d.Scanner),
		suspicious:       fmt.Sprintf("%s found something suspicious.", d.Scanner),
		unsupported:      fmt.Sprintf("%s does not scan files of this format.", d.Scanner),
		byRule:           "A rule matched.",
		byDefault:        "No rule matched.",

		uploaderGroupsUnknown: "The groups of the uploader are not known.",
		ruleForEveryone:       "With several identity providers, only a rule for certain groups releases a file.",
		denyGroupUnknown:      "A deny rule has an unknown directory group.",
	}[d.Code] + " " + then)
}
