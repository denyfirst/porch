package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/dmarcreports"
)

func mailRuleIDs(r MailFinding) []string {
	out := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		out = append(out, f.RuleID)
	}
	return out
}

func mailHas(r MailFinding, id string) bool {
	for _, f := range r.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

// mailNoteText is everything a report would print, joined, so a test can ask
// whether a sentence was said without caring which section carried it.
func mailNoteText(notes []Note) string {
	var b strings.Builder
	for _, n := range notes {
		b.WriteString(n.Text)
		b.WriteString("\n")
	}
	return b.String()
}

// A domain doing everything right is graded strong and told so.
//
// The first thing to get wrong in a rule set built around permanent errors is
// to find one where there is none.
func TestAWellConfiguredDomainRaisesNothing(t *testing.T) {
	got := GradeMail(MailFacts{
		SPFRecords:     1,
		SPFAll:         "-",
		SPFLookups:     4,
		DMARCRecords:   1,
		DMARCPolicy:    "reject",
		DMARCPercent:   100,
		DMARCReporting: true,
		TLSReporting:   true,
	})

	if got.Verdict != Strong {
		t.Errorf("verdict = %q, want strong. Findings: %v", got.Verdict, mailRuleIDs(got))
	}
	if len(got.Findings) != 0 {
		t.Errorf("a correctly configured domain raised %v", mailRuleIDs(got))
	}
}

// The graded rules, each one a specification calling something an error.
func TestMailGradesWhatASpecificationCallsAnError(t *testing.T) {
	for _, tc := range []struct {
		name    string
		facts   MailFacts
		want    map[string]Verdict
		verdict Verdict
	}{
		{
			name:    "two SPF records",
			facts:   MailFacts{SPFRecords: 2, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject"},
			want:    map[string]Verdict{"mail.spf-duplicate": Insecure},
			verdict: Insecure,
		},
		{
			name: "over the ten lookups RFC 7208 allows",
			facts: MailFacts{
				SPFRecords: 1, SPFAll: "-", SPFLookups: 12, SPFLookupLimit: true,
				DMARCRecords: 1, DMARCPolicy: "reject",
			},
			want:    map[string]Verdict{"mail.spf-lookup-limit": Insecure},
			verdict: Insecure,
		},
		{
			name: "more void lookups than are allowed",
			facts: MailFacts{
				SPFRecords: 1, SPFAll: "-", SPFLookups: 6,
				SPFVoidLookups: 3, SPFVoidLimit: true,
				DMARCRecords: 1, DMARCPolicy: "reject",
			},
			want:    map[string]Verdict{"mail.spf-void-lookups": Weak},
			verdict: Weak,
		},
		{
			name:    "the policy authorises everybody",
			facts:   MailFacts{SPFRecords: 1, SPFAll: "+", DMARCRecords: 1, DMARCPolicy: "reject"},
			want:    map[string]Verdict{"mail.spf-allows-everybody": Insecure},
			verdict: Insecure,
		},
		{
			name:    "a DMARC record whose p= is empty and that names nowhere to report",
			facts:   MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1},
			want:    map[string]Verdict{"mail.dmarc-no-policy": Weak},
			verdict: Weak,
		},
		{
			name:    "a DMARC record with no p= at all",
			facts:   MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicyUnset: true},
			want:    map[string]Verdict{"mail.dmarc-not-enforcing": Weak},
			verdict: Weak,
		},
		{
			name:    "two DMARC records",
			facts:   MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 2},
			want:    map[string]Verdict{"mail.dmarc-duplicate": Weak},
			verdict: Weak,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := GradeMail(tc.facts)

			for id, verdict := range tc.want {
				found := false
				for _, f := range got.Findings {
					if f.RuleID != id {
						continue
					}
					found = true
					if f.Verdict != verdict {
						t.Errorf("%s = %q, want %q", id, f.Verdict, verdict)
					}
					if f.Policy != MailVersion {
						t.Errorf("%s carries policy %q, want %q. A finding naming the wrong rule "+
							"set sends a reader to the wrong changelog.", id, f.Policy, MailVersion)
					}
					if len(f.References) == 0 {
						t.Errorf("%s cites no document. A verdict nobody can look up is one "+
							"nobody can argue with.", id)
					}
				}
				if !found {
					t.Errorf("%s was not raised; got %v", id, mailRuleIDs(got))
				}
			}

			if got.Verdict != tc.verdict {
				t.Errorf("verdict = %q, want %q (findings %v)", got.Verdict, tc.verdict, mailRuleIDs(got))
			}
		})
	}
}

// The line this rule set draws, from the other side.
//
// Every case here is a domain some other scanner would mark down, and each is a
// documented, deliberate position rather than an error any specification names.
// Grading one would be reporting a correct decision as a fault (R6, R21), which
// is the failure this project objects to in other tools — so it is asserted
// rather than left to the reader of the rules.
func TestMailDoesNotGradeADeliberatePosition(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts MailFacts
	}{
		{"no SPF record at all", MailFacts{DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"staging at ~all", MailFacts{SPFRecords: 1, SPFAll: "~", SPFLookups: 3, DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"declining to say with ?all", MailFacts{SPFRecords: 1, SPFAll: "?", DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"a record with no all mechanism", MailFacts{SPFRecords: 1, DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"nine of the ten lookups", MailFacts{SPFRecords: 1, SPFAll: "-", SPFLookups: 9, DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"two void lookups, which are allowed", MailFacts{SPFRecords: 1, SPFAll: "-", SPFVoidLookups: 2, DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"the ptr mechanism", MailFacts{SPFRecords: 1, SPFAll: "-", SPFUsesPTR: true, DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"a rollout at 20%", MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject", DMARCPercent: 20}},
		{"nowhere to send reports", MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject"}},
		{"no TLS-RPT record", MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := GradeMail(tc.facts)
			if len(got.Findings) != 0 {
				t.Errorf("graded %v. Nothing here is an error any document names, so a finding "+
					"is this project inventing a threshold.", mailRuleIDs(got))
			}
			if got.Verdict != Strong {
				t.Errorf("verdict = %q, want strong", got.Verdict)
			}
		})
	}
}

// Nine of ten is not a fault, and is still the sentence the report exists for.
//
// Both halves matter. Grading it would penalise a correct configuration;
// staying silent about it would leave a domain one provider away from switching
// its own policy off with no way to find out, which is the finding this check
// was built around arriving too late to act on.
func TestTheLookupCountIsReportedBeforeItIsAFault(t *testing.T) {
	got := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", SPFLookups: 9,
		SPFIncludes:  []string{"spf.example.net", "_spf.example.org"},
		DMARCRecords: 1, DMARCPolicy: "reject",
	})

	if len(got.Findings) != 0 {
		t.Fatalf("nine of ten was graded %v", mailRuleIDs(got))
	}

	text := mailNoteText(got.Notes)
	if !strings.Contains(text, "9 of the ten") {
		t.Errorf("the count was not reported. Notes:\n%s", text)
	}

	// The domains too, because the count alone tells an operator they have a
	// problem and nothing about where it is.
	for _, name := range []string{"spf.example.net", "_spf.example.org"} {
		if !strings.Contains(text, name) {
			t.Errorf("%q is not named, so the count says a policy is expensive without saying "+
				"which part of it is. Notes:\n%s", name, text)
		}
	}
}

// Over the limit, the count belongs to the finding rather than to a note that
// contradicts it.
func TestOverTheLimitTheCountIsNotAlsoReportedAsFine(t *testing.T) {
	got := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", SPFLookups: 13, SPFLookupLimit: true,
		DMARCRecords: 1, DMARCPolicy: "reject",
	})

	if !mailHas(got, "mail.spf-lookup-limit") {
		t.Fatalf("the limit was not raised: %v", mailRuleIDs(got))
	}
	if text := mailNoteText(got.Notes); strings.Contains(text, "of the ten DNS lookups RFC 7208 allows") {
		t.Errorf("a report that grades a policy as over the limit also says it takes so many of "+
			"the ten allowed, which reads as though it were within them. Notes:\n%s", text)
	}
}

// A failure to read is not a domain without a policy, and the two send a reader
// to opposite places (R4).
func TestNotReadIsDistinguishableFromNotPublished(t *testing.T) {
	unread := GradeMail(MailFacts{SPFReason: "the resolver returned no answer", DMARCReason: "the DMARC record could not be read"})
	if len(unread.Findings) != 0 {
		t.Errorf("a domain nothing could be read from was graded %v. Nothing was measured, so "+
			"nothing can be wrong.", mailRuleIDs(unread))
	}

	text := mailNoteText(unread.Notes)
	if !strings.Contains(text, "not read") {
		t.Errorf("a failed lookup was not reported as one. Notes:\n%s", text)
	}
	if strings.Contains(text, "publishes no SPF record") || strings.Contains(text, "publishes no DMARC record") {
		t.Errorf("a lookup that failed was reported as a domain publishing nothing, which is a "+
			"claim about the domain this scan did not establish. Notes:\n%s", text)
	}

	// And the unsettled section rather than the observed one, since that is
	// what the two headings mean.
	//
	// Asserted by what each note says rather than by counting them. The count
	// was two when this was written and became three the day DKIM started
	// saying it had looked nowhere — which is correct, and made a passing test
	// fail for a reason that had nothing to do with what it was checking.
	unsettled := mailNoteText(NotesOfKind(unread.Notes, KindUnsettled))
	for _, want := range []string{"The SPF policy was not read", "The DMARC policy was not read"} {
		if !strings.Contains(unsettled, want) {
			t.Errorf("%q is not under \"not established\":\n%s", want, unsettled)
		}
	}
}

// Every mail report carries the limit, whatever the domain looks like.
//
// A report listing what a domain publishes and saying nothing further reads as a
// complete picture of its mail. It is a picture of what this scan could see,
// and the limit is where that is said.
func TestEveryMailReportCarriesTheStandingLimit(t *testing.T) {
	for _, facts := range []MailFacts{
		{},
		{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject", TLSReporting: true},
		{SPFRecords: 4, SPFAll: "+", DMARCRecords: 3},
		{SPFReason: "the resolver returned no answer"},
	} {
		standing := NotesOfKind(GradeMail(facts).Notes, KindStanding)
		if len(standing) != len(MailStandingLimits()) {
			t.Fatalf("got %d standing notes, want %d", len(standing), len(MailStandingLimits()))
		}
		if !strings.Contains(standing[0].Text, "DKIM") {
			t.Errorf("the standing limit does not mention DKIM at all, so a reader has no idea "+
				"the question exists: %q", standing[0].Text)
		}
	}
}

// A report that looked under no selector says so, and one that looked says
// where.
//
// The limit above is true of every scan and cannot say which selectors a
// particular one tried — so it points at the report, and this is the report
// keeping that promise. It used to be the other way round: the limit claimed
// DKIM was never checked at all, which stopped being true the moment a selector
// could be named, and a scan that had just read three keys carried a sentence
// underneath saying it had read none.
func TestAReportSaysWhichSelectorsWereTried(t *testing.T) {
	// Nothing named, nothing looked under.
	silent := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject"})
	text := mailNoteText(NotesOfKind(silent.Notes, KindUnsettled))
	if !strings.Contains(text, "DKIM was not checked") {
		t.Errorf("a scan that looked under no selector does not say so:\n%s", text)
	}

	// Looked, and found one.
	looked := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		DKIMLooked: true,
		DKIMKeys: []DKIMKey{
			{Selector: "s1", Named: true, Found: true, Describes: "RSA 2048", Bits: 2048},
		},
	})
	all := mailNoteText(looked.Notes)
	if strings.Contains(all, "DKIM was not checked") {
		t.Errorf("a scan that read a key says it checked none:\n%s", all)
	}
	if !strings.Contains(all, "s1") || !strings.Contains(all, "RSA 2048") {
		t.Errorf("the key that was found is not named:\n%s", all)
	}
}

// A selector the operator named and one a provider documents mean different
// things when they hold nothing.
//
// They said theirs should be there, so an absence is worth reporting. A
// provider default holding nothing says only that this name holds nothing, and
// a report treating the two alike would either invent a finding or bury one.
func TestAnAbsenceMeansDifferentThingsByWhoNamedTheSelector(t *testing.T) {
	named := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		DKIMLooked: true,
		DKIMKeys:   []DKIMKey{{Selector: "mine", Named: true}},
	})
	if text := mailNoteText(named.Notes); !strings.Contains(text, "which you named") {
		t.Errorf("a selector the operator named and which holds nothing is not reported:\n%s", text)
	}

	documented := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		DKIMLooked: true,
		DKIMKeys:   []DKIMKey{{Selector: "google"}, {Selector: "selector1"}},
	})
	text := mailNoteText(documented.Notes)
	if strings.Contains(text, "which you named") {
		t.Errorf("a provider default was reported as something the operator asked for:\n%s", text)
	}
	if !strings.Contains(text, "not names this domain has to use") {
		t.Errorf("the report does not say these names are not this domain's:\n%s", text)
	}
	if len(NotesOfKind(documented.Notes, KindUnsettled)) == 0 {
		t.Error("nothing found under provider defaults was filed as an observation rather than " +
			"as something the scan did not establish")
	}
}

// Only the key size is graded, and only against the floor a document sets.
func TestOnlyTheKeySizeIsGraded(t *testing.T) {
	base := MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject", DKIMLooked: true}

	for _, tc := range []struct {
		name string
		key  DKIMKey
	}{
		{"a testing key", DKIMKey{Selector: "s1", Found: true, Testing: true, Bits: 2048}},
		{"a revoked key", DKIMKey{Selector: "s1", Found: true, Revoked: true}},
		{"no key at all", DKIMKey{Selector: "s1", Named: true}},
		{"a key at the floor", DKIMKey{Selector: "s1", Found: true, Bits: 1024}},
		{"an Ed25519 key", DKIMKey{Selector: "s1", Found: true, Describes: "Ed25519"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			f.DKIMKeys = []DKIMKey{tc.key}
			if got := GradeMail(f); len(got.Findings) != 0 {
				t.Errorf("graded %v. No document calls this an error.", mailRuleIDs(got))
			}
		})
	}

	// The one that is graded, because RFC 8301 says a verifier may treat it as
	// insecure.
	weak := base
	weak.DKIMKeys = []DKIMKey{{Selector: "s1", Found: true, Bits: 512, Weak: true}}

	got := GradeMail(weak)
	if !mailHas(got, "mail.dkim-weak-key") {
		t.Fatalf("a key below RFC 8301's floor was not graded: %v", mailRuleIDs(got))
	}
	for _, f := range got.Findings {
		if f.RuleID == "mail.dkim-weak-key" && len(f.References) == 0 {
			t.Error("the finding cites no document, and the whole reason it is graded is that " +
				"one exists")
		}
	}
}

// The limits come from the declaration, not from a second copy in the report.
//
// Two versions of the sentence a reader is asked to trust is how the page and
// the terminal stop agreeing, which R16 is about and which has happened here
// before.
func TestTheMailLimitIsTheDeclaredOne(t *testing.T) {
	notes := NotesOfKind(GradeMail(MailFacts{}).Notes, KindStanding)
	limits := MailStandingLimits()

	if len(notes) != len(limits) {
		t.Fatalf("got %d notes for %d limits", len(notes), len(limits))
	}
	for i, l := range limits {
		if notes[i].Text != l.Note().Text {
			t.Errorf("limit %q reads differently in the report than in the declaration", l.ID)
		}
	}
}

// The mail rules grade under the mail rule set and no other (R22).
func TestMailFindingsNameTheMailRuleSet(t *testing.T) {
	got := GradeMail(MailFacts{SPFRecords: 3, SPFAll: "+", DMARCRecords: 2})
	if len(got.Findings) == 0 {
		t.Fatal("a domain this broken raised nothing")
	}
	for _, f := range got.Findings {
		if f.Policy != MailVersion {
			t.Errorf("%s is graded under %q, not %q", f.RuleID, f.Policy, MailVersion)
		}
		if !strings.HasPrefix(f.RuleID, "mail.") {
			t.Errorf("%q is not in the mail namespace, so a pipeline suppressing mail rules by "+
				"prefix would miss it", f.RuleID)
		}
	}
}

// includeList reads as English at every length.
//
// Small, and the reason it is asserted is that the alternative — a list printed
// with a trailing comma, or "It pulls in ." for a policy with no includes — is
// the kind of thing that makes a reader doubt the numbers beside it.
func TestIncludeListReadsAsASentence(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"a.example"}, " It pulls in a.example."},
		{[]string{"a.example", "b.example"}, " It pulls in a.example and b.example."},
		{[]string{"a.example", "b.example", "c.example"}, " It pulls in a.example, b.example and c.example."},
	} {
		if got := includeList(tc.in); got != tc.want {
			t.Errorf("includeList(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The mail path is described and never graded.
//
// Neither MTA-STS nor DANE is required by anything, and they are two competing
// answers to the same problem: an operator may reasonably deploy either, both,
// or neither. How many exchangers a domain has is an operational decision no
// document settles. A verdict on any of it would be a threshold this project
// invented (R21), landing on a choice somebody made deliberately.
//
// Each domain's exchangers answer well, because since porch-mail-v5 a domain
// whose exchangers were not all measured is not strong (R4): the verdict here
// is about the path, so nothing else may decide it. Twenty exchangers are more
// than are asked, and that one is ungraded for that reason and no other.
func TestTheMailPathIsDescribedAndNeverGraded(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts MailFacts
	}{
		{"no MTA-STS and no DANE", MailFacts{
			SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
			MXRead: true, MXHosts: []string{"mx1.example"}, DANEAsked: 1,
		}},
		{"MTA-STS and no DANE", MailFacts{
			SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
			MXRead: true, MXHosts: []string{"mx1.example"}, MTASTSRecords: 1, DANEAsked: 1,
			MTASTSPolicyRead: true, MTASTSMode: "testing", MTASTSPolicyMX: []string{"mx1.example"},
		}},
		{"DANE on every exchanger", MailFacts{
			SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
			MXRead: true, MXHosts: []string{"mx1.example"},
			DANEHosts: []string{"mx1.example"}, DANEAsked: 1,
		}},
		{"DANE on some", MailFacts{
			SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
			MXRead: true, MXHosts: []string{"mx1.example", "mx2.example"},
			DANEHosts: []string{"mx1.example"}, DANEAsked: 2,
		}},
		{"a null MX", MailFacts{
			SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
			MXRead: true, NullMX: true,
		}},
		{"twenty exchangers", MailFacts{
			SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
			MXRead: true, MXHosts: make([]string, 20), DANEAsked: 8, DANEPartial: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.facts
			want := Strong
			if len(f.MXHosts) > 8 {
				f.ExchangersPartial, want = true, Ungraded
			}
			f.ExchangersContacted = len(f.MXHosts) > 0
			for i, h := range f.MXHosts {
				if i < 8 {
					f.Exchangers = append(f.Exchangers, good(h))
				}
			}
			got := GradeMail(f)
			if len(got.Findings) != 0 {
				t.Errorf("graded %v. Nothing about the mail path is an error any document names.",
					mailRuleIDs(got))
			}
			if got.Verdict != want {
				t.Errorf("verdict = %q, want %q", got.Verdict, want)
			}
		})
	}
}

// A policy announced is not a policy read, and the report says which it means.
//
// The sentence a reader would otherwise complete in the stronger direction. The
// record says a policy exists; whether it is in testing or enforcing mode is in
// a file this check does not fetch, and the difference between those two is the
// difference between a protection and a rehearsal.
func TestAnAnnouncedMTASTSPolicyIsNotAReadOne(t *testing.T) {
	got := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		MXRead: true, MXHosts: []string{"mx1.example"}, MTASTSRecords: 1, DANEAsked: 1,
	})

	text := mailNoteText(got.Notes)
	if !strings.Contains(text, "was not read") {
		t.Errorf("the report does not say the policy itself was not read:\n%s", text)
	}
	if !strings.Contains(text, "announced") {
		t.Errorf("the report does not distinguish announcing a policy from having one read:\n%s", text)
	}
}

// Three states for DANE, kept apart.
//
// "None of them publish one", "some do", and "we could not find out" send a
// reader to three different places, and the third is the one a report most
// easily loses (R4).
func TestTheThreeDANEStatesAreKeptApart(t *testing.T) {
	base := MailFacts{
		SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		MXRead: true, MXHosts: []string{"mx1.example", "mx2.example"},
	}

	none := base
	none.DANEAsked = 2
	if text := mailNoteText(GradeMail(none).Notes); !strings.Contains(text, "No mail exchanger publishes a DANE record") {
		t.Errorf("a domain with no DANE is not told so:\n%s", text)
	}

	some := base
	some.DANEAsked = 2
	some.DANEHosts = []string{"mx1.example"}
	if text := mailNoteText(GradeMail(some).Notes); !strings.Contains(text, "1 of the 2 mail exchangers") {
		t.Errorf("a partial rollout is not described as one:\n%s", text)
	}

	unread := base
	unread.DANEAsked = 1
	unread.DANEUnread = 1
	graded := GradeMail(unread)
	if text := mailNoteText(graded.Notes); !strings.Contains(text, "could not be read") {
		t.Errorf("exchangers that could not be asked about are not reported as such:\n%s", text)
	}
	if len(NotesOfKind(graded.Notes, KindUnsettled)) == 0 {
		t.Error("a lookup that failed was filed as an observation rather than as something the " +
			"scan did not establish")
	}
}

// Reports addressed to a domain that has not agreed to receive them are
// graded, and the three other states are not.
//
// RFC 7489 §7.1 says a receiver must not send reports outside the domain until
// the destination publishes a record accepting them, so this is a document
// saying what a receiver does rather than an opinion about configuration —
// which is the line between what this check grades and what it reports.
//
// The three states that are not graded are each a different reason not to be.
// A destination inside the domain needs no authorisation. One that agreed has
// it. One whose authorisation could not be read is silence, and grading
// silence would tell an operator their vendor refused when nobody asked it
// (R4).
func TestReportsAddressedNowhereAreGraded(t *testing.T) {
	facts := func(dest ...dmarcreports.Destination) MailFacts {
		return MailFacts{
			SPFRecords: 1, SPFAll: "-",
			DMARCRecords: 1, DMARCPolicy: "reject", DMARCReporting: true,
			DMARCReportTo: dmarcreports.Found{Asked: true, Destinations: dest},
		}
	}

	refused := GradeMail(facts(dmarcreports.Destination{
		Domain: "silent.example", External: true, Checked: true,
	}))
	if !mailHas(refused, "mail.dmarc-reports-unauthorised") {
		t.Fatalf("a destination that has not agreed was not graded: %v", mailRuleIDs(refused))
	}
	if text := mailNoteText(refused.Notes); !strings.Contains(text, "silent.example") {
		t.Errorf("the destination is not named, so an operator cannot tell which one. Notes:\n%s", text)
	}

	for _, tc := range []struct {
		name string
		dest dmarcreports.Destination
	}{
		{"inside the domain", dmarcreports.Destination{Domain: "example.test"}},
		{"agreed", dmarcreports.Destination{
			Domain: "agreed.example", External: true, Checked: true, Authorised: true}},
		{"could not be read", dmarcreports.Destination{
			Domain: "unread.example", External: true, Checked: true,
			Reason: "the authorisation record could not be read"}},
	} {
		got := GradeMail(facts(tc.dest))
		if mailHas(got, "mail.dmarc-reports-unauthorised") {
			t.Errorf("a destination %s was graded: %v", tc.name, mailRuleIDs(got))
		}
	}

	// And silence says so, rather than passing in the same silence as a
	// destination that agreed.
	unread := GradeMail(facts(dmarcreports.Destination{
		Domain: "unread.example", External: true, Checked: true,
		Reason: "the authorisation record could not be read",
	}))
	if text := mailNoteText(unread.Notes); !strings.Contains(text, "could not be read") {
		t.Errorf("a destination nothing could be established about says nothing. Notes:\n%s", text)
	}
}

// Where the reports go is reported whether or not anything is graded.
//
// The destinations are named for the reason the SPF includes are: a reader's
// next action depends on which vendor it is, and a count answers a question
// nobody asked.
func TestWhereTheReportsGoIsAlwaysReported(t *testing.T) {
	got := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-",
		DMARCRecords: 1, DMARCPolicy: "reject", DMARCReporting: true,
		DMARCReportTo: dmarcreports.Found{Asked: true, Destinations: []dmarcreports.Destination{
			{Domain: "example.test", Mailbox: "dmarc@example.test"},
			{Domain: "agreed.example", External: true, Checked: true, Authorised: true},
		}},
	})

	if len(got.Findings) != 0 {
		t.Fatalf("a domain whose destinations all agreed was graded %v", mailRuleIDs(got))
	}
	text := mailNoteText(got.Notes)
	for _, want := range []string{"agreed.example", "example.test", "§7.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("the reporting note does not say %q. Notes:\n%s", want, text)
		}
	}

	// A record that names nowhere says nothing here rather than an empty
	// sentence: the note above it already covers a record with no rua at all.
	none := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject"})
	if text := mailNoteText(none.Notes); strings.Contains(text, "Aggregate reports go to") {
		t.Errorf("a record that names nowhere draws a destination line. Notes:\n%s", text)
	}
}

// Every note that asks for a selector says where one is found.
//
// "Name your own selectors" is advice nobody can follow. A selector is not a
// thing most operators have heard of, and both notes that ask for them used to
// stop at asking — describing a gap and leaving it there. The s= tag in a sent
// message's DKIM-Signature header is the reliable answer and the one nobody
// thinks of, so it is the one the sentence leads with.
func TestANoteThatAsksForASelectorSaysWhereToFindOne(t *testing.T) {
	// Nothing was looked under at all.
	unchecked := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject"})

	// And the documented names were tried and hold nothing, which is the
	// moment somebody actually needs the answer.
	tried := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		DKIMLooked: true,
		DKIMKeys: []DKIMKey{
			{Selector: "google", Describes: "Google Workspace"},
			{Selector: "selector1", Describes: "Microsoft 365"},
		},
	})

	for _, tc := range []struct {
		name  string
		notes []Note
	}{
		{"nothing was looked under", unchecked.Notes},
		{"the documented names hold nothing", tried.Notes},
	} {
		text := mailNoteText(tc.notes)
		if !strings.Contains(text, "selector") {
			t.Fatalf("%s: nothing is said about selectors at all. Notes:\n%s", tc.name, text)
		}
		for _, want := range []string{"s= tag", "DKIM-Signature", "_domainkey"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the note asks for a selector and never says %q, so a reader is "+
					"told to supply something they have no way to find. Notes:\n%s",
					tc.name, want, text)
			}
		}
	}
}

// The void-lookup finding names the policies that answered nothing.
func TestTheVoidLookupFindingNamesThePolicies(t *testing.T) {
	got := GradeMail(MailFacts{
		SPFRecords: 1, SPFAll: "-", SPFLookups: 4,
		SPFVoidLookups: 3, SPFVoidLimit: true,
		SPFVoidNames: []string{"a.example", "b.example", "c.example"},
		DMARCRecords: 1, DMARCPolicy: "reject", DMARCPercent: 100, MXRead: true,
	})
	for _, f := range got.Findings {
		if f.RuleID != "mail.spf-void-lookups" {
			continue
		}
		if !strings.Contains(f.Rationale, "a.example, b.example and c.example") {
			t.Errorf("the finding does not name the policies: %s", f.Rationale)
		}
		return
	}
	t.Fatalf("no void-lookup finding: %+v", got.Findings)
}

// A record that could not be read is not a record the domain does not publish.
//
// Found in the 2026-10-25 review: a failed lookup of the TLS-RPT record, or of
// the MTA-STS record, was reported as the domain publishing none. Both are
// claims about the domain, made from a failure of this scan (R4).
func TestAnUnreadRecordIsNotAnAbsentOne(t *testing.T) {
	f := exchangerFacts(good("mx1.example.net"))
	f.TLSReportingReason = "the TLS-RPT record could not be read"
	f.MTASTSReason = "the MTA-STS record could not be read"

	got := GradeMail(f)
	for _, n := range got.Notes {
		if strings.Contains(n.Text, "publishes no TLS-RPT record") || strings.Contains(n.Text, "announces no MTA-STS policy") {
			t.Errorf("an unread record is reported as absent: %q", n.Text)
		}
	}
	for _, want := range []string{
		"Whether the domain publishes a TLS-RPT record was not established: the TLS-RPT record could not be read.",
		"Whether the domain announces an MTA-STS policy was not established: the MTA-STS record could not be read.",
	} {
		found := false
		for _, n := range got.Notes {
			found = found || (n.Kind == KindUnsettled && n.Text == want)
		}
		if !found {
			t.Errorf("the report does not say %q", want)
		}
	}
}

// The sentence about a domain with no MX holds whether or not the name has an
// address, which this check does not read. Until 2026-10-25 it said senders
// fall back to the address record, of a name that had none.
func TestNoMXSaysNothingAboutAnAddressItDidNotRead(t *testing.T) {
	got := GradeMail(MailFacts{MXRead: true})
	for _, n := range got.Notes {
		if strings.Contains(n.Text, "publishes no MX record") && strings.Contains(n.Text, "fall back to its address record") {
			t.Errorf("the note assumes an address record: %q", n.Text)
		}
	}
}

// RFC 9989 reads a record that names no policy in two ways, and the grade
// follows it (§4.7, §4.10.1).
//
// A missing p= is p=none. A p= that names something else is p=none where rua=
// names an address a receiver can use, and no DMARC processing where it does
// not. Until porch-mail-v7 all three were mail.dmarc-no-policy, which RFC 7489
// supported and RFC 9989 does not.
func TestARecordNamingNoPolicyIsGradedAsRFC9989ReadsIt(t *testing.T) {
	usable := dmarcreports.Read("example.com", "mailto:r@example.com")
	unusable := dmarcreports.Read("example.com", "r@example.com")
	if len(usable.Destinations) == 0 || len(unusable.Destinations) != 0 {
		t.Fatalf("the fixtures do not say what this test needs: %+v, %+v", usable, unusable)
	}

	for _, tc := range []struct {
		name   string
		facts  MailFacts
		rule   string
		phrase string
	}{
		{"no p=", MailFacts{DMARCRecords: 1, DMARCPolicyUnset: true},
			"mail.dmarc-not-enforcing", "carries no p= tag"},
		{"no p=, reports asked for", MailFacts{DMARCRecords: 1, DMARCPolicyUnset: true, DMARCReporting: true, DMARCReportTo: usable},
			"mail.dmarc-not-enforcing", "carries no p= tag"},
		{"p=rejet, a usable rua=", MailFacts{DMARCRecords: 1, DMARCPolicy: "rejet", DMARCReporting: true, DMARCReportTo: usable},
			"mail.dmarc-not-enforcing", "act as though it said p=none"},
		{"p=rejet, a rua= nothing can use", MailFacts{DMARCRecords: 1, DMARCPolicy: "rejet", DMARCReporting: true, DMARCReportTo: unusable},
			"mail.dmarc-no-policy", "no DMARC"},
		{"p=rejet, no rua=", MailFacts{DMARCRecords: 1, DMARCPolicy: "rejet"},
			"mail.dmarc-no-policy", "no DMARC"},
		{"p=none as written", MailFacts{DMARCRecords: 1, DMARCPolicy: "none"},
			"mail.dmarc-not-enforcing", "p=none is the monitoring step"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.facts.SPFRecords, tc.facts.SPFAll = 1, "-"
			got := GradeMail(tc.facts)
			var hit *Finding
			for i, f := range got.Findings {
				if f.RuleID == "mail.dmarc-no-policy" || f.RuleID == "mail.dmarc-not-enforcing" {
					if f.RuleID != tc.rule {
						t.Errorf("raised %s, want %s", f.RuleID, tc.rule)
					}
					hit = &got.Findings[i]
				}
			}
			if hit == nil {
				t.Fatalf("raised neither DMARC policy finding: %+v", got.Findings)
			}
			if !strings.Contains(hit.Rationale, tc.phrase) {
				t.Errorf("the rationale does not say why: %q", hit.Rationale)
			}
			if tc.phrase != "p=none is the monitoring step" && strings.HasPrefix(hit.Rationale, "p=none is") {
				t.Errorf("the rationale sends a reader looking for a p=none the record does not carry: %q", hit.Rationale)
			}
			if len(hit.References) == 0 || hit.References[0] != rfc9989 {
				t.Errorf("cited %v, want RFC 9989 first", hit.References)
			}
		})
	}

	// The title is how Watch and History know the finding (rule ID and title).
	got := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "rejet"})
	for _, f := range got.Findings {
		if f.RuleID == "mail.dmarc-no-policy" && f.Title != "The DMARC record names no policy" {
			t.Errorf("the title changed to %q", f.Title)
		}
	}
}

// Duplicates at a name are discarded and the policy above applies (RFC 9989
// §4.10 steps 2 and 6). The finding stays, says where the records are and
// what applies instead, and keeps its title, which Watch and History match it
// by. Where nothing above applies, it is the one finding, as it was.
func TestDuplicatesAreGradedUnderThePolicyThatApplies(t *testing.T) {
	covered := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject",
		DMARCFrom: "example.com", DMARCDuplicates: []string{"mail.example.com"}})
	ids := mailRuleIDs(covered)
	if !slices.Contains(ids, "mail.dmarc-duplicate") || slices.Contains(ids, "mail.dmarc-absent") || slices.Contains(ids, "mail.dmarc-not-enforcing") {
		t.Errorf("a subdomain with two records under p=reject raised %v", ids)
	}
	for _, f := range covered.Findings {
		if f.RuleID != "mail.dmarc-duplicate" {
			continue
		}
		if f.Title != "The domain publishes more than one DMARC record" {
			t.Errorf("the title changed to %q", f.Title)
		}
		if !strings.Contains(f.Rationale, "mail.example.com") || !strings.Contains(f.Rationale, "apply the one at example.com") {
			t.Errorf("the rationale does not say where the duplicates are and what applies: %q", f.Rationale)
		}
		if strings.Contains(f.Rationale, "no DMARC at all") {
			t.Errorf("the rationale says nothing applies under a parent at p=reject: %q", f.Rationale)
		}
		if len(f.References) == 0 || f.References[0] != rfc9989 {
			t.Errorf("cited %v, want RFC 9989", f.References)
		}
	}
	notes := strings.Join(Texts(describeMail(MailFacts{DMARCRecords: 1, DMARCPolicy: "reject",
		DMARCFrom: "example.com", DMARCDuplicates: []string{"mail.example.com"}})), " ")
	if !strings.Contains(notes, "discard the DMARC records at mail.example.com") {
		t.Errorf("the notes do not say the records here are discarded: %s", notes)
	}

	weakAbove := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "none",
		DMARCFrom: "example.com", DMARCDuplicates: []string{"mail.example.com"}})
	if ids := mailRuleIDs(weakAbove); !slices.Contains(ids, "mail.dmarc-not-enforcing") {
		t.Errorf("the policy above was not graded: %v", ids)
	}

	alone := GradeMail(MailFacts{SPFRecords: 1, SPFAll: "-", DMARCDuplicates: []string{"example.com"}})
	ids = mailRuleIDs(alone)
	if !slices.Contains(ids, "mail.dmarc-duplicate") || slices.Contains(ids, "mail.dmarc-absent") {
		t.Errorf("duplicates with nothing above raised %v", ids)
	}
	if alone.Verdict != Weak {
		t.Errorf("duplicates with nothing above graded %s", alone.Verdict)
	}
	for _, f := range alone.Findings {
		if f.RuleID == "mail.dmarc-duplicate" && !strings.Contains(f.Rationale, "no DMARC at all") {
			t.Errorf("the rationale does not say nothing applies: %q", f.Rationale)
		}
	}
}
