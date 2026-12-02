package policy

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/dmarcreports"
)

// The verdict matrix: one row per situation a domain can be in, and the
// verdict each check owes it.
//
// Every rule has tests of its own. This table is the other direction: it asks
// what the whole check says about a domain, which is where a vacuous strong
// hides. Until 2026-10-23 a domain publishing nothing about its mail, and a
// zone whose delegation could not be read, both came back strong — every rule
// was correct, and each one was about something that existed.
//
// Read a row as a sentence: "a domain that ... is graded ...". A row that
// fails is a verdict that changed, which is a rule set version (R22) and a
// section in docs/policy-changes.md.

func TestTheMailVerdictMatrix(t *testing.T) {
	sound := func() MailFacts {
		f := exchangerFacts(good("mx1.example.net"))
		f.DMARCReporting = true
		return f
	}

	for _, row := range []struct {
		situation string
		facts     func() MailFacts
		want      Verdict
		rule      string
	}{
		{"publishes SPF -all, DMARC p=reject, and its exchanger encrypts",
			sound, Strong, ""},

		{"publishes no mail record of any kind",
			func() MailFacts { return MailFacts{MXRead: true} }, Weak, "mail.dmarc-absent"},

		{"has no DMARC record here or above",
			func() MailFacts { f := sound(); f.DMARCRecords, f.DMARCPolicy = 0, ""; return f }, Weak, "mail.dmarc-absent"},

		{"is covered by a parent's DMARC record at p=reject",
			func() MailFacts { f := sound(); f.DMARCFrom = "example.net"; return f }, Strong, ""},

		{"is at p=none",
			func() MailFacts { f := sound(); f.DMARCPolicy = "none"; return f }, Weak, "mail.dmarc-not-enforcing"},

		{"names a policy DMARC does not define, and nowhere usable to report",
			func() MailFacts { f := sound(); f.DMARCPolicy = "rejet"; return f }, Weak, "mail.dmarc-no-policy"},

		{"names a policy DMARC does not define, and a usable address for reports",
			func() MailFacts {
				f := sound()
				f.DMARCPolicy = "rejet"
				f.DMARCReportTo = dmarcreports.Read("mx1.example.net", "mailto:r@mx1.example.net")
				return f
			}, Weak, "mail.dmarc-not-enforcing"},

		{"publishes a DMARC record with no p=",
			func() MailFacts { f := sound(); f.DMARCPolicy, f.DMARCPolicyUnset = "", true; return f }, Weak, "mail.dmarc-not-enforcing"},

		{"could not have its DMARC record read",
			func() MailFacts { f := sound(); f.DMARCRecords, f.DMARCPolicy = 0, ""; f.DMARCReason = "x"; return f }, Ungraded, ""},

		{"has an exchanger that offers no STARTTLS",
			func() MailFacts {
				f := sound()
				f.Exchangers[0].Offered, f.Exchangers[0].Upgraded = false, false
				return f
			}, Weak, "mail.exchanger-no-starttls"},

		{"has exchangers that were never contacted",
			func() MailFacts { f := sound(); f.ExchangersContacted, f.Exchangers = false, nil; return f }, Ungraded, ""},

		{"has an exchanger that timed out",
			func() MailFacts {
				f := sound()
				f.Exchangers[0] = ExchangerTLS{Host: "mx1.example.net"}
				return f
			}, Ungraded, ""},

		{"has an exchanger that offered STARTTLS and did not complete it",
			func() MailFacts { f := sound(); f.Exchangers[0].Upgraded = false; return f }, Ungraded, ""},

		// Since v6: a rule that reads a record cannot pass a record nobody read.
		{"could not have its MTA-STS record read",
			func() MailFacts { f := sound(); f.MTASTSReason = "x"; return f }, Ungraded, ""},

		{"announces an MTA-STS policy that was not read",
			func() MailFacts { f := sound(); f.MTASTSRecords = 1; f.MTASTSPolicyReason = "x"; return f }, Ungraded, ""},

		{"announces an MTA-STS policy that was read and covers its exchanger",
			func() MailFacts {
				f := sound()
				f.MTASTSRecords, f.MTASTSPolicyRead, f.MTASTSMode = 1, true, "enforce"
				f.MTASTSPolicyMX = []string{"mx1.example.net"}
				return f
			}, Strong, ""},

		{"sends reports somewhere whose consent could not be read",
			func() MailFacts {
				f := sound()
				f.DMARCReportTo = dmarcreports.Found{Asked: true, Destinations: []dmarcreports.Destination{
					{Domain: "reports.example.org", External: true, Reason: "x"}}}
				return f
			}, Ungraded, ""},

		// TLS-RPT is described and never graded, so an unread one changes no
		// verdict; it changes the sentence (TestAnUnreadRecordIsNotAnAbsentOne).
		{"could not have its TLS-RPT record read",
			func() MailFacts { f := sound(); f.TLSReportingReason = "x"; return f }, Strong, ""},
	} {
		t.Run(row.situation, func(t *testing.T) {
			got := GradeMail(row.facts())
			observationsObserved(t, got.Notes)
			if got.Verdict != row.want {
				t.Errorf("a domain that %s is graded %q with %v, want %q", row.situation, got.Verdict, mailRuleIDs(got), row.want)
			}
			if row.rule != "" && !mailHas(got, row.rule) {
				t.Errorf("a domain that %s is graded without %s: %v", row.situation, row.rule, mailRuleIDs(got))
			}
			withheldSaysWhy(t, row.situation, got.Verdict, got.Withheld)
		})
	}
}

func TestTheDNSVerdictMatrix(t *testing.T) {
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	served := func() DNSFacts {
		return DNSFacts{
			Apex: true,
			NameServers: []NameServer{
				{Name: "a.ns.example", Addresses: []string{"192.0.2.1"}},
				{Name: "b.ns.example", Addresses: []string{"198.51.100.1"}},
			},
			Networks: 2,
		}
	}
	signed := func() DNSFacts {
		f := served()
		f.Signed, f.ChainMatched = true, true
		f.Keys = []KeyDigest{{KeyTag: 2371, Algorithm: 13, KeySigning: true}}
		f.Signers = []DelegationSigner{{KeyTag: 2371, Algorithm: 13, DigestType: 2, Matched: true}}
		f.SignatureRead, f.SignaturesVerified = true, true
		f.SignatureInception, f.SignatureExpires = now.Add(-24*time.Hour), now.Add(14*24*time.Hour)
		return f
	}

	for _, row := range []struct {
		situation string
		facts     func() DNSFacts
		want      Verdict
		rule      string
	}{
		{"is served by two networks and signed", signed, Strong, ""},

		{"is served by two networks and not signed", served, Weak, "dns.unsigned"},

		// Since v6: RFC 9904 §3 Table 2 lists RSASHA512 NOT RECOMMENDED for
		// signing, and this was strong.
		{"is signed with RSASHA512",
			func() DNSFacts {
				f := signed()
				f.Keys[0].Algorithm, f.Signers[0].Algorithm = 10, 10
				return f
			}, Weak, "dns.dnssec-weak-algorithm"},

		{"could not have its delegation read",
			func() DNSFacts { f := signed(); f.NameServers, f.Networks, f.NSReason = nil, 0, "x"; return f }, Ungraded, ""},

		{"could not have its delegation signer asked for",
			func() DNSFacts { f := served(); f.ChainReason = "x"; return f }, Ungraded, ""},

		{"is signed and its signatures could not be checked",
			func() DNSFacts { f := signed(); f.SignaturesVerified, f.SignatureCheckReason = false, "x"; return f }, Ungraded, ""},

		{"has a registration that ran out yesterday",
			func() DNSFacts {
				f := signed()
				f.Registration = &RegistrationFacts{Asked: true, Expires: now.Add(-24 * time.Hour)}
				return f
			}, Insecure, "dns.registration-expired"},

		{"has a registration that runs out tomorrow",
			func() DNSFacts {
				f := signed()
				f.Registration = &RegistrationFacts{Asked: true, Expires: now.Add(24 * time.Hour)}
				return f
			}, Strong, ""},

		// Since v5: dns.registration-expired reads the registration, so one
		// asked about and not read is not passing. A registry that publishes
		// no RDAP service at all is not a question that went unanswered: no
		// scan can put it, and the report says so instead.
		{"could not have its registration read",
			func() DNSFacts {
				f := signed()
				f.Registration = &RegistrationFacts{Asked: true, Reason: "x"}
				return f
			}, Ungraded, ""},

		{"is under a registry that publishes no RDAP service",
			func() DNSFacts {
				f := signed()
				f.Registration = &RegistrationFacts{Asked: true, Reason: "x", NoService: true}
				return f
			}, Strong, ""},

		// Since v5: the rules about each server, and about the parent, read
		// answers to questions put directly; one that went unanswered is not
		// passing.
		{"has a server that did not answer when asked directly",
			func() DNSFacts { f := signed(); f.NameServers[1].AskedReason = "x"; return f }, Ungraded, ""},

		{"has a parent that did not answer",
			func() DNSFacts { f := signed(); f.ParentReason = "x"; return f }, Ungraded, ""},

		// A name inside a zone is not one, and is not graded as one.
		{"is a name inside one",
			func() DNSFacts { f := signed(); f.Apex = false; return f }, Ungraded, ""},

		// A zone record that could not be read is not a name inside a zone,
		// and nothing about the delegation is graded without it.
		{"has a zone record that could not be read",
			func() DNSFacts {
				f := signed()
				f.SOAReason = "x"
				return f
			}, Ungraded, ""},

		// A server whose addresses went unread may be on another network,
		// and may resolve: neither rule about it passes, and neither fails.
		{"has a server whose addresses could not be read",
			func() DNSFacts {
				f := signed()
				f.NameServers[1].Addresses, f.NameServers[1].Reason = nil, "x"
				f.Networks = 1
				return f
			}, Ungraded, ""},
	} {
		t.Run(row.situation, func(t *testing.T) {
			got := GradeDNS(row.facts(), now)
			observationsObserved(t, got.Notes)
			if got.Verdict != row.want {
				t.Errorf("a zone that %s is graded %q with %v, want %q", row.situation, got.Verdict, got.Findings, row.want)
			}
			if row.rule != "" && !hasRule(got.Findings, row.rule, got.Verdict) {
				t.Errorf("a zone that %s is graded without %s: %v", row.situation, row.rule, got.Findings)
			}
			withheldSaysWhy(t, row.situation, got.Verdict, got.Withheld)
		})
	}
}

func TestTheHSTSVerdictMatrix(t *testing.T) {
	for _, row := range []struct {
		situation string
		secure    []string
		answered  bool
		want      Verdict
		rule      string
	}{
		{"sends two years with subdomains", []string{"max-age=63072000; includeSubDomains"}, true, Strong, ""},
		{"sends exactly six months", []string{"max-age=15768000"}, true, Strong, ""},
		{"sends one day", []string{"max-age=86400"}, true, Weak, "hsts.short-max-age"},
		{"withdraws its policy", []string{"max-age=0"}, true, Weak, "hsts.disabled"},
		{"sends no policy", nil, true, Weak, "hsts.absent"},
		{"did not answer over TLS", nil, false, Ungraded, ""},
	} {
		t.Run(row.situation, func(t *testing.T) {
			got := GradeHSTS(row.secure, nil, row.answered)
			observationsObserved(t, got.Notes)
			if got.Verdict != row.want {
				t.Errorf("a site that %s is graded %q with %v, want %q", row.situation, got.Verdict, webRuleIDs(got), row.want)
			}
			if row.rule != "" && !webHas(got, row.rule) {
				t.Errorf("a site that %s is graded without %s: %v", row.situation, row.rule, webRuleIDs(got))
			}
		})
	}
}

// observationsObserved fails a set of notes that files something it could not
// settle among what it established. Every row of every matrix passes through
// it: an observation is counted as measured on the report's face, and a
// sentence saying something was not established is the one thing it cannot be.
// Two such notes were found on 2026-10-25, one in the DNS check and one in the
// web check.
func observationsObserved(t *testing.T, notes []Note) {
	t.Helper()
	for _, n := range notes {
		if n.Kind == KindObserved && unsettledWording.MatchString(n.Text) {
			t.Errorf("an observation says something was not established: %q", n.Text)
		}
	}
}

var unsettledWording = regexp.MustCompile(`not established|was not read|were not read|could not be read|did not complete`)

// withheldSaysWhy holds a matrix row to the reason its verdict was withheld.
//
// Every row measures something, so an ungraded one has a reason other than
// "nothing was measured", which is what both faces printed under every
// ungraded verdict until 2026-10-26 (R4a). And a verdict that was given was
// not withheld.
func withheldSaysWhy(t *testing.T, situation string, v Verdict, withheld string) {
	t.Helper()
	if v == Ungraded && withheld == "" {
		t.Errorf("%s: ungraded with no reason, so it reads as nothing having been measured", situation)
	}
	if v != Ungraded && withheld != "" {
		t.Errorf("%s: graded %q and also said to be withheld: %q", situation, v, withheld)
	}
}

// A grade withheld for two reasons says both: a reader who fixed one would
// otherwise find the grade still withheld for the other.
func TestEveryReasonAMailGradeWasWithheldIsSaid(t *testing.T) {
	f := exchangerFacts(ExchangerTLS{Host: "mx1.example.net", Reason: "port 25 could not be reached from here"})
	f.DMARCRecords, f.DMARCPolicy, f.DMARCReason = 0, "", "x"
	got := GradeMail(f)
	if got.Verdict != Ungraded {
		t.Fatalf("graded %q", got.Verdict)
	}
	for _, want := range []string{"a record the graded rules read could not be read", "not every mail exchanger was measured"} {
		if !strings.Contains(got.Withheld, want) {
			t.Errorf("the grade was withheld for %q, which does not say %q", got.Withheld, want)
		}
	}
}
