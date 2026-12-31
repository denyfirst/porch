package web

import (
	"strings"

	"github.com/denyfirst/porch/internal/policy"
)

// Porch's front page, on the demonstration: Porch drawn in a browser window,
// where our own domain is checked while the reader waits, and beside it a
// domain that does not exist, for what a broken rule looks like.
//
// Our own domain breaks no rule, and a page that showed only it would never
// show what the tool is for. A real domain that does would be somebody's, so
// the other one is made up: shop.example, under a name RFC 2606 set aside so
// that nobody can ever hold it, and the page says beside it that it is.

// frontFiles is what only that page loads. An installation has no such page and
// does not answer for them.
var frontFiles = map[string]servedFile{
	"/front.css": {"assets/front.css", "text/css; charset=utf-8"},
}

// madeUpDomain is the domain nobody can hold.
const madeUpDomain = "shop.example"

// madeUpFinding is one broken rule of the made-up domain, as the page shows it.
type madeUpFinding struct {
	ID       string
	Verdict  policy.Verdict
	Concern  policy.Concern
	Title    string
	Check    string
	Standard string

	// Steps, For and Text are the fix: what to do, and one of the rule's own
	// examples with the domain filled in.
	Steps, For, Text string
}

// First is the first sentence of the fix, for a card with no room for the rest.
func (f madeUpFinding) First() string {
	first, _, more := strings.Cut(f.Steps, ". ")
	if more {
		first += "."
	}
	return first
}

// madeUp grades the made-up domain with the rules that grade a real one, so
// the front page cannot show a title, a severity, a fix or a document that a
// report would not. Only what was "measured" is written here: a server that
// accepts TLS 1.0 and TLS 1.1, a database that answers from the internet, and
// a DMARC policy of none.
func madeUp() []madeUpFinding {
	mail := policy.GradeMail(policy.MailFacts{
		SPFRecords: 1, SPFAll: "~", SPFLookups: 2,
		DMARCRecords: 1, DMARCPolicy: "none", DMARCPercent: 100, DMARCReporting: true,
	})
	open := policy.GradeExposure([]policy.ExposedService{{Address: "192.0.2.10", Port: 3306, Name: "MySQL"}}, 21)

	var out []madeUpFinding
	for _, want := range []struct {
		id, rule, check, example string
		from                     []policy.Finding
	}{
		{"tls", "version.deprecated", "Transport", "nginx", []policy.Finding{policy.BothDeprecated()}},
		{"mysql", "exposure.service-open", "Transport", "MySQL", open},
		{"dmarc", "mail.dmarc-not-enforcing", "Mail", "DNS record", mail.Findings},
	} {
		for _, f := range want.from {
			concern, fix := f.Advice()
			if f.RuleID != want.rule || fix == nil {
				continue
			}
			shown := madeUpFinding{ID: want.id, Verdict: f.Verdict, Concern: concern, Title: f.Title,
				Check: want.check, Standard: documentName(f.References), Steps: madeUpFill(fix.Steps)}
			for _, e := range fix.Examples {
				if e.For == want.example {
					shown.For, shown.Text = e.For, madeUpFill(e.Text)
				}
			}
			out = append(out, shown)
		}
	}
	return out
}

func madeUpFill(text string) string {
	return strings.ReplaceAll(text, "{domain}", madeUpDomain)
}

// documentName is the short name of the first standard a finding rests on that
// is an RFC or a NIST publication: "RFC 8996" of "RFC 8996 — Deprecating …".
func documentName(refs []policy.Reference) string {
	for _, r := range refs {
		name, _, _ := strings.Cut(r.Label, " — ")
		if strings.HasPrefix(name, "RFC ") || strings.HasPrefix(name, "NIST ") {
			return name
		}
	}
	return ""
}

// ownServerChecks are the checks the demonstration shows and does not run: a
// check of SSH here would have the machine this runs on connect to itself, and
// lookalikes are other people's names. The page says so on each, and shows
// what they answer for the made-up domain.
func ownServerChecks() []consoleCheck {
	var out []consoleCheck
	for _, c := range consoleChecks() {
		if c.InstallationOnly {
			out = append(out, c)
		}
	}
	return append(out, consoleCheck{"lookalikes", "Lookalikes", "names that pass for yours, and who can take mail at them",
		policy.Informational, "", true})
}
