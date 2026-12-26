package main

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/dkim"
	"github.com/denyfirst/porch/internal/dmarcreports"
	"github.com/denyfirst/porch/internal/mailscan"
	"github.com/denyfirst/porch/internal/policy"
)

// mailSample is a domain with a policy worth printing.
func mailSample() mailResult {
	facts := policy.MailFacts{
		SPFRecords:   1,
		SPFAll:       "-",
		SPFLookups:   4,
		SPFIncludes:  []string{"spf.provider.example"},
		DMARCRecords: 1,
		DMARCPolicy:  "reject",
		DMARCPercent: 100,
	}
	graded := policy.GradeMail(facts)

	return mailResult{
		Domain: "example.test",
		Result: &mailscan.Result{
			Domain:   "example.test",
			Policy:   policy.MailVersion,
			Verdict:  graded.Verdict,
			Findings: graded.Findings,
			Notes:    graded.Notes,
			Observed: &facts,
		},
	}
}

func mailReport(t *testing.T, r mailResult) string {
	t.Helper()
	var b bytes.Buffer
	printMail(&b, r)
	return b.String()
}

func TestTheMailReportShowsWhatTheZoneSays(t *testing.T) {
	text := mailReport(t, mailSample())
	for _, want := range []string{
		"Sender policy", "ends in -all", "4 of the ten lookups allowed",
		"Authentication policy", "DMARC", "p=reject at 100%", "TLS-RPT",
		policy.MailVersion,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not carry %q:\n%s", want, text)
		}
	}
}

func TestTheMailReportNamesTheMailRuleSet(t *testing.T) {
	// Three rule sets in one binary now, and a report carrying the wrong name
	// sends a reader to a changelog that never mentions the rule that graded
	// them.
	text := mailReport(t, mailSample())
	for _, wrong := range []string{policy.TLSVersion, policy.WebVersion} {
		if strings.Contains(text, wrong) {
			t.Errorf("the mail report names %q:\n%s", wrong, text)
		}
	}
}

// Every check points its reader at its own page, and never at another's.
//
// The defect this was written for shipped and was caught by hand: the mail
// report ended with "porch-scan -limits, or https://denyfirst.dev/tls/method",
// which is a page about cipher suites and certificates under a report that
// looked at neither. The mail check had no page of its own then, and the rule
// was to print its limits in full rather than point anywhere. It has one now,
// and the rule that survives is the one that mattered: the page a report names
// describes the check that produced it.
func TestEveryCheckPointsAtItsOwnPage(t *testing.T) {
	text := mailReport(t, mailSample())

	if !strings.Contains(text, mailMethodPage) {
		t.Errorf("the mail report does not point at %s:\n%s", mailMethodPage, text)
	}
	for _, wrong := range []string{tlsMethodPage, webMethodPage, dnsMethodPage} {
		if strings.Contains(text, wrong) {
			t.Errorf("the mail report sends its reader to %s, which describes a different "+
				"check:\n%s", wrong, text)
		}
	}

	// And each check's -limits names its own page beside its own limits.
	for check, page := range map[string]string{
		checkTLS:  tlsMethodPage,
		checkWeb:  webMethodPage,
		checkMail: mailMethodPage,
		checkDNS:  dnsMethodPage,
	} {
		var buf bytes.Buffer
		limits, named := limitsFor(check)
		if named != page {
			t.Errorf("-check %s names the page %q, want %q", check, named, page)
		}
		if len(limits) == 0 {
			t.Errorf("-check %s declares no limits", check)
			continue
		}
		printLimits(&buf, limits, named)
		if !strings.Contains(buf.String(), "Read alongside") {
			t.Errorf("-check %s -limits no longer points at %s", check, page)
		}
		for _, l := range limits {
			if !strings.Contains(buf.String(), l.Title) {
				t.Errorf("-check %s -limits omits %q", check, l.ID)
			}
		}
	}
}

// A mail limit is not a TLS limit and not a web limit.
func TestTheThreeChecksDeclareDifferentLimits(t *testing.T) {
	sets := map[string][]policy.StandingLimit{
		checkTLS:  policy.StandingLimits(),
		checkWeb:  policy.WebStandingLimits(),
		checkMail: policy.MailStandingLimits(),
	}
	seen := map[string]string{}
	for check, limits := range sets {
		for _, l := range limits {
			if other, ok := seen[l.ID]; ok {
				t.Errorf("%s appears under both -check %s and -check %s", l.ID, other, check)
			}
			seen[l.ID] = check
		}
	}
}

// A domain that could not be scanned exits non-zero, and one that was scanned
// and graded exits by its verdict — the same two numbers the other checks use.
func TestTheMailExitStatusMatchesTheOtherChecks(t *testing.T) {
	failed := mailResult{Domain: "example.test", Error: "refused"}
	if got := exitCode(mailOutcomes([]mailResult{failed})); got == 0 {
		t.Error("a domain that could not be scanned exited zero")
	}

	good := mailSample()
	if got := exitCode(mailOutcomes([]mailResult{good})); got != 0 {
		t.Errorf("a correctly configured domain exited %d", got)
	}

	broken := mailSample()
	broken.Verdict = policy.Insecure
	if got := exitCode(mailOutcomes([]mailResult{broken})); got == 0 {
		t.Error("an insecure domain exited zero")
	}
}

// A record with no all mechanism is described, never printed as "ends in all".
func TestAPolicyWithNoAllIsNotPrintedAsHavingOne(t *testing.T) {
	if got := allOrNone(""); got != "no " {
		t.Errorf("allOrNone(\"\") = %q, want %q", got, "no ")
	}
	for _, q := range []string{"-", "~", "?", "+"} {
		if got := allOrNone(q); got != q {
			t.Errorf("allOrNone(%q) = %q", q, got)
		}
	}
}

// The command line reads the MTA-STS policy.
//
// Asserted because the alternative is a field that is set, documented and handed
// to nothing — which has happened twice in this repository, and which a sabotage
// found again by turning ReadMarkup off here and watching every test pass.
func TestTheCommandLineReadsTheSTSPolicy(t *testing.T) {
	s := mailScanner(5*time.Second, nil, "")

	if !s.ReadSTSPolicy {
		t.Error("the command line does not read the MTA-STS policy. It runs on the operator's " +
			"own machine, from their own address, and the report goes to whoever ran it — so a " +
			"report saying only that a policy is announced is withholding the one fact DNS " +
			"cannot carry.")
	}
	if s.STS == nil {
		t.Error("no fetcher was installed, so the flag above is set and nothing acts on it")
	}

	// And prints the addresses a DMARC record asks for reports at, on the same
	// argument. The mailbox is withheld from a report a stranger asked for;
	// nobody is a stranger to their own terminal, and an operator who cannot
	// see which vendor their reports go to has been handed the boolean this
	// replaced.
	if !s.ShowReportAddresses {
		t.Error("the command line withholds the report addresses from the operator running it")
	}
}

// Four states on the MTA-STS row, not two.
//
// "announced" on its own covers a domain fully protected and a domain that has
// been rehearsing for two years, and telling those apart is the whole reason the
// policy is fetched. R16 says the browser draws the same four (see stsSays).
func TestTheMTASTSRowSaysWhatWasRead(t *testing.T) {
	for name, tc := range map[string]struct {
		facts policy.MailFacts
		want  string
	}{
		"nothing announced": {
			facts: policy.MailFacts{},
			want:  "no",
		},
		// A record that could not be read is not a record the domain lacks:
		// this row said "no" for one until 2026-10-25.
		"the record not read": {
			facts: policy.MailFacts{MTASTSReason: "the MTA-STS record could not be read"},
			want:  "not read: the MTA-STS record could not be read",
		},
		"announced and not read": {
			facts: policy.MailFacts{MTASTSRecords: 1,
				MTASTSPolicyReason: "this deployment reads the record and not the policy file"},
			want: "not read: this deployment reads the record",
		},
		"read and enforcing": {
			facts: policy.MailFacts{MTASTSRecords: 1, MTASTSPolicyRead: true,
				MTASTSMode: "enforce"},
			want: "mode enforce",
		},
		"read and testing": {
			facts: policy.MailFacts{MTASTSRecords: 1, MTASTSPolicyRead: true,
				MTASTSMode: "testing"},
			want: "mode testing",
		},
		"read and naming no mode": {
			facts: policy.MailFacts{MTASTSRecords: 1, MTASTSPolicyRead: true},
			want:  "names no mode",
		},
		"enforcing and excluding an exchanger": {
			facts: policy.MailFacts{MTASTSRecords: 1, MTASTSPolicyRead: true,
				MTASTSMode:      "enforce",
				MXHosts:         []string{"mx1.example.net", "mx2.example.net"},
				MTASTSUncovered: []string{"mx2.example.net"}},
			want: "1 of the 2 exchangers not covered",
		},
	} {
		facts := tc.facts
		if got := stsLine(&facts); !strings.Contains(got, tc.want) {
			t.Errorf("%s: the row says %q, and does not carry %q", name, got, tc.want)
		}
	}

	// And a policy that was read is never drawn as one that was not. The
	// reassuring direction is the other one, so this is the assertion that
	// matters: a reader told "not read" goes and looks, and a reader told
	// "mode enforce" about a policy nobody fetched does not.
	read := policy.MailFacts{MTASTSRecords: 1, MTASTSPolicyRead: true, MTASTSMode: "testing"}
	if got := stsLine(&read); strings.Contains(got, "not read") {
		t.Errorf("a policy that was read is drawn as unread: %q", got)
	}
}

// A lookup count that is a lower bound says so on the terminal, in the words the
// page uses (R16).
func TestALowerBoundLookupCountIsSaidAsOne(t *testing.T) {
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatalf("reading the page: %v", err)
	}
	if !strings.Contains(string(page), `facts.spfLookupsAtLeast ? "at least " : ""`) {
		t.Error("the page does not read spfLookupsAtLeast, so the two faces disagree about the count")
	}

	r := mailSample()
	r.Observed.SPFLookups = 11
	r.Observed.SPFLookupsAtLeast = true
	var buf bytes.Buffer
	printMail(&buf, r)
	if !strings.Contains(buf.String(), "at least 11 of the ten lookups allowed") {
		t.Errorf("the SPF line does not say the count is a lower bound:\n%s", buf.String())
	}
}

// The relay answer reaches both faces of the report, in the same words (R16).
//
// Three states, and a row only where the question was put: an exchanger that
// was never asked says nothing here, because a blank row reads as an answer.
func TestTheRelayAnswerReachesBothFacesOfTheReport(t *testing.T) {
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatalf("reading the page: %v", err)
	}
	script := string(page)
	for _, want := range []string{
		`"forwards mail for a domain it does not serve"`,
		`"refuses to forward for other domains"`,
		`"not established: " + x.relayReason`,
		`row("RELAY", x.host + ": " + relaySays(x)`,
		// And the function the row calls exists under that name: a page whose
		// call and definition disagree is a page that throws where the row
		// should be, and no text test sees a name that is merely absent.
		"function relaySays(x) {",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the page does not carry %s, so the two faces disagree", want)
		}
	}

	r := mailSample()
	r.Observed.Exchangers = []policy.ExchangerTLS{
		{Host: "mail.example.com", Measured: true, RelayAsked: true, RelayAccepted: true},
		{Host: "mx2.example.com", Measured: true, RelayAsked: true, RelayReason: "the server refused it (554)"},
		{Host: "aspmx.provider.net", Measured: true},
	}
	r.Observed.MXRead = true
	r.Observed.MXHosts = []string{"mail.example.com", "mx2.example.com", "aspmx.provider.net"}
	r.Observed.ExchangersContacted = true

	var buf bytes.Buffer
	printMail(&buf, r)
	text := buf.String()

	for _, want := range []string{
		"RELAY      mail.example.com: forwards mail for a domain it does not serve",
		"RELAY      mx2.example.com: refuses to forward for other domains",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not say %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "RELAY      aspmx.provider.net") {
		t.Errorf("an exchanger that was never asked has a relay row:\n%s", text)
	}
}

// An aliased exchanger reaches both faces of the report, in the same words
// (R16), and a domain whose names are plain says nothing about it.
func TestAnAliasedExchangerReachesBothFacesOfTheReport(t *testing.T) {
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatalf("reading the page: %v", err)
	}
	if !strings.Contains(string(page), `row("MX alias", aliased.join(", ") + ": a name RFC 2181 says carries an address", "weak")`) {
		t.Error("the page does not draw an aliased exchanger, so the two faces disagree")
	}

	r := mailSample()
	r.Observed.MXRead = true
	r.Observed.MXHosts = []string{"mail.example.com", "mx2.example.com"}
	r.Observed.MXAliases = []string{"mail.example.com"}

	var buf bytes.Buffer
	printMail(&buf, r)
	if !strings.Contains(buf.String(), "MX alias   mail.example.com: a name RFC 2181 says carries an address") {
		t.Errorf("the report does not draw the aliased exchanger:\n%s", buf.String())
	}

	r.Observed.MXAliases = nil
	buf.Reset()
	printMail(&buf, r)
	if strings.Contains(buf.String(), "MX alias") {
		t.Errorf("a domain with plain names has an alias row:\n%s", buf.String())
	}
}

// Where the aggregate reports go reaches both faces of the report, in the same
// words (R16).
//
// Four states and each is a different thing to do about: a destination inside
// the domain, one outside that agreed, one outside that has published nothing
// and therefore receives nothing, and one whose authorisation could not be
// read at all. A row that collapsed any two of them would be the boolean this
// replaced, wearing more words.
func TestWhereTheReportsGoReachesBothFacesOfTheReport(t *testing.T) {
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatalf("reading the page: %v", err)
	}
	src := string(page)

	// The fields, and then the four sentences they are read into.
	//
	// The field names alone are not enough and a sabotage proved it twice on
	// 2026-09-28: one collapsed "could not be read" into "has not agreed" and
	// left `d.reason` in the file, and one wrapped the row in `if (false)` and
	// left the call in the file. What has to be pinned is the distinct thing
	// each state says, and that the row is drawn when there is something to
	// draw.
	for _, want := range []string{
		`facts.dmarcReportTo`,
		`d.external`,
		`d.authorised`,
		`d.reason`,
		`d.mailbox`,
		`dest.dropped`,
		`if (reportTo) row("Reports to", reportTo);`,
		`" (inside this domain)"`,
		`" (agreed)"`,
		`" (has not agreed, so it receives none)"`,
		`" (not established: " + d.reason + ")"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the page does not carry %s, so the two faces disagree about the reports", want)
		}
	}

	r := mailSample()
	r.Observed.DMARCReporting = true
	r.Observed.DMARCReportTo = dmarcreports.Found{
		Asked:   true,
		Dropped: 1,
		Destinations: []dmarcreports.Destination{
			{Domain: "example.com", Mailbox: "dmarc@example.com", Kind: "mailto"},
			{Domain: "agreed.example", Mailbox: "a@agreed.example", Kind: "mailto",
				External: true, Checked: true, Authorised: true},
			{Domain: "silent.example", Mailbox: "b@silent.example", Kind: "mailto",
				External: true, Checked: true},
			{Domain: "unread.example", Mailbox: "c@unread.example", Kind: "mailto",
				External: true, Checked: true, Reason: "the authorisation record could not be read"},
		},
	}

	var buf bytes.Buffer
	printMail(&buf, r)
	out := buf.String()

	for _, want := range []string{
		"Reports to ",
		"dmarc@example.com (inside this domain)",
		"a@agreed.example (agreed)",
		"b@silent.example (HAS NOT AGREED, so it receives none)",
		"c@unread.example (not established: the authorisation record could not be read)",
		"and 1 more this check did not read",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report does not say %q:\n%s", want, out)
		}
	}

	// A record that names nowhere draws no row, rather than an empty one.
	r.Observed.DMARCReportTo = dmarcreports.Found{}
	buf.Reset()
	printMail(&buf, r)
	if strings.Contains(buf.String(), "Reports to") {
		t.Errorf("a record that names nowhere draws a row anyway:\n%s", buf.String())
	}
}

// A destination whose address was withheld still says where the reports go.
//
// The finding is about domains, so a deployment that prints no mailbox prints
// the domain and reads the same. A row that fell back to nothing would hide
// the fault along with the address.
func TestADestinationWithNoAddressStillNamesItsDomain(t *testing.T) {
	r := mailSample()
	r.Observed.DMARCReporting = true
	r.Observed.DMARCReportTo = dmarcreports.Found{
		Asked: true,
		Destinations: []dmarcreports.Destination{
			{Domain: "silent.example", Kind: "mailto", External: true, Checked: true},
		},
	}

	var buf bytes.Buffer
	printMail(&buf, r)
	if !strings.Contains(buf.String(), "silent.example (HAS NOT AGREED, so it receives none)") {
		t.Errorf("a destination with no address printed does not name its domain:\n%s", buf.String())
	}
}

// -dkim-selector is held to what the service holds a request to: every name a
// DNS name, and no more names than one scan looks under. A list cut short
// without a word would answer about names the operator was not told were left
// out.
func TestTheSelectorsAnOperatorNamesAreCheckedBeforeAnythingIsAsked(t *testing.T) {
	for _, good := range []string{"", "s1", "s1,google", "s1, google ,", "key1.migadu"} {
		if err := checkSelectors(good); err != nil {
			t.Errorf("%q was refused: %v", good, err)
		}
	}
	for _, bad := range []string{"s1 google", "s1,,bad name", "-x", "a..b"} {
		if err := checkSelectors(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	many := make([]string, dkim.MaxSelectors+1)
	for i := range many {
		many[i] = "s" + strconv.Itoa(i)
	}
	if err := checkSelectors(strings.Join(many, ",")); err == nil {
		t.Errorf("%d selectors were accepted, and the scan would have looked under %d of them",
			len(many), dkim.MaxSelectors)
	}

	// And it is asked before the mail check runs, which is the only place it
	// does anything. Read from the source, because run() reaches the network.
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	check := strings.Index(string(src), "checkSelectors(*dkimSelectors)")
	scan := strings.Index(string(src), "return runMail(")
	if check < 0 || scan < 0 || check > scan {
		t.Error("the selectors an operator names are not checked before the mail check runs")
	}
}

// A record the report carries is printed under the row written from it, and
// the page draws the same three fields (R16).
func TestTheRecordsArePrintedUnderTheirRows(t *testing.T) {
	facts := policy.MailFacts{
		SPFRecords: 1, SPFAll: "-", SPFLookups: 1,
		SPFRecord:    "v=spf1 include:_spf.provider.example -all",
		DMARCRecords: 1, DMARCPolicy: "reject", DMARCPercent: 100,
		DMARCRecord:  "v=DMARC1; p=reject",
		TLSReporting: true,
		TLSRPTRecord: "v=TLSRPTv1; rua=mailto:tls@example.com",
	}
	var buf bytes.Buffer
	printMail(&buf, mailResult{Domain: "example.com", Result: &mailscan.Result{Observed: &facts}})
	text := buf.String()

	for row, record := range map[string]string{
		"SPF": facts.SPFRecord, "DMARC": facts.DMARCRecord, "TLS-RPT": facts.TLSRPTRecord,
	} {
		at, under := strings.Index(text, "    "+row+" "), strings.Index(text, "Record     "+record)
		if at < 0 || under < 0 || under < at {
			t.Errorf("the %s record is not printed under its row:\n%s", row, text)
		}
	}

	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"facts.spfRecord", "facts.dmarcRecord", "facts.tlsRptRecord"} {
		if !strings.Contains(string(page), `row("Record", `+field+`, null, true)`) {
			t.Errorf("the page does not draw %s", field)
		}
	}

	// And a report without them prints no Record row at all.
	buf.Reset()
	bare := policy.MailFacts{SPFRecords: 1, SPFAll: "-"}
	printMail(&buf, mailResult{Domain: "example.com", Result: &mailscan.Result{Observed: &bare}})
	if strings.Contains(buf.String(), "Record") {
		t.Errorf("a report carrying no record prints a Record row:\n%s", buf.String())
	}
}

// The old-version answer reaches both faces of the report, in the same words
// (R16), and only where the question was put.
func TestTheOldVersionAnswerReachesBothFaces(t *testing.T) {
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatalf("reading the page: %v", err)
	}
	script := string(page)
	for _, want := range []string{
		`"accepts " + x.legacyVersion + " from a sender offering nothing newer"`,
		`"refuses TLS 1.1 and older"`,
		`"not established: " + x.legacyReason`,
		`row("LEGACY", x.host + ": " + legacySays(x)`,
		"function legacySays(x) {",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the page does not carry %s, so the two faces disagree", want)
		}
	}

	r := mailSample()
	r.Observed.MXRead = true
	r.Observed.MXHosts = []string{"mx1.example.com", "mx2.example.com", "mx3.example.com", "mx4.example.com"}
	r.Observed.ExchangersContacted = true
	r.Observed.Exchangers = []policy.ExchangerTLS{
		{Host: "mx1.example.com", Measured: true, LegacyAsked: true, LegacyAccepted: true, LegacyVersion: "TLS 1.0"},
		{Host: "mx2.example.com", Measured: true, LegacyAsked: true},
		{Host: "mx3.example.com", Measured: true, LegacyAsked: true, LegacyReason: "the server closed the connection without answering"},
		{Host: "mx4.example.com", Measured: true},
	}
	var buf bytes.Buffer
	printMail(&buf, r)
	text := buf.String()
	for _, want := range []string{
		"LEGACY     mx1.example.com: accepts TLS 1.0 from a sender offering nothing newer",
		"LEGACY     mx2.example.com: refuses TLS 1.1 and older",
		"LEGACY     mx3.example.com: not established: the server closed the connection without answering",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the terminal does not print %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "LEGACY     mx4.example.com") {
		t.Errorf("an exchanger that was not asked has a row:\n%s", text)
	}
}

// A TLS-RPT record nobody read is drawn as unread, never as absent: the row
// said "no" for one until 2026-10-25.
func TestAnUnreadTLSRPTRecordIsNotDrawnAsAbsent(t *testing.T) {
	r := mailSample()
	r.Observed.TLSReporting = false
	r.Observed.TLSReportingReason = "the TLS-RPT record could not be read"
	var buf bytes.Buffer
	printMail(&buf, r)
	if !strings.Contains(buf.String(), "TLS-RPT    not read: the TLS-RPT record could not be read") {
		t.Errorf("a TLS-RPT record nobody read was drawn as absent:\n%s", buf.String())
	}
}

// A record RFC 9989 reads as p=none is printed as p=none, with why, on both
// faces of the report (R16), and the row no longer says "names no policy"
// above a finding that says p=none (RFC 9989 §4.7, §4.10.1).
func TestARecordReadAsNoneIsPrintedAsNone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts policy.MailFacts
		want  string
	}{
		{"no p=", policy.MailFacts{DMARCRecords: 1, DMARCPolicyUnset: true, DMARCPercent: 100},
			"DMARC      no p=, so p=none at 100%"},
		{"p= not a policy, reports asked for", policy.MailFacts{DMARCRecords: 1, DMARCPolicy: "rejet", DMARCPercent: 100,
			DMARCReporting: true, DMARCReportTo: dmarcreports.Read("example.com", "mailto:r@example.com")},
			"DMARC      published, names no policy, and asks for reports, so p=none"},
		{"p= not a policy, nowhere to report", policy.MailFacts{DMARCRecords: 1, DMARCPolicy: "rejet", DMARCPercent: 100},
			"DMARC      published, and names no policy"},
	} {
		var buf bytes.Buffer
		printMail(&buf, mailResult{Domain: "example.com", Result: &mailscan.Result{Observed: &tc.facts}})
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("%s: the row does not read %q:\n%s", tc.name, tc.want, buf.String())
		}
	}

	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, phrase := range []string{`"no p=, so p=none at "`, `", names no policy, and asks for reports, so p=none"`} {
		if !strings.Contains(string(page), phrase) {
			t.Errorf("the page does not draw %s", phrase)
		}
	}
}

// Records discarded for being more than one are said on the DMARC row, on both
// faces of the report (R16), whether a record above applies or none does
// (RFC 9989 §4.10).
func TestDiscardedDuplicatesAreSaidOnTheRow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts policy.MailFacts
		want  string
	}{
		{"a record above applies", policy.MailFacts{DMARCRecords: 1, DMARCPolicy: "reject", DMARCPercent: 100,
			DMARCFrom: "example.com", DMARCDuplicates: []string{"mail.example.com"}},
			"DMARC      p=reject at 100%, from example.com (more than one at mail.example.com, discarded)"},
		{"none applies", policy.MailFacts{DMARCDuplicates: []string{"example.com"}},
			"DMARC      more than one record at example.com, and none above, so a receiver applies none"},
	} {
		var buf bytes.Buffer
		printMail(&buf, mailResult{Domain: "mail.example.com", Result: &mailscan.Result{Observed: &tc.facts}})
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("%s: the row does not read %q:\n%s", tc.name, tc.want, buf.String())
		}
	}

	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, phrase := range []string{`" (more than one at "`, `", discarded)"`, `", and none above, so a receiver applies none"`} {
		if !strings.Contains(string(page), phrase) {
			t.Errorf("the page does not draw %s", phrase)
		}
	}
}

// The lock of a domain that sends no mail is drawn in both faces from the
// same words: which records are there, and the ones that are not, whole, with
// the domain in them. A report without a lock draws none.
func TestTheMailLockIsDrawnInBothFaces(t *testing.T) {
	r := mailSample()
	facts := policy.MailFacts{MXRead: true, NullMX: true}
	r.Lock = policy.LockForNoMail(facts)
	text := mailReport(t, r)
	for _, want := range []string{
		policy.MailLockLabel,
		"Null MX  there    No server takes mail for it.",
		"SPF      missing  No server sends mail for it.",
		`example.test.  3600  IN  TXT  "v=spf1 -all"`,
		`_dmarc.example.test.  3600  IN  TXT  "v=DMARC1; p=reject"`,
		"If it does send mail, do not",
	} {
		if !strings.Contains(strings.Join(strings.Fields(text), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("the terminal does not say %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "MX  0 .") {
		t.Error("a record that is there is offered again")
	}
	if strings.Contains(mailReport(t, mailSample()), policy.MailLockLabel) {
		t.Error("a domain that uses mail is offered the lock")
	}

	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`frag.appendChild(mailLock(data.lock, data.domain));`,
		`sectionTitle("` + policy.MailLockLabel + `")`,
		`el("p", "section-note", lock.line)`,
		`el("span", "mail-lock-kind", r.kind)`,
		`r.published === true ? "Published" : "Missing"`,
		`el("p", "mail-lock-says", r.says)`,
		`if (r.published !== true) item.appendChild(fixExample(r.example, domain));`,
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page does not carry %s, so the two faces disagree", want)
		}
	}
}

// What mail programs connect to is drawn in both faces from the same words: a
// line for each port that answered under its server, and the ones that did not
// in one. A report from before they were asked draws none.
func TestMailProgramsPortsAreDrawnInBothFaces(t *testing.T) {
	r := mailSample()
	r.Observed.ClientHosts = []string{"mail.example.test"}
	r.Observed.ClientPortsLine = policy.ClientPortsLine(*r.Observed)
	r.Observed.ClientPorts = []policy.ClientPort{
		{Host: "mail.example.test", Port: "993", For: "IMAP", Open: true, Line: "TLS 1.3 from the first byte"},
		{Host: "mail.example.test", Port: "995", For: "POP3"},
		{Host: "mail.example.test", Port: "110", For: "POP3"},
		{Host: "elsewhere.example.test", Port: "143", For: "IMAP", Open: true, Line: "another server's"},
	}
	text := strings.Join(strings.Fields(mailReport(t, r)), " ")
	want := policy.ClientPortsLabel + " Asked at mail.example.test, without signing in. mail.example.test 993 IMAP TLS 1.3 from the first byte no answer from here on 995, 110"
	if !strings.Contains(text, want) {
		t.Errorf("the terminal does not say %q:\n%s", want, text)
	}
	if strings.Contains(text, "another server's") {
		t.Error("a port is drawn under a server it is not on")
	}
	if strings.Contains(mailReport(t, mailSample()), policy.ClientPortsLabel) {
		t.Error("a report from before the ports were asked is drawn as though they were")
	}
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`frag.appendChild(clientPorts(data.observed));`,
		`if (!facts || !facts.clientPortsLine) return frag;`,
		`sectionTitle("` + policy.ClientPortsLabel + `")`,
		`el("p", "section-note", facts.clientPortsLine)`,
		`const own = ports.filter((p) => p.host === host);`,
		`line(p.port + " " + p.for, p.line);`,
		`line("No answer", "from here on " + silent.join(", "));`,
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page does not carry %s, so the two faces disagree", want)
		}
	}
}
