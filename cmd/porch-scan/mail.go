package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/dkim"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/mailscan"
	"github.com/denyfirst/porch/internal/mtasts"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sarif"
	"github.com/denyfirst/porch/internal/verify"
)

// mailScanner builds the check this command runs.
//
// A function rather than a literal inside runMail, for the reason webScanner is
// one: a field set inside a function that also opens connections and prints
// reports cannot be asserted on, and a sabotage turning the policy fetch off
// would otherwise escape every test in this package — which is exactly what
// happened to ReadMarkup on 2026-09-11.
func mailScanner(timeout time.Duration, selectors []dkim.Selector, heloName string) *mailscan.Scanner {
	return &mailscan.Scanner{
		DKIMSelectors: selectors,

		// The name given with EHLO, from -helo. Empty lets internal/smtptls
		// choose this machine's own, the way RFC 5321 says.
		HeloName: heloName,

		// The command line reads the policy. It runs on the operator's own
		// machine, from their own address, and the report goes to whoever ran
		// it — the same argument webscan.ReadMarkup rests on here, and the
		// reason the service instead ties this to proof of control.
		ReadSTSPolicy: true,

		// And prints the addresses a DMARC record asks for reports at, on the
		// same argument. The mailbox is withheld from a report a stranger
		// asked for; nobody is a stranger to their own terminal.
		ShowReportAddresses: true,

		// And the records as the zone publishes them, for the same reason:
		// the report goes to whoever ran it.
		ShowRecords: true,

		STS: &mtasts.Fetcher{Timeout: timeout},

		// And asks the exchangers, for the same reason: the operator's own
		// machine, their own address, and a report that goes to them.
		ReadExchangers: true,
	}
}

// mailResult is one domain, with room for the reason it could not be measured.
type mailResult struct {
	*mailscan.Result
	Domain string `json:"domain"`
	Error  string `json:"error,omitempty"`
}

// runMail reads what each domain publishes about its mail.
//
// No -allow-private here and none to add. The connections this check makes are
// to mta-sts.<domain> over HTTPS and to the exchangers on port 25, and a
// private address is not a case an operator is asking about in either: both
// exist so that senders on the public internet can reach them, so one only this
// machine can reach is one no sender ever would.
func runMail(ctx context.Context, scope *verify.Scope, domains []string, timeout time.Duration, resolver string, asJSON bool, selectors []dkim.Selector, heloName string, findings findingsFile) int {
	scanner := mailScanner(timeout, selectors, heloName)
	scanner.Verify = scope
	if resolver != "" {
		// One question at a time is bounded by the client's own timeout, as on
		// the TLS path. This used to be -timeout itself, the budget for a whole
		// target, so a policy with a dozen includes could wait a dozen budgets.
		scanner.Resolver = &dnsclient.Client{Server: resolver}
	}

	reports := make([]mailResult, 0, len(domains))
	for _, domain := range domains {
		r := mailResult{Domain: domain}

		measured, err := scanner.Scan(ctx, domain)
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Result = measured
		}
		reports = append(reports, r)
	}

	if asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(reports); err != nil {
			fmt.Fprintf(os.Stderr, "writing JSON: %v\n", err)
			return exitError
		}
	} else {
		for i, r := range reports {
			if i > 0 {
				fmt.Println()
			}
			printMail(os.Stdout, r)
		}
	}

	graded := make([]sarif.Report, 0, len(reports))
	for _, r := range reports {
		one := sarif.Report{Check: checkMail, Target: r.Domain}
		if r.Result != nil {
			one.Verdict, one.Body = r.Verdict, r.Result
		}
		graded = append(graded, one)
	}
	return findings.write(os.Stderr, graded, exitCode(mailOutcomes(reports)))
}

// printMail writes one domain's report.
func printMail(w io.Writer, r mailResult) {
	fmt.Fprintf(w, "\n%s\n%s\n", r.Domain, strings.Repeat("=", len(r.Domain)))

	if r.Error != "" {
		fmt.Fprintf(w, "\n  scan failed: %s\n", r.Error)
		return
	}

	// The reason the grade was withheld, where something was measured: a
	// domain whose records were read and whose exchangers were not reached
	// read as one nothing was established about until 2026-10-26 (R4a).
	verdict := string(r.Verdict)
	switch {
	case verdict != "":
	case r.Withheld != "":
		verdict = "ungraded (" + r.Withheld + ")"
	default:
		verdict = "ungraded (nothing was found wrong, and nothing was established)"
	}
	fmt.Fprintf(w, "\n  Verdict   %s\n", verdict)
	if r.Verdict == policy.Weak || r.Verdict == policy.Insecure {
		fmt.Fprintf(w, "            %s\n", wrap(policy.WorstCase, 66, "            "))
	}
	fmt.Fprintf(w, "  Policy    %s\n", r.Policy)

	// What to fix, before what was measured, as the page orders it since
	// the report redesign: the reader acts on the first screen.
	printFindings(w, r.Findings, r.Domain)

	if f := r.Observed; f != nil {
		fmt.Fprintf(w, "\n  Sender policy\n")
		switch {
		case f.SPFReason != "":
			fmt.Fprintf(w, "    SPF        not read: %s\n", f.SPFReason)
		case f.SPFRecords == 0:
			fmt.Fprintf(w, "    SPF        none published\n")
		case f.SPFRecords > 1:
			fmt.Fprintf(w, "    SPF        %d records, which is a permanent error\n", f.SPFRecords)
		default:
			fmt.Fprintf(w, "    SPF        ends in %sall, %s%d of the ten lookups allowed\n",
				allOrNone(f.SPFAll), lowerBound(f.SPFLookupsAtLeast), f.SPFLookups)
			fmt.Fprintf(w, "    Void lookups %d of the two RFC 7208 allows\n", f.SPFVoidLookups)
		}
		printRecord(w, f.SPFRecord)

		fmt.Fprintf(w, "\n  Authentication policy\n")
		switch {
		case f.DMARCReason != "":
			fmt.Fprintf(w, "    DMARC      not read: %s\n", f.DMARCReason)
		case f.DMARCRecords == 0 && len(f.DMARCDuplicates) > 0:
			// RFC 9989 §4.10: every record at such a name is discarded.
			fmt.Fprintf(w, "    DMARC      more than one record at %s, and none above, so a receiver applies none\n",
				strings.Join(f.DMARCDuplicates, ", "))
		case f.DMARCRecords == 0:
			fmt.Fprintf(w, "    DMARC      none published, here or above\n")
		case f.DMARCRecords > 1:
			fmt.Fprintf(w, "    DMARC      %d records%s, so a receiver applies none\n", f.DMARCRecords, dmarcFrom(f))
		case f.DMARCPolicyUnset:
			// RFC 9989 §4.7: no p= reads as p=none.
			fmt.Fprintf(w, "    DMARC      no p=, so p=none at %d%%%s\n", f.DMARCPercent, dmarcFrom(f))
		case f.DMARCPolicy != "none" && f.DMARCPolicy != "quarantine" && f.DMARCPolicy != "reject" &&
			f.AppliedDMARCPolicy() == "none":
			// RFC 9989 §4.10.1: an invalid p= beside a usable rua= is p=none.
			fmt.Fprintf(w, "    DMARC      published%s, names no policy, and asks for reports, so p=none\n", dmarcFrom(f))
		case f.DMARCPolicy != "none" && f.DMARCPolicy != "quarantine" && f.DMARCPolicy != "reject":
			fmt.Fprintf(w, "    DMARC      published%s, and names no policy\n", dmarcFrom(f))
		default:
			fmt.Fprintf(w, "    DMARC      p=%s at %d%%%s\n", f.DMARCPolicy, f.DMARCPercent, dmarcFrom(f))
		}
		printRecord(w, f.DMARCRecord)

		// Where the aggregate reports go, on the line under the policy that
		// asks for them. A count would have answered the wrong question: what
		// an operator is checking is whether the destination is still one they
		// use, and whether it agreed to receive them (RFC 7489 §7.1).
		if line := saysReportTo(f); line != "" {
			fmt.Fprintf(w, "    Reports to %s\n", line)
		}

		// A record that could not be read is not a record the domain lacks (R4).
		reporting := "no"
		switch {
		case f.TLSReportingReason != "":
			reporting = "not read: " + f.TLSReportingReason
		case f.TLSReporting:
			reporting = "yes"
		}
		fmt.Fprintf(w, "    TLS-RPT    %s\n", reporting)
		printRecord(w, f.TLSRPTRecord)

		printMailPath(w, f)
	}
	printMailLock(w, r.Lock, r.Domain)

	printNotes(w, r.Notes, mailMethodPage)
}

// printMailLock writes the three records of a domain that sends no mail, and
// which of them are there, where the report has them. The words are
// internal/policy's, as the page's are (R16).
func printMailLock(w io.Writer, lock *policy.MailLock, domain string) {
	if lock == nil {
		return
	}
	fmt.Fprintf(w, "\n  %s\n    %s\n", policy.MailLockLabel, wrap(lock.Line, 72, "    "))
	for _, r := range lock.Records {
		state := "missing"
		if r.Published {
			state = "there"
		}
		fmt.Fprintf(w, "    %-8s %-8s %s\n", r.Kind, state, r.Says)
		if !r.Published {
			fmt.Fprintf(w, "      %s\n", strings.ReplaceAll(r.Example.Text, "{domain}", domain))
		}
	}
}

// printRecord prints a record as the zone publishes it, under the row this
// program wrote from it, where the report carries one. The page draws the same
// field under the same row (R16).
func printRecord(w io.Writer, record string) {
	if record == "" {
		return
	}
	fmt.Fprintf(w, "    Record     %s\n", wrap(record, 60, "               "))
}

// allOrNone writes the qualifier a record ends with, or says it has none.
func allOrNone(qualifier string) string {
	if qualifier == "" {
		return "no "
	}
	return qualifier
}

// mailOutcomes collects what each domain was graded, for the exit status.
//
// The same shape the other three checks use, through the same exitCode: a
// pipeline gated on this command should not have to learn a new set of numbers
// because another check exists.
func mailOutcomes(results []mailResult) []outcome {
	out := make([]outcome, 0, len(results))
	for _, r := range results {
		o := outcome{Failed: r.Error != ""}
		if r.Result != nil {
			o.Verdict = r.Verdict
		}
		out = append(out, o)
	}
	return out
}

// printMailPath shows where the domain's mail goes and what protects it there.
//
// Three states kept apart in every line, because the difference between them is
// the whole value: a domain with no DANE, a domain whose DANE could not be read,
// and a domain that accepts no mail at all are three answers a reader would act
// on differently.
func printMailPath(w io.Writer, f *policy.MailFacts) {
	fmt.Fprintf(w, "\n  Mail path\n")

	// Whatever the MX line says, the rows under it are still drawn.
	//
	// Three of these four used to return here, so a domain whose MX lookup
	// failed, or that accepts no mail, produced a report with no MTA-STS row
	// and no DANE row at all — and MTA-STS is a separate lookup at a separate
	// name that may well have answered. A row that is not there reads as a
	// question nobody had (R4). What each row says instead is why there was
	// nothing to say, which is the sentence a reader acts on.
	switch {
	case f.MXReason != "":
		fmt.Fprintf(w, "    MX         not read: %s\n", f.MXReason)
	case f.NullMX:
		fmt.Fprintf(w, "    MX         null MX: the domain accepts no mail\n")
	case !f.MXRead:
		fmt.Fprintf(w, "    MX         not read\n")
	case len(f.MXHosts) == 0:
		fmt.Fprintf(w, "    MX         none published\n")
	default:
		fmt.Fprintf(w, "    MX         %s\n", strings.Join(f.MXHosts, ", "))
	}

	// An exchanger whose name is an alias, which RFC 2181 forbids. On its own
	// row rather than beside the list, because it is a fact about one name
	// among several and the list is what a reader scans first.
	if len(f.MXAliases) > 0 {
		fmt.Fprintf(w, "    MX alias   %s: a name RFC 2181 says carries an address\n",
			strings.Join(f.MXAliases, ", "))
	}
	if f.MXIPv6Line != "" {
		fmt.Fprintf(w, "    MX IPv6    %s\n", f.MXIPv6Line)
	}

	fmt.Fprintf(w, "    MTA-STS    %s\n", stsLine(f))

	fmt.Fprintf(w, "    DANE       %s\n", daneSummary(f))

	if f.DANEUnread > 0 {
		fmt.Fprintf(w, "               %d could not be read\n", f.DANEUnread)
	}

	// Built by the rules, so both faces print the same line (R16), and only
	// where an exchanger was spoken to: the STARTTLS rows say why where none
	// was.
	if f.PostQuantumLine != "" {
		fmt.Fprintf(w, "    PQ         %s\n", f.PostQuantumLine)
	}

	printExchangers(w, f)
	printClientPorts(w, f)
}

// printClientPorts writes what the domain's own mail servers offer the people
// who read and send mail through them, a line for each port that answered and
// one for those that did not. The words are internal/policy's (R16).
func printClientPorts(w io.Writer, f *policy.MailFacts) {
	if f.ClientPortsLine == "" {
		return
	}
	fmt.Fprintf(w, "\n  %s\n    %s\n", policy.ClientPortsLabel, wrap(f.ClientPortsLine, 72, "    "))
	for _, host := range f.ClientHosts {
		fmt.Fprintf(w, "    %s\n", host)
		var silent []string
		for _, p := range f.ClientPorts {
			switch {
			case p.Host != host:
			case !p.Open:
				silent = append(silent, p.Port)
			default:
				fmt.Fprintf(w, "      %-4s %-8s %s\n", p.Port, p.For, wrap(p.Line, 60, "                    "))
			}
		}
		if len(silent) > 0 {
			fmt.Fprintf(w, "      no answer from here on %s\n", strings.Join(silent, ", "))
		}
	}
}

// maxAge writes an MTA-STS max_age in the unit it was most likely chosen in,
// as the page's maxAge does (R16).
func maxAge(seconds int) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, one)
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	switch {
	case seconds%86400 == 0:
		return unit(seconds/86400, "day")
	case seconds%3600 == 0:
		return unit(seconds/3600, "hour")
	default:
		return unit(seconds, "second")
	}
}

// stsLine writes the MTA-STS summary row.
//
// Four states and not two, because "announced" on its own is the sentence this
// check spent its whole life unable to improve on, and it covers a domain fully
// protected and a domain that has been rehearsing for two years. A mode that was
// read is shown; a mode that was not is shown as not read, with the reason.
func stsLine(f *policy.MailFacts) string {
	switch {
	case f.MTASTSReason != "":
		return "not read: " + f.MTASTSReason
	case f.MTASTSRecords == 0:
		return "no"
	case f.MTASTSPolicyRead && f.MTASTSMode != "":
		out := "mode " + f.MTASTSMode
		if f.MTASTSMaxAge > 0 {
			out += ", max_age " + maxAge(f.MTASTSMaxAge)
		}
		if n := len(f.MTASTSUncovered); n > 0 {
			// The count, on the same line as the mode, because the two together
			// are the finding and a reader scanning the block sees one row.
			out += fmt.Sprintf("; %d of the %d exchangers not covered",
				n, len(f.MXHosts))
		}
		return out
	case f.MTASTSPolicyRead:
		return "announced; the policy names no mode"
	case f.MTASTSPolicyReason != "":
		return "announced; the policy was not read: " + f.MTASTSPolicyReason
	default:
		return "announced; the policy was not read"
	}
}

// selectorsFrom builds the list of names to look for DKIM keys under.
//
// The operator's own come first, because they are the authoritative answer and
// the bound on how many names one scan asks about is small. A provider's
// documented defaults are added only when asked for: they are a convenience,
// and a scan that quietly tried ten names nobody mentioned would be reporting
// on a list this program chose.
func selectorsFrom(named string, common bool) []dkim.Selector {
	out := dkim.Named(named)
	if common {
		out = append(out, dkim.DocumentedSelectors()...)
	}
	return out
}

// checkSelectors refuses a -dkim-selector list the scan would not look under
// as written: a name that is not a DNS name, or more names than one scan asks
// about. The service refuses the same two; a list cut short without a word, or
// a name no zone can hold, would answer about something other than what the
// operator typed.
func checkSelectors(named string) error {
	selectors := dkim.Named(named)
	if len(selectors) > dkim.MaxSelectors {
		return fmt.Errorf("a scan looks under at most %d selectors, and a longer list is refused rather than cut short", dkim.MaxSelectors)
	}
	for _, s := range selectors {
		if err := dkim.CheckSelector(s.Name); err != nil {
			return err
		}
	}
	return nil
}

// lowerBound is the words a count that may be higher needs in front of it, the
// same the page uses (R16).
func lowerBound(bound bool) string {
	if bound {
		return "at least "
	}
	return ""
}

// daneSummary says how many exchangers publish DANE records, or why the
// question could not be put.
//
// The count and the four ways there is no count, in one place, because the row
// is drawn whether or not there is an answer and each kind of nothing sends a
// reader somewhere different: a domain that accepts no mail has nothing to
// protect, one whose exchangers could not be read has an unknown answer, and
// one whose exchangers publish no records has a measured one.
func daneSummary(f *policy.MailFacts) string {
	switch {
	case f.NullMX:
		return "not checked: the domain accepts no mail"
	case f.MXReason != "" || !f.MXRead:
		return "not checked: the exchangers are not known"
	case len(f.MXHosts) == 0:
		return "not checked: the domain publishes no exchanger"
	// The count names what it counts: "none of the 2" left a reader to work
	// out that the 2 were the exchangers (live test, 2026-10-20).
	case len(f.MXHosts) == 1 && len(f.DANEHosts) == 0:
		return "none at the one exchanger"
	case len(f.MXHosts) == 1:
		return "at the one exchanger"
	case len(f.DANEHosts) == 0:
		return "none at the " + strconv.Itoa(len(f.MXHosts)) + " exchangers"
	case len(f.DANEHosts) == len(f.MXHosts):
		return "at all " + strconv.Itoa(len(f.MXHosts)) + " exchangers"
	default:
		return "at " + strconv.Itoa(len(f.DANEHosts)) + " of the " + strconv.Itoa(len(f.MXHosts)) +
			" exchangers: " + strings.Join(f.DANEHosts, ", ")
	}
}

// saysReportTo is where a DMARC record asks for its aggregate reports, in one
// line, with what was established about each destination outside the domain.
//
// Each destination carries its own state rather than the line carrying a
// total, because the three are different things to do about: one that agreed,
// one that has published nothing and will therefore receive nothing, and one
// whose authorisation could not be read at all (R4).
//
// The mailbox is printed where the scanner was told to print it, and the
// domain always. A command line run by an operator prints both; a service
// scanning a domain nobody proved prints the destination without the address
// at it.
func saysReportTo(f *policy.MailFacts) string {
	dest := f.DMARCReportTo
	if !dest.Asked || len(dest.Destinations) == 0 {
		return ""
	}

	var out []string
	for _, d := range dest.Destinations {
		at := d.Domain
		if d.Mailbox != "" {
			at = d.Mailbox
		}
		switch {
		case !d.External:
			out = append(out, at+" (inside this domain)")
		case d.Reason != "":
			out = append(out, at+" (not established: "+d.Reason+")")
		case d.Authorised:
			out = append(out, at+" (agreed)")
		default:
			out = append(out, at+" (HAS NOT AGREED, so it receives none)")
		}
	}

	line := strings.Join(out, ", ")
	if dest.Dropped > 0 {
		line += fmt.Sprintf(", and %d more this check did not read", dest.Dropped)
	}
	return line
}

// dmarcFrom names the domain above whose record applies, where the name
// checked publishes none of its own (porch-mail-v5).
func dmarcFrom(f *policy.MailFacts) string {
	if f.DMARCFrom == "" {
		return ""
	}
	if len(f.DMARCDuplicates) > 0 {
		// The records nearer the name were discarded for being more than one
		// (RFC 9989 §4.10), which is why the policy comes from further up.
		return ", from " + f.DMARCFrom + " (more than one at " + strings.Join(f.DMARCDuplicates, ", ") + ", discarded)"
	}
	return ", from " + f.DMARCFrom
}
