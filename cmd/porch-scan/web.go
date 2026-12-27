package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/hstspreload"
	"github.com/denyfirst/porch/internal/leaks"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sarif"
	"github.com/denyfirst/porch/internal/verify"
	"github.com/denyfirst/porch/internal/webprobe"
	"github.com/denyfirst/porch/internal/webscan"
)

// The checks this command can run, spelled once.
const (
	checkTLS  = "tls"
	checkWeb  = "web"
	checkMail = "mail"
	checkDNS  = "dns"
	checkSSH  = "ssh"

	// Not a check: an inventory read out of a public register and graded
	// against nothing. It is named here because it is what somebody types
	// after -check, and this list is the one place a reader looks to find out
	// what they may type.
	checkNames = "names"

	// checkLookalikes looks for names that pass for a domain. It grades
	// nothing either.
	checkLookalikes = "lookalikes"
)

// checkKnown refuses a check nobody wrote.
//
// A typo has to be an error rather than a silent fall back to the default.
// `-check wbe` running the TLS check and exiting zero is a pipeline that
// believes it is testing something it has never tested.
func checkKnown(name string) error {
	switch name {
	case checkTLS, checkWeb, checkMail, checkDNS, checkSSH, checkNames, checkLookalikes:
		return nil
	}
	return fmt.Errorf("unknown check %q: it is %s, %s, %s, %s, %s, %s or %s",
		name, checkTLS, checkWeb, checkMail, checkDNS, checkSSH, checkNames, checkLookalikes)
}

// limitsFor selects the limits of the check being run, and the page that
// explains them.
//
// A function rather than a branch inside run(), because a branch inside run()
// is a branch nothing can reach: -limits under -check web printed the TLS
// limits and pointed at the TLS method page, and a sabotage saying so escaped
// every test in this package.
func limitsFor(check string) ([]policy.StandingLimit, string) {
	switch check {
	case checkWeb:
		return policy.WebStandingLimits(), webMethodPage
	case checkMail:
		return policy.MailStandingLimits(), mailMethodPage
	case checkDNS:
		return policy.DNSStandingLimits(), dnsMethodPage
	case checkSSH:
		return policy.SSHStandingLimits(), sshMethodPage
	}
	return policy.StandingLimits(), tlsMethodPage
}

// webResult is one host, with room for the reason it could not be measured.
type webResult struct {
	*webscan.Result
	Host  string `json:"host"`
	Error string `json:"error,omitempty"`
}

// webScanner builds the check this command runs.
//
// A function rather than a literal inside runWeb, for the reason tlsScanner is
// one: a field set inside a function that also opens connections and prints
// reports cannot be asserted on, and this project has twice shipped a field
// that was set, documented, and handed to nothing. A sabotage turning the page
// reading off here escaped every test in this package on 2026-09-11, because
// there was nothing that could see it.
func webScanner(timeout time.Duration, allowPrivate bool) *webscan.Scanner {
	scanner := &webscan.Scanner{
		Prober: &webprobe.Prober{TotalTimeout: timeout},

		// The command line reads the page. It runs on the operator's own
		// machine, from their own address, and the report goes to whoever ran
		// it — the same argument -allow-private rests on. A demonstration
		// build refuses at the response whatever is set here.
		ReadMarkup: true,

		// And prints the contacts a security.txt names, on the same argument.
		// A published address is withheld from a report a stranger asked for;
		// nobody is a stranger to their own terminal, and an operator reading
		// their own file is checking whether the address still reaches
		// somebody — which a count cannot say.
		ShowContacts: true,

		// And asks the preload list, which holds the one fact about HSTS no
		// response can show. Every name this command checks is one the
		// operator proved.
		Preload: &hstspreload.Client{Timeout: timeout},

		// And asks for the files a site should never serve, through
		// safedial whatever -allow-private says (internal/leaks).
		Leaks: &leaks.Prober{Timeout: timeout},
	}
	if allowPrivate {
		// The same deliberate opt-out the TLS check offers, and for the same
		// reason: an operator checking their own network is not the abuse the
		// guard exists for. It runs on their machine, from their address. The
		// service has no equivalent switch and will not be given one.
		d := &net.Dialer{Timeout: timeout}
		scanner.Prober.Dial = d.DialContext
	}
	return scanner
}

// runWeb measures how each target is reached over HTTP.
func runWeb(ctx context.Context, scope *verify.Scope, targets []string, timeout time.Duration, allowPrivate, asJSON bool, findings findingsFile) int {
	scanner := webScanner(timeout, allowPrivate)
	scanner.Verify = scope

	reports := make([]webResult, 0, len(targets))
	for _, target := range targets {
		r := webResult{Host: target}
		measured, err := scanner.Scan(ctx, target)
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Result = measured
		}
		reports = append(reports, r)
		if !asJSON {
			printWebReport(os.Stdout, r)
		}
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			fmt.Fprintf(os.Stderr, "encoding output: %v\n", err)
			return exitError
		}
	}

	graded := make([]sarif.Report, 0, len(reports))
	for _, r := range reports {
		one := sarif.Report{Check: checkWeb, Target: r.Host}
		if r.Result != nil {
			one.Verdict, one.Body = r.Verdict, r.Result
		}
		graded = append(graded, one)
	}
	return findings.write(os.Stderr, graded, exitCode(webOutcomes(reports)))
}

func webOutcomes(results []webResult) []outcome {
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

// printWebReport renders one host.
//
// The findings and the notes go through the same two functions the TLS report
// uses. A second pair composing the same claims from the same facts is how
// two faces of one report drift apart, and this project has caught that
// happening twice already.
func printWebReport(w io.Writer, r webResult) {
	fmt.Fprintf(w, "\n%s\n%s\n", r.Host, strings.Repeat("=", len(r.Host)))

	if r.Error != "" {
		fmt.Fprintf(w, "\n  scan failed: %s\n", r.Error)
		return
	}

	// The reason the grade was withheld, where something was measured, as
	// for mail (R4a).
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
	printFindings(w, r.Findings, r.Host)

	printDeclared(w, r)
	printElsewhere(w, r)
	printChains(w, r)
	printNotes(w, r.Notes, webMethodPage)

	fmt.Fprintf(w, "\n  Completed in %s\n", r.Duration.Round(time.Millisecond))
}

// printChains shows what was actually requested and what answered.
//
// The evidence, not a summary of it. A reader who disagrees with a verdict
// about redirects needs the redirects, and this is the one part of the report
// that cannot be reconstructed from the findings.
func printChains(w io.Writer, r webResult) {
	if r.Observed == nil {
		return
	}
	for _, c := range []struct {
		heading string
		chain   *webprobe.Chain
	}{
		{"Over TLS", r.Observed.Secure},
		{"Over plaintext", r.Observed.Plain},
	} {
		fmt.Fprintf(w, "\n  %s\n", c.heading)
		if c.chain == nil || len(c.chain.Hops) == 0 {
			// Nothing attempted is not nothing found, and this used to skip
			// the heading as well — so a report with no plaintext section left
			// a reader unable to tell an address nothing was tried at from a
			// section that had been left out. The page has said this sentence
			// since it was written; the terminal said nothing at all, which is
			// the two faces of one report disagreeing (R16, R4).
			fmt.Fprintf(w, "    Nothing was attempted at this address.\n")
			continue
		}
		for _, h := range c.chain.Hops {
			switch {
			case h.Err != "":
				fmt.Fprintf(w, "    %s\n      no answer: %s\n", h.URL, h.Err)
			default:
				fmt.Fprintf(w, "    %d  %s\n", h.Status, h.URL)
				if loc := h.Headers["Location"]; len(loc) > 0 {
					fmt.Fprintf(w, "         -> %s\n", loc[0])
				}
			}
		}
		if c.chain.Truncated {
			fmt.Fprintf(w, "    (the chain was still redirecting when the limit was reached)\n")
		}
		if c.chain.Stopped != "" {
			fmt.Fprintf(w, "    (%s)\n", c.chain.Stopped)
		}
	}
}

// printDeclared writes what the response a visitor lands on said about itself.
//
// Every row, whether or not there is an answer in it. Thirteen headers were
// measured on every scan and shown on none, so a report of a site that declares
// a content policy read exactly like a report of one that declares nothing —
// and the second is the one an operator needs to be told about.
//
// The same rows as the page, from the same strings, because two renderers
// composing one claim from the same facts is how the two faces come apart
// (R16).
func printDeclared(w io.Writer, r webResult) {
	if r.Result == nil || len(r.Declared) == 0 {
		return
	}

	fmt.Fprintf(w, "\n  What the site sends\n")

	width := 0
	for _, d := range r.Declared {
		if len(d.Label) > width {
			width = len(d.Label)
		}
	}
	for _, d := range r.Declared {
		fmt.Fprintf(w, "    %-*s  %s\n", width, d.Label, d.Says)
		printChecked(w, "      ", d.Checked, false)
	}
}

// printElsewhere writes who else is on the page, a host each: whose it is
// where that is known, what the page gets from it and what that lets it do.
// The words are internal/policy's, as the page's are (R16).
func printElsewhere(w io.Writer, r webResult) {
	if r.Result == nil || r.Elsewhere == nil {
		return
	}
	fmt.Fprintf(w, "\n  %s\n    %s\n", policy.ElsewhereLabel, wrap(r.Elsewhere.Line, 72, "    "))
	for _, h := range r.Elsewhere.Hosts {
		name := h.Host
		if h.Service != "" {
			name += "  (" + h.Service + ", " + h.Purpose + ")"
		}
		fmt.Fprintf(w, "    %s\n      %s\n", name, wrap(h.Gets+". "+h.Means, 70, "      "))
	}
}

// printChecked writes what a line counted, grouped by what came back, so the
// terminal names every item the page lists (R16) in a few lines rather than
// one per item. The groups are in the order their first item was asked, and
// an item's own words come from internal/policy, as the page's do.
//
// withWhat adds what each item is, for a list whose items are numbers: "445"
// says nothing to a reader, "445 SMB" does.
func printChecked(w io.Writer, indent string, items []policy.Checked, withWhat bool) {
	var order []string
	groups := map[string][]string{}
	for _, c := range items {
		name := c.Item
		if withWhat && c.What != "" {
			name += " " + c.What
		}
		if _, seen := groups[c.State]; !seen {
			order = append(order, c.State)
		}
		groups[c.State] = append(groups[c.State], name)
	}
	for _, state := range order {
		fmt.Fprintf(w, "%s%s\n", indent, wrap(state+": "+strings.Join(groups[state], ", "), 72-len(indent), indent+"  "))
	}
}
