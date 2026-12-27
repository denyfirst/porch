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

	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sarif"
	"github.com/denyfirst/porch/internal/sshscan"
	"github.com/denyfirst/porch/internal/verify"
)

// sshResult is one host, with room for the reason it could not be read: the
// same shape as the other checks'.
type sshResult struct {
	Host  string `json:"host"`
	Error string `json:"error,omitempty"`
	*sshscan.Result
}

// sshScanner builds the check this command runs.
//
// A function for the reason tlsScanner is one: a field set inside a function
// that also opens connections cannot be asserted on.
func sshScanner(scope *verify.Scope, timeout time.Duration, resolver string, allowPrivate, signIn bool) *sshscan.Scanner {
	s := &sshscan.Scanner{Verify: scope, AskSignIn: signIn}
	if resolver != "" {
		s.Resolver = &dnsclient.Client{Server: resolver, Timeout: timeout}
	}
	if allowPrivate {
		// The same deliberate opt-out the TLS and web checks offer: an
		// operator reading an SSH server on their own network runs this on
		// their machine, from their address. The service has no such switch.
		s.Dial = &net.Dialer{Timeout: timeout}
	}
	return s
}

// runSSH reads each host's SSH server on port 22.
func runSSH(ctx context.Context, scope *verify.Scope, hosts []string, timeout time.Duration, resolver string, allowPrivate, signIn, asJSON bool, findings findingsFile) int {
	scanner := sshScanner(scope, timeout, resolver, allowPrivate, signIn)

	reports := make([]sshResult, 0, len(hosts))
	for _, host := range hosts {
		r := sshResult{Host: host}
		measured, err := scanner.Scan(ctx, host)
		if err != nil {
			r.Error = err.Error()
		} else {
			r.Result = measured
			r.Host = measured.Host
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
			printSSH(os.Stdout, r)
		}
	}

	out := make([]outcome, 0, len(reports))
	graded := make([]sarif.Report, 0, len(reports))
	for _, r := range reports {
		o := outcome{Failed: r.Error != ""}
		one := sarif.Report{Check: checkSSH, Target: r.Host}
		if r.Result != nil {
			o.Verdict = r.Verdict
			one.Verdict, one.Body = r.Verdict, r.Result
		}
		out = append(out, o)
		graded = append(graded, one)
	}
	return findings.write(os.Stderr, graded, exitCode(out))
}

// printSSH writes one host's report: the verdict, what the server showed,
// the findings and the notes, in the order the page draws them (R16).
func printSSH(w io.Writer, r sshResult) {
	fmt.Fprintf(w, "\n%s\n%s\n", r.Host, strings.Repeat("=", len(r.Host)))
	if r.Error != "" {
		fmt.Fprintf(w, "\n  scan failed: %s\n", r.Error)
		return
	}

	verdict := string(r.Verdict)
	switch {
	case verdict != "":
	case r.Withheld != "":
		verdict = "ungraded (" + r.Withheld + ")"
	default:
		verdict = "ungraded (nothing was measured)"
	}
	fmt.Fprintf(w, "\n  Verdict   %s\n", verdict)
	if r.Verdict == policy.Weak || r.Verdict == policy.Insecure {
		fmt.Fprintf(w, "            %s\n", wrap(policy.WorstCase, 66, "            "))
	}
	fmt.Fprintf(w, "  Policy    %s\n", r.Policy)

	// What to fix, before what was measured, as the page orders it since
	// the report redesign: the reader acts on the first screen.
	printFindings(w, r.Findings, r.Host)

	if f := r.Observed; f != nil {
		fmt.Fprintf(w, "\n  What the server shows\n")
		// The rows the page draws, read from the report rather than rebuilt,
		// so a report written by an older build prints as it was written.
		// Long lists are wrapped under their own column.
		rows := f.Rows
		if len(rows) == 0 {
			rows = policy.SSHRows(*f)
		}
		for _, row := range rows {
			field(w, row.Label, wrap(row.Value, 56, strings.Repeat(" ", 4+fieldWidth)))
		}
	}

	printNotes(w, r.Notes, sshMethodPage)
}
