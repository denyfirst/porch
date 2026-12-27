package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/lookalike"
	"github.com/denyfirst/porch/internal/verify"
)

// runLookalikes looks for names that pass for each domain.
//
// The status says whether the looking was done, and never what it found: a
// name somebody else registered is nothing a pipeline can be failed over.
func runLookalikes(ctx context.Context, scope *verify.Scope, domains []string, timeout time.Duration, resolver string, asJSON bool) int {
	if demo.Enabled {
		fmt.Fprintln(os.Stderr, "this is a demonstration build, and it looks for no name but its own")
		return exitError
	}
	reader := &lookalike.Reader{Resolver: &dnsclient.Client{Server: resolver, Timeout: timeout}}

	status := exitOK
	var all []lookalike.Found
	for _, domain := range domains {
		// Asked here as well as before the run, as every other check asks
		// where it begins.
		if scope != nil {
			if err := scope.Covers(ctx, domain, verify.AnyPort); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", domain, err)
				status = exitError
				continue
			}
		}
		// The flag is for one target, and this asks a few hundred questions
		// about one, so it is given that long ten times over at the most.
		asked, cancel := context.WithTimeout(ctx, 10*timeout)
		found := reader.Look(asked, domain)
		cancel()
		all = append(all, found)
		if found.Asked == len(found.Unread) {
			status = exitError
		}
	}

	if asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(all); err != nil {
			fmt.Fprintf(os.Stderr, "writing JSON: %v\n", err)
			return exitError
		}
		return status
	}
	for i, found := range all {
		if i > 0 {
			fmt.Println()
		}
		printLookalikes(os.Stdout, found)
	}
	return status
}

// printLookalikes writes the names that pass for one domain, in the words the
// page prints them in.
func printLookalikes(w io.Writer, f lookalike.Found) {
	fmt.Fprintf(w, "\n%s\n%s\n", f.Domain, strings.Repeat("=", len(f.Domain)))
	fmt.Fprintf(w, "\n  Names that pass for this one\n")
	fmt.Fprintf(w, "    %s\n", wrap(f.Line, 72, "    "))
	for _, n := range f.Names {
		name := n.Name
		if n.Shown != "" {
			name += " (reads as " + n.Shown + ")"
		}
		mail := n.Mail
		if n.Yours {
			mail += "; answered by your own name servers"
		}
		fmt.Fprintf(w, "\n    %s\n      %s; %s\n", name, n.How, mail)
	}
	if len(f.Unread) > 0 {
		fmt.Fprintf(w, "\n    Not answered for: %s\n", wrap(strings.Join(f.Unread, ", "), 72, "      "))
	}

	fmt.Fprintf(w, "\n  What this does not show\n")
	for _, text := range f.Limits {
		fmt.Fprintf(w, "    %s\n", wrap(text, 72, "    "))
	}
}
