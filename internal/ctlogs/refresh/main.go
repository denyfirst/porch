// Command refresh fetches Chrome's certificate transparency log list, verifies
// Google's signature over it, and writes it where internal/ctlogs carries it.
//
//	go run ./internal/ctlogs/refresh          # fetch, verify, write
//	go run ./internal/ctlogs/refresh -check   # fetch, verify, compare; exit 1 if a verdict could change
//
// Not part of any release: it lives under internal/, and scripts/build.sh builds
// porch-scan and porchd and nothing else.
//
// # Why a person commits the result
//
// The obvious arrangement is a scheduled job that runs this and opens a pull
// request. It does not work here, and not by accident: every commit on a pull
// request has to be signed by a key in .github/commit-signers (S6), and giving a
// workflow such a key is handing a machine this project does not control the
// ability to write code that passes as the maintainer's. So the scheduled job
// runs -check, and fails when the logs have changed; a person runs this without
// -check, reads the diff, and commits it signed.
//
// -check compares the logs — identifier and state — and not the file. The
// published list is regenerated often with a new version and timestamp and no
// change to any log, and an issue every day saying nothing had changed would be
// an issue nobody reads.
//
// For the same reason it asks for a refresh only when a verdict could change: a
// log added or gone, or a log moving into or out of the states that count now
// (policy.CountsNow). A log moving among qualified, usable and read-only counts
// the same in each, so it is listed and exits 0. Chrome moves a dozen logs that
// way every few weeks; the refreshes of 2 and 16 December 2026 were nothing
// else, and each was an issue that changed no report.
//
// Nor does it ask for a log whose certificates have all expired. Most logs take
// the certificates that expire in one half of a year, and leave the list some
// time after it: on 23 December 2026 Chrome dropped one that had ended on the
// 16th. An expired certificate is insecure whatever its receipts say.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/ctlogs"
	"github.com/denyfirst/porch/internal/policy"
)

const (
	// maxDownload bounds what the publisher can make this hold. The list is
	// tens of kilobytes.
	maxDownload = 4 << 20

	fetchTimeout = 60 * time.Second
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		check = flag.Bool("check", false, "compare the published logs with the carried ones instead of writing")
		dir   = flag.String("dir", "internal/ctlogs", "where the carried list lives")
	)
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()

	list, err := fetch(ctx, ctlogs.ListSource)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetching the list: %v\n", err)
		return 2
	}
	signature, err := fetch(ctx, ctlogs.SignatureSource)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetching the signature: %v\n", err)
		return 2
	}

	published, err := ctlogs.Parse(list, signature)
	if err != nil {
		// The one failure that must never be written: a list whose signature
		// does not verify is not Google's list, whatever served it.
		fmt.Fprintf(os.Stderr, "the published list does not verify: %v\n", err)
		return 2
	}

	carried, err := ctlogs.Embedded()
	if err != nil {
		fmt.Fprintf(os.Stderr, "the carried list does not verify: %v\n", err)
		return 2
	}

	added, removed := ctlogs.Difference(carried, published)

	if *check {
		ended := ctlogs.Ended(time.Now(), carried, published)
		code, lines := checkOutcome(carried.Version, published.Version, added, removed, ended)
		for _, line := range lines {
			fmt.Println(line)
		}
		return code
	}

	if err := os.WriteFile(filepath.Join(*dir, "log_list.json"), list, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "writing the list: %v\n", err)
		return 2
	}
	if err := os.WriteFile(filepath.Join(*dir, "log_list.sig"), signature, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "writing the signature: %v\n", err)
		return 2
	}
	fmt.Printf("wrote version %s (%d logs); %d added or changed, %d removed or changed\n",
		published.Version, published.Len(), len(added), len(removed))
	return 0
}

// checkOutcome decides what -check reports and exits with: 0 when no verdict
// could change, 1 when one could. The workflow fails on anything but 0, and no
// release is tagged while it has, so this is the number the weekly job turns on.
//
// A function so a test can hold it to that. Inside run it could not be seen, and
// a sabotage reporting "no change" for a changed list escaped on 2026-09-14 —
// which would have meant a list going stale with nobody ever told.
func checkOutcome(carriedVersion, publishedVersion string, added, removed []string, ended map[string]bool) (int, []string) {
	if len(added) == 0 && len(removed) == 0 {
		return 0, []string{fmt.Sprintf("the carried logs match the published list (version %s)", publishedVersion)}
	}
	plus, minus, moved := split(added, removed, ended)
	if len(plus) == 0 && len(minus) == 0 {
		lines := []string{fmt.Sprintf("the published list (version %s) only moves logs among qualified, usable and "+
			"read-only, which count alike, or changes logs whose certificates have all expired; no verdict changes, "+
			"so the carried list (version %s) stays", publishedVersion, carriedVersion)}
		for _, line := range moved {
			lines = append(lines, "  ~ "+line)
		}
		return 0, lines
	}
	lines := []string{fmt.Sprintf("the published list (version %s) differs from the carried one (version %s)",
		publishedVersion, carriedVersion)}
	for _, line := range plus {
		lines = append(lines, "  + "+line)
	}
	for _, line := range minus {
		lines = append(lines, "  - "+line)
	}
	for _, line := range moved {
		lines = append(lines, "  ~ "+line)
	}
	return 1, append(lines, "refresh it: go run ./internal/ctlogs/refresh, read the diff, and commit it signed")
}

// split sorts a difference into what could change a verdict and what could
// not. plus and minus keep Difference's lines for a log added, gone, or moving
// into or out of the states that count now; moved is "id old -> new" for a log
// that only moved among them, or that ended names.
func split(added, removed []string, ended map[string]bool) (plus, minus, moved []string) {
	was := map[string]string{}
	for _, line := range removed {
		id, state, _ := strings.Cut(line, " ")
		was[id] = state
	}
	quiet := map[string]bool{}
	for _, line := range added {
		id, state, _ := strings.Cut(line, " ")
		old, ok := was[id]
		if !ok {
			old = "not listed"
		}
		if ended[id] {
			quiet[id] = true
			moved = append(moved, id+" "+old+" -> "+state+expired)
			continue
		}
		if ok && policy.CountsNow(old) && policy.CountsNow(state) {
			quiet[id] = true
			moved = append(moved, id+" "+old+" -> "+state)
			continue
		}
		plus = append(plus, line)
	}
	for _, line := range removed {
		id, state, _ := strings.Cut(line, " ")
		if quiet[id] {
			continue
		}
		if ended[id] {
			moved = append(moved, id+" "+state+" -> not listed"+expired)
			continue
		}
		minus = append(minus, line)
	}
	return plus, minus, moved
}

// expired says why a log that has ended asks for nothing.
const expired = " (its certificates have all expired)"

var errTooLarge = errors.New("the response is larger than a log list should be")

func fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDownload {
		return nil, errTooLarge
	}
	return body, nil
}
