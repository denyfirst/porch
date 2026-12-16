package policy

import (
	"fmt"
	"time"
)

// Chrome's certificate transparency policy, applied to the receipts a
// certificate carried.
//
// This file said for a long time that how many receipts a certificate needs
// is each browser's policy and not ours to enforce, and left the reader to
// compare the count with whichever client they cared about. That was a gap
// dressed as modesty. The policy is published, Chrome is most of the web, and
// the log list it is judged against is the one this build already carries,
// signed by Google and dated in the report. So the comparison is made here,
// and reported as Chrome's — not graded, because it is one browser's rule
// rather than a standard, and the report says which list it used.
//
// What Chrome requires, as its policy page read on 2026-12-02 ("CT Compliant
// Certificates"):
//
//   - Receipts embedded in the certificate: at least one from a log that is
//     qualified, usable or read-only at the time of check; receipts from at
//     least two distinct logs for a certificate valid 180 days or less, three
//     for a longer one, each log qualified, usable, read-only or retired at
//     the time of check; and among those, receipts from at least two
//     distinct log operators.
//   - Receipts in the TLS handshake: at least two from logs that are
//     qualified, usable or read-only at the time of check, from at least two
//     distinct operators.
//   - A receipt from a retired log counts only if it was issued before the
//     log retired, and Chrome compares the earliest receipt presented, not
//     each receipt's own time, with the retirement ("Chrome uses the earliest
//     SCT among all SCTs presented to evaluate CT compliance against CT log
//     Retired timestamps").
//   - Receipts in a stapled OCSP response stopped counting in Chrome 148.
//
// Until 2026-12-02 this also required one receipt from an RFC 6962 log rather
// than a static-ct one, which the page no longer says, and did not require an
// embedded receipt from a log in use at the time of check, which it does: a
// certificate whose embedded receipts all came from retired logs read as
// meeting the policy.
//
// Only receipts whose signature verified count, and only they are read for
// the earliest receipt: a receipt nothing vouches for could carry any time it
// liked. A receipt from a log the carried list does not name might be from a
// newer log Chrome does count, so where one is present and the rest fall
// short, the answer is unsettled rather than a failure.

// chromeCTSource is the policy the comparison follows.
var chromeCTSource = Reference{
	"Chrome Certificate Transparency Policy",
	"https://googlechrome.github.io/CertificateTransparency/ct_policy.html",
}

// CTReceipt is one receipt, as Chrome's policy reads it.
type CTReceipt struct {
	// Verified is whether its signature verified against the log's key.
	Verified bool `json:"verified"`

	// UnknownLog is whether the carried list names no such log.
	UnknownLog bool `json:"unknownLog,omitempty"`

	// InHandshake is whether it arrived in the TLS extension rather than
	// embedded in the certificate.
	InHandshake bool `json:"inHandshake,omitempty"`

	LogID    string    `json:"logId"`
	Operator string    `json:"operator,omitempty"`
	State    string    `json:"state,omitempty"`
	Since    time.Time `json:"since,omitzero"`
	Issued   time.Time `json:"issued,omitzero"`

	// Tiled is whether the log is a static-ct log. Carried for the report;
	// Chrome's policy no longer treats the two kinds of log differently, and
	// neither does JudgeChromeCT since 2026-12-02.
	Tiled bool `json:"tiled,omitempty"`
}

// ChromeCT is what the comparison found.
type ChromeCT struct {
	// Judged is false when there was nothing to compare: no receipts were
	// checked, or the certificate is outside the public authorities.
	Judged bool `json:"judged"`

	// Met is whether the receipts satisfy the policy. Settled is false when
	// they fall short but a receipt from a log the list does not name might
	// make up the difference.
	Met     bool `json:"met"`
	Settled bool `json:"settled"`

	// Needed is how many distinct logs the certificate's lifetime calls for,
	// and Logs and Operators how many distinct counting logs and operators
	// the embedded receipts came from.
	Needed    int `json:"needed"`
	Logs      int `json:"logs"`
	Operators int `json:"operators"`

	// InUse is whether at least one counting receipt came from a log that is
	// qualified, usable or read-only, which Chrome requires of the embedded
	// receipts. A certificate whose receipts are all from retired logs can
	// have enough of them and still fall short for want of this.
	InUse bool `json:"inUse"`

	// ListDate is the date of the log list the comparison used.
	ListDate string `json:"listDate,omitempty"`
}

// maxShortLifetime is the longest a certificate can be valid and need two
// embedded receipts rather than three.
const maxShortLifetime = 180 * 24 * time.Hour

// JudgeChromeCT compares the receipts with Chrome's policy.
//
// lifetime is the certificate's validity period, from notBefore to notAfter.
func JudgeChromeCT(receipts []CTReceipt, lifetime time.Duration, listDate string) ChromeCT {
	out := ChromeCT{ListDate: listDate, Needed: 2}
	if lifetime > maxShortLifetime {
		out.Needed = 3
	}
	if len(receipts) == 0 {
		return out
	}
	out.Judged = true

	// The earliest receipt presented, which is what Chrome compares with a
	// log's retirement.
	var earliest time.Time
	for _, r := range receipts {
		if r.Verified && !r.Issued.IsZero() && (earliest.IsZero() || r.Issued.Before(earliest)) {
			earliest = r.Issued
		}
	}

	var embedded, handshake []CTReceipt
	unknown := false
	for _, r := range receipts {
		if r.UnknownLog {
			unknown = true
		}
		if !r.Verified {
			continue
		}
		if r.InHandshake {
			if CountsNow(r.State) {
				handshake = append(handshake, r)
			}
			continue
		}
		if CountsNow(r.State) || (r.State == "retired" && !earliest.IsZero() && !r.Since.IsZero() && earliest.Before(r.Since)) {
			embedded = append(embedded, r)
		}
	}

	logs, operators, inUse := diversity(embedded)
	out.Logs, out.Operators, out.InUse = logs, operators, inUse
	embeddedMet := inUse && logs >= out.Needed && operators >= 2

	_, hOperators, _ := diversity(handshake)
	handshakeMet := len(handshake) >= 2 && hOperators >= 2

	out.Met = embeddedMet || handshakeMet
	out.Settled = out.Met || !unknown
	if handshakeMet && !embeddedMet {
		hLogs, _, _ := diversity(handshake)
		out.Logs, out.Operators, out.Needed, out.InUse = hLogs, hOperators, 2, true
	}
	return out
}

// CountsNow is whether a log in this state counts at the time of checking:
// qualified, usable and read-only do, and nothing else does. A log moving
// among those three moves no verdict, which is how the CT log list refresh
// tells a change worth a refresh from one that is not.
func CountsNow(state string) bool {
	switch state {
	case "usable", "qualified", "readonly":
		return true
	}
	return false
}

// diversity counts the distinct logs and operators among receipts, and
// whether any came from a log in use at the time of checking.
func diversity(rs []CTReceipt) (logs, operators int, inUse bool) {
	seenLog := map[string]bool{}
	seenOp := map[string]bool{}
	for _, r := range rs {
		if !seenLog[r.LogID] {
			seenLog[r.LogID] = true
			logs++
		}
		if r.Operator != "" && !seenOp[r.Operator] {
			seenOp[r.Operator] = true
			operators++
		}
		if CountsNow(r.State) {
			inUse = true
		}
	}
	return logs, operators, inUse
}

// ChromeCTLine says what the comparison found, in a few words.
func ChromeCTLine(c ChromeCT) string {
	switch {
	case !c.Judged:
		return ""
	case c.Met:
		return fmt.Sprintf("meets Chrome's policy: %s from %s, %d needed",
			plural(c.Logs, "log"), plural(c.Operators, "operator"), c.Needed)
	case !c.Settled:
		return fmt.Sprintf("short of Chrome's policy by the logs this build knows: %s from %s, %d needed",
			plural(c.Logs, "log"), plural(c.Operators, "operator"), c.Needed)
	case !c.InUse && c.Logs >= c.Needed && c.Operators >= 2:
		return fmt.Sprintf("does not meet Chrome's policy: %s from %s, none of them still in use",
			plural(c.Logs, "log"), plural(c.Operators, "operator"))
	default:
		return fmt.Sprintf("does not meet Chrome's policy: %s from %s, %d needed from at least 2 operators",
			plural(c.Logs, "log"), plural(c.Operators, "operator"), c.Needed)
	}
}

// DescribeChromeCT is the note beside the line.
func DescribeChromeCT(c ChromeCT) []Note {
	switch {
	case !c.Judged:
		return nil
	case c.Met:
		return nil
	case !c.Settled:
		return []Note{Unsettled("These receipts fall short of Chrome's certificate transparency policy " +
			"as judged against its log list of " + c.ListDate + ", but one came from a log that list " +
			"does not name, which may be a newer log Chrome counts. " + chromeCTSource.Label + ".")}
	case !c.InUse && c.Logs >= c.Needed && c.Operators >= 2:
		return []Note{Observed("Chrome refuses a publicly trusted certificate whose receipts do not meet " +
			"its certificate transparency policy, judged here against its log list of " + c.ListDate +
			". Every log these receipts came from has retired, and Chrome needs at least one embedded " +
			"receipt from a log still in use. Ask the authority that issued it for a new certificate. " +
			chromeCTSource.Label + ".")}
	default:
		return []Note{Observed("Chrome refuses a publicly trusted certificate whose receipts do not meet " +
			"its certificate transparency policy, judged here against its log list of " + c.ListDate +
			". Ask the authority that issued it for a certificate logged to more logs. " +
			chromeCTSource.Label + ".")}
	}
}
