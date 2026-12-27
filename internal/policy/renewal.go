package policy

import "time"

// RenewalFacts is what a certificate's authority said about when to renew it
// (internal/renewal, RFC 9773).
type RenewalFacts struct {
	// Authority is the issuer that was asked.
	Authority string `json:"authority,omitempty"`

	// Start and End are the window it asks for the renewal in.
	Start time.Time `json:"start,omitzero"`
	End   time.Time `json:"end,omitzero"`

	// Overdue is that window having gone by, with this certificate still
	// served, when the report was made.
	Overdue bool `json:"overdue,omitempty"`

	// Explanation is where the authority says why, where it does.
	Explanation string `json:"explanation,omitempty"`

	// Reason says why there is no window.
	Reason string `json:"reason,omitempty"`
}

// RenewalLine is the certificate section's row, in the words both faces print
// (R16).
func RenewalLine(f RenewalFacts, now time.Time) string {
	if f.Reason != "" {
		return "not known: " + f.Reason
	}
	start, end := f.Start.UTC().Format(time.DateOnly), f.End.UTC().Format(time.DateOnly)
	line := ""
	switch {
	case f.Overdue:
		line = "overdue: its authority asked for it by " + end
	case !now.Before(f.Start):
		line = "due now: its authority asks for it by " + end
	case start == end:
		line = "its authority asks for it on " + start
	default:
		line = "its authority asks for it between " + start + " and " + end
	}
	if f.Explanation != "" {
		line += ", and says why at " + f.Explanation
	}
	return line
}

// DescribeRenewal is the note about a renewal that has not happened.
//
// Reported and not graded (R21): RFC 9773 tells an ACME client to renew at
// once, and says nothing of a certificate that is still valid. The certificate
// is graded for its dates and for being revoked by the rules that read those.
func DescribeRenewal(f RenewalFacts) []Note {
	if !f.Overdue {
		return nil
	}
	return []Note{Observed(f.Authority + " asked for this certificate to be renewed by " +
		f.End.UTC().Format(time.DateOnly) + ", and it is still served. Either renewal has stopped working here, or " +
		"the authority wants the certificate replaced early, which is what it does before it revokes one. Look " +
		"at what the ACME client last logged, and renew now (RFC 9773).")}
}
