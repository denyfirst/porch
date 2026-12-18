package main

import (
	"time"

	"fmt"
	"io"

	"github.com/denyfirst/porch/internal/policy"
)

// printExchangers shows what each exchanger answered when asked for encryption.
//
// One row per exchanger under the MX list they came from, in the same words the
// page uses (R16). The states are kept apart on each row because each sends a
// reader somewhere different: an exchanger that could not be reached, one that
// offers no encryption, one whose certificate fails, and one that is fine.
func printExchangers(w io.Writer, f *policy.MailFacts) {
	if len(f.MXHosts) == 0 {
		return
	}
	if !f.ExchangersContacted {
		// Why they were not spoken to, and "not measured" where even that is
		// not recorded. The row is drawn either way: without it a reader
		// cannot tell an exchanger nobody asked from one that answered well
		// (R4), and this returned in silence whenever the reason was empty.
		reason := f.ExchangersReason
		if reason == "" {
			reason = "this scan did not contact them"
		}
		fmt.Fprintf(w, "    STARTTLS   not measured: %s\n", reason)
		return
	}
	for _, x := range f.Exchangers {
		fmt.Fprintf(w, "    STARTTLS   %s: %s\n", x.Host, exchangerLine(x))
	}
	for _, x := range f.Exchangers {
		// Only where the question was put, or where putting it established
		// nothing. An exchanger that was never asked says nothing here,
		// because a blank row reads as an answer.
		if !x.RelayAsked && x.RelayReason == "" {
			continue
		}
		fmt.Fprintf(w, "    RELAY      %s: %s\n", x.Host, relayLine(x))
	}
	for _, x := range f.Exchangers {
		// Only where the old-version question was put, as with relaying.
		if !x.LegacyAsked && x.LegacyReason == "" {
			continue
		}
		fmt.Fprintf(w, "    LEGACY     %s: %s\n", x.Host, oldVersionLine(x))
	}
	for _, x := range f.Exchangers {
		// Built by the rules, so both faces print the same line (R16), and
		// only where the reply sent before encryption was read.
		if x.ClearAuthLine == "" {
			continue
		}
		fmt.Fprintf(w, "    AUTH       %s: %s\n", x.Host, x.ClearAuthLine)
	}
	for _, b := range f.DANEBindings {
		fmt.Fprintf(w, "    DANE       %s: %s\n", b.Host, daneLine(b))
	}
	for _, x := range f.Exchangers {
		// Built by the rules, so both faces print the same line (R16), and
		// only where a greeting was read.
		if x.SoftwareLine == "" {
			continue
		}
		fmt.Fprintf(w, "    SOFTWARE   %s: %s\n", x.Host, x.SoftwareLine)
	}
}

// daneLine is what one exchanger's DANE records made of its certificate, in the
// words the page uses (R16). Whether the records were reported validated is on
// the row, because it decides whether a sender acts on any of it.
func daneLine(b policy.DANEBinding) string {
	var line string
	switch b.Outcome {
	case policy.DANEMatched:
		line = "matches the certificate presented"
	case policy.DANEMismatched:
		line = "does not match: " + b.Reason
	case policy.DANENoSTARTTLS:
		line = "records published, STARTTLS not offered"
	case policy.DANENoUsableRecords:
		line = "no record a sender uses for SMTP"
	default:
		line = "not established: " + b.Reason
	}
	if !b.Validated {
		line += " (records not reported validated)"
	}
	return line
}

// exchangerLine is one exchanger's row.
func exchangerLine(x policy.ExchangerTLS) string {
	switch {
	case !x.Measured && x.ConnectTimedOut:
		// Short on the row. The full sentence — that many networks block
		// outbound port 25, so this likely describes where the scan ran — is
		// said once in the notes, and repeating it on every exchanger buried
		// the rows it was printed on.
		return "not measured: port 25 could not be reached from here"
	case !x.Measured:
		return "not measured: " + x.Reason
	case !x.Offered:
		return "not offered"
	case !x.Upgraded:
		return "offered, not negotiated: " + x.Reason
	case !x.Trusted:
		return negotiated(x) + ", certificate does not verify: " + x.CertificateReason
	case !x.NameMatches:
		return negotiated(x) + ", certificate does not name this exchanger"
	default:
		return negotiated(x) + ", certificate verifies" + runsOut(x.Expires)
	}
}

// negotiated is the version and suite an exchanger agreed, and the group the
// key was agreed over where it is known, in the words the page uses (R16).
func negotiated(x policy.ExchangerTLS) string {
	if x.KeyExchangeLine == "" {
		return x.Version + " " + x.Suite
	}
	return x.Version + " " + x.Suite + " (" + x.KeyExchangeLine + ")"
}

// oldVersionLine says whether the exchanger still speaks TLS 1.1 or older to
// a sender that offers nothing newer, in the words the page uses (R16).
func oldVersionLine(x policy.ExchangerTLS) string {
	switch {
	case x.LegacyAccepted:
		return "accepts " + x.LegacyVersion + " from a sender offering nothing newer"
	case x.LegacyAsked && x.LegacyReason == "":
		return "refuses TLS 1.1 and older"
	default:
		return "not established: " + x.LegacyReason
	}
}

// runsOut is when the exchanger's certificate runs out, as the page writes it.
func runsOut(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ", runs out " + t.UTC().Format("2006-01-02")
}

// relayLine says what the relay question found, in the words the page uses
// (R16).
//
// Three states and never two: a server that agreed to forward for a domain it
// does not serve, one that refused, and one where the answer was not
// established — which is not a refusal (R4).
func relayLine(x policy.ExchangerTLS) string {
	switch {
	case x.RelayAccepted:
		return "forwards mail for a domain it does not serve"
	case x.RelayAsked:
		return "refuses to forward for other domains"
	default:
		return "not established: " + x.RelayReason
	}
}
