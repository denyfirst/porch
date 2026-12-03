package policy

import (
	"fmt"
	"slices"
)

// The post-quantum key exchange, said once for every check that measures one.
//
// Reported and never graded (DescribePostQuantum says why). What lives here is
// the vocabulary: which groups resist a quantum computer, what each pairs, and
// the sentences a web report and a mail report both need, so that the two say
// the same thing of the same group (R16).

// harvestNow is why the answer matters, in the words every report uses.
const harvestNow = "Traffic recorded today can be decrypted later by whoever builds a quantum computer large enough " +
	"to break the key exchange: harvest now, decrypt later. Forward secrecy does not prevent it."

// postQuantumGroups are the groups a report may name as post-quantum, by the
// names IANA and Go give them, each with the classical group it is paired
// with. ML-KEM-1024 alone pairs with nothing.
var postQuantumGroups = map[string]struct{ classical, kem string }{
	"X25519MLKEM768":     {"X25519", "ML-KEM-768"},
	"SecP256r1MLKEM768":  {"P-256", "ML-KEM-768"},
	"SecP384r1MLKEM1024": {"P-384", "ML-KEM-1024"},
	"MLKEM1024":          {"", "ML-KEM-1024"},
}

// PostQuantumGroup reports whether a key exchange, by the name Go and IANA
// give it, resists a quantum computer.
func PostQuantumGroup(name string) bool {
	_, ok := postQuantumGroups[name]
	return ok
}

// hybridGroup reports whether a post-quantum group pairs ML-KEM with a
// classical group, so that recovering the key means breaking both.
func hybridGroup(name string) bool {
	return postQuantumGroups[name].classical != ""
}

// postQuantumProtects says what a post-quantum group a server took protects,
// and with what.
func postQuantumProtects(group string) string {
	g, ok := postQuantumGroups[group]
	switch {
	case !ok:
		return group + " was accepted."
	case g.classical == "":
		return fmt.Sprintf("%s is %s alone: recovering the session key means breaking ML-KEM, which has no "+
			"known quantum attack, with no classical group beside it should a flaw be found in ML-KEM or in "+
			"an implementation of it.", group, g.kem)
	default:
		return fmt.Sprintf("%s combines %s with %s, so recovering the session key means breaking both, and "+
			"ML-KEM has no known quantum attack.", group, g.classical, g.kem)
	}
}

// ExchangerKeyExchangeLine is what one exchanger's key exchange was, in the
// words both faces print beside its STARTTLS answer (R16). Empty where no
// encrypted connection was negotiated, or nothing named the group.
//
// The client offers what Go offers a server by default, which puts the hybrid
// groups first, so a classical group here is the exchanger's choice.
func ExchangerKeyExchangeLine(x ExchangerTLS) string {
	switch {
	case !x.Upgraded || x.KeyExchange == "":
		return ""
	case PostQuantumGroup(x.KeyExchange):
		return x.KeyExchange + ", post-quantum"
	default:
		return x.KeyExchange + ", not post-quantum"
	}
}

// MailPostQuantum counts the exchangers an encrypted connection was negotiated
// with, and how many of those chose a post-quantum group, and says it in the
// line both faces show.
//
// An exchanger that negotiated TLS 1.2 is measured and did not choose one:
// the post-quantum groups exist in TLS 1.3 alone, and this client offered it.
// One reached and not encrypted is not measured, and is counted apart rather
// than as a refusal (R4). Empty where the exchangers were not spoken to; the
// STARTTLS rows say why.
func MailPostQuantum(f MailFacts) (measured, chosen int, line string) {
	if !f.ExchangersContacted || len(f.Exchangers) == 0 {
		return 0, 0, ""
	}
	var groups []string
	timedOut := 0
	for _, x := range f.Exchangers {
		if x.ConnectTimedOut {
			timedOut++
		}
		if !x.Upgraded {
			continue
		}
		measured++
		if PostQuantumGroup(x.KeyExchange) {
			chosen++
			if !slices.Contains(groups, x.KeyExchange) {
				groups = append(groups, x.KeyExchange)
			}
		}
	}

	// Where port 25 opened nowhere, that is the reason, and it is said: the
	// line read "no exchanger completed a TLS handshake" until v0.43.1, which
	// was true and sent a reader to the STARTTLS rows to learn that the
	// network this scan ran on blocks the port, as many do (2026-12-03).
	if measured == 0 && timedOut == len(f.Exchangers) {
		return 0, 0, "not measured: port 25 could not be reached from here, which many networks block"
	}
	if measured == 0 {
		return 0, 0, "not measured: no exchanger completed a TLS handshake with this client"
	}

	which := func(n int) string {
		switch {
		case n == 1 && measured == len(f.Exchangers):
			return "the one exchanger"
		case n == 1:
			return "the one exchanger measured"
		case n == 2 && measured == len(f.Exchangers):
			return "both exchangers"
		case measured == len(f.Exchangers):
			return fmt.Sprintf("all %d exchangers", n)
		}
		return fmt.Sprintf("all %d exchangers measured", n)
	}

	switch {
	case chosen == measured:
		line = "a post-quantum group was chosen by " + which(measured) + ": " + andList(groups)
	case chosen == 0 && measured == 1:
		line = "no post-quantum group was chosen by " + which(1)
	case chosen == 0:
		line = fmt.Sprintf("no post-quantum group was chosen by any of the %d exchangers measured", measured)
	default:
		line = fmt.Sprintf("a post-quantum group was chosen by %d of the %d exchangers measured: %s",
			chosen, measured, andList(groups))
	}
	if rest := len(f.Exchangers) - measured; rest > 0 {
		line += fmt.Sprintf("; %d not measured", rest)
	}
	return measured, chosen, line
}

// describeMailPostQuantum says why the exchangers' answer matters, once,
// where at least one was measured. Not graded, as on the web check.
//
// Mail is where harvest now, decrypt later costs most: a message crosses from
// one exchanger to the next once, is kept for years at both ends, and nothing
// a recipient does afterwards changes what a recording of that crossing holds.
func describeMailPostQuantum(f MailFacts) []Note {
	if f.PostQuantumMeasured == 0 {
		return nil
	}
	var said string
	switch {
	case f.PostQuantumChosen == f.PostQuantumMeasured:
		said = "Every exchanger measured chose a post-quantum group, so a recording of mail crossing to it is " +
			"protected."
	case f.PostQuantumChosen == 0:
		said = "No exchanger measured chose a post-quantum group, although this client offered one first."
	default:
		said = "Some exchangers chose a post-quantum group and some did not, so whether a recording of mail " +
			"crossing to this domain is protected depends on which exchanger a sender reached."
	}
	return []Note{Observed(said + " " + harvestNow + " Mail is kept for years at both ends, which is what " +
		"makes a recording of it worth keeping. It is not graded: no document this rule set follows " +
		"requires it yet.")}
}
