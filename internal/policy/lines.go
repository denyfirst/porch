package policy

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The two sentences the certificate section shows about revocation and
// transparency.
//
// They were composed in JavaScript, in app.js, and only there. That put them
// out of reach of the terminal report, which is why it showed neither, and out
// of reach of every test that could execute them, which is why the revocation
// sentence went on saying "a status response was stapled" for a whole policy
// version after the service had begun parsing that response, matching it to
// the certificate, checking its freshness and verifying the issuer's
// signature. The section a reader consults for exactly that went on reporting
// a byte count.
//
// Writing a second copy in Go would have been worse than leaving it: two
// renderers composing one claim from the same facts is how the two come to
// disagree, and this report has already been through that. So the sentence
// moved here, where every other sentence in this report is built, and both
// faces read the one string.

// RevocationLine describes what is known about revocation in one sentence.
//
// Built from the facts GradeStapling already grades, so the sentence and the
// verdict cannot describe different states.
func RevocationLine(f StapleFacts) string {
	// Demanded and not delivered. First, because a certificate carrying
	// must-staple is making a promise on behalf of the server, and a reader
	// needs to know it was not kept before anything else about the response.
	if f.MustStaple && !(f.Stapled && f.Validated) {
		if f.Stapled {
			return "the certificate requires a stapled response and the one sent could not be verified"
		}
		return "the certificate requires a stapled response and none was sent"
	}

	if f.Stapled && f.Validated {
		// "good" is the ordinary answer and saying it adds nothing; anything
		// else is the point of having asked.
		said := ", and verified against the issuing authority"
		unusual := f.Status != "" && f.Status != "good"
		if unusual {
			said = ", and the authority says the status is " + f.Status
		}
		if f.MustStaple {
			if unusual {
				return "stapled and verified, and the certificate requires it" + said
			}
			return "stapled and verified, and the certificate requires it"
		}
		return "a status response was stapled" + said
	}

	if f.Stapled {
		return "a status response was stapled and it establishes nothing; the findings say why"
	}

	// Nothing arrived in the handshake. What a list established, where one was
	// read, is the rest of the answer — and for most certificates issued now it
	// is the whole of it, since the authority publishes no responder for
	// anything to be stapled from.
	// The responder asked directly answers first where it answered: it speaks
	// for this moment, where a list speaks for when it was published. Only on
	// the command line, and only when the operator asked (R3a).
	if line := queryLine(f); line != "" {
		return line
	}

	if line := listLine(f); line != "" {
		return line
	}

	if f.QueryReason != "" {
		return "not stapled; the certificate's responder was asked directly and " + f.QueryReason
	}

	if f.HasResponder {
		return "not stapled; the certificate names a responder a client would have to ask" +
			at(f.ResponderURLs)
	}

	return "not stapled; the certificate names no responder, so there is none to send"
}

// listLine says what a revocation list established, or nothing at all when none
// was read.
//
// Empty rather than a sentence about the absence, so that the caller falls
// through to what it said before this existed. A deployment that does not fetch
// lists — the demonstration, where the code is not compiled in — reads exactly
// as it always did rather than acquiring a sentence about a check it does not
// run.
// queryLine is what the certificate's own responder said, asked directly.
func queryLine(f StapleFacts) string {
	switch f.QueryStatus {
	case "revoked":
		when := ""
		if !f.QueryRevokedAt.IsZero() {
			when = " on " + f.QueryRevokedAt.UTC().Format("2006-01-02")
		}
		return "not stapled; the certificate's responder, asked directly, says it was revoked" + when
	case "good":
		asOf := ""
		if !f.QueryAsOf.IsZero() {
			asOf = " as of " + f.QueryAsOf.UTC().Format("2006-01-02")
		}
		return "not stapled; the certificate's responder, asked directly, says it is not revoked" + asOf
	case "unknown":
		return "not stapled; the certificate's responder, asked directly, does not recognise this certificate"
	}
	return ""
}

func listLine(f StapleFacts) string {
	switch f.ListStatus {
	case "revoked":
		when := ""
		if !f.ListRevokedAt.IsZero() {
			when = " on " + f.ListRevokedAt.UTC().Format("2006-01-02")
		}
		return "the authority's revocation list says this certificate was revoked" + when

	case "good":
		// The date matters more than the word. A list is a snapshot an
		// authority publishes on a schedule, so "not revoked" is true as of
		// then and not as of now, and a reader acting on it needs to know
		// which. A stapled response carries its own freshness; this does not.
		asOf := ""
		if !f.ListAsOf.IsZero() {
			asOf = ", published " + f.ListAsOf.UTC().Format("2006-01-02") + ","
		}
		if f.Stapled {
			return "the stapled response established nothing; the authority's revocation list" +
				asOf + " does not name this certificate"
		}
		return "not stapled; the authority's revocation list" + asOf + " does not name this certificate"
	}

	// A list was attempted and answered nothing. Said rather than swallowed:
	// the reason is this project's own sentence, and a reader who is told the
	// check did not happen can act on it, while silence reads as a pass (R4).
	if f.ListReason != "" && f.HasCRL {
		return "not stapled, and revocation was not established from a list" + at(f.CRLURLs) +
			": " + f.ListReason
	}
	return ""
}

// at names where a thing is, in the middle of a sentence, and says nothing
// where the deployment does not carry the address.
//
// The sentence has to read correctly both ways. "revocation was not
// established from a list: the list could not be fetched" is what a reader
// without the address gets and it is what they always got; the same sentence
// with " at http://crl.example/ca.crl" in it is the one they can act on, and
// it is the difference between knowing a check failed and knowing which
// address to go and look at.
//
// One address is named and the rest are counted. A certificate naming four
// distribution points has one that matters — whichever a client reached for —
// and four in a line makes the sentence unreadable for a fact nobody uses.
func at(urls []string) string {
	switch len(urls) {
	case 0:
		return ""
	case 1:
		return " at " + urls[0]
	default:
		if len(urls) == 2 {
			return " at " + urls[0] + " and one other"
		}
		return " at " + urls[0] + " and " + strconv.Itoa(len(urls)-1) + " others"
	}
}

// TransparencyLine describes the receipts in one sentence.
//
// From the same facts DescribeTransparency writes its notes from, and FromLogs
// is already the union across both delivery routes rather than a sum: a
// certificate logged in two places was otherwise described as logged in four.
func TransparencyLine(f TransparencyFacts) string {
	total := f.Embedded + f.InHandshake
	if total == 0 {
		return "no timestamps in the certificate or the handshake"
	}
	logs := f.FromLogs

	stamps := strconv.Itoa(total) + " timestamps"
	if total == 1 {
		stamps = "1 timestamp"
	}

	// Receipts that arrived and could not be read. A timestamp too short to
	// hold a log identifier, or announcing a version this does not know, is
	// counted in the total and contributes no log. With every one of them
	// unreadable the two numbers gave "3 timestamps from 0 logs", which is
	// not a fact about the certificate: it is this scanner saying it could
	// not read what it was sent, in a sentence shaped like a measurement.
	if logs == 0 {
		return stamps + ", none of which could be read well enough to say which log issued it"
	}

	from := strconv.Itoa(logs) + " logs"
	if logs == 1 {
		from = "1 log"
	}

	// Caveats live in the notes, not here. A count of receipts is something
	// this service measured accurately, and a line that hedged it read as
	// though the count itself were uncertain.
	//
	// What checking found is added only as the measured fact it is — how
	// many signatures verified — and only when something was checked. A
	// receipt that could not be checked is explained in the notes, where
	// there is room to say why, rather than written here as a number that
	// looks like a failure.
	line := stamps + " from " + from
	if f.InHandshake > 0 && f.Embedded > 0 {
		line = fmt.Sprintf("%s from %s (%d embedded, %d in the handshake)",
			stamps, from, f.Embedded, f.InHandshake)
	}

	switch {
	case !f.Checked || f.Verified == 0:
	case f.Verified == total:
		line += ", all signatures verified"
	default:
		line += fmt.Sprintf(", %d of the %d signatures verified", f.Verified, total)
	}

	// Whether Chrome would accept them, which is the question a count of
	// receipts was only ever standing in for.
	if chrome := ChromeCTLine(f.Chrome()); chrome != "" {
		line += "; " + chrome
	}
	return line
}

// PostQuantumFacts is what one extra handshake established about the key
// exchange.
type PostQuantumFacts struct {
	// Measured is false when the question could not be put or answered.
	Measured bool

	// Offered is true when the server completed a handshake with only
	// post-quantum groups on the table.
	Offered bool

	// Group names the group the server chose, so this reads correctly when
	// the name changes. A report kept from before v0.43.0 names the one
	// group offered here whatever the answer, with Asked empty.
	Group string

	// Asked is every group that was on the table.
	Asked []string

	// Reason says why nothing was measured.
	Reason string
}

// PostQuantumLine describes the key exchange in one sentence.
func PostQuantumLine(f PostQuantumFacts) string {
	if !f.Measured {
		if f.Reason == "" {
			return "not measured"
		}
		return "not measured: " + f.Reason
	}
	if f.Offered {
		return acceptedGroup(f.Group)
	}
	if len(f.Asked) > 1 {
		return "every post-quantum group offered was declined: " + andList(f.Asked)
	}
	return "the hybrid post-quantum group " + declinedGroupName(f) + " was declined"
}

// acceptedGroup is the clause for a group the server took.
func acceptedGroup(group string) string {
	switch {
	case group == "":
		return "a post-quantum group was accepted"
	case hybridGroup(group):
		return "the hybrid post-quantum group " + group + " was accepted"
	default:
		return "the post-quantum group " + group + " was accepted, with no classical group beside it"
	}
}

// declinedGroupName is the one group a refusal refused: Asked where it holds
// one, and Group in a report kept from before v0.43.0.
func declinedGroupName(f PostQuantumFacts) string {
	if len(f.Asked) == 1 {
		return f.Asked[0]
	}
	return f.Group
}

// DescribePostQuantum says why the answer matters.
//
// Reported and not graded. No document this rule set follows requires a hybrid
// key exchange, and a verdict invented here would be this project grading
// against its own opinion — the thing it says other tools do. What it can do
// is state the measurement and the reason somebody would act on it.
func DescribePostQuantum(f PostQuantumFacts) []Note {
	switch {
	case !f.Measured:
		if f.Reason == "" {
			return []Note{Unsettled("Whether the key exchange resists a future quantum computer was not established.")}
		}
		return []Note{Unsettled("Whether the key exchange resists a future quantum computer was not established: " +
			f.Reason + ". " + harvestNow)}

	case f.Offered:
		// Established, and deliberately not graded. Filed as a limit until
		// 2026-09-01, under a heading that told the reader it had not been
		// measured — of everything in that list this was the sentence the
		// framing damaged most, because it is the strongest result a server
		// can earn here.
		return []Note{Observed(postQuantumProtects(f.Group) + " " + harvestNow + " A recording of this " +
			"connection is protected. It is not graded: no document this rule set follows requires it yet.")}

	default:
		offered := declinedGroupName(f) + " was offered and the server did not take it."
		if len(f.Asked) > 1 {
			offered = andList(f.Asked) + " were offered, and the server took none of them."
		}
		return []Note{Observed(offered + " " + harvestNow + " Nothing is wrong today and no client fails " +
			"because of this: clients fall back to a classical group such as X25519. It is not graded, because " +
			"nothing requires it yet; it matters because traffic recorded now can be decrypted later.")}
	}
}

// TrustStoreUnreadable is what a report says when this machine's certificate
// store could not be read.
//
// One sentence for both checks. It was written inline in internal/certinfo
// until 2026-09-11, which was fine while one check verified a chain; the web
// check verifies one too, and a claim about whose store decided the word
// "trusted" existing in two places is two claims that drift (R16).
//
// Unsettled rather than a finding, and the distinction is the whole point. The
// chain was not judged untrusted — nothing judged it at all, because the store
// that would have done the judging could not be read. Saying "untrusted" here
// would be a finding about somebody else's certificate produced by a local
// failure, which is what R4 forbids.
//
// It names the machine running the scan explicitly, because a reader holding a
// report has no other way to tell a fault on their server from a fault on the
// one that looked at it.
func TrustStoreUnreadable() Note {
	return Unsettled("The trust store on this machine could not be read, so whether the certificates " +
		"reach a trusted root was not established. That is about the machine running this scan, " +
		"not the server.")
}

// LogFacts is what a search of the public certificate logs established.
//
// Reported and never graded, and that line is the whole of the design. A
// certificate in a log is a fact; whether it should exist is a question about
// somebody's purchasing that no scan can answer. A colleague renewing early, a
// content delivery network issuing on the customer's behalf and a certificate
// obtained by somebody who should not have one all look identical from here, so
// grading would mean inventing a threshold nobody can argue with — which is
// what R21 is written against, and what R17 forbids in a different word: say
// what was measured, not what it implies.
//
// What the report can do is put the operator in front of the list. They know
// what they ordered, and nobody else does.
type LogFacts struct {
	// Searched is false when no search was made: a deployment that does not
	// query logs, which is the demonstration.
	Searched bool

	// Distinct is how many distinct certificates the logs hold for this name,
	// after the precertificate and the certificate have been counted once.
	Distinct int

	// Unseen is how many of those are valid at this moment and are not the
	// certificate this scan was served.
	//
	// The number worth looking at. A certificate that has expired is history;
	// one that is valid now and is not the one in use is a key somebody can
	// present for this name today.
	Unseen int

	// Truncated is true when more exist than were listed.
	Truncated bool

	// SubdomainsSearched is false while the search is by exact name. A
	// certificate obtained for a subdomain is a real way to be attacked and is
	// not covered, so a report says so rather than letting a clean answer read
	// as a clean estate (R4).
	SubdomainsSearched bool

	// Reason says why nothing was established.
	Reason string
}

// UnaccountedLine describes one logged certificate that is valid today and was
// not the one presented, in the words both faces print (R16).
//
// The sentence the Logged line ends on — N certificates valid today were not
// the one presented here — asks the reader to check a list, and until
// 2026-09-28 neither face showed one: the entries were in the JSON and nowhere
// a person reads. The serial and the dates are what a reader matches against
// their own orders; the issuer and the names are what tells a stranger's
// certificate from an early renewal.
//
// It ends on how the certificate compares with the one presented, from
// Resemblance, when there is anything to compare.
func UnaccountedLine(serial, issuer string, names []string, from, until time.Time, resemblance string) string {
	var b strings.Builder
	b.WriteString("serial " + orUnknown(serial))
	b.WriteString(", issued by " + orUnknown(issuer))
	if !from.IsZero() && !until.IsZero() {
		b.WriteString(", valid " + from.UTC().Format("2006-01-02") + " to " + until.UTC().Format("2006-01-02"))
	}
	if len(names) > 0 {
		b.WriteString(", for " + strings.Join(names, ", "))
	}
	if resemblance != "" {
		b.WriteString("; " + resemblance)
	}
	return b.String()
}

// Resemblance says how a logged certificate compares with the one presented:
// whether the same authority issued it, and whether it names the same names.
//
// Three logged certificates valid today, each one a serial, an issuer and a
// list of names, left a reader to compare every field by eye, and the
// question they were answering is a short one: which of these is mine? Both
// halves are measured facts and nothing more (R17). A match is what an early
// renewal looks like, and it is also what a certificate obtained by somebody
// who controls the domain's DNS looks like, so the note under the list says
// so, and nothing here calls a match safe.
//
// The authority is the issuer's organisation, not the certificate that
// signed it: an authority signs from more than one intermediate and rotates
// them, and a renewal from YE2 after one from YE1 is the same authority.
// Where either side names no organisation, only the names are compared.
func Resemblance(issuer string, names []string, presentedIssuerOrg string, presentedNames []string) string {
	sameNames := sameNameSet(names, presentedNames)
	org := organisationOf(issuer)
	presented := strings.TrimSpace(presentedIssuerOrg)
	if org == "" || presented == "" {
		if sameNames {
			return "the same names as the one presented"
		}
		return "other names than the one presented"
	}
	sameAuthority := strings.EqualFold(org, presented)
	switch {
	case sameAuthority && sameNames:
		return "the same authority and names as the one presented"
	case sameAuthority:
		return "the same authority as the one presented, other names"
	case sameNames:
		return "another authority than the one presented, the same names"
	default:
		return "another authority and other names than the one presented"
	}
}

// organisationOf reads the O= of a distinguished name a monitor wrote out,
// "C=US, O=Let's Encrypt, CN=YE1". A value with a comma in it, as in
// "O=DigiCert, Inc.", arrives split in two, so a part with no attribute name
// belongs to the one before it.
func organisationOf(dn string) string {
	var parts []string
	for _, p := range strings.Split(dn, ",") {
		if i := strings.Index(p, "="); i > 0 && !strings.ContainsAny(strings.TrimSpace(p[:i]), " ") {
			parts = append(parts, strings.TrimSpace(p))
		} else if len(parts) > 0 {
			parts[len(parts)-1] += "," + p
		}
	}
	for _, p := range parts {
		if k, v, ok := strings.Cut(p, "="); ok && strings.EqualFold(strings.TrimSpace(k), "O") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// sameNameSet reports whether two lists name the same names, in any order and
// case.
func sameNameSet(a, b []string) bool {
	set := func(list []string) map[string]bool {
		m := map[string]bool{}
		for _, n := range list {
			if n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")); n != "" {
				m[n] = true
			}
		}
		return m
	}
	x, y := set(a), set(b)
	if len(x) != len(y) || len(x) == 0 {
		return false
	}
	for n := range x {
		if !y[n] {
			return false
		}
	}
	return true
}

// NameLine says whether the certificate covers the name that was asked for,
// by RFC 9525's rules, which certinfo applies.
func NameLine(matches bool) string {
	if matches {
		return "covers the name asked for"
	}
	return "does not cover the name asked for"
}

// ChainLine describes one certificate above the leaf: whose it is, its key,
// when it runs out, and what it is in the chain.
func ChainLine(subject, keyAlgorithm string, keyBits int, notAfter time.Time, isCA, selfSigned bool) string {
	key := keyAlgorithm
	if keyBits > 0 {
		key += " " + strconv.Itoa(keyBits)
	}
	role := "an authority"
	switch {
	case selfSigned:
		role = "a root, signed by itself"
	case !isCA:
		role = "not an authority, so it should not be in the chain"
	}
	if strings.TrimSpace(subject) == "" {
		subject = "a certificate with no subject"
	}
	return subject + ": " + key + ", runs out " + notAfter.UTC().Format("2006-01-02") + ", " + role
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "not given by the monitor"
	}
	return s
}

// LoggedLine describes what the logs hold, in one sentence.
func LoggedLine(f LogFacts) string {
	switch {
	case !f.Searched:
		return ""
	case f.Reason != "":
		return "not established: " + f.Reason
	case f.Distinct == 0:
		// Odd rather than reassuring, and said as such. A publicly trusted
		// certificate has to be logged before a browser will accept it, so a
		// name being served over TLS with nothing in the logs means the search
		// did not see what the handshake did.
		return "no certificates for this exact name were found, which is unusual for a name served over TLS"
	case f.Unseen == 0:
		if f.Distinct == 1 {
			return "one certificate for this exact name, and it is the one this server presented"
		}
		return plural(f.Distinct, "certificate") + " for this exact name, and none valid today is unaccounted for"
	case f.Distinct == 1:
		// One certificate, and it is not the one in use. The sharpest shape
		// this check produces, and it deserves its own sentence rather than
		// the "one of which" construction, which reads as though there were
		// several.
		return "one certificate for this exact name, valid today, and it is not the one this server presented"

	case f.Unseen == 1:
		return plural(f.Distinct, "certificate") +
			" for this exact name, one of which is valid today and was not the one presented here"

	default:
		return plural(f.Distinct, "certificate") + " for this exact name, " +
			strconv.Itoa(f.Unseen) +
			" of which are valid today and were not the one presented here"
	}
}

// DescribeLogged says what the number means and what it does not.
func DescribeLogged(f LogFacts) []Note {
	if !f.Searched {
		return nil
	}
	if f.Reason != "" {
		return []Note{Unsettled("Which certificates public logs hold for this name was not " +
			"established: " + f.Reason + ". That is a limit of this scan rather than a fact " +
			"about the server.")}
	}

	var out []Note

	if f.Unseen > 0 {
		out = append(out, Observed("Certificate transparency logs record every publicly trusted certificate. They "+
			"hold "+plural(f.Unseen, "certificate")+" valid today for this name besides the "+
			"one this server presented: an early renewal, a CDN, a second server, or one "+
			"somebody else obtained. Only you can tell which, so check the list. Each says "+
			"whether its authority and names match the one presented. A match is what an "+
			"early renewal looks like, and also what a certificate obtained by somebody who "+
			"controls this domain's DNS looks like; another authority is the one to ask about first."))
	}

	if f.Truncated {
		out = append(out, Unsettled("More certificates exist for this name than are listed here. "+
			"The count is complete; the list is not."))
	}

	if !f.SubdomainsSearched {
		out = append(out, Unsettled("Only this exact name was searched for, so certificates obtained for its "+
			"subdomains do not appear above."))
	}

	return out
}
