// Package policy holds denyfirst's grading rules and the sources behind them.
//
// A scanner produces two different kinds of statement, and conflating them
// makes a report impossible to argue with.
//
// A fact comes from the handshake: this server accepted this cipher suite,
// whose key exchange is static RSA and whose mode is CBC. Facts do not change
// unless the server changes.
//
// A verdict is a judgement about that fact: static RSA is unacceptable. There
// is no single authority for such judgements. The IETF, NIST, the German BSI,
// Mozilla, and the CA/Browser Forum all publish recommendations, and they do
// not always agree. Go's crypto/tls carries its own opinion in
// InsecureCipherSuites, which is reasonable but is not a standard and has
// already moved suites between categories between releases.
//
// Inheriting a verdict from any of those means the tool's answer changes when
// the upstream opinion changes, with no record of why. A user who scans the
// same unchanged server twice and gets two different grades has been given a
// reason to distrust both.
//
// So the rules live here, versioned, each with the document it rests on. Go's
// list is kept as a cross-check in the tests rather than as the source of
// truth: if Go condemns something these rules do not, that is a signal to
// revisit the rules, not to change the answer silently.
package policy

import (
	"strings"
	"unicode"
)

// TLSVersion identifies this rule set. Every report states which version graded
// it, so a verdict can be reproduced later even after the rules move on.
//
// v2, 2026-08-22. Two suites change verdict and one changes its reason:
// finite-field DHE is now insecure rather than strong, because RFC 10015 made
// it MUST NOT; a suite this rule set does not recognise is now weak and says
// so, rather than insecure for a reason invented about it; and integrity-only
// suites are graded for the encryption they lack rather than for forward
// secrecy they have. A rule change is a version change, because a user who
// scans an unchanged server twice and gets two grades has been given a reason
// to distrust both.
//
// The name carries the check as well as the number, because a number on its
// own stops meaning one thing the moment this project runs a second check. A
// report says which rule set graded it so that two reports can be compared;
// "denyfirst-v7" over a mail report and "denyfirst-v7" over a TLS report
// would be the same name over two different rule sets, which is the exact
// confusion the name exists to prevent.
//
// Renamed and not renumbered. No rule moved with the name, so a report graded
// denyfirst-v6 and a report graded denyfirst-tls-v6 are comparable, and
// docs/policy-changes.md says so rather than leaving a reader to guess.
//
// The identifier followed the value on 2026-09-04, when WebVersion arrived.
// The argument is the same one, applied one level up: `policy.Version` beside
// `policy.WebVersion` reads as the general version and the web one, which is
// exactly the confusion renaming the value was meant to end. No rule moved
// with this either; it is a name, and every value it names is unchanged.
// v7, 2026-09-11. One new way to reach an existing verdict: cert.revoked can
// now be raised by a revocation list published by the issuing authority, and
// not only by a stapled response. No rule changed its meaning and no threshold
// moved — but a certificate whose revocation was previously unknowable can now
// come back insecure, and that is a verdict change on an unchanged server,
// which is a version change.
// v8, 2026-10-20. A certificate's lifetime is counted as RFC 5280 counts it,
// notBefore through notAfter inclusive. cert.validity-too-long now fires for
// a certificate one second past its limit, which read as exactly the limit and
// passed: a verdict change on an unchanged server, so a version change.
// v9, 2026-10-23. Three verdict changes, each where the report already said
// the fact and graded nothing. version.no-tls13: a server that accepts an
// older version and declines TLS 1.3 is weak, and one whose TLS 1.3
// handshake did not finish is not strong. exposure.service-open: a database,
// remote desktop or file share answering the internet is weak. And Strong
// needs a graded certificate.
// v10, 2026-12-02. A revocation list is believed only where the certificate
// that signed it is certified to sign lists: a version 3 issuer certificate
// has to carry key usage with cRLSign (RFC 10007 §4, amending RFC 5280
// §6.3.3). One without key usage at all was accepted, so cert.revoked could
// be raised, or a certificate read as not revoked, from a list RFC 10007 says
// not to trust. Either is now revocation not established.
// v11, 2026-12-21. From the operator's network, a leaf the operator's own
// authority signed itself is a complete chain when read against that
// authority: a server is not expected to send it, any more than a root. It
// was cert.chain-incomplete, weak, which said command-line tools would fail
// against a server they accept. A chain read against a public store is read
// as before.
// v12, 2026-12-22. From the operator's network, two verdicts on certificates
// the operator's own authority issued. A second chain, served at an older
// version, is read against that authority as the first is: it was read against
// the public roots alone, so a server holding two certificates of one private
// authority was insecure with cert.chain-untrusted. And
// cert.validity-too-long is not raised for a chain that authority vouches
// for: the limit is the CA/Browser Forum's, for public authorities. The
// lifetime is reported instead.
// v13, 2026-12-27. The certificate a host presents over HTTP/3 is read, and
// where it is another one than TLS over TCP presents it is graded by the same
// rules. An expired one there left a host strong.
const TLSVersion = "porch-tls-v13"

// Informational is what the name inventory carries where a check carries a
// rule-set name, and it is a word rather than a version deliberately.
//
// The inventory grades nothing. No document says which names an estate ought
// to have, so a verdict would be a threshold this project invented (R21), and
// a version number beside it would be worse than none: a version is a promise
// that two reports carrying it are comparable, and there is nothing here to
// compare. Somebody reading a console that offers four rule sets and one of
// these knows immediately which of the five is being graded.
//
// It lives here, beside the versions it stands in for, so that the console,
// the command line and the pages cannot each invent their own word for it.
const Informational = "informational"

// ReviewBy is when these rules should next be read against their sources.
//
// Standards move on their own schedule. RFC 8996 appeared while TLS 1.0 was
// still common, and the CA/Browser Forum validity limit changes on dates
// already fixed. A rule set with no review date drifts until somebody
// notices it is wrong, and that somebody is usually a user.
//
// A test fails once this date passes. The failure is a reminder rather than a
// defect: read the rules against their references, then move the date.
//
// Reading the rules is half of it. The other half was missed in August 2026:
// check that each reference is still the current document. RFC 8446 had been
// obsoleted by RFC 9846 and BCP 195 updated twice, and nothing here noticed,
// because the rules were read against citations rather than the citations
// being read against the registry. Both halves, every time: open
// rfc-editor.org/info/rfcNNNN for each reference and look for an "obsoleted
// by" or "updated by" line before reading a word of the text.
//
// Reviewed 2026-12-02: every cited RFC read against the RFC Editor registry,
// and every other reference against its publisher's current version where its
// page could be fetched, the ones that could not being named in that commit.
const ReviewBy = "2027-03-01"

// Verdict is the severity assigned to a finding.
type Verdict string

const (
	// Ungraded means no verdict was reached, usually because nothing could be
	// measured. It is deliberately distinct from Strong: silence about
	// something untested must not read as approval.
	Ungraded Verdict = ""

	// Strong meets current best practice.
	Strong Verdict = "strong"

	// Weak is deprecated or carries a known structural weakness. It should be
	// removed, but no practical break is published.
	Weak Verdict = "weak"

	// Insecure is prohibited by a standards body, or has a published break.
	Insecure Verdict = "insecure"
)

// Rank orders verdicts by severity so callers can aggregate without
// hardcoding the order.
func (v Verdict) Rank() int {
	switch v {
	case Insecure:
		return 2
	case Weak:
		return 1
	default:
		return 0
	}
}

// Worst returns the most severe verdict in the list, ignoring Ungraded
// entries. An empty list, or one holding nothing but Ungraded, yields
// Ungraded.
//
// Aggregating by worst case rather than by average is the whole point. An
// attacker chooses which protocol version and cipher suite to negotiate, so
// one insecure option makes the configuration insecure however many strong
// options sit beside it.
func Worst(verdicts ...Verdict) Verdict {
	out := Ungraded
	for _, v := range verdicts {
		if v == Ungraded {
			continue
		}
		if out == Ungraded || v.Rank() > out.Rank() {
			out = v
		}
	}
	return out
}

// Reference is a document a verdict rests on. The URL is included so a reader
// can check the claim rather than take it on trust.
type Reference struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Finding is one graded observation.
type Finding struct {
	// RuleID is stable across releases so findings can be tracked or
	// suppressed by identifier rather than by matching prose.
	RuleID string `json:"ruleId"`

	Verdict Verdict `json:"verdict"`
	Title   string  `json:"title"`

	// Rationale states what is wrong in one sentence, in terms of
	// consequence rather than category.
	Rationale string `json:"rationale"`

	References []Reference `json:"references"`

	// Policy records which rule set produced this verdict.
	Policy string `json:"policy"`

	// network says the finding was made from the operator's own network
	// (FromYourNetwork). It chooses the fix, and nothing else: the rule, the
	// verdict and the words above are the same wherever a check is made from.
	network bool
}

var (
	rfc7465 = Reference{"RFC 7465 — Prohibiting RC4 Cipher Suites", "https://www.rfc-editor.org/rfc/rfc7465"}
	rfc7568 = Reference{"RFC 7568 — Deprecating SSLv3", "https://www.rfc-editor.org/rfc/rfc7568"}
	// RFC 9846 replaced RFC 8446 as the TLS 1.3 specification, and obsoleted
	// RFC 5246 with it. The old number is not kept as an alias: a citation is
	// worth something only if a reader who follows it lands on the document
	// that is in force.
	rfc9846 = Reference{"RFC 9846 — TLS 1.3", "https://www.rfc-editor.org/rfc/rfc9846"}
	rfc8996 = Reference{"RFC 8996 — Deprecating TLS 1.0 and TLS 1.1", "https://www.rfc-editor.org/rfc/rfc8996"}
	rfc9155 = Reference{"RFC 9155 — Deprecating MD5 and SHA-1 signature hashes in TLS", "https://www.rfc-editor.org/rfc/rfc9155"}
	rfc9325 = Reference{"RFC 9325 (BCP 195) — Recommendations for Secure Use of TLS", "https://www.rfc-editor.org/rfc/rfc9325"}

	// BCP 195 is not one document: rfc-editor.org/info/bcp195 lists RFC
	// 9852, RFC 9325 and RFC 8996 (read 2026-12-02). RFC 10015 is not one of
	// them. It is a Standards Track RFC that updates RFC 9325, among others,
	// and in July 2026 it raised three key-exchange recommendations from
	// SHOULD NOT to MUST NOT, which is what moves finite-field DHE from a
	// suite this rule set tolerated to one it grades insecure. So it is cited
	// on its own, and without "BCP 195" beside it.
	rfc10015 = Reference{"RFC 10015 — Deprecating Obsolete Key Exchange Methods in TLS 1.2", "https://www.rfc-editor.org/rfc/rfc10015"}

	rfc9150 = Reference{"RFC 9150 — TLS 1.3 Authentication and Integrity-Only Cipher Suites", "https://www.rfc-editor.org/rfc/rfc9150"}

	nist80052   = Reference{"NIST SP 800-52 Rev. 2 — Guidelines for TLS Implementations", "https://csrc.nist.gov/pubs/sp/800/52/r2/final"}
	nist800131a = Reference{"NIST SP 800-131A Rev. 2 — Transitioning Cryptographic Algorithms", "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"}

	bsiTR02102 = Reference{"BSI TR-02102-2 — Cryptographic Mechanisms: TLS", "https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html"}

	mozillaTLS = Reference{"Mozilla Server Side TLS", "https://wiki.mozilla.org/Security/Server_Side_TLS"}

	sweet32 = Reference{"Sweet32 — CVE-2016-2183", "https://nvd.nist.gov/vuln/detail/CVE-2016-2183"}
	lucky13 = Reference{"Lucky Thirteen — CVE-2013-0169", "https://nvd.nist.gov/vuln/detail/CVE-2013-0169"}
	robot   = Reference{"ROBOT — Return Of Bleichenbacher's Oracle Threat", "https://robotattack.org/"}
	freak   = Reference{"FREAK — CVE-2015-0204", "https://nvd.nist.gov/vuln/detail/CVE-2015-0204"}
)

// CipherProperties are the facts read from a suite's IANA name. The registry
// assigns these names and does not reissue them, so parsing the name is
// stable in a way that depending on any library's constants is not.
type CipherProperties struct {
	Name string `json:"name"`

	// ForwardSecret is true for ephemeral key exchange, and for every TLS 1.3
	// suite, where the protocol requires it.
	ForwardSecret bool `json:"forwardSecret"`

	// AEAD is true for GCM, CCM, and ChaCha20-Poly1305.
	AEAD bool `json:"aead"`

	// KeyExchange and Cipher name the mechanisms, for display.
	KeyExchange string `json:"keyExchange"`
	Cipher      string `json:"cipher"`
}

// DescribeCipher extracts the facts. It makes no judgement.
func DescribeCipher(name string) CipherProperties {
	p := CipherProperties{Name: name}

	switch {
	case isIntegrityOnlySuite(name):
		// RFC 9150. A TLS 1.3 suite, so the key exchange is ephemeral, but
		// there is no encryption at all: the record carries an HMAC and the
		// payload in the clear. Handled before the branch below because that
		// one sets AEAD for every TLS 1.3 suite, and these are the exception
		// the naming scheme gives no way to spot.
		p.ForwardSecret = true
		p.KeyExchange = "ephemeral"
	case isTLS13Suite(name):
		// RFC 9846 removed static key exchange, so an ephemeral one holds for
		// every TLS 1.3 suite that encrypts.
		//
		// One qualification, because the name cannot carry it: TLS 1.3 also
		// has a PSK-only mode, psk_ke, which has no forward secrecy and is
		// negotiated through psk_key_exchange_modes rather than through the
		// suite. Nothing here performs a PSK handshake, so what this reports
		// is true of every connection this tool makes — and would need
		// qualifying if that ever stopped being so.
		p.ForwardSecret = true
		p.AEAD = true
		//
		// Named without the version it belongs to. Both faces print these
		// under a heading that already says "TLS 1.3", and a value that
		// repeats its own heading on every row is not an explanation of the
		// value — it is the heading again. Where the ephemerality comes from
		// is the paragraph above, and /method, and not a parenthesis on each
		// of the six rows of a table.
		p.KeyExchange = "ephemeral"
	case strings.Contains(name, "_ECDHE_"):
		p.ForwardSecret = true
		p.KeyExchange = "ECDHE"
	case strings.Contains(name, "_DHE_"):
		p.ForwardSecret = true
		p.KeyExchange = "DHE"
	case strings.Contains(name, "_ECDH_"):
		p.KeyExchange = "static ECDH"
	case strings.HasPrefix(name, "TLS_DH_"):
		p.KeyExchange = "static DH"
	case strings.HasPrefix(name, "TLS_RSA_"):
		p.KeyExchange = "static RSA"
	default:
		p.KeyExchange = "unknown"
	}

	switch {
	case isIntegrityOnlySuite(name):
		p.Cipher = "none"
	case strings.Contains(name, "_CHACHA20_POLY1305"):
		p.AEAD = true
		p.Cipher = "ChaCha20-Poly1305"
	// Before the generic AES branches: TLS_SM4_GCM_SM3 contains _GCM_, and
	// reporting a ShangMi suite as AES-GCM is a fact about the connection
	// stated wrongly. Facts are this function's only job.
	case strings.HasPrefix(name, "TLS_SM4_GCM"):
		p.AEAD = true
		p.Cipher = "SM4-GCM"
	case strings.HasPrefix(name, "TLS_SM4_CCM"):
		p.AEAD = true
		p.Cipher = "SM4-CCM"
	case strings.Contains(name, "_GCM_"), strings.HasSuffix(name, "_GCM_SHA256"), strings.HasSuffix(name, "_GCM_SHA384"):
		p.AEAD = true
		p.Cipher = "AES-GCM"
	case strings.Contains(name, "_CCM"):
		p.AEAD = true
		p.Cipher = "AES-CCM"
	case strings.Contains(name, "_CBC_"):
		p.Cipher = "CBC"
	case strings.Contains(name, "_RC4_"):
		p.Cipher = "RC4"
	case strings.Contains(name, "NULL"):
		p.Cipher = "none"
	default:
		p.Cipher = "unknown"
	}

	return p
}

type cipherRule struct {
	id        string
	match     func(name string) bool
	verdict   Verdict
	title     string
	rationale string
	refs      []Reference
}

// cipherRules are evaluated in order and the first match wins, so the most
// severe conditions come first. A suite matching nothing is graded on its
// properties at the end of GradeCipher.
var cipherRules = []cipherRule{
	{
		id:        "cipher.null",
		match:     func(n string) bool { return strings.Contains(n, "NULL") },
		verdict:   Insecure,
		title:     "No encryption",
		rationale: "Traffic is authenticated but sent in the clear, so anyone on the path reads it.",
		refs:      []Reference{rfc9325, nist80052},
	},
	{
		// RFC 9150 without the word NULL in the name, which is how it slipped
		// past the rule above. The consequence is identical and the sentence
		// is nearly the same; what differs is that this one is true of these
		// suites, and "no forward secrecy" — the verdict they used to get —
		// was not.
		id:        "cipher.no-encryption",
		match:     isIntegrityOnlySuite,
		verdict:   Insecure,
		title:     "No encryption",
		rationale: "The record carries an HMAC and the payload in the clear, so the connection is authenticated and readable by anyone on the path.",
		refs:      []Reference{rfc9150, rfc9325},
	},
	{
		id:        "cipher.anonymous",
		match:     func(n string) bool { return strings.Contains(n, "_anon_") },
		verdict:   Insecure,
		title:     "No server authentication",
		rationale: "Nothing binds the connection to an identity, so an active attacker can impersonate the server undetected.",
		refs:      []Reference{rfc9325},
	},
	{
		id:        "cipher.export",
		match:     func(n string) bool { return strings.Contains(n, "EXPORT") },
		verdict:   Insecure,
		title:     "Export-grade cryptography",
		rationale: "Key sizes were deliberately limited for 1990s export rules and are breakable today.",
		refs:      []Reference{freak, rfc9325},
	},
	{
		id:        "cipher.rc4",
		match:     func(n string) bool { return strings.Contains(n, "_RC4_") },
		verdict:   Insecure,
		title:     "RC4 stream cipher",
		rationale: "Biases in the RC4 keystream allow plaintext recovery; the IETF prohibits it outright.",
		refs:      []Reference{rfc7465, rfc9325},
	},
	{
		id:        "cipher.3des",
		match:     func(n string) bool { return strings.Contains(n, "_3DES_") },
		verdict:   Insecure,
		title:     "Triple DES",
		rationale: "A 64-bit block size makes collisions practical on long-lived connections, and NIST disallowed the algorithm after 2023.",
		refs:      []Reference{sweet32, nist800131a},
	},
	{
		id:        "cipher.des",
		match:     func(n string) bool { return strings.Contains(n, "_DES_") && !strings.Contains(n, "_3DES_") },
		verdict:   Insecure,
		title:     "Single DES",
		rationale: "A 56-bit key has been brute-forceable with commodity hardware for over two decades.",
		refs:      []Reference{nist800131a},
	},
	{
		id:        "cipher.md5",
		match:     func(n string) bool { return strings.HasSuffix(n, "_MD5") },
		verdict:   Insecure,
		title:     "MD5 message authentication",
		rationale: "MD5 is broken for collision resistance and is deprecated in TLS.",
		refs:      []Reference{rfc9155, nist800131a},
	},
	{
		// Finite-field ephemeral Diffie-Hellman. Forward-secret, and prohibited
		// anyway, which is why it needs a rule of its own: every property this
		// package reads off the name says the suite is fine.
		//
		// RFC 10015 §3 (July 2026), which updates RFC 9325, one of the three
		// documents in BCP 195, and is not in BCP 195 itself: "Clients MUST NOT offer and
		// servers MUST NOT select FFDHE cipher suites in (D)TLS 1.2
		// connections." That is the same language RFC 8996 uses about TLS 1.0,
		// and this rule set already grades that insecure rather than weak. The
		// reasons are Logjam and the long history of servers negotiating
		// groups they generated once and never looked at again; the elliptic
		// curve form is unaffected and remains the recommendation.
		//
		// _DHE_ does not match _ECDHE_: the character before DHE is C there,
		// not an underscore. Asserted in the tests rather than left to be
		// worked out from the substring.
		id:      "cipher.ffdhe",
		match:   func(n string) bool { return strings.Contains(n, "_DHE_") },
		verdict: Insecure,
		title:   "Finite-field Diffie-Hellman key exchange",
		rationale: "RFC 10015 prohibits finite-field DHE suites in TLS 1.2. Their groups are often " +
			"weak or reused, and the elliptic-curve form replaces them with no loss.",
		refs: []Reference{rfc10015, rfc9325},
	},
	{
		// Narrowed on 2026-08-22, and the narrowing is the fix.
		//
		// This used to fire on !ForwardSecret, which is false for every suite
		// whose key exchange this package cannot read off the name. A suite it
		// did not recognise was therefore accused of deriving its session key
		// from a long-term key — a specific, checkable, and frequently untrue
		// statement. TLS_SM4_GCM_SM3 collected it, and so did every name the
		// standard library renders as a bare code point.
		//
		// It now fires only where the name says the key exchange is static,
		// which is the only case the rationale describes. Anything unreadable
		// falls to cipher.unrecognised, which claims nothing.
		id: "cipher.no-forward-secrecy",
		match: func(n string) bool {
			switch DescribeCipher(n).KeyExchange {
			case "static RSA", "static DH", "static ECDH":
				return true
			}
			return false
		},
		verdict: Insecure,
		title:   "No forward secrecy",

		// The second half of this was cited and never said.
		//
		// ROBOT has been in the references since the rule was written, and a
		// reader who did not already know what a Bleichenbacher oracle is
		// learnt nothing from a link. It is worth saying plainly, because it
		// is the one place where this project's refusal to send malformed
		// input costs a reader something — and it turns out to cost them
		// almost nothing, which is the part they should be told.
		//
		// A static RSA key exchange is the only arrangement in which such an
		// oracle can exist. Whether one does cannot be seen from a handshake:
		// it takes dozens of deliberately malformed ciphertexts and a reading
		// of how the server distinguishes them, which is a thing this tool
		// does not do to anybody's server. What can be seen is the
		// precondition, and the remedy for the precondition and for the
		// oracle is the same instruction — so a reader loses the confirmation
		// and keeps the action.
		//
		// Said as what was measured and not as what it implies (R17): the
		// sentence claims the arrangement, names what was not established, and
		// stops.
		rationale: "Without forward secrecy, anyone who later obtains the server's private key can decrypt traffic " +
			"captured months or years earlier. Static RSA key exchange is also what a Bleichenbacher oracle " +
			"needs; whether this server is one was not established here, and the remedy is the same either " +
			"way: stop offering it.",
		refs: []Reference{rfc9325, rfc10015, rfc9846, robot, bsiTR02102},
	},
	{
		id: "cipher.cbc",
		match: func(n string) bool {
			return strings.Contains(n, "_CBC_")
		},
		verdict:   Weak,
		title:     "CBC mode",
		rationale: "The MAC-then-encrypt construction in TLS has produced a long line of padding-oracle attacks; AEAD replaces it.",
		refs:      []Reference{lucky13, rfc9325, mozillaTLS},
	},
	{
		// Last, so that anything actually known about the suite is reported
		// instead of this.
		//
		// GradeVersion has always answered an unrecognised version this way —
		// weak, and it says it was not graded. GradeCipher answered the same
		// question with an accusation. One package, one question, two answers,
		// and the wrong one was the one that spoke with confidence.
		//
		// Weak rather than ungraded: Worst() skips ungraded, so an unreadable
		// suite would drop out of the aggregate and a server accepting one
		// could still be graded strong overall. Weak carries into the
		// aggregate without asserting a defect.
		id:      "cipher.unrecognised",
		match:   func(n string) bool { return DescribeCipher(n).KeyExchange == "unknown" },
		verdict: Weak,
		title:   "Unrecognised cipher suite",
		rationale: "This suite is not covered by the rule set and was not graded: its key exchange " +
			"could not be read from its name.",
		refs: []Reference{rfc9325, mozillaTLS},
	},
}

// CipherFinding is a graded cipher suite.
type CipherFinding struct {
	CipherProperties
	Verdict Verdict `json:"verdict"`

	// Findings is empty when the suite meets current practice.
	Findings []Finding `json:"findings,omitempty"`
}

// GradeCipher applies the rules to one suite, identified by IANA name.
func GradeCipher(name string) CipherFinding {
	out := CipherFinding{
		CipherProperties: DescribeCipher(name),
		Verdict:          Strong,
	}

	for _, rule := range cipherRules {
		if !rule.match(name) {
			continue
		}
		out.Findings = append(out.Findings, Finding{
			RuleID:     rule.id,
			Verdict:    rule.verdict,
			Title:      rule.title,
			Rationale:  rule.rationale,
			References: rule.refs,
			Policy:     TLSVersion,
		})
		out.Verdict = rule.verdict
		break
	}

	// A suite that matched no rule still has to satisfy current practice:
	// AEAD with an ephemeral key exchange. Anything else is weak even if no
	// specific rule names it, so a future suite cannot slip through unrated.
	if len(out.Findings) == 0 && !(out.AEAD && out.ForwardSecret) {
		out.Verdict = Weak
		out.Findings = append(out.Findings, Finding{
			RuleID:     "cipher.not-current-practice",
			Verdict:    Weak,
			Title:      "Does not meet current practice",
			Rationale:  "Current guidance is AEAD encryption with an ephemeral key exchange; this suite provides one or neither.",
			References: []Reference{rfc9325, mozillaTLS},
			Policy:     TLSVersion,
		})
	}

	return out
}

// Protocol version constants. They match crypto/tls but are declared here so
// this package stays independent of it; a test asserts they agree.
const (
	VersionSSL30 uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// VersionFinding is a graded protocol version.
type VersionFinding struct {
	Verdict  Verdict   `json:"verdict"`
	Findings []Finding `json:"findings,omitempty"`

	// Preferred marks the version current guidance points to.
	Preferred bool `json:"preferred"`
}

func deprecatedVersion(title, rationale string) Finding {
	return Finding{
		RuleID:     "version.deprecated",
		Verdict:    Insecure,
		Title:      title,
		Rationale:  rationale,
		References: []Reference{rfc8996, nist80052, bsiTR02102},
		Policy:     TLSVersion,
	}
}

// BothDeprecatedTitle is the title of the one finding a server that accepts
// TLS 1.0 and TLS 1.1 gets (BothDeprecated).
//
// A comparison of two reports leaves it out (internal/watch, and app.js): the
// version table of the same report carries a finding for each version, in the
// words it always had, and those are what is compared. Compared itself, a
// report made before the two were said together would differ from one made
// after on a server that had not changed.
const BothDeprecatedTitle = "TLS 1.0 and TLS 1.1 are deprecated"

// BothDeprecated is the finding for a server that accepts both versions RFC
// 8996 retired.
//
// One rule and one thing to change, so one finding, and it names both. Findings
// are said once per rule, and until 2026-12-22 that kept the first alone: a
// server accepting both was told "TLS 1.1 is deprecated", and an operator who
// turned off what the report named had TLS 1.0 left.
func BothDeprecated() Finding {
	return deprecatedVersion(BothDeprecatedTitle,
		"RFC 8996 states that these versions MUST NOT be used and MUST NOT be negotiated. They rely on SHA-1 and MD5 and offer no AEAD suites.")
}

// GradeVersion grades one protocol version.
//
// TLS 1.0 and 1.1 are graded insecure rather than weak. RFC 8996 states that
// they MUST NOT be used and MUST NOT be negotiated, which is the strongest
// language the IETF issues. Several scanners are gentler here; this rule
// follows the document.
func GradeVersion(version uint16) VersionFinding {
	switch {
	case version <= VersionSSL30:
		return VersionFinding{
			Verdict: Insecure,
			Findings: []Finding{{
				RuleID:     "version.ssl3",
				Verdict:    Insecure,
				Title:      "SSL 3.0 or earlier",
				Rationale:  "SSL 3.0 is broken by POODLE and was deprecated by the IETF in 2015.",
				References: []Reference{rfc7568, rfc9325},
				Policy:     TLSVersion,
			}},
		}

	case version == VersionTLS10, version == VersionTLS11:
		name := "TLS 1.0"
		if version == VersionTLS11 {
			name = "TLS 1.1"
		}
		return VersionFinding{
			Verdict: Insecure,
			Findings: []Finding{deprecatedVersion(name+" is deprecated",
				"RFC 8996 states that this version MUST NOT be used and MUST NOT be negotiated. It relies on SHA-1 and MD5 and offers no AEAD suites.")},
		}

	case version == VersionTLS12:
		// Acceptable with a sound suite selection, which is graded
		// separately. No finding is raised for the version itself.
		return VersionFinding{Verdict: Strong}

	case version == VersionTLS13:
		return VersionFinding{Verdict: Strong, Preferred: true}

	default:
		return VersionFinding{
			Verdict: Weak,
			Findings: []Finding{{
				RuleID:     "version.unknown",
				Verdict:    Weak,
				Title:      "Unrecognised protocol version",
				Rationale:  "This version is not covered by the rule set and was not graded.",
				References: []Reference{rfc9325},
				Policy:     TLSVersion,
			}},
		}
	}
}

// NoTLS13 is the finding for a server that accepts an earlier version and
// answered a TLS 1.3 hello by declining it.
//
// Raised only on a refusal the server sent. A TLS 1.3 handshake that timed
// out or was reset says nothing about the server's configuration, and
// grading it would mark a correct server down for a connection that dropped
// (R6); that case withdraws Strong instead, because Strong claims TLS 1.3
// was found and it was not looked at.
//
// The hello offers what TLS 1.3 makes mandatory to implement: the AES-128-GCM
// suite, the P-256 group and the common signature schemes. A server that
// speaks TLS 1.3 and still declines all of that is declining it for every
// mainstream client as well.
func NoTLS13() Finding {
	return Finding{
		RuleID:  "version.no-tls13",
		Verdict: Weak,
		Title:   "TLS 1.3 is not accepted",
		Rationale: "The server declined TLS 1.3, so every connection uses an older version. TLS 1.2 sends the certificate " +
			"unencrypted and is only as safe as its suite list. RFC 9325 says TLS 1.3 SHOULD be supported and " +
			"preferred; NIST SP 800-52 Rev. 2 required it of federal servers from January 2024.",
		References: []Reference{rfc9325, nist80052, rfc9846},
		Policy:     TLSVersion,
	}
}

// isTLS13Suite reports whether the name belongs to the TLS 1.3 scheme.
//
// RFC 8446 changed how suites are named — TLS_AEAD_HASH, with the key exchange
// no longer part of the name — and the registry now holds four families under
// it. Matching the whole set matters more than it looks: a TLS 1.3 suite that
// is not recognised here falls through to a key exchange of "unknown", and
// until 2026-08-22 that produced a verdict of insecure with the reason "no
// forward secrecy", which is the one thing a TLS 1.3 suite cannot lack.
//
// Checked against the IANA registry on 2026-08-22. The list is a list rather
// than a rule about the absence of _WITH_, because two registered values —
// TLS_EMPTY_RENEGOTIATION_INFO_SCSV and TLS_FALLBACK_SCSV — are signalling
// values with no _WITH_ and no cipher, and a structural rule would grade them
// as strong TLS 1.3 suites.
func isTLS13Suite(name string) bool {
	return strings.HasPrefix(name, "TLS_AES_") ||
		strings.HasPrefix(name, "TLS_CHACHA20_POLY1305_") ||
		strings.HasPrefix(name, "TLS_SM4_") || // RFC 8998
		strings.HasPrefix(name, "TLS_AEGIS_")
}

// hasLetter distinguishes an algorithm name from a number.
//
// Both of the standard library's algorithm String methods render a value they
// have no name for as its decimal digits — "0" for the zero value, "99" for
// anything out of range. A rule matching on substrings of a name has to be
// able to tell that apart from a name, or it silently matches nothing and the
// certificate passes.
func hasLetter(s string) bool {
	return strings.IndexFunc(s, unicode.IsLetter) >= 0
}

// isIntegrityOnlySuite reports the two RFC 9150 suites, which authenticate
// without encrypting. Named exactly: the pair is closed, and a prefix rule
// over "TLS_SHA" would catch nothing else today and something else tomorrow.
func isIntegrityOnlySuite(name string) bool {
	return name == "TLS_SHA256_SHA256" || name == "TLS_SHA384_SHA384"
}
