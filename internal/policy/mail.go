package policy

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/dmarcreports"
)

// The rules for a domain's mail policy.
//
// What is graded here is narrow on purpose, and the line is the one the cookie
// rules drew: grade where a specification calls something an error, or where the
// configuration authorises everybody, and report everything else.
//
// There is a great deal of advice about mail policy and most of it is advice. A
// domain sitting at "~all" while it works out which of its departments still
// send through a forgotten relay is doing the right thing in the right order,
// and a scanner that marked it down would be penalising a correct decision —
// which is the failure R6 and R21 are about, and the one this project objects
// to in other tools.
//
// What is not advice is a permanent error. RFC 7208 says a policy with more
// than ten resolving terms, more than two void lookups, or more than one record
// is a permerror; receivers that hit one act as though the domain published
// nothing. The domain believes it has a policy. It does not. That is a
// measurement, not an opinion, and every graded rule below is one of those.

// MailVersion identifies the mail rule set.
//
// A name of its own rather than a number shared with the others, for the reason
// the TLS name carries its check: "denyfirst-v1" over a mail report and over a
// TLS report would be one name for two rule sets, which is exactly the
// confusion the naming exists to prevent.
// v3, 2026-09-28. One new way to reach an existing verdict: a DMARC record
// whose reports are addressed to a domain that has not agreed to receive them
// is now a finding, because RFC 7489 §7.1 says a receiver must not send them
// and the domain therefore gets none. No rule changed its meaning and no
// threshold moved — but a domain that graded clean yesterday can grade worse
// today on an unchanged configuration, and that is a version change.
//
// v5, 2026-10-23. Strong had been reachable with nothing to grade: a domain
// publishing no mail record at all, and one whose exchangers were never
// reached, both came back strong, because every rule here is about something
// that exists. A live report of a domain with no SPF, no DMARC and no MX said
// strong. Now a domain no DMARC record covers is weak, so is p=none, so is an
// exchanger that does not offer STARTTLS, and a domain whose exchangers were
// not all measured is not strong. A name with no DMARC record of its own is
// read under the nearest one above it, as receivers read it.
//
// v6, 2026-10-25. Strong also needs every record a graded rule reads. A domain
// whose MTA-STS record could not be read, whose announced policy was not read,
// or whose DMARC reports go somewhere whose consent could not be read came
// back strong, though the rules about each fall silent for what was not read
// — and silence is not passing (R4). The same reading v5 gave exchangers.
//
// v7, 2026-12-02. DMARC read as RFC 9989 reads it, which obsoleted RFC 7489.
// A record with no p= is p=none (§4.7), and one whose p= is not a policy is
// p=none where its rua= names an address a receiver can use (§4.10.1); both
// were mail.dmarc-no-policy and are mail.dmarc-not-enforcing. Several
// records at one name are discarded and the walk goes on upward (§4.10 steps
// 2 and 6), to the top-level domain and from no more than seven labels, so a
// name with duplicates under a parent at p=reject is graded under p=reject;
// mail.dmarc-duplicate still says the duplicates are there.
//
// v9, 2026-12-27. The ports people's mail programs use, at the domain's own
// mail servers, read against RFC 8314: no encryption and nothing newer than
// TLS 1.1 are insecure, a certificate that does not verify and a password
// taken before encryption are weak. A server that answers one of them and
// does not settle what it offers is not strong, as an exchanger is not.
const MailVersion = "porch-mail-v9"

var (
	rfc7208 = Reference{
		"RFC 7208 — Sender Policy Framework (SPF)",
		"https://www.rfc-editor.org/rfc/rfc7208",
	}
	rfc9989 = Reference{
		"RFC 9989 — Domain-Based Message Authentication, Reporting, and Conformance (DMARC)",
		"https://www.rfc-editor.org/rfc/rfc9989",
	}
	rfc9990 = Reference{
		"RFC 9990 — Domain-Based Message Authentication, Reporting, and Conformance (DMARC) Aggregate Reporting",
		"https://www.rfc-editor.org/rfc/rfc9990",
	}
	rfc8301 = Reference{
		"RFC 8301 — Cryptographic Algorithm and Key Usage Update to DKIM",
		"https://www.rfc-editor.org/rfc/rfc8301",
	}
	rfc8461 = Reference{
		"RFC 8461 — SMTP MTA Strict Transport Security (MTA-STS)",
		"https://www.rfc-editor.org/rfc/rfc8461",
	}
	rfc7672 = Reference{
		"RFC 7672 — SMTP Security via Opportunistic DANE TLS",
		"https://www.rfc-editor.org/rfc/rfc7672",
	}
	rfc2505 = Reference{
		"RFC 2505 — Anti-Spam Recommendations for SMTP MTAs (BCP 30)",
		"https://www.rfc-editor.org/rfc/rfc2505",
	}
	rfc5321 = Reference{
		"RFC 5321 — Simple Mail Transfer Protocol",
		"https://www.rfc-editor.org/rfc/rfc5321",
	}
	nist800177 = Reference{
		"NIST SP 800-177 Rev. 1 — Trustworthy Email",
		"https://csrc.nist.gov/pubs/sp/800/177/r1/final",
	}
	rfc3207 = Reference{
		"RFC 3207 — SMTP Service Extension for Secure SMTP over Transport Layer Security",
		"https://www.rfc-editor.org/rfc/rfc3207",
	}
	rfc8314 = Reference{
		"RFC 8314 — Cleartext Considered Obsolete: Use of TLS for Email Submission and Access",
		"https://www.rfc-editor.org/rfc/rfc8314",
	}
	rfc7817 = Reference{
		"RFC 7817 — Updated TLS Server Identity Check Procedure for Email-Related Protocols",
		"https://www.rfc-editor.org/rfc/rfc7817",
	}
	rfc9051 = Reference{
		"RFC 9051 — Internet Message Access Protocol (IMAP) - Version 4rev2",
		"https://www.rfc-editor.org/rfc/rfc9051",
	}
	rfc7505 = Reference{
		"RFC 7505 — A \"Null MX\" No Service Resource Record for Domains That Accept No Mail",
		"https://www.rfc-editor.org/rfc/rfc7505",
	}
)

// MailFacts is what reading a domain's DNS established about its mail policy.
//
// Every field comes from a DNS lookup. Nothing here was measured by connecting
// to a mail server, because nothing here needs to be.
type MailFacts struct {
	// SPF

	// SPFRecords is how many TXT records at the domain announce themselves as
	// SPF. More than one is a permanent error.
	SPFRecords int `json:"spfRecords"`

	// SPFAll is the qualifier on the all mechanism: "-", "~", "?", "+", or
	// empty when the record has none.
	SPFAll string `json:"spfAll"`

	// SPFLookups is how many DNS-resolving terms a receiver would evaluate,
	// counted through every include and redirect.
	SPFLookups int `json:"spfLookups"`

	// SPFLookupLimit and SPFVoidLimit are true when RFC 7208's limits were
	// exceeded, which makes the policy a permanent error.
	SPFLookupLimit bool `json:"spfLookupLimit"`
	SPFVoidLimit   bool `json:"spfVoidLimit"`

	// SPFVoidLookups is how many lookups found nothing.
	SPFVoidLookups int `json:"spfVoidLookups"`

	// SPFLookupsAtLeast is true when SPFLookups is a lower bound: the walk
	// stopped past the limit, or a policy it pulls in could not be read.
	SPFLookupsAtLeast bool `json:"spfLookupsAtLeast,omitempty"`

	// SPFUnreadIncludes is how many policies this one pulls in could not be
	// read. They are not void lookups, and while any is unread the counts
	// above are lower bounds.
	SPFUnreadIncludes int `json:"spfUnreadIncludes,omitempty"`

	// SPFNobody is a record that lets no server send: "v=spf1 -all" and
	// nothing else but what does not match a server.
	SPFNobody bool `json:"spfNobody,omitempty"`

	// SPFUsesPTR is true when any record in the chain uses ptr.
	SPFUsesPTR bool `json:"spfUsesPTR"`

	// SPFIncludes names the domains the policy pulls in, which is what an
	// operator works from when the count is too high.
	SPFIncludes []string `json:"spfIncludes,omitempty"`

	// SPFVoidNames and SPFUnreadNames are which of those answered nothing, and
	// which could not be read. The counts above said how many and never which,
	// and which is the part an operator acts on.
	SPFVoidNames   []string `json:"spfVoidNames,omitempty"`
	SPFUnreadNames []string `json:"spfUnreadNames,omitempty"`

	// SPFRecord, DMARCRecord and TLSRPTRecord are the records as the zone
	// publishes them, bounded and with anything that could act on a display
	// marked.
	//
	// Only where the report is read by the person the domain belongs to — the
	// command line, or a service with proof of control or only its operator in
	// front of it. The rows above are sentences this program writes from what
	// it parsed, because a reader acts on them and a record's text is chosen
	// by whoever is being measured; a stranger's report is not the place to
	// print somebody's zone, and a DMARC or TLS-RPT record carries mailboxes.
	// The owner is owed the record itself, which is what they would edit.
	SPFRecord    string `json:"spfRecord,omitempty"`
	DMARCRecord  string `json:"dmarcRecord,omitempty"`
	TLSRPTRecord string `json:"tlsRptRecord,omitempty"`

	// SPFReason says why the policy could not be read at all. A failure to
	// read is not a domain without a policy, and the two lead a reader to
	// opposite places.
	SPFReason string `json:"spfReason,omitempty"`

	// DMARC

	// DMARCRecords is how many DMARC records apply to this name: one where a
	// record at the name, or the nearest usable one above it, was found, and
	// none otherwise. Until porch-mail-v7 the walk stopped at a name with
	// several and this counted them; RFC 9989 §4.10 discards them and goes on
	// upward, and DMARCDuplicates says where that happened. More than one is
	// still read as duplicates at this name, for facts written before then.
	DMARCRecords int `json:"dmarcRecords"`

	// DMARCDuplicates are the names, this one and those above it, where more
	// than one DMARC record was published and all of them were discarded, as
	// RFC 9989 §4.10 steps 2 and 6 have a receiver do. Nearest first.
	DMARCDuplicates []string `json:"dmarcDuplicates,omitempty"`

	// DMARCPolicy is what p= says: "none", "quarantine", "reject", or
	// whatever else the record wrote there, empty included. It is the tag as
	// written and not the policy a receiver applies; AppliedDMARCPolicy is that.
	DMARCPolicy string `json:"dmarcPolicy"`

	// DMARCPolicyUnset is true where the record that applies carries no p=
	// at all (or, for a record above this name, neither sp= nor p=). RFC 9989
	// §4.7 reads such a record as p=none. Until porch-mail-v7 it was graded
	// as naming no policy, which is what RFC 7489 said of it.
	DMARCPolicyUnset bool `json:"dmarcPolicyUnset,omitempty"`

	// DMARCPercent is what pct= says, defaulting to 100. A policy applied to
	// some of the mail is a policy in a rollout.
	DMARCPercent int `json:"dmarcPercent"`

	// DMARCSubdomainPolicy is what sp= says, or empty where the record carries
	// none, in which case subdomains take p=. Reported rather than graded: a
	// domain may have no subdomains that send, and nothing here can tell.
	DMARCSubdomainPolicy string `json:"dmarcSubdomainPolicy,omitempty"`

	// DMARCReporting is true when the record names somewhere to send aggregate
	// reports. Without one an operator cannot see what their policy is doing,
	// which is what makes moving off p=none unsafe.
	DMARCReporting bool `json:"dmarcReporting"`

	// DMARCReportTo is where those reports go, and whether the places outside
	// this domain have agreed to receive them.
	//
	// The tag was reduced to the boolean above until 2026-09-28, and that
	// threw away a measurement rather than a detail. RFC 7489 §7.1 forbids a
	// receiver from sending reports to a destination outside the domain being
	// reported on until that destination publishes a record agreeing to it. A
	// domain that points rua= at a vendor with no such record receives nothing
	// while its own DNS looks correct — the exact shape of fault this project
	// exists to find, and one nothing in the domain's own records reveals.
	DMARCReportTo dmarcreports.Found `json:"dmarcReportTo,omitzero"`

	// DMARCReason says why the policy could not be read.
	DMARCReason string `json:"dmarcReason,omitempty"`

	// DMARCFrom is the name above this one whose record applies, where this
	// one publishes none. A receiver looks there (RFC 9989 §4.10.1), so a
	// subdomain under a domain at p=reject is covered, and the fields above
	// then describe that record: DMARCPolicy is what it asks for this name,
	// its sp= where it sets one and its p= where it does not.
	DMARCFrom string `json:"dmarcFrom,omitempty"`

	// TLSReporting is true when the domain publishes a TLS-RPT record saying
	// where to send reports about failed transport security.
	TLSReporting bool `json:"tlsReporting"`

	// TLSReportingReason says why the TLS-RPT record could not be read. Until
	// 2026-10-25 a lookup that failed was reported as a domain publishing
	// none.
	TLSReportingReason string `json:"tlsReportingReason,omitempty"`

	// Mail exchangers

	// MXRead records that the MX lookup answered at all. Without it an empty
	// MXHosts is silence rather than a domain with no exchangers (R4).
	MXRead bool `json:"mxRead"`

	// MXReason says why the exchangers could not be read.
	MXReason string `json:"mxReason,omitempty"`

	// MXHosts are the hosts that accept mail, in the order the zone gave them.
	MXHosts []string `json:"mxHosts,omitempty"`

	// MXAliases are the exchangers whose names are aliases, which RFC 2181
	// forbids: a sender looking up an MX expects an address at the name it was
	// given, and what it does with an alias differs between implementations.
	MXAliases []string `json:"mxAliases,omitempty"`

	// MXIPv6 are the exchangers that have an IPv6 address, of MXIPv6Asked
	// asked and MXIPv6Read answered, and MXIPv6Line says it in one line
	// (MailIPv6Line). Reported, never graded.
	MXIPv6      []string `json:"mxIPv6,omitempty"`
	MXIPv6Asked int      `json:"mxIPv6Asked,omitempty"`
	MXIPv6Read  int      `json:"mxIPv6Read,omitempty"`
	MXIPv6Line  string   `json:"mxIPv6Line,omitempty"`

	// NullMX is true when the domain publishes RFC 7505's single "." record,
	// which states that it accepts no mail at all. A statement rather than an
	// absence, and it makes several questions below inapplicable rather than
	// unsatisfied.
	NullMX bool `json:"nullMX,omitempty"`

	// Transport security on the mail path

	// MTASTSRecords is how many records announce an MTA-STS policy. The record
	// only: it says a policy exists and never what the policy is.
	MTASTSRecords int `json:"mtaStsRecords"`

	// MTASTSReason says why the MTA-STS record could not be read. Until
	// 2026-10-25 a lookup that failed was reported as a domain announcing no
	// policy.
	MTASTSReason string `json:"mtaStsReason,omitempty"`

	// MTASTSPolicyRead is whether the policy file itself was fetched.
	//
	// The field the rest of this group depends on, and the reason it exists is
	// R4. A deployment may not fetch the policy at all — the fetch is one HTTPS
	// request, so it runs only where control of the domain has been proven —
	// and without this flag an empty MTASTSMode would be a domain whose policy
	// names no mode, which is a finding, rather than a scan that never looked.
	MTASTSPolicyRead bool `json:"mtaStsPolicyRead"`

	// MTASTSPolicyReason says why the policy was not read: because this
	// deployment does not fetch it, or because the fetch did not succeed.
	//
	// Those two are different and the report says which. One is a limit of the
	// installation and the other may be a fault in the domain — but only may
	// be, because a fetch failing here is also what a blocked egress looks
	// like, which is why nothing about it is graded.
	MTASTSPolicyReason string `json:"mtaStsPolicyReason,omitempty"`

	// MTASTSMode is what the policy's mode= said: "enforce", "testing",
	// "none", or empty where the file carried no mode it recognised.
	//
	// The single most valuable fact this check reads, and the one that was
	// missing for the whole life of the mail rule set. A policy in testing mode
	// tells a sending server to deliver anyway when TLS fails and to send a
	// report about it; from DNS it is indistinguishable from one in enforce
	// mode. An operator who switched to testing during a rollout and never
	// came back has the appearance of protection and none of it.
	MTASTSMode string `json:"mtaStsMode,omitempty"`

	// MTASTSMaxAge is what max_age= said, in seconds: how long a sending
	// server may cache the policy.
	//
	// Reported and never compared against anything. RFC 8461 sets no floor a
	// scanner could hold a domain to, so a number this project called too short
	// would be a threshold it invented (R21).
	MTASTSMaxAge int `json:"mtaStsMaxAge,omitempty"`

	// MTASTSPolicyMX are the host patterns the policy permits, as written —
	// including a leading "*." where the policy used one.
	MTASTSPolicyMX []string `json:"mtaStsPolicyMX,omitempty"`

	// MTASTSPolicyInvalid says why the policy file that was read is not a policy
	// a sending server would apply. Empty when it is one.
	MTASTSPolicyInvalid string `json:"mtaStsPolicyInvalid,omitempty"`

	// MTASTSPolicyMXTruncated is true when the policy named more patterns than
	// are kept, so which exchangers it covers was not established.
	MTASTSPolicyMXTruncated bool `json:"mtaStsPolicyMXTruncated,omitempty"`

	// MTASTSUncovered are exchangers published in DNS that no pattern in the
	// policy matches.
	//
	// Empty where the policy was not read, and empty where the MX records were
	// not read — in neither case has anything been established, and a rule
	// below has to be able to tell that from a policy that covers everything.
	MTASTSUncovered []string `json:"mtaStsUncovered,omitempty"`

	// DANEHosts are the exchangers publishing a TLSA record, DANEAsked is how
	// many were asked about, and DANEUnread is how many could not be.
	//
	// Three fields because "no DANE" and "we could not find out" are different
	// answers, and a domain where half the exchangers answered is a third.
	DANEHosts  []string `json:"daneHosts,omitempty"`
	DANEAsked  int      `json:"daneAsked"`
	DANEUnread int      `json:"daneUnread,omitempty"`

	// DANEPartial is true when there were more exchangers than were asked
	// about, so an empty DANEHosts covers only the ones that were.
	DANEPartial bool `json:"danePartial,omitempty"`

	// Signing keys

	// DKIMLooked is true when any selector was asked about. Without it an empty
	// DKIMKeys is silence rather than a domain with no keys, and DKIM is the
	// one record here where the difference is unavoidable: DNS cannot list what
	// is beneath a name, so a scan given no selector has looked nowhere.
	DKIMLooked bool `json:"dkimLooked"`

	// DKIMKeys is one entry per selector asked about.
	DKIMKeys []DKIMKey `json:"dkimKeys,omitempty"`

	// The exchangers themselves

	// ExchangersContacted is true when the exchangers were spoken to at all.
	// Without it an empty Exchangers is silence rather than a domain whose
	// exchangers offer nothing (R4).
	ExchangersContacted bool `json:"exchangersContacted"`

	// ExchangersReason says why they were not: a deployment that does not
	// contact mail servers is a limit of the installation, and says so.
	ExchangersReason string `json:"exchangersReason,omitempty"`

	// ExchangersPartial is true when the domain publishes more exchangers than
	// were contacted, so what is said below covers only the first few.
	ExchangersPartial bool `json:"exchangersPartial,omitempty"`

	// Exchangers is what each one answered.
	Exchangers []ExchangerTLS `json:"exchangers,omitempty"`

	// DANEBindings is what each contacted exchanger's DANE records made of the
	// certificate it presented, for the exchangers publishing any.
	DANEBindings []DANEBinding `json:"daneBindings,omitempty"`

	// PostQuantumMeasured is how many exchangers an encrypted connection was
	// negotiated with, PostQuantumChosen how many of those chose a
	// post-quantum group, and PostQuantumLine says it in the line both faces
	// show (MailPostQuantum). Reported, not graded.
	PostQuantumMeasured int    `json:"postQuantumMeasured,omitempty"`
	PostQuantumChosen   int    `json:"postQuantumChosen,omitempty"`
	PostQuantumLine     string `json:"postQuantumLine,omitempty"`

	// ClientHosts are the domain's own mail servers that were asked on the
	// ports people's mail programs use, ClientPorts what each port answered,
	// and ClientPortsReason why none was asked, where none was.
	// ClientElsewhere are servers the domain names for them that are outside
	// it or behind an alias, and were not asked: they are somebody else's.
	ClientHosts       []string     `json:"clientHosts,omitempty"`
	ClientPorts       []ClientPort `json:"clientPorts,omitempty"`
	ClientPortsReason string       `json:"clientPortsReason,omitempty"`
	ClientElsewhere   []string     `json:"clientElsewhere,omitempty"`

	// ClientPortsLine says which were asked and which were not, in the line
	// both faces print; empty in a report from before this was read.
	ClientPortsLine string `json:"clientPortsLine,omitempty"`
}

// What an exchanger's DANE records made of what it presented. The first four
// are internal/dane's words; the last two are the states before a certificate.
const (
	DANEMatched         = "matched"
	DANEMismatched      = "mismatched"
	DANENoUsableRecords = "no-usable-records"
	DANEUndetermined    = "undetermined"
	DANENoSTARTTLS      = "no-starttls"
	DANENotChecked      = "not-checked"
)

// DANEBinding is one exchanger's DANE records checked against its certificate.
type DANEBinding struct {
	Host string `json:"host"`

	// Validated is the AD bit on the TLSA answer: the resolver's claim that the
	// records passed DNSSEC. RFC 7672 has a sender apply only records that
	// validate, so it decides whether a failure is one a sender acts on.
	Validated bool `json:"validated"`

	// Usable is how many of the records a sender uses for SMTP.
	Usable int `json:"usable"`

	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
}

// ExchangerTLS is what one mail exchanger answered when asked for encryption.
//
// Reduced to what a report says, and filled from internal/smtptls where it was
// measured; this package does not import that one, for the reason every other
// fact type here is its own: a rule is readable without reading a network
// client.
type ExchangerTLS struct {
	Host string `json:"host"`

	Connected bool `json:"connected"`
	Measured  bool `json:"measured"`
	Offered   bool `json:"offered"`
	Upgraded  bool `json:"upgraded"`

	Version string `json:"version,omitempty"`
	Suite   string `json:"suite,omitempty"`

	// KeyExchange is the group the encrypted connection was agreed over, by
	// the name Go gives it, and KeyExchangeLine says it and whether it is
	// post-quantum in the words both faces print (R16). Both empty where
	// nothing was negotiated, and in a report kept from before v0.43.0.
	KeyExchange     string `json:"keyExchange,omitempty"`
	KeyExchangeLine string `json:"keyExchangeLine,omitempty"`

	Trusted           bool   `json:"trusted"`
	NameMatches       bool   `json:"nameMatches"`
	CertificateReason string `json:"certificateReason,omitempty"`

	// Expires is when the certificate the exchanger presented runs out.
	// A mail server's certificate is renewed by whoever runs it, and one
	// that lapses leaves senders that insist on TLS unable to deliver.
	Expires time.Time `json:"expires,omitzero"`

	Reason          string `json:"reason,omitempty"`
	ConnectTimedOut bool   `json:"connectTimedOut,omitempty"`

	// RelayAsked is whether this exchanger was asked to forward mail for a
	// domain it does not serve, and RelayAccepted whether it agreed. The
	// question is put to an exchanger inside the domain being checked and to
	// no other, so both false usually means it was never asked — which
	// RelayReason says, and which is not an exchanger that refused (R4).
	RelayAsked    bool   `json:"relayAsked,omitempty"`
	RelayAccepted bool   `json:"relayAccepted,omitempty"`
	RelayReason   string `json:"relayReason,omitempty"`

	// LegacyAsked is whether this exchanger was asked, in a second
	// conversation, to negotiate TLS 1.1 or older, and LegacyAccepted whether
	// it chose one, LegacyVersion which. Asked only where the first
	// conversation negotiated TLS 1.2 or 1.3; LegacyReason says why nothing
	// was established where the question was put and not answered (R4).
	LegacyAsked    bool   `json:"legacyAsked,omitempty"`
	LegacyAccepted bool   `json:"legacyAccepted,omitempty"`
	LegacyVersion  string `json:"legacyVersion,omitempty"`
	LegacyReason   string `json:"legacyReason,omitempty"`

	// Software is which mail server the greeting named, from a fixed list,
	// and whether a version came with it; never the version itself.
	// SoftwareLine says it in the words both faces print (R16), and is empty
	// where no greeting was read.
	Software     []Software `json:"software,omitempty"`
	SoftwareLine string     `json:"softwareLine,omitempty"`

	// ClearAuthOffered is the EHLO reply sent before encryption listing
	// AUTH, ClearAuthMechanisms the mechanisms it named that the probe
	// knows, and ClearAuthOthers how many more it named. ClearAuthPlaintext
	// is one of them sending a credential readable on the path, which is
	// what mail.exchanger-auth-in-clear grades, and ClearAuthLine says it all
	// in the words both faces print (R16). Empty in a report from before
	// porch-mail-v8.
	ClearAuthOffered    bool     `json:"clearAuthOffered,omitempty"`
	ClearAuthMechanisms []string `json:"clearAuthMechanisms,omitempty"`
	ClearAuthOthers     int      `json:"clearAuthOthers,omitempty"`
	ClearAuthPlaintext  bool     `json:"clearAuthPlaintext,omitempty"`
	ClearAuthLine       string   `json:"clearAuthLine,omitempty"`
}

// legacyVersion is a version RFC 8996 retired, or older, by the name
// internal/smtptls gives it.
func legacyVersion(v string) bool {
	return v == "TLS 1.0" || v == "TLS 1.1" || v == "SSL 3.0"
}

// MailFinding is the graded result.
type MailFinding struct {
	Verdict  Verdict   `json:"verdict"`
	Findings []Finding `json:"findings,omitempty"`
	Notes    []Note    `json:"notes,omitempty"`

	// Withheld says why no verdict was given where something was measured:
	// a rule's input that was not read, or a name that is not a zone. Both
	// faces print it under the verdict, which said "nothing was measured"
	// whatever the reason until 2026-10-26: a domain whose records were all
	// read and whose exchangers this machine could not reach was described
	// as one nothing had been measured about (R4a). Empty where a verdict was
	// given, and where nothing was graded because nothing was measured.
	Withheld string `json:"withheld,omitempty"`

	// Unanswered are the questions (advice.go) whose rules fell silent here
	// because what they read was not read or not reached. A report then
	// answers the others from what was measured: a network that blocks port
	// 25 leaves how the exchangers take mail unmeasured, and says nothing
	// about whether somebody can send mail as the domain, which the records
	// settle (R4, R25).
	Unanswered []Concern `json:"unanswered,omitempty"`
}

// GradeMail applies the rules above.
func GradeMail(f MailFacts) MailFinding {
	out := MailFinding{Verdict: Strong}

	add := func(id string, v Verdict, title, rationale string, refs ...Reference) {
		out.Findings = append(out.Findings, Finding{
			RuleID:     id,
			Verdict:    v,
			Title:      title,
			Rationale:  rationale,
			References: refs,
			Policy:     MailVersion,
		})
		out.Verdict = Worst(out.Verdict, v)
	}

	// ── Graded: the specification calls these errors ─────────────────

	// Two records is the commonest way to break SPF while appearing to
	// strengthen it. Somebody adds a provider by publishing a second record,
	// and RFC 7208 §3.2 makes the whole thing a permanent error.
	if f.SPFRecords > 1 {
		add("mail.spf-duplicate", Insecure,
			"The domain publishes more than one SPF record",
			"RFC 7208 permits one SPF record; this domain publishes "+strconv.Itoa(f.SPFRecords)+
				". Receivers treat that as a permanent error and apply no policy at all.",
			rfc7208)
	}

	// The finding this whole check was built around. Invisible in the record:
	// a policy with three includes can be over the limit because one provider
	// has eight of its own.
	if f.SPFLookupLimit {
		add("mail.spf-lookup-limit", Insecure,
			"Evaluating this SPF policy takes more DNS lookups than are allowed",
			"RFC 7208 allows at most ten DNS lookups; this policy takes "+
				atLeast(f.SPFLookupsAtLeast)+strconv.Itoa(f.SPFLookups)+", mostly inside the "+
				"providers it includes. Over the limit, receivers treat it as no policy.",
			rfc7208)
	}

	if f.SPFVoidLimit {
		add("mail.spf-void-lookups", Weak,
			"The SPF policy relies on names that no longer resolve",
			strconv.Itoa(f.SPFVoidLookups)+" of the lookups this policy requires return "+
				"nothing, and RFC 7208 allows two before the policy fails. The names have gone "+
				"and the record was never updated."+
				namedPolicies(" The policies that answered nothing are ", f.SPFVoidNames),
			rfc7208)
	}

	// The one place a configuration authorises everybody. Not a matter of
	// degree and not a staging position: there is no arrangement that wants
	// this, which is the same argument the cookie rules use.
	if f.SPFAll == "+" {
		add("mail.spf-allows-everybody", Insecure,
			"The SPF policy authorises every sender",
			"The policy ends in +all, which lets any server on the internet send mail as "+
				"this domain. That is weaker than publishing no policy.",
			rfc7208, nist800177)
	}

	// A DMARC record whose policy a receiver cannot use.
	//
	// RFC 9989 §4.10.1: a record whose p= is not valid is acted on as p=none
	// where its rua= names at least one reporting address that is valid, and
	// otherwise leaves the mail with no DMARC processing at all. Only the
	// second is this finding; the first is p=none and graded as p=none below.
	//
	// A record with no p= at all is not this finding either. RFC 7489 §6.3
	// required the tag and receivers discarded a record without one, which is
	// how this rule read until porch-mail-v7. RFC 9989 §4.7 makes p=
	// RECOMMENDED and says a record without it "is treated as if it included
	// p=none".
	if f.DMARCRecords == 1 && f.DMARCReason == "" && f.AppliedDMARCPolicy() == "" {
		add("mail.dmarc-no-policy", Weak,
			"The DMARC record names no policy",
			"RFC 9989 requires p= to name none, quarantine or reject, and this record's does not. "+
				"Where a record like that names an address for aggregate reports, receivers act as "+
				"though it said p=none; this one names none they can use, so receivers apply no "+
				"DMARC to the domain's mail at all.",
			rfc9989)
	}

	// More than one DMARC record at a name.
	//
	// RFC 9989 §4.10 steps 2 and 6: a receiver discards every record at a
	// name with more than one and goes on up the tree. Until porch-mail-v7
	// this said a receiver applies no policy at all, which is RFC 7489's
	// reading, and the scan stopped there. Now the policy that applies is
	// whatever the walk finds above, and the rules around this one grade it;
	// this finding is still raised, because the records the domain wrote
	// have no effect and the domain believes they do.
	//
	// Where nothing above applies either, this finding says so, and
	// mail.dmarc-absent is not raised beside it: one fault, one finding, and
	// absent's explanation ("neither the domain nor any name above it
	// publishes a record") would not be true.
	if dups := duplicateNames(f); len(dups) > 0 {
		add("mail.dmarc-duplicate", Weak,
			"The domain publishes more than one DMARC record",
			duplicateRationale(f, dups),
			rfc9989)
	}

	// No DMARC record covers the domain.
	//
	// Graded since v5. Until then an absence was described and not graded, on
	// the reasoning that a domain sending no mail needs no policy, and a domain
	// with no mail record of any kind came back strong. Impersonation does not
	// need the domain to send anything: without DMARC a receiver has no
	// instruction to refuse mail that only claims to come from it, which is
	// what makes a domain usable for phishing, and NIST SP 800-177 Rev. 1
	// recommends DMARC for that reason. A domain that sends no mail says so in
	// three records and is then graded on them.
	if f.DMARCReason == "" && f.DMARCRecords == 0 && len(duplicateNames(f)) == 0 {
		add("mail.dmarc-absent", Weak,
			"No DMARC policy covers the domain",
			"Neither the domain nor any name above it publishes a DMARC record, so receivers have no "+
				"instruction to refuse mail that only claims to come from it, and anyone can send in its "+
				"name. A domain that sends no mail is impersonated as easily as one that does: it says so "+
				"with a DMARC record at p=reject, an SPF record of \"v=spf1 -all\" and a null MX (RFC 7505).",
			rfc9989, nist800177, rfc7505)
	}

	// p=none, which asks receivers for nothing.
	//
	// Graded since v5, and graded as what it is rather than as a mistake: the
	// monitoring step, under which failing mail is delivered as though no
	// policy existed. Tightening it before the reports are read rejects real
	// mail, and the rationale says so.
	//
	// Also what a record with no p= asks, and one whose p= is not a policy
	// but whose rua= is usable, because RFC 9989 has receivers read both as
	// p=none (§4.7, §4.10.1). The rationale says which of the three it is, so
	// a reader looking at their record for "p=none" is not sent looking for
	// a tag that is not there.
	if f.DMARCReason == "" && f.DMARCRecords == 1 && f.AppliedDMARCPolicy() == "none" {
		add("mail.dmarc-not-enforcing", Weak,
			"The DMARC policy asks receivers to do nothing",
			readAsNone(f)+"p=none is the monitoring step: receivers deliver mail that fails as though no policy "+
				"existed, so the domain can still be impersonated. Move to p=quarantine, then p=reject, "+
				"once the aggregate reports show every server that sends for the domain passing.",
			rfc9989, nist800177)
	}

	// Reports addressed to somewhere that has not agreed to receive them.
	//
	// RFC 7489 §7.1: where a report destination is outside the domain being
	// reported on, a receiver must not send anything there until the
	// destination publishes a DMARC record at
	// <domain>._report._dmarc.<destination>. Without it the receiver is
	// required to discard the address, so the reports are not sent, not
	// delayed and not bounced — they do not happen.
	//
	// Graded, and it belongs with the two above rather than among the
	// observations, for the same reason they are graded: a document says what
	// a receiver does, the receiver does it, and the domain is left believing
	// something that is not true. Nothing in the domain's own DNS looks wrong,
	// which is what makes it worth a finding rather than a note — an operator
	// reading their own record cannot see this.
	//
	// Only where the authorisation was actually read. A resolver that would
	// not answer leaves Unread rather than Unauthorised, and that is a note
	// below (R4).
	if refused := f.DMARCReportTo.Unauthorised(); len(refused) > 0 {
		add("mail.dmarc-reports-unauthorised", Weak,
			"The aggregate reports are addressed to a domain that has not agreed to receive them",
			"RFC 9990 requires "+namedHosts(refused)+" to publish a record accepting "+
				"reports about this domain, and "+wasWere(len(refused))+" not. Receivers send "+
				"nothing there, so the reports never arrive.",
			rfc9990)
	}

	// An MTA-STS policy a sending server cannot apply.
	//
	// RFC 8461 §3.2 requires mode, and requires at least one mx for a policy in
	// enforce or testing mode — a policy in either of those with nothing to
	// match against permits no host at all. A sender that cannot parse the
	// policy falls back to whatever it had before, which for most senders is
	// nothing, so the domain has the record, the file, and no protection.
	//
	// Only where the file was read. Where it was not, nothing about it is
	// graded: see MTASTSPolicyReason.
	if f.MTASTSPolicyRead {
		switch {
		case f.MTASTSPolicyInvalid != "":
			add("mail.mta-sts-policy-invalid", Weak,
				"The MTA-STS policy is not a valid policy",
				"The policy at mta-sts.<domain>/.well-known/mta-sts.txt is not valid under RFC "+
					"8461: "+f.MTASTSPolicyInvalid+". Senders that cannot read it apply no MTA-STS "+
					"at all.",
				rfc8461)

		case f.MTASTSMode == "":
			add("mail.mta-sts-policy-invalid", Weak,
				"The MTA-STS policy names no mode",
				"The policy at mta-sts.<domain>/.well-known/mta-sts.txt has no mode this scan "+
					"recognised, and RFC 8461 requires one. Senders that cannot read it apply no "+
					"MTA-STS at all.",
				rfc8461)

		case (f.MTASTSMode == "enforce" || f.MTASTSMode == "testing") && len(f.MTASTSPolicyMX) == 0:
			add("mail.mta-sts-policy-invalid", Weak,
				"The MTA-STS policy names no mail exchangers",
				"RFC 8461 requires at least one mx entry in a policy that is enforcing or "+
					"testing. This one is in "+f.MTASTSMode+" mode and lists none, so no host can "+
					"match it.",
				rfc8461)
		}
	}

	// The policy is enforcing and excludes the domain's own mail.
	//
	// RFC 8461 §5: a sending server applying an enforcing policy MUST NOT
	// deliver to a host that no mx entry matches. So every sender that honours
	// MTA-STS — which includes the largest of them — queues this domain's mail
	// and then returns it.
	//
	// Weak rather than Insecure, and the distinction is worth writing down
	// because it is arguable. The break is definite, specified, and worse in
	// its consequences than several things this file grades Insecure. But it
	// fails *closed*: mail stops rather than crossing the network unprotected,
	// and Insecure in every other rule here means a sender or a receiver is
	// induced to accept something it should not. One word cannot mean both
	// without making a report harder to read than the configuration it
	// describes. The consequence is carried by the sentence instead (R17).
	if f.MTASTSPolicyRead && f.MTASTSMode == "enforce" && len(f.MTASTSUncovered) > 0 {
		add("mail.mta-sts-uncovered-exchanger", Weak,
			"The enforcing MTA-STS policy does not cover this domain's own mail exchangers",
			"The policy is in enforce mode and names no pattern matching "+
				namedHosts(f.MTASTSUncovered)+", which the domain publishes as "+
				plainCount(len(f.MTASTSUncovered), "mail exchanger")+". Under RFC 8461, senders "+
				"that honour MTA-STS refuse mail routed to "+thatHost(len(f.MTASTSUncovered))+".",
			rfc8461)
	}

	// An exchanger the enforcing policy covers, and cannot satisfy.
	//
	// RFC 8461 asks two things of an exchanger under a policy in enforce mode:
	// that it offer STARTTLS, and that the certificate it presents validate for
	// its own name. A sending server that finds either missing must not
	// deliver. So this is the same break as the uncovered exchanger above,
	// found a step later — the policy names the host and the host cannot keep
	// the promise — and it is graded the same, weak, for the same reason: it
	// fails closed.
	//
	// Only what was measured. An exchanger that advertised STARTTLS and could
	// not negotiate with this client is not graded, because a TLS stack that
	// shares nothing with Go's is a limit of this client before it is a fault
	// of the server (R4). And an exchanger the policy does not cover is already
	// the finding above, so it is not raised twice.
	if f.MTASTSPolicyRead && f.MTASTSMode == "enforce" {
		for _, x := range f.Exchangers {
			if !x.Measured || slices.Contains(f.MTASTSUncovered, x.Host) {
				continue
			}

			var fails string
			switch {
			case !x.Offered:
				fails = "does not offer STARTTLS"
			case !x.Upgraded:
				continue
			case !x.Trusted:
				fails = "presents a certificate that does not verify: " + x.CertificateReason
			case !x.NameMatches:
				fails = "presents a certificate that does not name it"
			default:
				continue
			}

			add("mail.mta-sts-exchanger-fails-policy", Weak,
				"An exchanger the enforcing MTA-STS policy covers cannot satisfy it",
				x.Host+" "+fails+". The MTA-STS policy is in enforce mode, so under RFC 8461 "+
					"senders that honour it refuse mail routed there.",
				rfc8461)
		}
	}

	// An exchanger failing the DANE binding it publishes.
	//
	// Graded, and for the reason the enforcing MTA-STS rule is: a document says
	// what a sender does. RFC 7672 has a sender that finds usable TLSA records
	// which validate require TLS and a matching certificate, and hold the mail
	// rather than deliver it when it finds neither. So this fails closed, and it
	// is weak for the same reason.
	//
	// Only where the resolver reported the records validated. Without that a
	// sender applying RFC 7672 ignores them, and a report grading them would be
	// grading records no sender acts on. The bit is the resolver's claim rather
	// than this program's check, and the rationale says so. And only a
	// certificate that was obtained and does not match, or an exchanger that was
	// measured and offers no STARTTLS: anything this client could not establish
	// is described, never graded (R4).
	for _, b := range f.DANEBindings {
		if !b.Validated || b.Usable == 0 {
			continue
		}
		var fails string
		switch b.Outcome {
		case DANENoSTARTTLS:
			fails = "does not offer STARTTLS"
		case DANEMismatched:
			fails = "presents a certificate its DANE records do not match: " + b.Reason
		default:
			continue
		}
		add("mail.dane-exchanger-fails-binding", Weak,
			"An exchanger fails the DANE binding it publishes",
			b.Host+" "+fails+". Its TLSA records were reported validated by the resolver "+
				"this scan asked, so under RFC 7672 senders that apply DANE hold mail routed "+
				"there.",
			rfc7672)
	}

	// A signing key a receiver is entitled to ignore.
	//
	// Graded, and it is the only thing about DKIM that is. RFC 8301 raised the
	// floor to 1024 bits and says a verifier MAY treat a shorter key as
	// insecure — so a domain signing with one has a signature receivers are
	// entitled to discard, which is a measurement rather than an opinion. Every
	// other question about DKIM is one no document settles.
	for _, k := range f.DKIMKeys {
		if !k.Weak {
			continue
		}
		add("mail.dkim-weak-key", Weak,
			"A DKIM signing key is shorter than RFC 8301 allows",
			"The key at selector "+k.Selector+" is "+strconv.Itoa(k.Bits)+" bits. RFC 8301 "+
				"sets the floor at 1024, so receivers may treat its signatures as insecure.",
			rfc8301)
	}

	if len(f.MXAliases) > 0 {
		add("mail.exchanger-is-an-alias", Weak,
			"An exchanger this domain names is an alias",
			"RFC 2181 says the name an MX record points at must not be an alias: "+
				strings.Join(f.MXAliases, ", ")+" is one. Senders handle that differently, so "+
				"some mail arrives and some does not.",
			rfc2181)
	}

	// An exchanger that offers no encryption at all.
	//
	// Graded since v5. RFC 3207 leaves STARTTLS optional, and v4 described its
	// absence rather than grading it (R21). What it leaves is mail crossing the
	// network readable by anyone on the path, and NIST SP 800-177 Rev. 1
	// recommends encryption for every mail server: the document R21 asks for.
	var plain []string
	for _, x := range f.Exchangers {
		if x.Measured && !x.Offered {
			plain = append(plain, x.Host)
		}
	}
	if len(plain) > 0 {
		verb := "does"
		if len(plain) > 1 {
			verb = "do"
		}
		add("mail.exchanger-no-starttls", Weak,
			"A mail exchanger offers no encryption",
			namedHosts(plain)+" "+verb+" not offer STARTTLS, so mail delivered to "+thatHost(len(plain))+
				" crosses the network unencrypted and anyone on the path can read it. RFC 3207 leaves "+
				"STARTTLS optional; NIST SP 800-177 recommends it for every mail server.",
			rfc3207, nist800177)
	}

	// An exchanger that forwards mail for a domain it does not serve.
	//
	// The oldest misconfiguration in mail and still the most expensive one to
	// have. RFC 2505 — a best current practice — says an MTA must not relay
	// for domains it is not responsible for, and the reason is what happens
	// next: a relay is found within hours, used to send in somebody else's
	// name, and listed everywhere that matters, after which the domain's own
	// mail stops arriving. Graded from what the server said, which is the one
	// way to know: a configuration file can look right and a server can still
	// accept.
	for _, x := range f.Exchangers {
		if x.RelayAccepted {
			add("mail.open-relay", Insecure,
				"An exchanger forwards mail for a domain it does not serve",
				x.Host+" accepted a recipient at a domain it does not serve, from a sender it "+
					"knows nothing about. That is an open relay: anyone can send mail through it in "+
					"anybody's name. No message was sent.",
				rfc2505, rfc5321)
		}
	}

	// An exchanger offering to take a password before the connection is
	// encrypted (mailauth.go says why this is graded, and why weak).
	var clearAuth []string
	tokens := false
	for _, x := range f.Exchangers {
		clear := ClearCredentials(x)
		if !x.Measured || !x.ClearAuthOffered || len(clear) == 0 {
			continue
		}
		clearAuth = append(clearAuth, x.Host+" ("+strings.Join(clear, ", ")+")")
		for _, m := range clear {
			tokens = tokens || slices.Contains(tokenMechanisms, m)
		}
	}
	if len(clearAuth) > 0 {
		verb := "offers"
		if len(clearAuth) > 1 {
			verb = "offer"
		}
		refs := []Reference{rfc4954}
		if tokens {
			refs = append(refs, rfc7628)
		}
		add("mail.exchanger-auth-in-clear", Weak,
			"A mail exchanger offers a password sign-in before encryption",
			strings.Join(clearAuth, ", ")+" "+verb+" AUTH before the connection is encrypted, with a "+
				"mechanism that sends the password, or a token as good as one, as it is. A client that "+
				"takes the offer signs in where anyone on the path can read it; AUTH PLAIN carries the "+
				"password in the command itself, before the server can refuse. RFC 4954 says a server "+
				"should not permit a plaintext password mechanism on a connection not protected from "+
				"snooping. No sign-in was attempted.",
			refs...)
	}

	gradeClientPorts(f, add)

	// Exchangers still speaking TLS 1.0 or 1.1, which RFC 8996 retired.
	//
	// Two cases, graded apart. One that offered nothing newer to a client
	// offering TLS 1.3 gives every sender a retired version, and a sender
	// that insists on TLS 1.2 nothing at all: insecure, as the TLS check
	// grades a web server that negotiates one. One that speaks TLS 1.2 or 1.3
	// and still answers an old hello with an old version is weak rather than
	// insecure, and that is opportunistic encryption rather than leniency
	// (RFC 7435): a sender that cannot do better is otherwise sent to plain
	// text, unless MTA-STS or DANE is enforced, so refusing it buys nothing
	// for that sender. RFC 8996 still says the version must not be
	// negotiated, so it is graded.
	var onlyLegacy, alsoLegacy []string
	for _, x := range f.Exchangers {
		switch {
		case x.Upgraded && legacyVersion(x.Version):
			onlyLegacy = append(onlyLegacy, x.Host+" ("+x.Version+")")
		case x.LegacyAccepted:
			alsoLegacy = append(alsoLegacy, x.Host+" ("+x.LegacyVersion+")")
		}
	}
	if len(onlyLegacy) > 0 {
		add("mail.exchanger-only-legacy-tls", Insecure,
			"An exchanger negotiates nothing newer than TLS 1.1",
			"RFC 8996 says TLS 1.0 and 1.1 must not be negotiated. "+strings.Join(onlyLegacy, ", ")+
				" offered nothing newer to a client offering TLS 1.3, so mail to it travels over a "+
				"retired version, and a sender that insists on TLS 1.2 cannot encrypt to it at all.",
			rfc8996)
	}
	if len(alsoLegacy) > 0 {
		add("mail.exchanger-legacy-tls", Weak,
			"An exchanger still accepts TLS 1.0 or 1.1",
			"RFC 8996 says TLS 1.0 and 1.1 must not be negotiated. "+strings.Join(alsoLegacy, ", ")+
				" chose one for a sender that offered nothing newer. Modern senders still get TLS 1.2 "+
				"or 1.3. Weak rather than insecure because, for mail, a sender refused here falls "+
				"back to plain text unless MTA-STS or DANE is enforced.",
			rfc8996)
	}

	// A domain whose principal records could not be read is not strong.
	//
	// Strong is the verdict that claims nothing above fell short, and the
	// rules above can only fall short of what was read. A sender policy, a
	// DMARC record or an exchanger list that could not be read leaves every
	// rule about it silent — which is not the same as passing it. Until the
	// 2026-09-16 audit (A11) a domain whose three lookups all failed came
	// back strong. Only Strong is withdrawn: a finding raised from what was
	// read stays.
	var withheld []string
	if principalUnread(f) {
		withheld = append(withheld, "a record the graded rules read could not be read")
	}

	// Nor is a domain whose exchangers were not all measured.
	//
	// The rules about exchangers — encryption, retired versions, relaying,
	// MTA-STS and DANE — fall silent for one that was not reached, and silence
	// is not passing (R4). Until v5 a domain whose every exchanger timed out,
	// the shape a network blocking port 25 gives, came back strong.
	if exchangersIncomplete(f) {
		withheld = append(withheld, "not every mail exchanger was measured, and the rules about how they "+
			"take mail read each one")
	}
	if clientPortsIncomplete(f) {
		withheld = append(withheld, "a port mail programs use answered and what it offers was not established")
	}
	// Each reason said, where several hold: a reader who fixed one would
	// otherwise find the grade still withheld for the other.
	if out.Verdict == Strong && len(withheld) > 0 {
		out.Verdict = Ungraded
		out.Withheld = strings.Join(withheld, ", and ") + "; why is said below"
	}

	out.Unanswered = mailUnanswered(f)

	out.Notes = append(out.Notes, describeMail(f)...)
	out.Notes = append(out.Notes, describeDKIM(f)...)
	out.Notes = append(out.Notes, describeClientPorts(f)...)
	return out
}

// The rules that read each kind of thing a mail check reads, by what falls
// silent when it is not read or not reached.
var (
	spfRules       = []string{"mail.spf-allows-everybody", "mail.spf-duplicate", "mail.spf-lookup-limit", "mail.spf-void-lookups"}
	dmarcRules     = []string{"mail.dmarc-absent", "mail.dmarc-duplicate", "mail.dmarc-no-policy", "mail.dmarc-not-enforcing"}
	mtaSTSRules    = []string{"mail.mta-sts-policy-invalid", "mail.mta-sts-uncovered-exchanger", "mail.mta-sts-exchanger-fails-policy"}
	exchangerRules = []string{"mail.exchanger-no-starttls", "mail.exchanger-legacy-tls", "mail.exchanger-only-legacy-tls",
		"mail.open-relay", "mail.mta-sts-exchanger-fails-policy", "mail.dane-exchanger-fails-binding",
		"mail.exchanger-auth-in-clear"}
)

// mailUnanswered is which questions the rules left silent by what was not
// read or not reached, from the rules themselves: the question a rule
// answers is said once, in advice.go.
func mailUnanswered(f MailFacts) []Concern {
	var silent []string
	if f.SPFReason != "" || f.SPFUnreadIncludes > 0 {
		silent = append(silent, spfRules...)
	}
	if f.DMARCReason != "" {
		silent = append(silent, dmarcRules...)
	}
	if len(f.DMARCReportTo.Unread()) > 0 {
		silent = append(silent, "mail.dmarc-reports-unauthorised")
	}
	if f.MXReason != "" {
		silent = append(silent, exchangerRules...)
		silent = append(silent, "mail.exchanger-is-an-alias", "mail.mta-sts-uncovered-exchanger")
	}
	if f.MTASTSReason != "" || (f.MTASTSRecords > 0 && !f.MTASTSPolicyRead) {
		silent = append(silent, mtaSTSRules...)
	}
	if exchangersIncomplete(f) {
		silent = append(silent, exchangerRules...)
	}
	if clientPortsIncomplete(f) {
		silent = append(silent, clientRules...)
	}
	return concernsOf(silent)
}

// exchangersIncomplete reports whether the domain names exchangers and any of
// them was not measured: not contacted, beyond the eight asked, or reached
// without a conversation that settled whether it encrypts.
func exchangersIncomplete(f MailFacts) bool {
	if !f.MXRead || f.MXReason != "" || f.NullMX || len(f.MXHosts) == 0 {
		return false
	}
	if !f.ExchangersContacted || f.ExchangersPartial {
		return true
	}
	for _, x := range f.Exchangers {
		if !x.Measured || (x.Offered && !x.Upgraded) {
			return true
		}
	}
	return false
}

// principalUnread reports whether a record a graded mail rule rests on could
// not be read. The records themselves being absent is not this: an absence was
// read, and is described.
//
// The MTA-STS record and policy, and the consent of an outside report
// destination, since v6: mail.mta-sts-policy-invalid, the two coverage rules
// and mail.dmarc-reports-unauthorised read them, and fall silent where they
// were not read.
func principalUnread(f MailFacts) bool {
	return f.SPFReason != "" || f.SPFUnreadIncludes > 0 || f.DMARCReason != "" || f.MXReason != "" ||
		f.MTASTSReason != "" || (f.MTASTSRecords > 0 && !f.MTASTSPolicyRead) ||
		len(f.DMARCReportTo.Unread()) > 0
}

// describeMail says what was established and deliberately not graded.
func describeMail(f MailFacts) []Note {
	var out []Note

	if f.SPFReason != "" {
		out = append(out, Unsettled("The SPF policy was not read: "+f.SPFReason+
			". That is a limit of this scan rather than a fact about the domain."))
	} else if f.SPFRecords == 0 {
		// Reported rather than graded, and the reason is that this scan does
		// not know whether the domain sends mail. A domain that sends none and
		// says so with a null MX is correctly configured without SPF, and
		// grading it would be penalising a correct decision (R6).
		out = append(out, Observed("The domain publishes no SPF record, so receivers cannot check which servers may "+
			"send for it. Whether that matters depends on whether it sends mail."))
	}

	// The qualifier, described rather than graded except for +all above. A
	// domain at ~all while it finds the last department still using a
	// forgotten relay is doing the right thing in the right order.
	switch f.SPFAll {
	case "-":
		out = append(out, Observed("The SPF policy ends in -all, so receivers may reject mail from servers it does "+
			"not list. That is where SPF should end up."))
	case "~":
		out = append(out, Observed("The SPF policy ends in ~all: receivers accept mail from unlisted servers and "+
			"mark it. It is the step before -all and is not graded."))
	case "?":
		out = append(out, Observed("The SPF policy ends in ?all, which says nothing; receivers treat it as no "+
			"policy."))
	case "":
		if f.SPFRecords == 1 {
			out = append(out, Observed("The SPF record has no all mechanism, so a receiver falls "+
				"back to neutral — the same outcome as publishing nothing."))
		}
	}

	// The count, always, and not only when it is over. A domain at nine is one
	// provider away from switching its policy off and has no other way to find
	// that out.
	if f.SPFRecords == 1 && !f.SPFLookupLimit {
		out = append(out, Observed("Evaluating this policy takes "+atLeast(f.SPFLookupsAtLeast)+strconv.Itoa(f.SPFLookups)+
			" of the ten DNS lookups RFC 7208 allows."+includeList(f.SPFIncludes)))
	}
	// Void lookups under the limit are not graded and were not said at all, so
	// an operator one away from the limit could not see that they were, or
	// where. Said, with the names, because the fix is taking one out.
	if f.SPFVoidLookups > 0 && !f.SPFVoidLimit {
		out = append(out, Observed(plural(f.SPFVoidLookups, "lookup")+" this policy requires "+
			"return nothing, of the two RFC 7208 allows before the evaluation is a permanent error."+
			namedPolicies(" The policies that answered nothing are ", f.SPFVoidNames)))
	}
	if f.SPFUnreadIncludes > 0 {
		out = append(out, Unsettled(policiesPulledIn(f.SPFUnreadIncludes)+" could not be read, "+
			"so the lookup counts above are lower bounds and what those policies allow is not established."+
			namedPolicies(" They are ", f.SPFUnreadNames)))
	}

	if f.SPFUsesPTR {
		out = append(out, Observed("The policy uses the ptr mechanism, which RFC 7208 says SHOULD NOT be used: it "+
			"is slow, and several large receivers ignore it."))
	}

	switch {
	case f.DMARCReason == "" && f.DMARCFrom != "" && f.DMARCRecords == 1 && len(f.DMARCDuplicates) > 0:
		out = append(out, Observed("Receivers discard the DMARC records at "+joinNames(f.DMARCDuplicates)+
			", since there is more than one at each, and apply the one at "+f.DMARCFrom+
			"; what it asks for names beneath it is what this report reads."))
	case f.DMARCReason == "" && f.DMARCFrom != "" && f.DMARCRecords == 1:
		out = append(out, Observed("This name publishes no DMARC record of its own, so receivers apply the one at "+
			f.DMARCFrom+", and what it asks for names beneath it is what this report reads."))
	}

	// An absent record and p=none are graded above, and say what they mean
	// there.
	switch {
	case f.DMARCReason != "":
		out = append(out, Unsettled("The DMARC policy was not read: "+f.DMARCReason+"."))
	case f.DMARCPolicy == "quarantine" || f.DMARCPolicy == "reject":
		if f.DMARCPercent > 0 && f.DMARCPercent < 100 {
			out = append(out, Observed("The DMARC policy is p="+f.DMARCPolicy+" for "+strconv.Itoa(f.DMARCPercent)+"% "+
				"of mail, so most failing mail is still delivered. A rollout in progress looks "+
				"like this."))
		} else {
			out = append(out, Observed("The DMARC policy is p="+f.DMARCPolicy+
				", so a receiver is told what to do with mail that fails."))
		}
	}

	// A domain that rejects failing mail from itself and accepts it from every
	// name beneath it. Reported, not graded: whether any subdomain sends mail
	// is not something this can see.
	if f.DMARCRecords == 1 && f.DMARCFrom == "" && f.DMARCSubdomainPolicy != "" && strength(f.DMARCSubdomainPolicy) < strength(f.DMARCPolicy) {
		out = append(out, Observed("Subdomains use sp="+f.DMARCSubdomainPolicy+" rather than p="+f.DMARCPolicy+", "+
			"so failing mail from them is handled "+subdomainHandling(f.DMARCSubdomainPolicy)+
			". A subdomain that sends no mail can still be impersonated."))
	}

	if f.DMARCRecords >= 1 && !f.DMARCReporting {
		out = append(out, Observed("The DMARC record names nowhere to send aggregate reports, which are how a "+
			"domain learns who sends mail as it."))
	}

	out = append(out, describeReporting(f)...)

	switch {
	case f.TLSReportingReason != "":
		out = append(out, Unsettled("Whether the domain publishes a TLS-RPT record was not established: "+
			f.TLSReportingReason+"."))
	case !f.TLSReporting:
		out = append(out, Observed("The domain publishes no TLS-RPT record, so it hears nothing when other servers "+
			"fail to deliver to it over TLS. Nothing is wrong without one."))
	}

	out = append(out, describeMailPath(f)...)
	out = append(out, describeExchangers(f)...)
	if n, ok := mailVersionNote(f.Exchangers); ok {
		out = append(out, n)
	}

	// The limits of the method, from the one place that declares them. A
	// report that wrote its own would drift from the page explaining them, and
	// the sentence a reader is asked to trust would exist in two versions.
	for _, l := range MailStandingLimits() {
		out = append(out, l.Note())
	}

	return out
}

// includeList names the domains a policy pulls in, when there are any.
// namedPolicies ends a sentence with the names it counted, or adds nothing
// where there are none to name.
func namedPolicies(lead string, names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return lead + names[0] + "."
	}
	return lead + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + "."
}

// AppliedDMARCPolicy is the policy a receiver acts on for this name, as RFC 9989
// reads the record: its own where it names one of the three; p=none where the
// tag is missing (§4.7), or where it names something else and rua= names at
// least one reporting address that can be read (§4.10.1); and empty, no DMARC
// processing at all, where it names something else and no such address.
//
// "Can be read" is internal/dmarcreports': a mailto:, http: or https: address
// whose host is a host name. A URI under a scheme that package does not read
// is not counted, so a record relying on one alone reads as having no policy,
// which is the reading that leaves the domain worse off and not better.
//
// Exported because the command line prints it, and a printer reading the
// record its own way is a second chance for a row to say "names no policy"
// above a finding that says p=none.
func (f MailFacts) AppliedDMARCPolicy() string {
	switch {
	case strength(f.DMARCPolicy) > 0:
		return f.DMARCPolicy
	case f.DMARCPolicyUnset:
		return "none"
	case len(f.DMARCReportTo.Destinations) > 0:
		return "none"
	}
	return ""
}

// duplicateNames are the names where more than one DMARC record was found.
// Facts written before porch-mail-v7 counted them in DMARCRecords instead,
// and named no name, so those read as this name.
func duplicateNames(f MailFacts) []string {
	if len(f.DMARCDuplicates) > 0 {
		return f.DMARCDuplicates
	}
	if f.DMARCRecords > 1 {
		return []string{""}
	}
	return nil
}

// duplicateRationale says where the duplicates are and what a receiver
// applies instead, which is what an operator needs to know to tell a record
// to delete from a domain left with no DMARC.
func duplicateRationale(f MailFacts, dups []string) string {
	where := "this name"
	if dups[0] != "" {
		where = joinNames(dups)
	}
	out := "More than one DMARC record is published at " + where + ". RFC 9989 has a receiver discard " +
		"every record at a name that has more than one and look further up, so "
	switch {
	case f.DMARCRecords == 1 && f.DMARCFrom != "":
		return out + "the records there have no effect and receivers apply the one at " + f.DMARCFrom +
			". Delete all but one if they were meant to say something else."
	case f.DMARCReason != "":
		return out + "what receivers apply instead rests on a record above that could not be read."
	}
	return out + "and no name above publishes one they can use, so receivers apply no DMARC at all. " +
		"The domain appears to have DMARC and does not."
}

// joinNames lists names in a sentence.
func joinNames(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// readAsNone says why a record that does not say p=none is read as p=none,
// and nothing where it does say so.
func readAsNone(f MailFacts) string {
	switch {
	case f.DMARCPolicy == "none":
		return ""
	case f.DMARCPolicyUnset:
		return "The record carries no p= tag, and RFC 9989 reads a record without one as p=none. "
	}
	return "The record's p= names no policy RFC 9989 defines, and because it names somewhere to send " +
		"aggregate reports, RFC 9989 has receivers act as though it said p=none. "
}

// strength orders DMARC's three policies from asking nothing to refusing.
func strength(policy string) int {
	switch policy {
	case "none":
		return 1
	case "quarantine":
		return 2
	case "reject":
		return 3
	}
	return 0
}

// subdomainHandling says what an sp= value asks a receiver to do.
func subdomainHandling(sp string) string {
	switch sp {
	case "none":
		return "as though no policy existed"
	case "quarantine":
		return "as suspicious rather than refused"
	case "reject":
		return "by refusing it"
	}
	return "by a policy RFC 7489 does not define"
}

func includeList(includes []string) string {
	if len(includes) == 0 {
		return ""
	}
	if len(includes) == 1 {
		return " It pulls in " + includes[0] + "."
	}

	out := " It pulls in "
	for i, name := range includes {
		switch {
		case i == 0:
			out += name
		case i == len(includes)-1:
			out += " and " + name
		default:
			out += ", " + name
		}
	}
	return out + "."
}

// LimitMailSendsNothing is what a mail report cannot see and did not do, and it
// is true of every one of them.
//
// Stated as a limit rather than left out, for the reason R4 gives about every
// other silence: a report that lists what a domain publishes and says nothing
// about the rest reads as a complete picture of the domain's mail.
//
// It was LimitMailIsDNSOnly, titled "No mail server was contacted", until the
// exchangers could be asked for encryption. That sentence is no longer true of
// every deployment, so it went — see the note inside for the same move made
// once before, when the MTA-STS policy became readable.
var LimitMailSendsNothing = StandingLimit{
	ID:    "mail-sends-nothing",
	Title: "No message was sent",

	// This said "Everything here was read from DNS" and carried a sentence
	// about the MTA-STS policy not being read, until the policy could be read.
	// Both had to go rather than be reworded, and for the reason
	// LimitWebRootOnly gives at length: a standing limit is the same sentence on
	// every report and on the method page, and whether the policy is fetched
	// now differs by deployment — one runs behind proof of control and fetches
	// it, one requires no proof and must not. A single sentence covering both
	// would have been false for one of them, and the false one would have been
	// the reassuring one.
	//
	// So what is true of every mail scan stays here, and what this particular
	// scan read about the policy is said by the report that read it. describeSTS
	// names the reason where there is one.
	Text: "No message was sent: there is no DATA, so nothing is delivered or queued. An " +
		"exchanger inside the domain is asked whether it would relay for a domain it " +
		"does not serve, with an address that cannot exist (RFC 2606), and reset before " +
		"any message; an exchanger run by somebody else is never asked. DANE is checked " +
		"only against presented certificates, DNSSEC is the resolver's word, and DKIM is " +
		"read only under the selectors given.",
}

// MailStandingLimits are true of every mail check this program runs.
func MailStandingLimits() []StandingLimit {
	return []StandingLimit{LimitMailSendsNothing}
}

// describeMailPath says what the domain publishes about where its mail goes and
// how it is protected in transit.
//
// None of it is graded, and the line is the one the rest of this file draws. No
// document calls a particular number of exchangers wrong, and neither MTA-STS
// nor DANE is required by anything — they are two competing answers to the same
// problem, an operator may reasonably deploy either, both, or neither, and a
// scanner marking down the choice would be inventing a threshold (R21).
//
// What is worth saying is what each one is for, and what this scan could not
// see, because the second is the part a reader would otherwise fill in wrongly.
func describeMailPath(f MailFacts) []Note {
	var out []Note

	switch {
	case f.MXReason != "":
		out = append(out, Unsettled("The mail exchangers were not read: "+f.MXReason+
			". Everything below about the mail path is therefore about a list this scan does "+
			"not have."))
		return out

	case f.NullMX:
		// A domain saying it receives no mail is correctly configured without
		// any of the rest, and telling it otherwise would be the clearest case
		// of penalising a right decision (R6).
		out = append(out, Observed("The domain publishes a null MX (RFC 7505): it accepts no mail at all, and senders are told not to try. "+
			"Nothing below about delivery applies."))
		return out

	case !f.MXRead:
		return out

	case len(f.MXHosts) == 0:
		// Whether the name has an address is the DNS check's to read, not this
		// one's, so the sentence holds either way. Until 2026-10-25 it said
		// senders fall back to the address record, of names that had none.
		out = append(out, Observed("The domain publishes no MX record, so senders try the name's own address "+
			"instead (RFC 5321), and where it has none, mail to it cannot be delivered. A domain "+
			"that takes no mail should say so with a null MX."))
		return out
	}

	out = append(out, Observed("Mail for this domain is accepted by "+count(len(f.MXHosts), "host")+": "+
		namedHosts(f.MXHosts)+". Which hosts, and how many, is the operator's choice, so "+
		"it is named rather than graded."))

	out = append(out, describeSTS(f)...)

	// DANE, with the three states kept apart.
	switch {
	case f.DANEAsked == 0 && f.DANEUnread == 0:
		// Nothing was asked, which happens only where there were no hosts —
		// already covered above. Silence rather than a sentence claiming
		// something about a question nobody put.

	case len(f.DANEHosts) == len(f.MXHosts) && f.DANEUnread == 0 && !f.DANEPartial:
		out = append(out, Observed("Every mail exchanger publishes a DANE record, so senders that check them refuse "+
			"a host presenting the wrong certificate. "+daneCheckedSentence(f)))

	case len(f.DANEHosts) > 0:
		out = append(out, Observed("DANE records are published for "+exchangerCount(len(f.DANEHosts), len(f.MXHosts))+
			" — "+namedHosts(f.DANEHosts)+" — and not the rest, so only some deliveries get "+
			"the guarantee. Usually a migration in progress."))

	default:
		out = append(out, Observed("No mail exchanger publishes a DANE record. DANE and MTA-STS solve the same "+
			"problem and neither is required, so this is named rather than graded."))
	}

	if f.DANEUnread > 0 {
		out = append(out, Unsettled("DANE could not be read for "+
			plainCount(f.DANEUnread, "mail exchanger")+", so the sentence above covers only "+
			"the ones that answered."))
	}
	if f.DANEPartial {
		out = append(out, Unsettled("The domain publishes more mail exchangers than this scan checks, so DANE was "+
			"checked for the first few only."))
	}

	return out
}

// describeSTS says what the domain publishes about MTA-STS, and — where the
// policy was read — what it actually says.
//
// The mode is the point. Everything a domain can be said to have done about
// MTA-STS from DNS alone is "announced a policy", and that sentence is true of
// a domain fully protected and of a domain that has been rehearsing for two
// years. Only the file separates them, which is why it is fetched.
//
// Almost none of this is graded, and the reason is the one the rest of the file
// gives. testing mode is the staging position on the way to enforce, exactly as
// p=none is for DMARC and ~all is for SPF, and a scanner marking it down would
// be penalising an operator doing the right thing in the right order (R6).
// What is owed to them is the sentence.
func describeSTS(f MailFacts) []Note {
	var out []Note

	if f.MTASTSReason != "" {
		return append(out, Unsettled("Whether the domain announces an MTA-STS policy was not established: "+
			f.MTASTSReason+"."))
	}
	if f.MTASTSRecords == 0 {
		return append(out, Observed("The domain announces no MTA-STS policy, so a sender that cannot negotiate TLS "+
			"with these hosts may deliver in the clear."))
	}

	if !f.MTASTSPolicyRead {
		// Announced, and what it says is unknown. Unsettled rather than
		// Observed: a reader who takes "a policy is announced" as "the mail
		// path is protected" has completed the sentence in the stronger
		// direction, and this is the kind under which that completion is
		// refused (R4).
		reason := f.MTASTSPolicyReason
		if reason == "" {
			reason = "this scan did not fetch it"
		}
		return append(out, Unsettled("An MTA-STS policy is announced but was not read: "+reason+". From DNS, testing "+
			"and enforce mode look the same, so whether it protects anything is not "+
			"established."))
	}

	switch f.MTASTSMode {
	case "enforce":
		out = append(out, Observed("The MTA-STS policy is in enforce mode: senders that honour it refuse to deliver "+
			"over an unprotected connection. That is where MTA-STS should end up."))

	case "testing":
		// Not graded, and this is the sentence that carries the whole check.
		out = append(out, Observed("The MTA-STS policy is in testing mode, so it is measuring the problem rather than preventing "+
			"it: senders deliver anyway when TLS fails, and send a report. It is not graded."))

	case "none":
		out = append(out, Observed("The MTA-STS policy is in none mode, which RFC 8461 defines as withdrawing it. A "+
			"deliberate teardown looks like this, and so does a forgotten one."))

	case "":
		// Graded above as an invalid policy. Nothing to describe: the finding
		// says it, and a note repeating it would be the same fact twice.
	}

	if f.MTASTSMaxAge > 0 {
		// The number, and nothing compared to it. RFC 8461 recommends a large
		// value and sets no floor a scanner could hold a domain to, so a
		// judgement here would be one this project invented (R21).
		out = append(out, Observed("Senders may cache this policy for "+describeSeconds(f.MTASTSMaxAge)+" "+
			"(max_age). A long cache resists DNS attacks, and is also how long a change "+
			"takes to reach everyone."))
	}

	switch {
	case len(f.MTASTSPolicyMX) == 0:
		// Either graded above, or a none-mode policy where no mx is expected.

	case f.MXReason != "" || !f.MXRead:
		out = append(out, Unsettled("The policy names "+namedHosts(f.MTASTSPolicyMX)+". Whether "+
			"that covers the domain's own mail exchangers was not established, because the MX "+
			"records were not read."))

	case f.MTASTSPolicyMXTruncated:
		// Before "every exchanger is matched": with patterns dropped, an empty
		// list of uncovered hosts means nobody compared, not that all matched.
		out = append(out, Unsettled("The policy names more host patterns than this scan keeps, so whether it covers "+
			"the domain's own mail exchangers was not established."))

	case len(f.MTASTSUncovered) == 0 && len(f.MXHosts) > 0:
		out = append(out, Observed("Every mail exchanger the domain publishes is matched by the policy, so an "+
			"enforcing sender has somewhere to deliver."))

	case len(f.MTASTSUncovered) > 0 && f.MTASTSMode == "testing":
		// The most useful sentence this check produces, and it is a note
		// because in testing mode nothing is broken yet. It will be the day
		// the operator does the thing the mode exists to lead them towards.
		out = append(out, Observed("The policy does not match "+namedHosts(f.MTASTSUncovered)+", which the domain "+
			"publishes as "+plainCount(len(f.MTASTSUncovered), "mail exchanger")+". Nothing "+
			"fails in testing mode, but moving this policy to enforce as it stands would "+
			"refuse mail routed to "+thatHost(len(f.MTASTSUncovered))+"."))

	case len(f.MTASTSUncovered) > 0:
		// enforce is graded; none mode means no sender applies the policy at
		// all, so an uncovered host has no consequence to report.
	}

	return out
}

// describeSeconds writes a cache lifetime the way somebody would say it.
//
// The number in seconds is what the file carries and is what the JSON keeps;
// "1209600 seconds" in a sentence is a number a reader has to do arithmetic on
// to understand, and a report that makes a reader do arithmetic is a report
// they skim.
func describeSeconds(n int) string {
	switch {
	case n%86400 == 0 && n >= 86400:
		return plainCount(n/86400, "day")
	case n%3600 == 0 && n >= 3600:
		return plainCount(n/3600, "hour")
	default:
		return plainCount(n, "second")
	}
}

// exchangerCount writes "two of the four mail exchangers", which is the shape
// this sentence needs and the one count() does not produce: count() pluralises
// by adding an "s", so a noun phrase ending in one comes back doubled.
func exchangerCount(some, all int) string {
	return strconv.Itoa(some) + " of the " + strconv.Itoa(all) + " mail exchangers"
}

// plainCount writes "one mail exchanger" or "3 mail exchangers".
func plainCount(n int, noun string) string {
	if n == 1 {
		return "one " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// describeExchangers says what the exchangers answered when asked for
// encryption, and what could not be established.
//
// A certificate that does not verify is described and not graded: a sender
// delivering opportunistically encrypts without checking it, so it is a fact a
// reader needs rather than an error a document names (R21). Where a document
// does make it one — an enforcing MTA-STS policy — GradeMail grades it. An
// exchanger offering no STARTTLS at all is graded there too, since v5.
func describeExchangers(f MailFacts) []Note {
	var out []Note
	if !f.MXRead || f.MXReason != "" || f.NullMX || len(f.MXHosts) == 0 {
		return out
	}

	if !f.ExchangersContacted {
		reason := f.ExchangersReason
		if reason == "" {
			reason = "this scan did not contact them"
		}
		return append(out, Unsettled("Whether the mail exchangers accept encrypted connections was not measured: "+reason+
			". That needs a conversation with each of them on port 25."))
	}

	var (
		verified, badCertificate, unmeasured []string
		timedOut                             int
	)
	for _, x := range f.Exchangers {
		switch {
		case !x.Measured || (x.Offered && !x.Upgraded):
			unmeasured = append(unmeasured, x.Host+": "+x.Reason)
			if x.ConnectTimedOut {
				timedOut++
			}
		case !x.Offered:
			// Graded, and said by its finding (mail.exchanger-no-starttls).
		case !x.Trusted:
			badCertificate = append(badCertificate, x.Host+" ("+x.CertificateReason+")")
		case !x.NameMatches:
			badCertificate = append(badCertificate, x.Host+" (it does not name that exchanger)")
		default:
			verified = append(verified, x.Host)
		}
	}

	if len(verified) > 0 {
		out = append(out, Observed("STARTTLS is offered by "+namedHosts(verified)+", and the certificate "+
			"presented verifies for the exchanger's own name against this deployment's trust store."))
	}

	if len(badCertificate) > 0 {
		out = append(out, Observed("The certificate presented after STARTTLS does not verify for "+
			strings.Join(badCertificate, "; ")+". Opportunistic senders still encrypt, so "+
			"this is not graded alone, but it makes MTA-STS and DANE fail for "+
			thatHost(len(badCertificate))+"."))
	}

	switch {
	case len(unmeasured) > 0 && timedOut == len(f.Exchangers):
		// Every exchanger, and every one of them the same way: this is the
		// shape a network blocking outbound port 25 produces, and it is said as
		// a likely fact about where the scan ran rather than about the servers
		// (R3d).
		out = append(out, Unsettled("No mail exchanger could be reached on port 25 in time. Many networks block "+
			"outbound port 25, so this most likely describes where this scan ran, not the "+
			"exchangers."))
	case len(unmeasured) > 0:
		out = append(out, Unsettled("For "+plainCount(len(unmeasured), "exchanger")+", whether encrypted "+
			"connections are accepted was not established — "+strings.Join(unmeasured, "; ")+". None of that "+
			"is a refusal."))
	}

	if f.ExchangersPartial {
		out = append(out, Unsettled("The domain publishes more mail exchangers than this scan contacts, so "+
			"only the first few were asked about encryption."))
	}

	out = append(out, describeMailPostQuantum(f)...)
	return append(out, describeDANE(f)...)
}

// daneCheckedSentence says where the answer to "does each binding hold" is.
func daneCheckedSentence(f MailFacts) string {
	if f.ExchangersContacted {
		return "Whether each binding holds is said below, from the certificate each exchanger presented."
	}
	return "Whether each binding holds was not checked: that needs the certificate each exchanger " +
		"presents, and this scan did not contact them."
}

// describeDANE says what each exchanger's DANE records made of the certificate
// it presented.
//
// A failure a sender acts on is graded in GradeMail and not said again here.
// What is left is said: a match; a failure in records the resolver did not
// report validated, which a sender applying RFC 7672 ignores; records no sender
// uses for SMTP; and what could not be established.
func describeDANE(f MailFacts) []Note {
	var (
		out                                          []Note
		matched, matchedUnvalidated, ignored, unused []string
		open                                         []string
	)
	for _, b := range f.DANEBindings {
		switch b.Outcome {
		case DANEMatched:
			matched = append(matched, b.Host)
			if !b.Validated {
				matchedUnvalidated = append(matchedUnvalidated, b.Host)
			}
		case DANEMismatched, DANENoSTARTTLS:
			if !b.Validated {
				ignored = append(ignored, b.Host+" ("+daneFailure(b)+")")
			}
		case DANENoUsableRecords:
			unused = append(unused, b.Host)
		default:
			open = append(open, b.Host+": "+b.Reason)
		}
	}

	if len(matched) > 0 {
		out = append(out, Observed("The certificate presented by "+namedHosts(matched)+" matches the "+
			"DANE records published for "+thatHost(len(matched))+", so a sender applying DANE delivers there."))
	}
	if len(matchedUnvalidated) > 0 {
		out = append(out, Unsettled("The resolver did not report the DANE records of "+namedHosts(matchedUnvalidated)+
			" validated. Senders apply DANE only to validated records, so whether these "+
			"protect anything is not established."))
	}
	if len(ignored) > 0 {
		out = append(out, Observed("The DANE records do not hold for "+strings.Join(ignored, "; ")+". The resolver "+
			"did not report them validated, so this is named rather than graded; if the zone "+
			"is signed, mail there is being held."))
	}
	if len(unused) > 0 {
		out = append(out, Observed("None of the DANE records for "+namedHosts(unused)+" is usable for SMTP under "+
			"RFC 7672, so DANE authenticates nothing there and senders encrypt without "+
			"checking the certificate."))
	}
	if len(open) > 0 {
		out = append(out, Unsettled("Whether the DANE records hold was not established for "+
			strings.Join(open, "; ")+"."))
	}
	return out
}

// daneFailure is the phrase for a binding that does not hold.
func daneFailure(b DANEBinding) string {
	if b.Outcome == DANENoSTARTTLS {
		return "it does not offer STARTTLS"
	}
	return b.Reason
}

// thatHost agrees with a count that has already been written out.
func thatHost(n int) string {
	if n == 1 {
		return "that host"
	}
	return "those hosts"
}

// DKIMKey is what one selector held, reduced to what a report may say.
//
// Named records whether the operator gave this selector or whether it came from
// a provider's documentation, because it decides what an absence means. Nothing
// at a selector somebody named is worth saying — they said it should be there.
// Nothing at one of several provider defaults says only that this name holds
// nothing.
type DKIMKey struct {
	Selector string `json:"selector"`
	Named    bool   `json:"named"`

	Found  bool   `json:"found"`
	Reason string `json:"reason,omitempty"`

	// Describes is how the key is written in a report: "RSA 2048", "Ed25519",
	// "revoked". Rendered where the record was read rather than here, so a
	// report and the JSON say the same words.
	Describes string `json:"describes,omitempty"`

	Bits    int  `json:"bits,omitempty"`
	Revoked bool `json:"revoked,omitempty"`
	Testing bool `json:"testing,omitempty"`

	// Weak is true for an RSA key under the floor RFC 8301 sets, which is a
	// key a verifier is entitled to treat as insecure.
	Weak bool `json:"weak,omitempty"`
}

// describeReporting says where the aggregate reports go, and what was
// established about the places outside this domain.
//
// The destinations are named rather than counted for the same reason the mail
// exchangers are: a reader's next action depends on which vendor it is. The
// mailbox beside each domain is printed only where the caller asked for it —
// see mailscan.Scanner.ShowReportAddresses — and its absence changes nothing
// here, because everything below is about domains.
func describeReporting(f MailFacts) []Note {
	var out []Note

	dest := f.DMARCReportTo
	if !dest.Asked || len(dest.Destinations) == 0 {
		return nil
	}

	inside, outside := reportDestinations(dest)
	switch {
	case len(outside) == 0:
		out = append(out, Observed("Aggregate reports go to "+namedHosts(inside)+", inside this domain, so no "+
			"outside destination had to agree to receive them."))
	default:
		line := "Aggregate reports go to " + namedHosts(outside) + ", outside this domain"
		if len(inside) > 0 {
			line += ", and to " + namedHosts(inside) + " inside it"
		}
		out = append(out, Observed(line+". RFC 7489 §7.1 requires each destination outside the domain to publish a "+
			"record accepting them, and this check asked each one. A destination under this "+
			"domain counts as inside it."))
	}

	// A destination nothing could be established about is not a destination
	// that refused, and the two send an operator to opposite places (R4).
	if unread := dest.Unread(); len(unread) > 0 {
		out = append(out, Unsettled("Whether "+namedHosts(unread)+" accepts reports about this domain could not be "+
			"read, so nothing here says whether those reports arrive."))
	}

	if dest.Dropped > 0 {
		out = append(out, Observed("The record names "+count(dest.Dropped, "further report address")+" this check "+
			"did not read, either past its limit or not a URI. Nothing above covers "+
			themIt(dest.Dropped)+"."))
	}
	return out
}

// reportDestinations splits the places named into the ones this domain owns
// and the ones it does not.
func reportDestinations(f dmarcreports.Found) (inside, outside []string) {
	seenIn, seenOut := map[string]bool{}, map[string]bool{}
	for _, d := range f.Destinations {
		switch {
		case d.External && !seenOut[d.Domain]:
			seenOut[d.Domain] = true
			outside = append(outside, d.Domain)
		case !d.External && !seenIn[d.Domain]:
			seenIn[d.Domain] = true
			inside = append(inside, d.Domain)
		}
	}
	slices.Sort(inside)
	slices.Sort(outside)
	return inside, outside
}

// wasWere agrees with a count, so a sentence naming one domain does not read
// as a sentence naming three.
func wasWere(n int) string {
	if n == 1 {
		return "it has"
	}
	return "they have"
}

// themIt is the same agreement for what a sentence points back at.
func themIt(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// whereSelectorsAre is the sentence that turns "name your selectors" into
// something a reader can act on.
//
// Both notes that ask for them used to stop at asking, which is advice nobody
// can follow: a selector is not a thing most operators have heard of, and the
// report was telling them to supply one without saying what one is or where
// theirs lives. A scanner that names a gap and not the way to close it has
// described a problem and left it there.
//
// The s= tag is the reliable answer and it is the one nobody thinks of. Every
// message the domain signs carries the selector it was signed under, in the
// header, in plain text — so an operator with a sent message has their own
// answer in front of them whatever their provider's documentation says. The
// zone is named second because somebody who published the record may still
// have it, and the provider third because it is the one that is wrong when a
// domain has moved.
const whereSelectorsAre = " A selector is the s= tag in the DKIM-Signature header of mail this domain " +
	"sent, and the first label of <selector>._domainkey under the domain."

// describeDKIM says what looking under a set of selectors found, and — the part
// that matters most — what it did not look under.
//
// DKIM is the one record here where silence is unavoidable. DNS cannot list
// what is beneath a name, so a scan is only ever told where to look, and a
// report that said "no DKIM" would be stating something no scan of this kind
// can establish. Everything below therefore names the selectors it tried.
func describeDKIM(f MailFacts) []Note {
	var out []Note

	if !f.DKIMLooked {
		out = append(out, Unsettled("DKIM was not checked: DNS cannot list selectors, so a scan has to be told them. "+
			"Name your selectors to have them read; until then this report says nothing "+
			"about DKIM."+whereSelectorsAre))
		return out
	}

	var (
		found, named, missing []string
		unread                int
	)
	for _, k := range f.DKIMKeys {
		switch {
		case k.Reason != "":
			unread++
		case k.Found:
			found = append(found, k.Selector+" ("+k.Describes+")")
		case k.Named:
			named = append(named, k.Selector)
		default:
			missing = append(missing, k.Selector)
		}
	}

	if len(found) > 0 {
		out = append(out, Observed("Signing keys were found at "+namedHosts(found)+"."))
	}

	// A selector the operator named and which holds nothing is worth saying:
	// they said it should be there.
	if len(named) > 0 {
		out = append(out, Observed("No key is published at "+namedHosts(named)+", which you named. Mail signed "+
			"under a selector with no key cannot be verified, so it counts as unsigned."))
	}

	// A provider default that holds nothing is not a finding about the domain.
	if len(missing) > 0 && len(found) == 0 {
		out = append(out, Unsettled("None of the selectors tried holds a key: "+namedHosts(missing)+". These are "+
			"names mail providers document, not names this domain has to use, so this does "+
			"not mean the domain publishes no key. Name your own selectors to settle it."+
			whereSelectorsAre))
	}

	if unread > 0 {
		out = append(out, Unsettled(plainCount(unread, "selector")+" could not be read, so the "+
			"sentences above cover only the ones that answered."))
	}

	// Reported and not graded: a key left in testing after a rollout is a
	// common state and no document calls it an error, but a verifier is told
	// not to act on a failure under one — so a domain that thinks it is
	// protected is not.
	for _, k := range f.DKIMKeys {
		if k.Found && k.Testing {
			out = append(out, Observed("The key at "+k.Selector+" is marked testing (t=y). RFC 6376 tells verifiers not "+
				"to reject on a failure under a testing key, so it protects nothing yet."))
		}
		if k.Found && k.Revoked {
			out = append(out, Observed("The key at "+k.Selector+" is revoked: its record has an empty key, which RFC "+
				"6376 defines as withdrawn. Listed because a selector revoked by accident looks "+
				"the same."))
		}
	}

	return out
}

// atLeast is the words a lower bound needs in front of it.
func atLeast(bound bool) string {
	if bound {
		return "at least "
	}
	return ""
}

// policiesPulledIn opens the sentence about included policies nobody could read.
func policiesPulledIn(n int) string {
	if n == 1 {
		return "One policy this one pulls in"
	}
	return strconv.Itoa(n) + " policies this one pulls in"
}
