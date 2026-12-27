// Package mailscan reads what a domain publishes about its mail and grades it.
//
// Almost everything here comes out of a DNS lookup: the sender policy and what
// it costs a receiver to evaluate, the DMARC instruction, whether the domain
// asks for reports when transport security fails, which hosts accept its mail,
// and what those hosts publish about protecting it in transit. No message is
// composed or sent, and nothing that would change state at the other end is
// attempted. That is a property of what these
// records are rather than a restraint applied to them: the queries go to the
// resolver this machine already asks about every target, and the domain being
// examined learns nothing at all.
//
// # The one exception, and what it is fenced with
//
// An MTA-STS policy is announced in DNS and served as a file over HTTPS. The
// record says a policy exists; only the file says what it is, and the difference
// between a policy in testing mode and one in enforce mode is the difference
// between measuring the problem and preventing it. For the whole life of this
// check a report could say a policy was announced and nothing more, and an
// operator who left a rollout in testing mode two years ago had the appearance
// of protection and none of it.
//
// So the policy is fetched, under four conditions, and ReadSTSPolicy is off
// until a caller says otherwise:
//
//   - **Only where the domain announces one.** No record, no request. The
//     record is the zone saying *there is a policy at that address*, which is
//     what makes reading it an instruction being followed rather than an
//     address being tried (N7).
//   - **Only where control of the domain has been proven.** The same condition
//     the web check reads a page under, and the same reason: the request goes to
//     a host in an estate the person asking has shown is theirs.
//   - **One address, fixed by RFC 8461.** No path is constructed, no redirect
//     is followed, and the certificate must verify.
//   - **Not a mail server.** mta-sts.<domain> on port 443 is a web host, and
//     nothing is sent to it but one GET.
//
// See internal/mtasts, and N13 for the argument.
//
// # The exchangers themselves
//
// Whether an exchanger accepts STARTTLS, and what certificate it presents, is
// asked in one SMTP conversation with each: the greeting, EHLO, STARTTLS, the TLS
// handshake, QUIT. No sender, recipient or message is ever named, so nothing is
// delivered and nothing at the other end changes. ReadExchangers is off until a
// caller sets it — the command line does, and a service does exactly where it
// requires proof of control — and only the exchangers the domain's own MX
// records name are asked, at most maxExchangers of them. See internal/smtptls.
//
// # What is deliberately not here
//
// **Discovering a DKIM selector.** A key lives at <selector>._domainkey.<domain>
// and DNS offers no query for what is beneath a name, so there is no set to
// find. Keys are read under selectors this scan is told to look under — the
// operator's own, and the ones mail providers document for their own service —
// and a report names every selector it tried. "These names hold nothing" is
// never rendered as "this domain publishes no key" (R4). See internal/dkim.
//
// **The MTA-STS policy, where a deployment does not fetch it.** Reading the
// policy is one HTTPS request and runs only behind proof of control, so a
// deployment configured without proof reads the record and stops there. What
// such a report says is that a policy is announced and that what it says was not
// read — never the stronger reading, which is the one a reader supplies for
// themselves if nobody stops them.
//
// **Whether a DANE binding is correct, where no exchanger was contacted.** The
// TLSA records are read either way. Checking that one matches needs the
// certificate the exchanger presents, so it is checked exactly where the
// exchangers are asked for STARTTLS (see readExchangerTLS and internal/dane).
package mailscan

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/porch/internal/budget"
	danecheck "github.com/denyfirst/porch/internal/dane"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/display"
	"github.com/denyfirst/porch/internal/dkim"
	"github.com/denyfirst/porch/internal/dmarcreports"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/exclusion"
	"github.com/denyfirst/porch/internal/mailports"
	"github.com/denyfirst/porch/internal/mtasts"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/smtptls"
	"github.com/denyfirst/porch/internal/spf"
	"github.com/denyfirst/porch/internal/verify"
)

const (
	// dmarcPrefix is where a DMARC policy lives, beneath the domain.
	dmarcPrefix = "_dmarc."

	// tlsReportPrefix is where a TLS-RPT record lives.
	tlsReportPrefix = "_smtp._tls."

	// stsPrefix is where the record announcing an MTA-STS policy lives.
	//
	// The record, not the policy. RFC 8461 puts the policy itself in a file at
	// mta-sts.<domain>, which is fetched where the deployment is allowed to and
	// reported as unread where it is not (N13). Reading the record first is not
	// only ordering: no record means no request, and the record is what makes
	// the request an instruction from the zone rather than an address tried.
	stsPrefix = "_mta-sts."

	// danePrefix is where DANE for SMTP lives, beneath each exchanger.
	danePrefix = "_25._tcp."

	// maxExchangers bounds how many hosts are looked up for DANE.
	//
	// One lookup each, and the list is written by whoever is being measured. A
	// domain publishing four hundred exchangers would otherwise decide how many
	// questions this scan asks.
	maxExchangers = 8

	// maxTagLength bounds one value read out of a record. These come from a
	// zone the scanned party controls, so they are chosen by whoever is being
	// measured.
	maxTagLength = 256

	// maxRecordShown bounds a whole record carried into a report for its
	// owner. Long enough for any SPF record a receiver would still evaluate,
	// short enough that a zone cannot make a report of one row.
	maxRecordShown = 1024
)

// Resolver is the lookup this check needs, and the only one.
//
// An interface for the reason internal/verify's is: a test has to be able to
// answer without a network, or the only thing exercised is whichever zone the
// machine running the tests happens to reach. *dnsclient.Client satisfies it as
// it stands.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) (dnsclient.TXTAnswer, error)
	LookupMX(ctx context.Context, name string) (dnsclient.MXAnswer, error)
	LookupTLSA(ctx context.Context, name string) (dnsclient.TLSAAnswer, error)
	LookupCNAME(ctx context.Context, name string) (dnsclient.ZoneAnswer, error)
}

// PolicyFetcher reads the MTA-STS policy file for a domain.
//
// No error in the signature, deliberately. A policy that could not be fetched
// and a domain with no policy are different answers, and an implementation that
// returned the first as an error would eventually be called by somebody who
// treated the zero value as the second (R4). The reason travels inside.
type PolicyFetcher interface {
	Fetch(ctx context.Context, domain string) mtasts.Policy
}

// ExchangerProber holds one conversation with one exchanger.
//
// No error in the signature, for the reason PolicyFetcher has none: an
// exchanger that could not be measured and one that offers no encryption are
// different answers, and the reason travels inside.
type ExchangerProber interface {
	Probe(ctx context.Context, host string) smtptls.Result
}

// RelayProber also asks whether an exchanger forwards mail for a domain it
// does not serve. internal/smtptls is one.
//
// Optional, and asked for by type assertion, so that a prober which cannot ask
// leaves the question unasked rather than being refused — and so that the
// question is put to one kind of exchanger only, which is the whole of the
// rule: an exchanger inside the domain being checked is the operator's own
// server, and one belonging to a provider is not.
type RelayProber interface {
	ProbeRelay(ctx context.Context, host string) smtptls.Result
}

// LegacyProber also asks an exchanger, in a second conversation, whether it
// negotiates TLS 1.1 or older. internal/smtptls is one.
type LegacyProber interface {
	ProbeLegacy(ctx context.Context, host string) smtptls.Legacy
}

// ClientPortProber asks one host on the ports a mail program connects to.
// internal/mailports is one.
type ClientPortProber interface {
	Probe(ctx context.Context, host string) []mailports.Answer
}

// SRVResolver also reads where a domain says its services answer. Optional and
// asked for by type assertion, as RelayProber is: a resolver without it leaves
// the exchangers as the only servers known.
type SRVResolver interface {
	LookupSRV(ctx context.Context, name string) (dnsclient.SRVAnswer, error)
}

// Scanner measures one domain's mail policy. The zero value is usable.
type Scanner struct {
	// Resolver asks the questions. Nil means one reading this machine's own
	// configuration, which is what every other check here uses.
	Resolver Resolver

	// Verify is the proof of control this deployment requires before it will
	// scan a name. Nil means none is required, which is what the command line
	// wants and what a service must not have.
	Verify *verify.Scope

	// ReadSTSPolicy asks for the MTA-STS policy file to be fetched, where the
	// domain announces one.
	//
	// False by default, which is the behaviour this check had for its whole life
	// and the safe thing for an unset field to mean. What a true here buys is
	// the one fact DNS cannot carry: whether the policy enforces or is only
	// rehearsing. What it costs is one HTTPS request to mta-sts.<domain> — not a
	// mail server, and not a path this program invented.
	//
	// A caller sets this where control of the domain has been proven and
	// nowhere else. It is a separate field from Verify rather than derived from
	// it, because the two answer different questions: Verify says whose estate
	// this is, and this says whether this deployment fetches files at all. A
	// service ties them together (see internal/httpapi); the command line sets
	// this for every domain it checks, because it checks none that has not
	// been proven to it (N9), and the fetch leaves from the operator's own
	// address — the same argument webscan.ReadMarkup rests on.
	ReadSTSPolicy bool

	// STS fetches the policy. Nil means internal/mtasts, dialling through the
	// guard that refuses private and reserved destinations.
	//
	// An interface for the reason Resolver is one: a test that could not answer
	// without a network would exercise whichever domain the machine running the
	// tests happens to reach.
	STS PolicyFetcher

	// Roots is the trust store the policy fetch is judged against. Nil means
	// the system store.
	//
	// Here because this check now verifies a certificate, which it did not
	// before, and R7 says a verdict must not depend on which platform ran it.
	// A service that resolved its own store, checked it was not empty and
	// refused to start without one has to be able to hand over the store it
	// resolved — the field the web check was missing for a while, for the same
	// reason and with the same consequence.
	Roots *x509.CertPool

	// ReadExchangers asks each exchanger the domain names whether it accepts an
	// encrypted connection, and what certificate it presents.
	//
	// False by default, for the reason ReadSTSPolicy is. What a true here buys
	// is the fact the rest of the mail path depends on: an MTA-STS policy in
	// enforce mode and a DANE record both promise that delivery is encrypted,
	// and only the exchanger can say whether it keeps the promise. What it
	// costs is one short SMTP conversation per exchanger on port 25 — a hello,
	// a request for encryption, a goodbye, and no sender, recipient or message.
	//
	// The command line sets it; a service sets it where control of the domain
	// has been proven. See internal/smtptls.
	ReadExchangers bool

	// ClientPorts asks the domain's own mail servers on the ports people's
	// mail programs use, on the condition ReadExchangers is asked on. Nil means
	// internal/mailports, with Roots and HeloName; and nobody is asked where
	// Exchangers is given and this is not, so that a caller that brought its
	// own way to one of the two does not reach a network by the other.
	ClientPorts ClientPortProber

	// Exchangers asks them. Nil means internal/smtptls, judging certificates
	// against Roots and giving HeloName.
	Exchangers ExchangerProber

	// HeloName is the name given to an exchanger with EHLO. Empty means this
	// machine's own, chosen the way RFC 5321 says; see internal/smtptls.
	HeloName string

	// DKIMSelectors are the names to look for signing keys under.
	//
	// Empty looks for none, and that is the default. DNS cannot list what is
	// beneath a name, so there is no set to discover: a selector is either one
	// the operator named or one a provider documents, and either way somebody
	// has to say. See internal/dkim.
	DKIMSelectors []dkim.Selector

	// ShowReportAddresses prints the mailboxes a DMARC record asks for reports
	// at, rather than only the domains they are at.
	//
	// False by default, which is the safe thing for an unset field to mean. A
	// domain is not a person and a mailbox is: a deployment that scans names
	// nobody proved anything about would otherwise carry somebody's address
	// into a report a stranger asked for.
	//
	// Nothing about the finding depends on it. Whether an external destination
	// has agreed to receive reports (RFC 7489 §7.1) is a question about
	// domains, so it is answered and reported either way — this decides only
	// whether the address beside the domain is printed.
	//
	// The command line sets it, because it runs on the operator's own machine;
	// a service sets it where control of the domain has been proven. The same
	// argument, and the same two callers, as ReadSTSPolicy and ReadExchangers.
	ShowReportAddresses bool

	// ShowRecords carries the SPF, DMARC and TLS-RPT records as the zone
	// publishes them, beside the rows this program writes from them.
	//
	// The same callers and the same condition as ShowReportAddresses: a
	// report read by the person the domain belongs to. A record's text is
	// chosen by whoever is being measured, and two of these carry mailboxes,
	// so a stranger's report prints only what this program wrote from them.
	ShowRecords bool

	// Now supplies the current time, so a duration is reproducible in tests.
	Now func() time.Time
}

// Result is one domain, measured and graded.
type Result struct {
	Domain string `json:"domain"`

	// Policy names the rule set behind every verdict here. Never the TLS or
	// web rule set: these are different questions over different evidence.
	Policy string `json:"policy"`

	// Verdict is the worst of everything below. Empty means nothing was
	// graded, which is not the same as nothing being wrong.
	Verdict policy.Verdict `json:"verdict,omitempty"`

	Findings []policy.Finding `json:"findings,omitempty"`
	Notes    []policy.Note    `json:"notes,omitempty"`

	// Withheld says why no verdict was given where something was measured,
	// as policy.MailFinding does.
	Withheld string `json:"withheld,omitempty"`

	// Unanswered are the questions whose rules fell silent for what was not
	// read or reached, as policy.MailFinding says them.
	Unanswered []policy.Concern `json:"unanswered,omitempty"`

	// Observed is what the lookups established, kept so a reader can check a
	// verdict against the evidence rather than taking it on trust.
	Observed *policy.MailFacts `json:"observed,omitempty"`

	// Lock is the three records of a domain that sends no mail, where nothing
	// published says this one does. Nil otherwise.
	Lock *policy.MailLock `json:"lock,omitempty"`

	Duration time.Duration `json:"duration"`
}

// Scan reads one domain's mail policy.
//
// An error means the domain was refused before anything was looked up. A domain
// with no records is not an error: it is a result with notes saying what is not
// published, which is a different thing and is reported as one.
func (s *Scanner) Scan(ctx context.Context, domain string) (*Result, error) {
	started := s.now()

	// An address becomes a domain here, at the edge, and the local part is
	// gone before anything else in this function can see it. See DropLocalPart.
	domain, _ = DropLocalPart(domain)

	domain = fold(domain)
	if err := CheckDomain(domain); err != nil {
		return nil, err
	}

	// The same three sources of authority the other checks ask, in the same
	// order and for the same reasons (N8, N6, N9). Asked here rather than in
	// whatever calls this, so they hold for the command line and for entry
	// points not written yet.
	if exclusion.Covers(domain) {
		return nil, exclusion.ErrRefused
	}
	if demo.Refusal(domain) {
		return nil, demo.ErrNotATarget
	}
	if s.Verify != nil {
		// AnyPort, not HTTPOnly, and the difference is the whole of it. A
		// file served at /.well-known proves control of one host's web
		// surface; it says nothing about the zone's MX, its DMARC record or
		// its sender policy, and this check reads none of those over HTTP.
		// Only the zone proof authorises a question about the zone.
		if err := s.Verify.Covers(ctx, domain, verify.AnyPort); err != nil {
			return nil, err
		}
	}

	resolver := s.Resolver
	if resolver == nil || isNilClient(resolver) {
		resolver = &dnsclient.Client{}
	}

	facts := policy.MailFacts{}
	s.readSPF(ctx, resolver, domain, &facts)
	s.readDMARC(ctx, resolver, domain, &facts)
	s.readTLSReporting(ctx, resolver, domain, &facts)
	s.readExchangers(ctx, resolver, domain, &facts)
	dane := s.readTransportSecurity(ctx, resolver, domain, &facts)
	s.readDKIM(ctx, resolver, domain, &facts)
	// Last, because it is the slowest thing asked and the one step that stops
	// short of the deadline. Asked before the signing keys, it left them the
	// two seconds it kept back, and a slow resolver then took the report past
	// the deadline anyway (audit 2026-10-05, F11).
	// Beside each other, and each into its own place: one waits on a network
	// that drops port 25, and the other should not wait for that.
	var clients clientPorts
	var asking sync.WaitGroup
	exchangers := facts.MXHosts
	asking.Go(func() { clients = s.readClientPorts(ctx, resolver, domain, exchangers) })
	s.readExchangerTLS(ctx, domain, &facts, dane)
	asking.Wait()
	facts.ClientHosts, facts.ClientElsewhere = clients.hosts, clients.elsewhere
	facts.ClientPorts, facts.ClientPortsReason = clients.ports, clients.reason
	facts.ClientPortsLine = policy.ClientPortsLine(facts)

	graded := policy.GradeMail(facts)

	return &Result{
		Domain:     domain,
		Policy:     policy.MailVersion,
		Verdict:    graded.Verdict,
		Findings:   graded.Findings,
		Notes:      graded.Notes,
		Withheld:   graded.Withheld,
		Unanswered: graded.Unanswered,
		Observed:   &facts,
		Lock:       policy.LockForNoMail(facts),
		Duration:   s.now().Sub(started),
	}, nil
}

// readSPF walks the sender policy and records what it costs.
func (s *Scanner) readSPF(ctx context.Context, r Resolver, domain string, facts *policy.MailFacts) {
	got := spf.Check(ctx, txtAdapter{r}, domain)

	facts.SPFRecords = got.Records
	facts.SPFAll = string(got.All)
	facts.SPFLookups = got.Lookups
	facts.SPFLookupLimit = got.LookupLimit
	facts.SPFVoidLookups = got.VoidLookups
	facts.SPFLookupsAtLeast = got.LookupsAtLeast
	facts.SPFUnreadIncludes = got.Unread
	facts.SPFVoidLimit = got.VoidLimit
	facts.SPFUsesPTR = got.UsesPTR
	facts.SPFNobody = got.Nobody
	facts.SPFIncludes = got.Includes
	facts.SPFVoidNames = got.VoidNames
	facts.SPFUnreadNames = got.UnreadNames
	facts.SPFReason = got.Reason
	if s.ShowRecords {
		facts.SPFRecord = display.Mark(boundRecord(got.Raw))
	}
}

// readDMARC reads the policy at _dmarc, if there is one.
func (s *Scanner) readDMARC(ctx context.Context, r Resolver, domain string, facts *policy.MailFacts) {
	records, err := dmarcAt(ctx, r, domain)
	if err != nil {
		// Only the shape of the failure: the underlying error names resolvers
		// and addresses (I6).
		facts.DMARCReason = "the DMARC record could not be read"
		return
	}

	// Several records at one name are discarded, all of them, and the walk
	// goes on upward as though the name had none (RFC 9989 §4.10 steps 2 and
	// 6). Until porch-mail-v7 the scan stopped at them and the domain read as
	// having no policy, which is what RFC 7489 §6.6.3 said; a subdomain with
	// two records under a parent at p=reject was graded as unprotected when
	// RFC 9989 applies the parent's policy to it. The names are kept, because
	// the records the domain wrote having no effect is itself the finding.
	at := domain
	if len(records) > 1 {
		facts.DMARCDuplicates = append(facts.DMARCDuplicates, domain)
		records = nil
	}

	// A name with no record of its own is covered by the nearest one above
	// it, which is where a receiver looks (RFC 9989 §4.10.1). Without this a
	// subdomain under a domain at p=reject read as having no DMARC at all, and
	// since porch-mail-v5 that is a finding. Walked label by label, as RFC
	// 9989 §4.10 walks it: up to and including the top-level domain, which a
	// public suffix operator may publish a policy for (§4.10.1 lists the PSD
	// last), and from no more than seven labels, so that a name of any length
	// costs at most eight questions. A name that could not be read stops the
	// walk and is said: an unread record is not an absent one (R4).
	if len(records) == 0 {
		for _, name := range dmarcWalk(domain) {
			found, err := dmarcAt(ctx, r, name)
			if err != nil {
				facts.DMARCReason = "the DMARC record of " + name + ", which would apply to this name, could not be read"
				return
			}
			if len(found) > 1 {
				facts.DMARCDuplicates = append(facts.DMARCDuplicates, name)
				continue
			}
			if len(found) == 1 {
				at, records = name, found
				facts.DMARCFrom = name
				break
			}
		}
	}
	facts.DMARCRecords = len(records)

	if len(records) != 1 {
		// None applies: graded as absent, or as duplicates where that is why.
		// Either way there is no policy to read, so nothing below applies.
		return
	}

	// 100 unless the record says otherwise, which is what RFC 7489 specifies
	// and is worth stating: a reader seeing "0%" in a report where the record
	// carried no pct= would be reading this program's default rather than the
	// domain's policy.
	facts.DMARCPercent = 100
	if s.ShowRecords {
		facts.DMARCRecord = display.Mark(boundRecord(records[0]))
	}

	var rua, policyTag, subdomainTag string
	policySet := false
	for _, tag := range strings.Split(records[0], ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(tag), "=")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = bound(strings.TrimSpace(value))

		switch name {
		case "p":
			policyTag = strings.ToLower(value)
			policySet = true
		case "pct":
			if n, err := strconv.Atoi(value); err == nil && n >= 0 && n <= 100 {
				facts.DMARCPercent = n
			}
		case "sp":
			subdomainTag = strings.ToLower(value)
			facts.DMARCSubdomainPolicy = display.Mark(subdomainTag)
		case "rua":
			rua = value
		}
	}

	// What the record asks of this name. Its own p= where the record is its
	// own; a record above it asks with sp= where it sets one and with p=
	// where it does not (RFC 9989 §4.10.1).
	//
	// Whether the tag that answers is there at all is kept beside it, because
	// RFC 9989 reads a missing p= and a p= it does not define differently:
	// the first as p=none (§4.7), the second as p=none only where rua= names
	// somewhere usable (§4.10.1). Both leave DMARCPolicy empty or unknown, so
	// the grade could not tell them apart from the policy alone.
	facts.DMARCPolicy = policyTag
	facts.DMARCPolicyUnset = !policySet
	if facts.DMARCFrom != "" && subdomainTag != "" {
		facts.DMARCPolicy = subdomainTag
		facts.DMARCPolicyUnset = false
	}

	// Where the reports go, and whether the places named have agreed to
	// receive them.
	//
	// Read rather than reduced to a boolean, which is what this was until
	// 2026-09-28. The boolean answered "are reports asked for" and threw away
	// the question underneath it: RFC 7489 §7.1 forbids a receiver from
	// sending reports to a destination outside the domain until that
	// destination publishes a record agreeing to it, so a domain pointing at a
	// vendor with no such record gets nothing while its own DNS looks correct.
	facts.DMARCReporting = rua != ""
	if rua != "" {
		// About the domain the record belongs to, which is the one whose
		// reports they are.
		found := dmarcreports.Verify(ctx, txtOnly{r}, at, dmarcreports.Read(at, rua))
		if !s.ShowReportAddresses {
			found = found.WithoutMailboxes()
		}
		facts.DMARCReportTo = found
	}
}

// dmarcWalk is the names above domain that RFC 9989 §4.10 asks, nearest
// first.
//
// Each parent in turn, ending at the top-level domain (§4.10 step 7: "until
// ... there are no more labels remaining"). A name of more than eight labels
// does not start at its parent but at its last seven (§4.10 step 4, §4.10.1),
// so that, with the question at the name itself, no name makes this ask more
// than eight times. Until porch-mail-v7 the walk stopped below the top-level
// domain and after five names.
func dmarcWalk(domain string) []string {
	labels := strings.Split(domain, ".")
	first := 1
	if len(labels) > 8 {
		first = len(labels) - 7
	}
	var out []string
	for i := first; i < len(labels); i++ {
		if name := strings.Join(labels[i:], "."); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// dmarcAt reads the DMARC records published for one name. A name that does not
// exist is a name with none, which is a fact rather than a failure to look.
func dmarcAt(ctx context.Context, r Resolver, name string) ([]string, error) {
	answer, err := r.LookupTXT(ctx, dmarcPrefix+name)
	if err != nil {
		return nil, err
	}
	var records []string
	for _, v := range answer.Values {
		if isDMARC(v) {
			records = append(records, v)
		}
	}
	return records, nil
}

// txtOnly gives internal/dmarcreports the one lookup it asks for.
type txtOnly struct{ r Resolver }

func (t txtOnly) LookupTXT(ctx context.Context, name string) ([]string, error) {
	answer, err := t.r.LookupTXT(ctx, name)
	if err != nil {
		return nil, err
	}
	return answer.Values, nil
}

// readTLSReporting asks whether the domain wants to hear about failed delivery
// over an encrypted connection.
func (s *Scanner) readTLSReporting(ctx context.Context, r Resolver, domain string, facts *policy.MailFacts) {
	answer, err := r.LookupTXT(ctx, tlsReportPrefix+domain)
	if err != nil {
		// Unknown, not absent. Until 2026-10-25 this returned in silence and
		// the report said the domain publishes no record, which is a claim
		// about the domain made from a failure of this scan (R4).
		facts.TLSReportingReason = "the TLS-RPT record could not be read"
		return
	}

	for _, v := range answer.Values {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "v=tlsrptv1") {
			facts.TLSReporting = true
			if s.ShowRecords {
				facts.TLSRPTRecord = display.Mark(boundRecord(v))
			}
			return
		}
	}
}

// txtAdapter gives internal/spf the narrow lookup it asks for.
//
// Here rather than in spf, for the reason internal/verify's adapter lives in
// dnsclient: a package that walks a policy should be readable without reading a
// DNS client, and the shape it needs is three values rather than an answer
// type it would have to know about.
type txtAdapter struct{ client Resolver }

func (a txtAdapter) LookupTXT(ctx context.Context, name string) ([]string, bool, error) {
	answer, err := a.client.LookupTXT(ctx, name)
	if err != nil {
		return nil, answer.Existed, err
	}
	return answer.Values, answer.Existed, nil
}

// isDMARC reports whether a TXT value announces itself as a DMARC record.
//
// The version tag must be the first thing in the record, as RFC 7489 requires,
// and is compared case-insensitively. A record that merely mentions DMARC in
// passing is not one.
func isDMARC(value string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(value), ";")
	name, tag, ok := strings.Cut(strings.TrimSpace(first), "=")
	return ok &&
		strings.EqualFold(strings.TrimSpace(name), "v") &&
		strings.EqualFold(strings.TrimSpace(tag), "DMARC1")
}

// CheckDomain refuses anything that is not a bare domain name.
//
// Deliberately narrow: this check asks about a zone, so a scheme, a path or a
// port is a caller asking for a different measurement. An address is refused
// because there is no zone under an address to hold any of these records.
//
// Exported for the reason webprobe.CheckHostname is. A service that parses a
// target has to be able to ask the scanner what a target is, rather than
// keeping a second definition that agrees until somebody loosens one of them —
// and a target the parser accepts and the scanner refuses reaches a caller as a
// failed scan instead of as the rule they broke.
func CheckDomain(domain string) error {
	switch {
	case domain == "":
		return errNotADomain
	case len(domain) > 253:
		return errNotADomain
	case strings.ContainsAny(domain, "/\\ :@"):
		return errNotADomain
	case !strings.Contains(domain, "."):
		return errNotADomain
	}

	for _, r := range domain {
		if r < 0x20 || r == 0x7f {
			return errNotADomain
		}
	}
	return nil
}

// bound truncates a value read out of somebody else's zone.
//
// `>` and `>=` are the same program here: slicing a string of exactly
// maxTagLength to maxTagLength returns it unchanged. A sabotage flipping the
// comparison escaped every test on 2026-09-11 and that is why — there is no
// behaviour on the far side of it to catch, so nothing is missing. What is
// worth guarding is the other end, that an oversized value is shortened rather
// than emptied, and TestAnEnormousTagDoesNotTravel does.
// boundRecord truncates a whole record before it is shown.
func boundRecord(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxRecordShown {
		return s[:maxRecordShown]
	}
	return s
}

func bound(s string) string {
	if len(s) > maxTagLength {
		return s[:maxTagLength]
	}
	return s
}

// fold reduces a name the way every other comparison in this project does (I7).
func fold(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// errNotADomain is returned for a target that is not a bare domain name.
//
// The message states the rule and never repeats what was given (I3): anything
// a caller sent that came back in a response is a reflection, and this check
// takes its input from the same places every other one does.
var errNotADomain = errors.New("mailscan: the target must be a domain name, such as example.com")

// isNilClient reports whether an interface holds a nil *dnsclient.Client.
//
// The one shape of nil that `resolver == nil` does not catch. An interface
// carrying a typed nil pointer is not nil, so a caller writing
//
//	Resolver: someScanner.Resolver   // a *dnsclient.Client that happens to be nil
//
// hands this package something that passes every nil test and dereferences
// nothing on first use. It panicked on the first real request to the mail
// endpoint on 2026-09-11, while every test passed, because every fixture
// supplies a resolver.
//
// The caller was fixed too. This is here because the trap is in the language
// rather than in that caller, and the next one will be written by somebody who
// has not read their comment either — and the cost of being wrong is a service
// that crashes on a request a stranger sends.
func isNilClient(r Resolver) bool {
	c, ok := r.(*dnsclient.Client)
	return ok && c == nil
}

// readExchangers reads which hosts accept mail for the domain.
//
// The list itself is worth reporting and is not graded: how many exchangers a
// domain has, and whose they are, is an operational decision no document calls
// right or wrong. What it settles is the question every rule below depends on —
// whether this domain receives mail at all.
func (s *Scanner) readExchangers(ctx context.Context, r Resolver, domain string, facts *policy.MailFacts) {
	answer, err := r.LookupMX(ctx, domain)
	if err != nil {
		// The shape of the failure only: the underlying error names resolvers
		// and addresses (I6).
		facts.MXReason = "the MX records could not be read"
		return
	}

	facts.MXRead = true
	for _, mx := range answer.Records {
		// RFC 7505: a single exchanger at "." is the domain stating that it
		// accepts no mail. Recorded as its own fact rather than as a host
		// nobody can resolve, because it is the answer to a different question
		// and it makes several of the rules below inapplicable rather than
		// unsatisfied.
		if mx.Host == "." {
			facts.NullMX = true
			continue
		}
		if mx.Host == "" {
			continue
		}
		facts.MXHosts = append(facts.MXHosts, mx.Host)
	}

	// And whether any of those names is an alias, which RFC 2181 forbids. The
	// question is about the name rather than about the host: an exchanger whose
	// name is an alias still resolves, so nothing else read here would show it.
	// Bounded by the same count the exchangers are, because the list belongs to
	// whoever is being measured.
	hosts := facts.MXHosts
	if len(hosts) > maxExchangers {
		hosts = hosts[:maxExchangers]
	}
	for _, host := range hosts {
		if alias, err := r.LookupCNAME(ctx, host); err == nil && len(alias.Alias) > 0 {
			facts.MXAliases = append(facts.MXAliases, host)
		}
	}

	// And whether each has an IPv6 address: one more question per
	// exchanger, to the same resolver, bounded the same way. Reported and
	// never graded (policy.MailIPv6Line says why).
	if lookup, ok := r.(AddressResolver); ok {
		for _, host := range hosts {
			facts.MXIPv6Asked++
			answer, err := lookup.LookupAddresses(ctx, host, dnsclient.TypeAAAA)
			if err != nil {
				continue
			}
			facts.MXIPv6Read++
			for _, a := range answer.Addresses {
				if a.Is6() && !a.Is4In6() {
					facts.MXIPv6 = append(facts.MXIPv6, host)
					break
				}
			}
		}
		facts.MXIPv6Line = policy.MailIPv6Line(*facts)
	}
}

// AddressResolver is a Resolver that can also look up a name's addresses.
// internal/dnsclient's is one. Separate, so a resolver without it still
// reads everything else.
type AddressResolver interface {
	LookupAddresses(ctx context.Context, name string, qtype uint16) (dnsclient.ZoneAnswer, error)
}

// readTransportSecurity reads what the domain publishes about encrypting the
// mail path: an MTA-STS record, the policy behind it, and DANE beneath each
// exchanger.
//
// The record and the DANE bindings come from DNS. The policy is a file, and it
// is fetched only where the domain announced one and this deployment is
// configured to read it — see readSTSPolicy, which is where the whole of that
// argument lives.
//
// It returns the DANE records it found, by exchanger, for readExchangerTLS to
// check against what each exchanger presents. Returned rather than kept on the
// Scanner, which a service shares between scans running at the same time.
func (s *Scanner) readTransportSecurity(ctx context.Context, r Resolver, domain string, facts *policy.MailFacts) map[string]dnsclient.TLSAAnswer {
	found := map[string]dnsclient.TLSAAnswer{}

	if answer, err := r.LookupTXT(ctx, stsPrefix+domain); err == nil {
		for _, v := range answer.Values {
			if isMTASTS(v) {
				facts.MTASTSRecords++
			}
		}
	} else {
		// Unknown, not absent: the rules about a policy fall silent for a
		// record nobody read, and the report says so (R4).
		facts.MTASTSReason = "the MTA-STS record could not be read"
	}

	// Before DANE rather than after, so that a scan which spends its context
	// budget on TLSA lookups does not drop the one fact nothing else can supply.
	s.readSTSPolicy(ctx, domain, facts)

	// DANE is per exchanger, so a domain with none has nothing to ask about.
	// Bounded, because the list is written by whoever is being measured.
	hosts := facts.MXHosts
	if len(hosts) > maxExchangers {
		hosts = hosts[:maxExchangers]
		facts.DANEPartial = true
	}

	for _, host := range hosts {
		answer, err := r.LookupTLSA(ctx, danePrefix+host)
		if err != nil {
			// One exchanger that could not be asked about is not a domain
			// without DANE. Counted, so the report can say the picture is
			// incomplete rather than presenting it as complete (R4).
			facts.DANEUnread++
			continue
		}
		facts.DANEAsked++
		if len(answer.Records) > 0 {
			facts.DANEHosts = append(facts.DANEHosts, host)
			found[host] = answer
		}
	}
	return found
}

// isMTASTS reports whether a TXT value announces itself as an MTA-STS record.
//
// The version tag must be first, as RFC 8461 requires, and is compared without
// regard to case. A record that merely mentions the name is not one.
func isMTASTS(value string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(value), ";")
	name, tag, ok := strings.Cut(strings.TrimSpace(first), "=")
	return ok &&
		strings.EqualFold(strings.TrimSpace(name), "v") &&
		strings.EqualFold(strings.TrimSpace(tag), "STSv1")
}

// readSTSPolicy fetches the policy the domain announced, and works out whether
// it covers the domain's own mail.
//
// # The conditions, and why each one is here
//
// **A record has to announce it.** Where the domain publishes no MTA-STS record
// this makes no request at all, and that is not an optimisation. A request to
// mta-sts.<domain> for a domain that announced nothing is this program picking an
// address and trying it, which is the thing N7 refuses. A record is the zone
// naming the address itself, so fetching it is following an instruction the
// domain published for every sending server on the internet to follow.
//
// **The deployment has to be allowed to.** ReadSTSPolicy is false unless a
// caller sets it, and a caller sets it where control of the domain has been
// proven. The request goes to a host in somebody's estate; the condition is that
// it is the estate of whoever asked.
//
// **A failure is never a finding.** A policy that could not be fetched is
// recorded with its reason and nothing about it is graded, because a fetch
// failing here looks identical to a domain whose policy host is broken and to
// this machine's egress being blocked. The first is theirs to fix and the second
// is not theirs at all, and no measurement available from here separates them.
func (s *Scanner) readSTSPolicy(ctx context.Context, domain string, facts *policy.MailFacts) {
	if facts.MTASTSRecords == 0 {
		return
	}
	if !s.ReadSTSPolicy {
		// Said rather than left blank. A deployment that does not fetch the
		// policy is a limit of the installation, and a report that showed an
		// empty mode without saying why would read as a policy that named none
		// — which is a finding (R4).
		facts.MTASTSPolicyReason = "this deployment reads the record and not the policy file"
		return
	}

	got := s.stsFetcher().Fetch(ctx, domain)
	if !got.Fetched {
		facts.MTASTSPolicyReason = got.Reason
		return
	}

	facts.MTASTSPolicyRead = true
	if got.Invalid != "" {
		// Read, and not a policy: graded as such, and nothing in it used.
		facts.MTASTSPolicyInvalid = got.Invalid
		return
	}
	facts.MTASTSMode = string(got.Mode)
	facts.MTASTSMaxAge = got.MaxAge
	facts.MTASTSPolicyMX = got.MX
	facts.MTASTSPolicyMXTruncated = got.MXTruncated

	// Which of the domain's exchangers the policy leaves out. Only where the MX
	// records were read: an empty list of uncovered hosts has to mean "the
	// policy covers everything" and never "nobody looked" (R4).
	//
	// A sabotage removing this guard escaped every test on 2026-09-13, and that
	// is not a missing test: readExchangers returns before it appends anything
	// when the lookup fails, so today the loop below has nothing to walk. The
	// guard is here so that stays true when somebody makes readExchangers keep a
	// partial answer — at which point a failed lookup would produce a coverage
	// verdict over half a list, and TestCoverageIsNotClaimedWhereTheExchangersWereNotRead
	// is the test that will say so.
	// Nor over half a policy: patterns past the bound were not kept, and one of
	// them might be the one that covers a host.
	if !facts.MXRead || facts.MXReason != "" || got.MXTruncated {
		return
	}
	for _, host := range facts.MXHosts {
		if !got.Covers(host) {
			facts.MTASTSUncovered = append(facts.MTASTSUncovered, host)
		}
	}
}

// stsFetcher is the fetcher this scan uses: the one supplied, or internal/mtasts
// judging certificates against this scanner's trust store.
//
// A method rather than two lines inside readSTSPolicy, because those two lines
// are where the store is handed over and nothing could see them there. A
// sabotage dropping Roots from the default escaped every test on 2026-09-13 —
// every test supplies its own fetcher, and a real fetch needs a network — and
// the consequence would have been a service whose policy fetch trusted whatever
// the platform picks rather than the store it resolved and checked (R7).
func (s *Scanner) stsFetcher() PolicyFetcher {
	if s.STS != nil {
		return s.STS
	}
	return &mtasts.Fetcher{Roots: s.Roots}
}

// DropLocalPart returns the domain half of a mail address, and discards the rest
// before anything can log, count or report it.
//
// Somebody checking a domain's mail policy has an address in front of them, and
// pasting it is the natural thing to do. Refusing it teaches nothing; accepting
// it and keeping the left half would be this project recording the one kind of
// value it undertakes never to hold. A local part is a person's identity, and
// nothing here has any use for it: every question this check asks is about the
// zone.
//
// So the split happens where the string arrives, at the last "@" — a local part
// may contain one when it is quoted, and the domain may not — and the left half
// is returned to the caller as a flag rather than as a value, so that the only
// thing that can reach a report is that an address was given.
//
// The page says this plainly rather than leaving somebody to trust it.
func DropLocalPart(target string) (domain string, wasAddress bool) {
	at := strings.LastIndex(target, "@")
	if at < 0 {
		return target, false
	}
	return target[at+1:], true
}

// readDKIM looks for signing keys under the selectors this scan was given.
//
// None by default. A key lives at <selector>._domainkey.<domain> and DNS offers
// no way to list what is beneath a name, so there is nothing to discover: a
// selector is either one the operator named or one a provider documents, and a
// scan given neither looks under nothing and says so rather than reporting an
// absence it never established (R4).
func (s *Scanner) readDKIM(ctx context.Context, r Resolver, domain string, facts *policy.MailFacts) {
	if len(s.DKIMSelectors) == 0 {
		return
	}

	got := dkim.Check(ctx, txtAdapter{r}, domain, s.DKIMSelectors)
	facts.DKIMLooked = got.Looked

	for _, k := range got.Keys {
		facts.DKIMKeys = append(facts.DKIMKeys, policy.DKIMKey{
			Selector:  k.Selector,
			Named:     k.Source == dkim.FromOperator,
			Found:     k.Found,
			Reason:    k.Reason,
			Describes: k.Describe(),
			Bits:      k.Bits,
			Revoked:   k.Revoked,
			Testing:   k.Testing,
			Weak:      k.Weak(),
		})
	}
}

// readExchangerTLS asks each exchanger the domain names whether it accepts an
// encrypted connection.
//
// Only exchangers the domain's own MX records name, for the argument N13 makes
// about DANE: an MX record is the domain saying "this host takes my mail", so
// asking that host how it takes it is reading the domain's own answer rather
// than wandering off it. Bounded, because the list is written by whoever is
// being measured, and asked in parallel, because a domain's exchangers are
// independent and eight sequential twenty-second timeouts would be a scan
// nobody waits for.
//
// Where an exchanger publishes DANE records, what they make of the certificate
// it presented is worked out here too, because this is where both halves meet.
func (s *Scanner) readExchangerTLS(ctx context.Context, domain string, facts *policy.MailFacts, tlsa map[string]dnsclient.TLSAAnswer) {
	// NullMX is checked by name although, today, a null MX already leaves
	// MXHosts empty: readExchangers skips the "." record rather than keeping
	// it. A sabotage removing the NullMX test escaped every test on 2026-09-13
	// for that reason, and it is not a missing test. It is here so that the
	// day readExchangers keeps "." in the list, a domain stating it takes no
	// mail is still not sent a conversation on port 25 — which
	// TestANullMXIsNeverContacted will then be the test that notices.
	if !facts.MXRead || facts.MXReason != "" || facts.NullMX || len(facts.MXHosts) == 0 {
		return
	}
	if !s.ReadExchangers {
		// Said rather than left blank, for the reason readSTSPolicy says it:
		// an empty list with no reason reads as exchangers offering nothing.
		facts.ExchangersReason = "this deployment does not contact mail servers"
		return
	}

	hosts := facts.MXHosts
	if len(hosts) > maxExchangers {
		hosts = hosts[:maxExchangers]
		facts.ExchangersPartial = true
	}

	// Short of the caller's deadline, as the TLS check's lookups are (N4). The
	// exchangers are the slowest thing this check asks, and on a network that
	// drops port 25 they used to run to the deadline itself: the service then
	// saw a scan that overran and answered with a timeout in place of the
	// whole mail report (audit 2026-10-05, F11).
	ctx, cancel := budget.ShortOf(ctx, budget.Reserve)
	defer cancel()

	prober := s.exchangerProber()
	relay, canAskRelay := prober.(RelayProber)
	legacyProber, canAskLegacy := prober.(LegacyProber)
	results := make([]smtptls.Result, len(hosts))
	legacy := make([]smtptls.Legacy, len(hosts))

	var wg sync.WaitGroup
	for i, host := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()

			// The relay question goes to an exchanger inside the domain
			// being checked and to no other. Outside it belongs to a
			// provider, and a relay probe in somebody else's log is what gets
			// the address it came from listed.
			//
			// Inside is a statement about the name, and a name is not a
			// server: docs/scope.md says a verified zone is not a list of
			// hosts you control, and names mail.example.com pointed at a mail
			// provider as the case. An exchanger whose name is an alias is
			// that case said out loud in DNS — the name is the operator's and
			// the server is whoever the alias names — so it is asked what any
			// sender asks and not the relay question. A name that is an
			// address record pointing at a provider cannot be told apart from
			// here, and nothing claims otherwise.
			if canAskRelay && within(host, domain) && !slices.Contains(facts.MXAliases, host) {
				results[i] = relay.ProbeRelay(ctx, host)
			} else {
				results[i] = prober.Probe(ctx, host)
				if canAskRelay && within(host, domain) {
					results[i].RelayReason = "not asked, because its name is an alias and the server " +
						"behind an alias may be somebody else's"
				}
			}

			// Whether it still speaks TLS 1.1 or older to a sender that offers
			// nothing newer, which the conversation above cannot show: Go's
			// client offers TLS 1.3 and a server that has it chooses it. Asked
			// only where that conversation negotiated TLS 1.2 or 1.3, after it
			// and not beside it, so an exchanger has one conversation open
			// with this scan at a time. Where it negotiated something older,
			// that is already the answer. Every exchanger the domain names, a
			// provider's too: the question is the one any old sender's hello
			// asks, and nothing beyond the hello is sent.
			if canAskLegacy && results[i].Upgraded && modernVersion(results[i].Version) {
				legacy[i] = legacyProber.ProbeLegacy(ctx, host)
			}
		}()
	}
	wg.Wait()

	facts.ExchangersContacted = true
	now := s.now()
	for i, r := range results {
		if answer, ok := tlsa[hosts[i]]; ok && len(answer.Records) > 0 {
			facts.DANEBindings = append(facts.DANEBindings, daneBinding(hosts[i], answer, r, now))
		}

		x := policy.ExchangerTLS{
			Host:              r.Host,
			Connected:         r.Connected,
			Measured:          r.Measured,
			Offered:           r.Offered,
			Upgraded:          r.Upgraded,
			Version:           r.Version,
			Suite:             r.Suite,
			KeyExchange:       r.KeyExchange,
			Trusted:           r.Trusted,
			NameMatches:       r.NameMatches,
			CertificateReason: r.CertificateReason,
			Expires:           leafExpiry(r),
			Reason:            r.Reason,
			ConnectTimedOut:   r.ConnectTimedOut,
			RelayAsked:        r.RelayAsked,
			RelayAccepted:     r.RelayAccepted,
			RelayReason:       r.RelayReason,
			LegacyAsked:       legacy[i].Asked,
			LegacyAccepted:    legacy[i].Accepted,
			LegacyVersion:     legacy[i].Version,
			LegacyReason:      legacy[i].Reason,

			ClearAuthOffered:    r.ClearAuthOffered,
			ClearAuthMechanisms: r.ClearAuthMechanisms,
			ClearAuthOthers:     r.ClearAuthOthers,
		}
		for _, sw := range r.Software {
			x.Software = append(x.Software, policy.Software{Name: sw.Name, Where: sw.Where, Versioned: sw.Versioned})
		}
		x.SoftwareLine = policy.MailSoftwareLine(x)
		x.ClearAuthPlaintext = x.ClearAuthOffered && len(policy.ClearCredentials(x)) > 0
		x.ClearAuthLine = policy.ExchangerClearAuthLine(x)
		x.KeyExchangeLine = policy.ExchangerKeyExchangeLine(x)
		facts.Exchangers = append(facts.Exchangers, x)
	}
	facts.PostQuantumMeasured, facts.PostQuantumChosen, facts.PostQuantumLine = policy.MailPostQuantum(*facts)
}

// modernVersion is TLS 1.2 or 1.3, by the name internal/smtptls gives it.
func modernVersion(v string) bool {
	return v == "TLS 1.2" || v == "TLS 1.3"
}

// daneBinding says what one exchanger's DANE records made of what it presented.
//
// The states before a certificate are said as themselves. An exchanger that
// does not offer STARTTLS fails every usable record, and RFC 7672 has a sender
// hold mail rather than deliver it there. One that was not reached, or offered
// STARTTLS and could not negotiate with this client, presented nothing to check,
// which is neither a match nor a failure (R3d, R4) — the reason is on its
// STARTTLS line, and not repeated here.
func daneBinding(host string, answer dnsclient.TLSAAnswer, r smtptls.Result, now time.Time) policy.DANEBinding {
	b := policy.DANEBinding{Host: host, Validated: answer.Validated}
	for _, record := range answer.Records {
		if danecheck.Usable(record) {
			b.Usable++
		}
	}

	switch {
	case b.Usable == 0:
		b.Outcome = policy.DANENoUsableRecords
	case !r.Measured, r.Offered && !r.Upgraded:
		b.Outcome, b.Reason = policy.DANENotChecked, "no certificate was obtained from it"
	case !r.Offered:
		b.Outcome = policy.DANENoSTARTTLS
	default:
		got := danecheck.Check(answer.Records, r.Chain, host, now)
		b.Outcome, b.Reason = string(got.Outcome), got.Reason
	}
	return b
}

// leafExpiry is when the certificate an exchanger presented runs out, or zero
// where none was presented.
func leafExpiry(r smtptls.Result) time.Time {
	if len(r.Chain) == 0 || r.Chain[0] == nil {
		return time.Time{}
	}
	return r.Chain[0].NotAfter.UTC()
}

// exchangerProber is the one this scan asks with.
//
// A method for the reason stsFetcher is one: the lines handing over the trust
// store and the EHLO name are where they could quietly be dropped, and a method
// is something a test can call.
func (s *Scanner) exchangerProber() ExchangerProber {
	if s.Exchangers != nil {
		return s.Exchangers
	}
	return &smtptls.Prober{Roots: s.Roots, HeloName: s.HeloName}
}

// within says whether a host is the domain itself or a name beneath it.
//
// The test that decides whose server an exchanger is. A domain proves control
// of its own zone, so mail.example.com is the operator's; aspmx.provider.net
// named by the same MX record is not, whatever the operator's relationship
// with the provider is.
func within(host, domain string) bool {
	host, domain = fold(host), fold(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}
