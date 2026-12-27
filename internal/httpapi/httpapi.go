// Package httpapi serves the scanner over HTTP.
//
// The command line tool takes its input from the operator. This package takes
// it from strangers, and that difference is the whole design.
//
// Seven limits apply. Six are per request: how large the body may be, how long
// the work may take, how often one client may ask for a scan, how often one
// client may ask for anything at all, how many scans may run at once, and how
// often any one host may be scanned. The seventh is per connection, in
// LimitListener, because a TLS handshake costs real work before any request
// exists to limit.
//
// The fourth of those reads oddly beside the third, so it is worth a line. A
// request turned away before it reaches the scan allowance is cheap, but it is
// not free: it takes the counter lock, and it moves a figure this service
// publishes. An unlimited refusal path is therefore both a way to spend this
// machine's processor and a way to write into the only numbers an operator has
// to watch. A read allowance, kept apart from the scan one, closes that
// without letting a cross-site request spend the visitor's scan budget on
// their behalf. /healthz and /api/v1/stats draw on that same allowance, for
// the same reason: they do no scanning and should never be free to call in a
// loop. Asking whether a domain is proven draws on an allowance and slots of
// its own in place of the scan ones, so that opening the Domains page, which
// asks once per domain, never spends what a scan needs.
//
// All but one protect this service. The per-host limit protects the server
// being measured, which had no say in whether it is measured at all.
//
// Every refusal is counted by reason. An operator running a public service
// has to be able to see a change in the shape of what arrives, and asking
// users to trust somebody who is not watching would be its own kind of
// carelessness. The counts name reasons rather than requesters, so they can
// be published without describing anybody.
//
// There is no equivalent of the command line switches. The scanner reaches
// the network through safedial, which refuses private, loopback, link-local
// and reserved destinations; it dials only implicit-TLS ports; and it takes
// hostnames rather than addresses. None of that is configurable here. A
// public endpoint that dials arbitrary addresses is an open proxy into
// whatever network it runs in.
//
// Nothing about a request is logged: not the target, not the client address,
// not the result. The addresses held for rate limiting live in memory and are
// swept as they go idle. This is the claim the project is built on, so it is
// enforced by there being no code that could write it down.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/certnames"
	"github.com/denyfirst/porch/internal/ctsearch"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dkim"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/dnsnames"
	"github.com/denyfirst/porch/internal/dnsscan"
	"github.com/denyfirst/porch/internal/exclusion"
	"github.com/denyfirst/porch/internal/inside"
	"github.com/denyfirst/porch/internal/knownnames"
	"github.com/denyfirst/porch/internal/liveness"
	"github.com/denyfirst/porch/internal/lookalike"
	"github.com/denyfirst/porch/internal/mailscan"
	"github.com/denyfirst/porch/internal/nsecnames"
	"github.com/denyfirst/porch/internal/passivedns"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/ptrnames"
	"github.com/denyfirst/porch/internal/scan"
	"github.com/denyfirst/porch/internal/sshscan"
	"github.com/denyfirst/porch/internal/verify"
	"github.com/denyfirst/porch/internal/webscan"
	"github.com/denyfirst/porch/internal/zonenames"
)

// Defaults chosen to be comfortable by hand and unattractive in bulk.
const (
	DefaultRequestTimeout  = 30 * time.Second
	DefaultMaxRequestBytes = 4 << 10 // 4 KiB; the body is one JSON field

	// DefaultMaxInventoryBytes is the body the inventory endpoint accepts,
	// and it is derived rather than chosen.
	//
	// That endpoint is the one whose body is not one field: a caller may send
	// the names they already have, up to knownnames.MaxNames of them. Two
	// bounds on the same list must not be able to disagree — a list inside the
	// one that is documented, refused by the one that is not, is an operator
	// told their estate is too large when it is not — so this is the arithmetic
	// of the other bound rather than a number beside it: every name at its
	// longest, its quotes and its comma, and a kilobyte for the rest of the
	// object.
	DefaultMaxInventoryBytes = int64(knownnames.MaxNames*(253+3)) + 1<<10
	DefaultMaxConcurrent     = 8
	DefaultBurst             = 5
	DefaultRefill            = 12 * time.Second // five at once, then one per twelve
	DefaultMaxTrackedIPs     = 20_000

	// Asking whether a domain is proven is one DNS lookup, and the Domains
	// page asks once for every domain on it, so it has an allowance of its
	// own rather than the scan one (audit 2026-09-18, D04): opening a list of
	// five used to leave nothing to scan with. Bounded all the same, and in
	// how many run at once, because each is a lookup somebody else answers
	// (D10).
	DefaultProofBurst          = 30
	DefaultProofRefill         = 2 * time.Second
	DefaultMaxConcurrentProofs = 4

	// readBurst and readRefill govern /healthz and /api/v1/stats. Generous,
	// because a monitor polling every few seconds is the intended use; bounded,
	// because neither endpoint should be free to call in a loop.
	readBurst  = 60
	readRefill = time.Second
)

// Limits configures the guards. A zero value takes every default above.
type Limits struct {
	RequestTimeout  time.Duration
	MaxRequestBytes int64

	// MaxInventoryBytes is the body the inventory endpoint accepts, which is
	// larger because its body carries a list rather than a field.
	MaxInventoryBytes int64
	MaxConcurrent     int

	// Burst is how many scans a client may run back to back; Refill is how
	// long one token takes to return.
	Burst  int
	Refill time.Duration

	// ProofBurst and ProofRefill are the same for asking whether a domain is
	// proven, and MaxConcurrentProofs is how many of those run at once.
	ProofBurst          int
	ProofRefill         time.Duration
	MaxConcurrentProofs int

	// MaxTrackedIPs caps the rate limiter's memory. Once reached, unknown
	// clients are refused rather than admitted.
	MaxTrackedIPs int

	// TrustedProxies are the networks a reverse proxy connects from, and
	// TrustedProxyHops is how many of them stand in front of this service.
	//
	// Both are required before X-Forwarded-For is read at all. The hop count
	// alone says a proxy exists; the network list says the request in hand
	// actually came through it.
	//
	// That second check is the one that is easy to omit. A reverse proxy
	// hides an origin server but rarely removes it — the address turns up in
	// certificate transparency logs, in old DNS records, or in a scanning
	// service — and a client that reaches it directly writes whatever
	// X-Forwarded-For it likes. Trusting the header on the strength of a
	// configuration flag hands such a client a fresh rate limit key for every
	// request, which is the same as having no limit.
	TrustedProxies   []netip.Prefix
	TrustedProxyHops int
}

func (l Limits) withDefaults() Limits {
	if l.RequestTimeout <= 0 {
		l.RequestTimeout = DefaultRequestTimeout
	}
	if l.MaxRequestBytes <= 0 {
		l.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if l.MaxInventoryBytes <= 0 {
		l.MaxInventoryBytes = DefaultMaxInventoryBytes
	}
	if l.MaxConcurrent <= 0 {
		l.MaxConcurrent = DefaultMaxConcurrent
	}
	if l.Burst <= 0 {
		l.Burst = DefaultBurst
	}
	if l.Refill <= 0 {
		l.Refill = DefaultRefill
	}
	if l.ProofBurst <= 0 {
		l.ProofBurst = DefaultProofBurst
	}
	if l.ProofRefill <= 0 {
		l.ProofRefill = DefaultProofRefill
	}
	if l.MaxConcurrentProofs <= 0 {
		l.MaxConcurrentProofs = DefaultMaxConcurrentProofs
	}
	if l.MaxTrackedIPs <= 0 {
		l.MaxTrackedIPs = DefaultMaxTrackedIPs
	}
	if l.TrustedProxyHops < 0 {
		l.TrustedProxyHops = 0
	}
	if len(l.TrustedProxies) == 0 {
		// A hop count with no network to check against would mean reading a
		// header any client can write. Falling back to the connection's own
		// address is the safe reading of an incomplete configuration.
		l.TrustedProxyHops = 0
	}
	return l
}

// Server is the HTTP surface. Use New; the zero value is not usable.
type Server struct {
	scanner *scan.Scanner

	// web runs the web check. Set by New, replaceable before serving so a
	// test can hand it a prober that reaches a server it started.
	web    *webscan.Scanner
	mail   *mailscan.Scanner
	dns    *dnsscan.Scanner
	ssh    *sshscan.Scanner
	limits Limits
	rate   *limiter

	// internal is internal mode, where this installation has one.
	internal InternalMode

	// own is the name this installation is opened by behind a reverse proxy,
	// and that proxy, where the operator named both.
	own *OwnName

	// reads limits the endpoints that do no scanning. Kept apart from rate
	// so that polling a health check can never consume a scan allowance, or
	// the reverse.
	reads *limiter

	// guarded says a password stands in front of this service. It is the one
	// thing that makes a caller the operator: porchd does not start without
	// one, loopback included, so "nobody else can reach it" is never assumed.
	guarded bool

	// names is the certificate transparency monitor the inventory endpoint
	// asks, or nil where none was configured. Nil is refused rather than
	// answered with an empty inventory (R4).
	names ctsearch.EstateSearcher

	// live says what each name in an inventory is doing now: whether it
	// resolves, whether anything answers, and whether it points somewhere
	// nothing may dial. Nil where this installation has no resolver.
	//
	// It is the one part of the inventory that touches the estate, and it is
	// reached only after proof of control, like everything else this endpoint
	// does. What it sends is one resolution per name and at most one
	// connection per address — opened, found open or not, and closed, carrying
	// nothing. Private, loopback and reserved addresses are never dialled at
	// all: internal/liveness leaves its dialler nil, which is safedial, so a
	// proven domain pointing at this machine's own network cannot turn the
	// service into a way of reaching it (N6).
	live livenessChecker

	// presented reads the certificates the hosts themselves serve, where an
	// operator asked for that. Nil is the ordinary state.
	//
	// It is the one source that opens a connection to the estate on purpose,
	// so it is off unless configured and, like everything else here, read only
	// after proof of control.
	presented certificateReader

	// clock is what the limiters and the kept inventories read the time from.
	// Nil is time.Now, and a test hands in its own.
	clock func() time.Time

	// kept holds the last inventory produced for a domain, where this
	// installation keeps one. Nil produces a fresh inventory for every caller,
	// which is what an operator running their own copy gets.
	kept *keptInventories

	// keptReports is the same for the checks: the last report each produced
	// for a host, handed to everybody until it is older than its interval. Nil
	// scans for every caller.
	keptReports *keptReports

	// zone asks the domain's own servers to hand over the zone, where an
	// operator asked for that. Nil is the ordinary state.
	zone zoneReader

	// absence follows the zone's own DNSSEC absence proofs, where an
	// installation was told to. The other way a zone lists itself, and the
	// one that works on the zones a transfer is refused by.
	absence absenceWalker

	// reverse walks the address ranges a caller named, where that caller is
	// the operator. Nil where this installation has no resolver.
	reverse reverseWalker

	// passive is the register the inventory asks what it has observed under a
	// domain, or nil where none was configured.
	//
	// Nil is the ordinary state and the report says so. It is configured
	// rather than assumed for the same reason the monitor is, and one more:
	// the key is the operator's own, the question names a domain to a company
	// they chose, and the answer is billed to them (N12).
	passive passivedns.Register

	// records reads the second source of names: the hosts a domain's own MX,
	// sender policy and delegation already name.
	//
	// Built from this installation's resolver, and nil where it has none. It
	// is not a switch of its own: the monitor is what an operator turns the
	// inventory on with, and this enriches the inventory that switch already
	// offers. Turning an endpoint on for somebody because a second source
	// happens to need no configuration would be answering a question they
	// answered when they left the monitor unset.
	records recordReader

	// lookalikes looks for names that pass for a domain. Nil offers none.
	lookalikes lookalikeReader

	// proofs and proofSem are the allowance and the slots for asking whether
	// a domain is proven, apart from the scan ones for the same reason.
	proofs   *limiter
	proofSem semaphore

	routes []route

	// keeper keeps each report whole, where an installation behind a password
	// keeps its history. Nil keeps nothing. See KeepReports.
	keeper Keeper

	// proofMarker is told what each proof check said, where RememberProof
	// set one.
	proofMarker ProofMarker

	sem     semaphore
	counts  *counters
	targets *targetLimiter
	mux     *http.ServeMux
}

// New builds a server. A nil scanner gets the default one, which dials
// through safedial.
func New(scanner *scan.Scanner, limits Limits, now func() time.Time) *Server {
	if scanner == nil {
		scanner = &scan.Scanner{}
	}
	limits = limits.withDefaults()

	s := &Server{
		scanner: scanner,

		// The web check is built from the boundary the caller configured
		// rather than from nothing.
		//
		// It was built from nothing, and that was a hole. porchd passed a
		// verification scope to the TLS scanner and never touched this one, so
		// the same service refused an unproven host on /api/v1/tls/scan and
		// scanned it on /api/v1/web/scan. Every guard was in place, every unit
		// test passed, and the deployment had no boundary on half its surface:
		// the component was secure and the composition was not.
		//
		// N6 says a guard belongs where the connection is made rather than in
		// the handler that calls it today, and it does. What that rule does not
		// say, and what this line is, is that a guard every constructor has to
		// remember to pass is a guard somebody forgets. So the caller
		// configures the boundary once, on the scanner it hands in, and every
		// check this service adds inherits it here.
		// Roots travels with the boundary and for the same reason. A service
		// that read its own trust store, checked it was not empty and refused
		// to start without one handed it to the TLS scanner; the web check was
		// built without it and judged its chains against whatever the platform
		// picks (R7). One kind of omission, two fields.
		// ReadMarkup follows the proof rather than the deployment's name. A
		// service that requires proof of control is reading a page belonging to
		// whoever asked about it; one configured without a scope is scanning
		// names nobody proved anything about, and reads their pages only where
		// the caller is the operator, behind their password — see
		// operatorView, which BehindPassword applies. The demonstration is
		// refused at the response in webprobe, so this line is not what
		// protects it.
		web: &webscan.Scanner{
			Verify:     scanner.Verify,
			Roots:      scanner.Roots,
			ReadMarkup: scanner.Verify != nil,

			// The contacts a security.txt names follow the same proof. A
			// domain somebody has shown is theirs is a file that is theirs;
			// without a scope this is a report a stranger asked for about a
			// name nobody proved, and a published address is still a person's.
			ShowContacts: scanner.Verify != nil,
		},

		// The mail check carries the boundary, and now the trust store with it.
		//
		// It said "no trust store, because it verifies no certificate" until
		// the MTA-STS policy could be read, and that stopped being true the day
		// it could: the policy is fetched over HTTPS and the certificate must
		// verify, so this check judges a chain and R7 says which store decides
		// that cannot depend on the platform. One line behind one feature, and
		// it is the third time this exact field has been the omission.
		//
		// ReadSTSPolicy follows the proof, exactly as ReadMarkup does above and
		// for the argument written out there: a domain somebody has shown is
		// theirs, or a copy only its operator can call (operatorView).
		//
		// The resolver is set below rather than here, and that is not tidiness.
		// Documented selectors by default. A caller's own arrive in the request
		// and are put in front of these for that request alone — see mailFor —
		// each checked to be a DNS name and the list bounded before any is
		// asked about.
		mail: &mailscan.Scanner{
			Verify:        scanner.Verify,
			Roots:         scanner.Roots,
			ReadSTSPolicy: scanner.Verify != nil,

			// The exchangers are asked on the same condition and for the same
			// argument: the MX hosts of a domain somebody has shown is theirs.
			ReadExchangers: scanner.Verify != nil,

			DKIMSelectors: dkim.DocumentedSelectors(),

			// And the mailboxes a DMARC record asks for reports at, on the
			// condition the two above have: a domain somebody has shown is
			// theirs. A domain is not a person and a mailbox is, so a
			// deployment scanning names nobody proved anything about names the
			// destination without the address at it. Whether that destination
			// has agreed to receive reports is a question about domains, so
			// the finding is the same either way.
			ShowReportAddresses: scanner.Verify != nil,

			// And the records themselves, on the same condition: a record's
			// text is the zone's, and two of them carry mailboxes.
			ShowRecords: scanner.Verify != nil,
		},
		// The delegation is asked about directly only where control of the
		// domain has been proven, which is the condition the mail check's two
		// connections have and for the same reason: it opens a connection to
		// an address the measured zone chose.
		dns:      &dnsscan.Scanner{Verify: scanner.Verify, AskServers: scanner.Verify != nil},
		ssh:      &sshscan.Scanner{Verify: scanner.Verify},
		limits:   limits,
		rate:     newLimiter(limits.Burst, limits.Refill, limits.MaxTrackedIPs, now),
		reads:    newLimiter(readBurst, readRefill, limits.MaxTrackedIPs, now),
		proofs:   newLimiter(limits.ProofBurst, limits.ProofRefill, limits.MaxTrackedIPs, now),
		proofSem: newSemaphore(limits.MaxConcurrentProofs),
		sem:      newSemaphore(limits.MaxConcurrent),
		clock:    now,
		counts:   newCounters(now),
		targets:  newTargetLimiter(now),
		mux:      http.NewServeMux(),
	}

	// Two paths, one handler, and deliberately not a redirect.
	//
	// The check is addressed under its own name now that the project expects
	// more than one, and /api/v1/scan is what every script written against
	// this service already says. A redirect would be the tidy answer for a
	// page and is the wrong one here: 307 and 308 preserve a POST body, 301
	// and 302 do not, and clients disagree about which they follow. A caller
	// whose body is silently dropped gets an error that looks like ours.
	//
	// So the old path keeps working, identically, until something says
	// otherwise in writing.
	// The resolver travels only when there is one.
	//
	// mailscan.Scanner.Resolver is an interface and scan.Scanner.Resolver is a
	// *dnsclient.Client. Assigning a nil pointer to an interface field produces
	// an interface that is *not* nil — it is a non-nil interface holding a nil
	// pointer — so mailscan's "nil means build a default one" never fires and
	// the first lookup dereferences nothing. That is not a hypothetical: it
	// panicked on the first real request to /api/v1/mail/scan, while every test
	// in this package passed, because the fixtures all supply a resolver.
	//
	// So the assignment is guarded here, and mailscan refuses a nil client of
	// its own accord as well. Two places, because the trap is in the language
	// rather than in either of them, and the next field of this shape will be
	// written by somebody who has not read this comment.
	if scanner.Resolver != nil {
		s.mail.Resolver = scanner.Resolver
		s.dns.Resolver = scanner.Resolver

		// The same guard, for the same reason: a nil *dnsclient.Client in an
		// interface field is a non-nil interface, and the first lookup would
		// dereference nothing. The inventory's second source is read with the
		// resolver this installation already asks about every other target,
		// so nothing new is disclosed to anybody by reading it.
		s.records = &dnsnames.Reader{Resolver: scanner.Resolver}

		// Names that pass for the domain, asked of the same resolver.
		s.lookalikes = &lookalike.Reader{Resolver: scanner.Resolver}

		// Four seconds a name rather than the ten the command line takes.
		//
		// A request here has one budget for everything in it, and a name that
		// is not going to answer takes the whole of whatever it is given. Ten
		// seconds each would spend the request on a handful of dead names and
		// report the rest as unreached, which is the truth but a useless one.
		// The parallelism is left where internal/liveness puts it: eight is a
		// pace, and raising it here would make an estate's own firewall see a
		// burst it did not ask for.
		s.live = &liveness.Checker{Resolver: scanner.Resolver, Timeout: 4 * time.Second}

		// And the walk over an address range, where the caller is the person
		// who runs this installation. The reader bounds the ranges itself and
		// asks nothing of the addresses: the questions are reverse lookups to
		// this resolver, which is already asked about every other target.
		s.reverse = &ptrnames.Reader{Resolver: scanner.Resolver, Timeout: 4 * time.Second}
	}

	tls, web := s.tlsCheck(), s.webCheck()
	s.routes = []route{
		{http.MethodPost, "/api/v1/tls/scan", s.scanHandler(tls), false},
		{http.MethodPost, "/api/v1/scan", s.scanHandler(tls), false},

		// The web check's address. Every guard the TLS endpoint has applies to
		// it, because there is one chain and both endpoints walk it — see
		// checks.go.
		{http.MethodPost, "/api/v1/web/scan", s.scanHandler(web), false},

		// The mail check's address. It opens no connection, and it walks the
		// same chain of guards anyway: a lookup a stranger caused this service
		// to make is still a lookup this service made.
		{http.MethodPost, "/api/v1/mail/scan", s.scanHandler(s.mailCheck()), false},

		// The DNS check's address. It opens nothing at all: every question goes
		// to the resolver, and the domain being read is never connected to.
		{http.MethodPost, "/api/v1/dns/scan", s.scanHandler(s.dnsCheck()), false},

		// The SSH check's address. One connection to port 22, closed before
		// any login; see internal/sshscan. The demonstration refuses it.
		{http.MethodPost, "/api/v1/ssh/scan", s.scanHandler(s.sshCheck()), false},

		// What a domain must publish for this deployment to scan it, and
		// whether it has. The same guards as a scan; see verification.go.
		{method: http.MethodPost, path: "/api/v1/verify", handler: s.handleVerify, asksOnly: true},

		// Which names under a domain appear in publicly logged certificates.
		// It opens nothing to the domain at all — the question goes to a
		// monitor — and it is the one endpoint here that requires proof of
		// control on every deployment that has a scope, because what it
		// produces is the shape of an estate rather than the state of a host.
		// See names.go.
		{method: http.MethodPost, path: "/api/v1/names/scan", handler: s.handleNames, asksOnly: true},

		// Which names that pass for a domain somebody holds. The demonstration
		// refuses it. See lookalikes.go.
		{method: http.MethodPost, path: "/api/v1/lookalikes/scan", handler: s.handleLookalikes, asksOnly: true},

		{http.MethodGet, "/healthz", s.readLimited(s.handleHealth), false},
		{http.MethodGet, "/api/v1/stats", s.readLimited(s.handleStats), false},
	}
	for _, rt := range s.routes {
		s.mux.HandleFunc(rt.method+" "+rt.path, rt.handler)
	}

	// And what a report carries, from the answer the defaults give: a server
	// nobody has told otherwise is reachable by strangers, so this is the
	// scope's answer — and the demonstration's, whose hosts are ours.
	s.applyView()
	return s
}

// route is one address this service answers.
type route struct {
	method  string
	path    string
	handler http.HandlerFunc

	// asksOnly marks a POST that scans nothing: it reads what a domain has
	// published and opens no connection to it. The boundary tests drive every
	// other POST as a scan.
	asksOnly bool
}

// Paths are the addresses this service answers, for whatever mounts it.
//
// Exported because cmd/porchd routes the API and the pages separately —
// they need different security headers, and one policy for both would mean the
// API inherits permission it never needed. That separation requires the mount
// to name each API path, and a second hand-written list is a list that falls
// behind: /api/v1/mail/scan was registered here and unreachable in the binary
// for exactly as long as it took to try it, because main.go did not know about
// it and nothing compared the two.
//
// One list, two readers. TestEveryPathThisServiceAnswersIsMounted holds them
// together.
func (s *Server) Paths() []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(s.routes))
	for _, rt := range s.routes {
		if seen[rt.path] {
			continue
		}
		seen[rt.path] = true
		out = append(out, rt.path)
	}
	return out
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w, r)
	s.mux.ServeHTTP(w, r)
}

// scanRequest is the whole request body.
//
// The target travels in the body rather than in a query string on purpose. A
// URL is written to browser history, to the Referer header of anything the
// page later loads, and to the access log of every proxy on the path. This
// project undertakes not to record what was scanned; putting it in a URL
// would hand that record to everyone else.
type scanRequest struct {
	Target string `json:"target"`

	// From is where the check is made from: "internet", the default, or
	// "network", the operator's own network through internal mode, on an
	// installation that has it turned on. Any other word is refused rather
	// than read as the default.
	From string `json:"from,omitempty"`

	// Ranges are address ranges the caller says are theirs, read for the names
	// their reverse records answer to. Only the inventory takes them, and only
	// where the caller is the person who runs this installation: a check that
	// was sent one refuses rather than dropping it, because a field accepted
	// and ignored is a caller believing something happened.
	Ranges []string `json:"ranges,omitempty"`

	// Names are hosts the caller says they already have, taken as given and
	// reported beside what the sources found.
	//
	// The one input to this mode that measures nothing, and the only way a
	// host nothing published can appear at all: DNS lists nothing, so a name
	// with no publicly logged certificate, under a zone that will not
	// transfer and is not signed, is in no source however long they are read.
	//
	// Bounded and held to the domain by internal/knownnames, and behind the
	// same proof of control as everything else: names under a domain somebody
	// proved are that person's own, and nothing here is resolved or connected
	// to until they have proved it (N9).
	Names []string `json:"names,omitempty"`

	// Selectors are the names to look for DKIM signing keys under.
	//
	// The one record in the mail check that cannot be discovered. DNS does not
	// list what is beneath a name, so a signing key is found only where
	// somebody says to look — and until 2026-09-28 a service looked only under
	// the selectors mail providers document, which meant a domain with a
	// selector of its own was told that the names this project happens to know
	// hold nothing. That is a sentence about our list, reported as a fact about
	// their estate.
	//
	// It was left out on the argument that "a list of selectors in a request
	// body is a field somebody else fills in". Behind proof of control it is
	// not: the person filling it in has shown the domain is theirs, which is
	// the same answer the name inventory's own list arrived at.
	Selectors []string `json:"selectors,omitempty"`

	// SignIn asks the SSH check to ask the server which ways of signing in it
	// takes. Left out, it does not: the server's log shows it.
	SignIn bool `json:"signIn,omitempty"`
}

type scanResponse struct {
	*scan.Result
	Findings []policy.Finding `json:"findings,omitempty"`

	// Notes carry their kind. Until 2026-09-01 they were bare strings and
	// every consumer, this project's own page included, had to guess which
	// of them were results and which were limits. It guessed wrong: it filed
	// all of them under a heading saying nothing had been measured.
	Notes []policy.Note `json:"notes,omitempty"`
}

type errorResponse struct {
	Error apiError `json:"error"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// scanHandler builds the endpoint for one check.
//
// Every guard below applies to every check. What differs is described by the
// check itself: how a target is parsed, what budget it spends, what it runs,
// and what it writes. See checks.go for why this is one chain rather than one
// handler per endpoint.
func (s *Server) scanHandler(c check) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.handleScan(w, r, c)
	}
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request, c check) {
	t, ok := s.admit(w, r, c.parse, s.rate, s.limits.MaxRequestBytes,
		"Too many scans from this address. Try again shortly.")
	if !ok {
		return
	}

	// A check measures a host. Address ranges belong to the inventory, and a
	// field accepted here and dropped would be a caller believing something
	// happened — the same reason the decoder refuses a key it does not know.
	if len(t.ranges) > 0 {
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"A check takes no address ranges. The name inventory reads them.")
		return
	}
	if len(t.names) > 0 {
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"A check measures one host. The name inventory takes a list of them.")
		return
	}

	// Selectors belong to the mail check and to nothing else. Refused rather
	// than dropped, for the reason the two above are: a field accepted and
	// ignored is a caller believing something happened.
	if len(t.selectors) > 0 && c.name != checkMail {
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"Only the mail check looks for DKIM keys, so only it takes selectors.")
		return
	}
	if t.signIn && c.name != checkSSH {
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"Only the SSH check asks how a server signs people in.")
		return
	}
	if len(t.selectors) > dkim.MaxSelectors {
		s.refuse(w, http.StatusBadRequest, "too_many_selectors",
			"A scan looks under at most "+strconv.Itoa(dkim.MaxSelectors)+" selectors. A longer "+
				"list is refused rather than cut short, because a report that quietly skipped "+
				"the rest would answer about names nobody was told were left out.")
		return
	}

	// Each one a DNS name, before any of them is joined to the domain.
	//
	// The bound above counted entries, and the scanner splits on commas: one
	// entry holding forty names passed it as one and was then looked under as
	// forty, cut to sixteen without a word — the list the bound says is refused
	// rather than cut short. A comma is not a DNS character, so refusing what is
	// not a name closes that and the spaces and control characters with it.
	for _, name := range t.selectors {
		if err := dkim.CheckSelector(name); err != nil {
			s.refuse(w, http.StatusBadRequest, "invalid_selector",
				"A DKIM selector is one or more DNS labels separated by dots: letters, digits, "+
					"hyphens and underscores. Send each selector as its own entry.")
			return
		}
	}

	// From the operator's own network: its own branch, which never answers
	// from a kept copy and never reaches anything but the one host.
	if t.from == policy.FromNetwork {
		s.handleInside(w, r, c, t)
		return
	}

	host := t.host

	ctx, cancel := context.WithTimeout(r.Context(), s.limits.RequestTimeout)
	defer cancel()

	// Where this installation keeps a copy, the question everybody asks is
	// answered from it. A caller's own selectors make it their question.
	if s.keptReports.enabled() && len(t.selectors) == 0 {
		s.serveKept(ctx, w, c, t, host)
		return
	}
	s.runCheck(ctx, w, c, t, host)
}

// InternalMode is internal mode as the checks read it
// (internal/inside.Settings): where a check from the operator's own network
// connects for one host, on the check's ports, or why it may not.
type InternalMode interface {
	Locate(ctx context.Context, host string, ports ...string) (inside.Located, error)
}

// UseInternalMode lets checks be made from the operator's own network. Only
// an installation behind its password is given one, never the
// demonstration (N6); without one, every such request is refused.
func (s *Server) UseInternalMode(m InternalMode) {
	s.internal = m
}

// handleInside runs a check from the operator's own network: located first,
// so the address and the range that admits it are fixed before anything is
// sent, then through the same slot, budget and history as every check.
func (s *Server) handleInside(w http.ResponseWriter, r *http.Request, c check, t target) {
	if c.runInside == nil {
		s.refuse(w, http.StatusBadRequest, "not_from_network",
			"From your network this installation checks SSH, Transport and Reach. Mail and DNS come after research of their own.")
		return
	}
	if c.insideTarget != nil {
		if refused := c.insideTarget(t.host); refused != nil {
			s.refuse(w, refused.status, refused.code, refused.message)
			return
		}
	}
	if s.internal == nil {
		s.refuse(w, http.StatusNotFound, "no_internal_mode",
			"This installation has no internal mode: it exists only behind the password.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.RequestTimeout)
	defer cancel()

	at, err := s.internal.Locate(ctx, t.host, c.insidePorts...)
	switch {
	case err == nil:
	case errors.Is(err, inside.ErrOff):
		s.refuse(w, http.StatusConflict, "internal_off",
			"Internal mode is off. Turn it on, with the password and a code, to check from your network.")
		return
	case errors.Is(err, inside.ErrLocked):
		s.refuse(w, http.StatusServiceUnavailable, "locked",
			"Sign in again: this installation was restarted and its key is not open.")
		return
	case errors.Is(err, inside.ErrDemonstration):
		s.refuse(w, http.StatusForbidden, "not_demonstrated",
			"This deployment checks only from the internet.")
		return
	default:
		s.refuse(w, http.StatusForbidden, "outside_your_network", err.Error())
		return
	}

	t.scope = c.insidePorts[0]
	from := c
	from.run = func(ctx context.Context, t target) (outcome, error) {
		return c.runInside(ctx, t, at)
	}
	s.runCheck(ctx, w, from, t, t.host)
}

// admit walks every guard a request meets before any work is done for it, and
// answers the refusal itself where one applies.
//
// Shared by the scan endpoints and the verification endpoint, because a guard
// that exists on one path and not another is a guard somebody walks around by
// calling the other (N6).
// admit spends from budget, which is the scan allowance for a scan and the
// proof allowance for asking whether a domain is proven, and answers tooMany
// once it is spent.
func (s *Server) admit(w http.ResponseWriter, r *http.Request, parse func(string) (target, *refusal), budget *limiter, maxBody int64, tooMany string) (target, bool) {
	key := clientKey(r, s.limits.TrustedProxies, s.limits.TrustedProxyHops)

	// Everything below this line costs something, including the refusals.
	//
	// The two checks that follow used to sit in front of the rate limiter, so
	// that a cross-site request could not spend the victim's scan allowance
	// on their behalf. That reasoning is right and is kept: the allowance
	// spent here is the read one, not the scan one. What was wrong was the
	// conclusion drawn from it — that a request refused early is free. It is
	// not. It takes the counter lock, and it moves a figure this service
	// publishes, so an unlimited refusal path is both a way to spend this
	// machine's processor and a way to write into the only numbers an
	// operator has to watch.
	if !s.reads.allow("read:" + key) {
		w.Header().Set("Retry-After", "1")
		s.refuse(w, http.StatusTooManyRequests, "rate_limited",
			"Too many requests from this address. Try again shortly.")
		return target{}, false
	}

	// A page on another site can make a browser send this request, and it
	// would arrive carrying the visitor's address rather than the attacker's.
	// The victim's rate limit is spent, and a scan they never asked for is
	// attributed to them.
	//
	// That is already blocked, but only as a side effect: a cross-origin
	// request with a JSON content type needs a preflight, no CORS header is
	// sent, and the browser drops it; with a simple content type it arrives
	// and is refused for the wrong reason. Relying on that means the
	// protection disappears the day somebody relaxes the content type check
	// for a good reason.
	//
	// Sec-Fetch-Site says outright where the request came from and cannot be
	// set by script. An absent header is a client that is not a browser, and
	// so is not subject to this at all.
	//
	// Written as a list of what is allowed rather than a test for
	// "cross-site", which is the same choice made for hostname characters and
	// for the asset routes. The registry has four values today; a fifth added
	// later would pass a deny list silently, and silently is the only way
	// this check can fail.
	switch site := r.Header.Get("Sec-Fetch-Site"); site {
	case "",
		// Not a browser, or a browser too old to send it. Neither is subject
		// to this at all: the header exists to describe a browser's own
		// navigation, and a client that does not send it is not one a page on
		// another site can steer.
		"none",        // typed in, or opened from a bookmark
		"same-origin": // this page
	// Not "same-site", which is every other name under the same registrable
	// domain. It was allowed when the demonstration's pages and its scanner
	// had different names, and since 2026-10-05 nothing here calls the API
	// from another name. Every sibling was trusted with the visitor's
	// allowance — including names added later, names hosted by somebody else,
	// and a forgotten record taken over by whoever now holds its address.
	default:
		s.refuse(w, http.StatusForbidden, "cross_site",
			"This endpoint is not available to other sites. Use it from this page, "+
				"from the command line tool, or from your own instance.")
		return target{}, false
	}

	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		s.refuse(w, http.StatusUnsupportedMediaType, "unsupported_media",
			"Send application/json.")
		return target{}, false
	}

	if !budget.allow(key) {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(budget.refill)))
		s.refuse(w, http.StatusTooManyRequests, "rate_limited", tooMany)
		return target{}, false
	}

	// The reader is capped before any parsing, so an oversized body is
	// refused rather than buffered.
	body := http.MaxBytesReader(w, r.Body, maxBody)

	var req scanRequest
	dec := json.NewDecoder(body)
	// Unknown fields are rejected so a misspelled key fails loudly instead of
	// being silently ignored.
	dec.DisallowUnknownFields()

	if err := dec.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.refuse(w, http.StatusRequestEntityTooLarge, "payload_too_large",
				"The request body is larger than this endpoint accepts.")
			return target{}, false
		}
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"The body must be a JSON object with a single \"target\" field.")
		return target{}, false
	}
	if dec.More() {
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"The body must contain exactly one JSON object.")
		return target{}, false
	}

	// What a target is depends on the check. The TLS check takes a hostname
	// and optionally a port; the web check takes a bare hostname, because it
	// reads a site over 80 and 443 the way a browser reaches an address
	// somebody types.
	//
	// Validity before permission, so that somebody who mistyped is told they
	// mistyped rather than told this deployment does not do that (N6).
	//
	// From the operator's own network a target is one host by address or by
	// name, which the checks' own parsers refuse, so it has a parser of its
	// own; the demonstration has no internal mode at all (N6).
	var t target
	var refused *refusal
	switch req.From {
	case "", "internet":
		t, refused = parse(req.Target)
	case policy.FromNetwork:
		if demo.Enabled {
			s.refuse(w, http.StatusForbidden, "not_demonstrated",
				"This deployment checks only from the internet. Checks from your own network are made by an installation of your own.")
			return target{}, false
		}
		t, refused = parseInsideTarget(req.Target)
	default:
		s.refuse(w, http.StatusBadRequest, "bad_request",
			"\"from\" is \"internet\" or \"network\".")
		return target{}, false
	}
	if refused != nil {
		s.refuse(w, refused.status, refused.code, refused.message)
		return target{}, false
	}
	t.ranges = req.Ranges
	t.names = req.Names
	t.selectors = req.Selectors
	t.signIn = req.SignIn
	host := t.host

	// A short list of defence and intelligence names, plus anyone who asked
	// to be left out. The message does not repeat the name back.
	if exclusion.Covers(host) {
		s.refuse(w, http.StatusForbidden, "excluded",
			"This service does not scan that domain. A small number of names are "+
				"excluded, and any domain owner can ask to be added.")
		return target{}, false
	}

	// This deployment connects only to hosts this project owns.
	//
	// Scanner.Scan refuses the same host, and that is where the property
	// lives — this is here so a visitor gets a sentence and a way forward
	// rather than a scan that failed, and so the refusal is counted as what
	// it is rather than as a host that could not be reached.
	if demo.Refusal(host) {
		s.refuse(w, http.StatusForbidden, "not_demonstrated",
			"This deployment scans only hosts this project owns. Run the tool on your "+
				"own machine to scan anything else: github.com/denyfirst/porch")
		return target{}, false
	}

	return t, true
}

// runCheck is the part of a scan request that spends something: a scan slot,
// the target's budget, and the scan itself.
func (s *Server) runCheck(ctx context.Context, w http.ResponseWriter, c check, t target, host string) {
	if err := s.sem.acquire(ctx); err != nil {
		w.Header().Set("Retry-After", "5")
		s.refuse(w, http.StatusServiceUnavailable, "too_busy",
			"Too many scans are in flight. Try again shortly.")
		return
	}
	defer s.sem.release()

	// Every other limit here protects this service. This one protects the
	// server about to be scanned, which had no say in the matter: one request
	// becomes up to fifty handshakes at the other end, and several users
	// aiming at one host multiply that.
	//
	// Checked after the semaphore rather than before it. A slot spent on a
	// request that is then turned away for being too busy is a slot the
	// target loses for a scan that never reached it — a small unfairness in
	// the one budget here that belongs to somebody else.
	//
	// The message does not name the target, and the limiter does not keep it
	// either. See targetlimit.go for how a repeated host is recognised
	// without being recorded.
	if !s.targets.allow(host, t.scope) {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(targetRefill)))
		s.refuse(w, http.StatusTooManyRequests, "target_busy",
			"That server was scanned very recently. Each host has its own budget, "+
				"regardless of who asks, so that this service cannot be pointed at one "+
				"server in bulk. Try again in a moment.")
		return
	}

	out, err := c.run(ctx, t)

	// The deadline is checked whether or not the scan reported an error, and
	// that is the whole of this change.
	//
	// A probe does not fail. It measures, and a host that refused every
	// connection is a measurement — the report says so, and saying so is what
	// this project is for. So Scan returns nil almost always, and the branch
	// below used to be reached only through an error that could not happen:
	// the timeout was announced inside a 200 and the figure counting timeouts
	// was permanently zero. A counter that cannot move is not a low number, it
	// is silence, and an operator reads silence as nothing happening.
	if ctx.Err() != nil {
		s.refuse(w, http.StatusGatewayTimeout, "timeout",
			"The scan did not finish within the time allowed.")
		return
	}
	// A name this deployment has not been shown control of.
	//
	// Recognised here rather than asked here, and that is the difference
	// between this boundary and the two above it. The exclusion list and the
	// demonstration list are tables, so asking them in the handler costs
	// nothing. This one is a lookup, and asking it before the scan and again
	// inside the scanner would be two queries somebody else's resolver serves
	// for one request. So the scanner asks it — which is where N6 wants it, at
	// the connection, so that a check added later cannot walk around it — and
	// this reads the answer.
	//
	// Reading it is not cosmetic. Without this line the refusal arrived as
	// scan_failed with a 502 saying the target could not be reached: a
	// sentence about somebody else's server for a decision made entirely
	// here. An operator reads a network fault, checks the host, finds it
	// healthy, and has been told nothing about the record they never
	// published. It also counted a deliberate refusal as a failure, in the one
	// set of figures anybody has to watch this service by.
	if errors.Is(err, verify.ErrNotVerified) {
		s.refuse(w, http.StatusForbidden, "not_verified",
			"This deployment scans only domains it has been shown control of. Publish a TXT "+
				"record at "+verify.Label+" beneath the domain, carrying the token this "+
				"deployment expects for it, and ask again. /api/v1/verify says which record, "+
				"and the page shows it.")
		return
	}

	// The proof could not be looked up because no root name server could be
	// connected to. Said as what it is, because "could not be reached" reads
	// as the target's fault, and the fault is this installation's network:
	// every check would fail the same way.
	if errors.Is(err, dnsclient.ErrNoRootReached) {
		s.refuse(w, http.StatusBadGateway, "no_network", noRootReached)
		return
	}

	if err != nil {
		// Nothing reachable produces this today, on either check, which is
		// why it is written as a refusal rather than left out: both scanners
		// are allowed to fail by their signature, and a failure that reached
		// a caller uncounted would be the same hole in a different place.
		//
		// The TLS scanner cannot fail once the handler has validated the
		// target. The web scanner returns an error only for a target its
		// probe refuses or a name outside the lists, and all of those are
		// asked above. See the reachability test in refusal_test.go, which
		// names this as the one code it cannot drive.
		//
		// A deployment that requires proof of control adds one way through
		// here that a deployment without it does not have: the challenge
		// lookup itself failing. That is not the domain being unverified —
		// which is answered above and says so — it is this service being
		// unable to ask, and "could not be reached" is the honest shape of
		// it. The alternative would tell an operator to publish a record they
		// have already published.
		//
		// The underlying error can name resolver internals and addresses, so
		// only the shape of the failure is returned.
		s.refuse(w, http.StatusBadGateway, "scan_failed",
			"The target could not be reached.")
		return
	}

	// A name that resolves only to a private, loopback, link-local or
	// reserved address. safedial refused every attempt, so nothing was
	// dialled and there is nothing to report about the host.
	//
	// Answered as a refusal rather than as a report of four failed
	// handshakes, for two reasons. A reader who scanned an internal name by
	// mistake is told why in one sentence instead of reading four identical
	// errors. And it is the only place this can be counted: the counter
	// exists so an operator can see attempts to use this service as a proxy
	// into whatever network it runs in, and until this line existed the
	// figure was always zero — the reason was in the report and never in the
	// numbers.
	//
	// The message names no address, so nothing about the resolution comes
	// back to the caller.
	// Both checks carry the fact as a field rather than as prose, so this
	// reads the same for either.
	if out.blocked {
		s.refuse(w, http.StatusForbidden, "blocked_destination",
			"That name resolves only to addresses this service will not connect to — "+
				"private, loopback, link-local or reserved. Scanning one of those from here "+
				"would make this service a way into somebody else's network. The command "+
				"line tool runs on your own machine and has a switch for it.")
		return
	}

	// Counted only on success, and only as a number. Nothing about which
	// target produced it is kept, so the figure can be published without
	// describing anybody.
	//
	// Counted against its own check, because a verdict stopped meaning one
	// thing the moment a second check existed (R22).
	s.counts.record(c.name, out.verdict)

	// Kept whole and sealed, where the installation keeps a history behind its
	// password. This is the one place in this package that writes a target
	// down. A failure is reported to the service's own error output and never
	// to the caller: the scan ran, the report is about to be sent, and losing
	// the copy is not the requester's problem to be told about.
	if s.keeper != nil {
		if body, err := json.Marshal(out.body); err == nil {
			if err := s.keeper.Keep(c.name, t.displayName(), t.from, string(out.verdict), out.policy, body); err != nil {
				fmt.Fprintln(notKeptLog, notKept(err))
			}
		}
	}

	writeJSON(w, http.StatusOK, out.body)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"policy": policy.TLSVersion,
	})
}

// readLimited puts the cheap endpoints behind a limit of their own.
//
// Neither of them scans anything, so they were left open. That was a gap
// rather than a decision: /api/v1/stats clones a map on every call, and a
// client asking a few thousand times a second turns a health check into a way
// of spending this machine's processor.
//
// The allowance is separate from the one that governs scans and far larger,
// because a monitor polling every few seconds is exactly what these are for.
// The key is the same, so a client cannot spend one budget to refill the
// other.
func (s *Server) readLimited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := "read:" + clientKey(r, s.limits.TrustedProxies, s.limits.TrustedProxyHops)
		if !s.reads.allow(key) {
			w.Header().Set("Retry-After", "1")
			s.refuse(w, http.StatusTooManyRequests, "rate_limited",
				"Too many requests from this address. Try again shortly.")
			return
		}
		next(w, r)
	}
}

// setSecurityHeaders applies the same restrictions to every response.
//
// The API returns JSON and needs no resources at all, so the policy denies
// everything rather than allowing a narrower set. HTML pages need their own,
// looser policy; sharing this one with them would be the usual way a strict
// header quietly becomes a permissive one.
func setSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	h.Set("Content-Security-Policy",
		"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy",
		"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")

	// Results are never cached: a shared cache would hold what someone
	// scanned, which is exactly what this project undertakes not to keep.
	h.Set("Cache-Control", "no-store")

	// Only meaningful over TLS. Asserting it over plaintext teaches a browser
	// nothing it can act on.
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	// The response is already committed by this point, so an encoding failure
	// can only be dropped. It is not logged, because the only thing worth
	// recording would identify the request.
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Error: apiError{Code: code, Message: message}})
}

// refuse writes an error and counts it.
//
// The handler uses this rather than writeError so that a refusal cannot be
// added without being counted. A figure that describes some refusals and not
// others is worse than none at all: an operator reads it as the whole
// picture and concludes that nothing happened.
func (s *Server) refuse(w http.ResponseWriter, status int, code, message string) {
	s.counts.refuse(code)
	writeError(w, status, code, message)
}

func retryAfterSeconds(d time.Duration) int {
	if s := int(d.Seconds()); s > 0 {
		return s
	}
	return 1
}

// Compile-time assurance that the server satisfies http.Handler.
var _ http.Handler = (*Server)(nil)

// SilentErrorLog returns the logger to give http.Server.ErrorLog.
//
// The default logger writes lines such as "http: panic serving 203.0.113.7"
// to standard error. That is a client address in a log file, which is exactly
// what this project undertakes not to keep — and it would appear without any
// code here ever writing it. A promise that depends on a library's default
// staying convenient is not a promise.
//
// Discarding these lines costs the ability to diagnose a panic from its log.
// The exchange is deliberate: a panic is reproducible from a stack trace in a
// test, and a leaked address cannot be taken back.
func SilentErrorLog() *log.Logger {
	return log.New(io.Discard, "", 0)
}

// SearchNames gives the inventory endpoint a monitor to ask.
//
// Nil, which is the default, means the endpoint answers that this installation
// was not started with one — rather than answering with an empty inventory,
// which would report an estate as publishing nothing (R4).
func (s *Server) SearchNames(searcher ctsearch.EstateSearcher) {
	s.names = searcher
}

// ReadRegistrations gives the DNS check a registry client, so its report says
// when the domain runs out and whether it is locked against transfer.
//
// Nil, the default, asks no registry. porchd sets it wherever a scan may reach
// a name: a proven domain, or the demonstration's own.
func (s *Server) ReadRegistrations(r dnsscan.Registry) {
	s.dns.Registry = r
}

// CheckRoutes gives the DNS check a way to ask whether the routes to a
// domain's addresses are signed. Nil, the default, asks nobody.
func (s *Server) CheckRoutes(r dnsscan.RouteChecker) {
	s.dns.Routes = r
}

// CheckLeaks gives the web check a way to ask for files a site should never
// serve. Nil, the default, asks nothing.
func (s *Server) CheckLeaks(l webscan.LeakProber) {
	s.web.Leaks = l
}

// CheckPreload gives the web check the HSTS preload list to ask. Nil, the
// default, asks nobody; porchd sets it wherever a scan may reach a host.
func (s *Server) CheckPreload(p webscan.Preloader) {
	s.web.Preload = p
}

// KeepInventoryFor tells this service to produce an inventory for a domain at
// most once in the interval given, and to hand the copy to everybody else.
//
// Called before serving, like every other piece of configuration here. The
// deployment that demonstrates the tool on one estate uses it: every visitor
// asks the same question, so asking a monitor per visitor spends somebody
// else's service on an answer that has not changed, and a page anybody can
// refresh would be a way to make this installation hammer a third party.
//
// Zero, the default, keeps nothing.
func (s *Server) KeepInventoryFor(interval time.Duration) {
	s.kept = keepInventories(interval, s.clock)
}

// AskPassiveRegister gives the inventory endpoint a passive register to ask.
//
// Nil, which is the default, means no register is asked and the inventory says
// so — rather than reporting an estate as having nothing behind its wildcards,
// which is the one thing this source exists to answer (R4).
func (s *Server) AskPassiveRegister(register passivedns.Register) {
	s.passive = register
}

// recordReader reads the names a domain's own records name.
// internal/dnsnames.Reader is the one there is.
type recordReader interface {
	Under(ctx context.Context, domain string) dnsnames.Found
}

// zoneReader asks a zone for itself.
// internal/zonenames.Reader is the one there is.
type zoneReader interface {
	Under(ctx context.Context, domain string) zonenames.Found
}

// ReadZoneTransfers tells this service to ask a domain's own name servers to
// hand over the zone, and to keep the names in it.
//
// Off unless called. The DNS check asks whether a zone transfers to anybody and
// deliberately reads none of it, because that zone belongs to whoever runs it;
// reading one is for an estate the asker owns, which on a service means a
// domain it has been shown control of.
func (s *Server) ReadZoneTransfers(reader zoneReader) {
	s.zone = reader
}

// absenceWalker follows a zone's own absence proofs to list it.
// internal/nsecnames.Reader is the one there is.
type absenceWalker interface {
	Under(ctx context.Context, domain string) nsecnames.Found
}

// WalkAbsenceProofs tells this service to follow a zone's DNSSEC absence
// proofs and keep the names they name.
//
// Off unless called, and on the same condition as a zone transfer: the records
// are served to any resolver, and reading somebody else's estate out of them
// is enumeration all the same. On a service that means a domain it has been
// shown control of.
//
// It is the other half of the transfer rather than a repeat of it. A transfer
// is refused by nearly every zone; this works on the zones that refuse one and
// are signed without NSEC3, which is the state the DNS check already reports.
func (s *Server) WalkAbsenceProofs(walker absenceWalker) {
	s.absence = walker
}

// reverseWalker reads the names the addresses in a range answer to.
// internal/ptrnames.Reader is the one there is.
type reverseWalker interface {
	Under(ctx context.Context, domain string, ranges []netip.Prefix) ptrnames.Found
}

// certificateReader reads the names the hosts themselves present.
// internal/certnames.Reader is the one there is.
type certificateReader interface {
	Under(ctx context.Context, domain string, hosts []string) certnames.Found
}

// ReadHostCertificates tells this service to ask each name that answers for
// the certificate it presents, and to keep the names on it.
//
// Off unless called, because it is the one part of the inventory that opens a
// connection to the estate on purpose. Called before serving, like every other
// piece of configuration here.
func (s *Server) ReadHostCertificates(reader certificateReader) {
	s.presented = reader
}

// livenessChecker says what a set of names is doing now.
// internal/liveness.Checker is the one there is.
type livenessChecker interface {
	Check(ctx context.Context, names []string) []liveness.Name
}

// Keeper keeps a report whole, with where it was checked from: "network"
// from the operator's own network, empty from the internet. internal/vault
// is the one there is.
type Keeper interface {
	Keep(check, target, from, verdict, policy string, report []byte) error
}

// KeepReports tells this service to keep every report it answers with, whole,
// in k. Called before serving, and only where a password is
// in front of the service: what is kept is read back over HTTP, and a history
// of an estate's weaknesses is not something to serve to whoever asks (P6).
func (s *Server) KeepReports(k Keeper) {
	s.keeper = k
}

// ProofMarker remembers what a proof check said about a name.
// internal/vault's domain list is the one there is.
type ProofMarker interface {
	Mark(name string, proven bool) error
}

// RememberProof tells this service to hand every definite answer of the
// verification endpoint to m: proven, or not proven. A lookup that failed is
// neither and is not handed on. Called before serving, and only where a
// password is in front of the service, like KeepReports. What m keeps decides
// which domains a page offers, never whether a check may run: that is asked
// of DNS again on every scan.
func (s *Server) RememberProof(m ProofMarker) {
	s.proofMarker = m
}

// UseHeloName sets the name the mail check gives each exchanger with EHLO.
//
// Empty leaves the default, which is this machine's fully qualified name or,
// failing that, its address as a literal — behind NAT, a private address the
// exchanger's operator then reads. The command line could set it from the
// start; until the 2026-09-16 audit (A26) the service could not. Call it before
// serving, like KeepResults.
func (s *Server) UseHeloName(name string) {
	s.mail.HeloName = name
}

// UseWebScanner replaces the scanner behind the web check.
//
// Call it before serving; it is not safe once requests are being handled, for
// the same reason RestoreStats is not.
//
// It exists because New takes the TLS scanner as an argument and widening that
// signature would touch every caller and every test to say nothing new. A
// caller that wants the default — which dials through safedial and reaches only
// ports 80 and 443 — passes nothing and gets it.
func (s *Server) UseWebScanner(w *webscan.Scanner) {
	if w == nil {
		return
	}

	// The boundary is carried over rather than replaced.
	//
	// This is a door for tests, and a door for tests is how a boundary comes
	// to be off in production — the replacement carries a prober and no scope,
	// and the service that configured one silently stops asking. Whatever a
	// caller hands in, the scope this server was built with survives it.
	//
	// A caller that genuinely wants no verification builds a server without
	// one, which is what every test here does and what the command line is.
	if w.Verify == nil {
		w.Verify = s.scanner.Verify
	}

	// And the trust store, for the same reason. A replacement handed in to
	// reach a test server carries no store, and a service that resolved one
	// would silently stop judging web chains against it.
	if w.Roots == nil {
		w.Roots = s.scanner.Roots
	}

	s.web = w
}

// notKeptLog is where a failure to keep a result is said. Standard error,
// without the timestamp the log package adds: a line saying a result was lost
// at a given second is a line saying somebody scanned something at that
// second, and a date is all this project keeps (P1).
var notKeptLog io.Writer = os.Stderr

// notKept says why a result was not kept, without saying which.
//
// The history file is named after the target, so an error from the file
// system carries the target in its path, and a log line is the one place the
// service writes that nobody set out to keep. The 2026-09-16 audit (A23). What
// survives is the operation and the system's reason — "open: permission
// denied" — which is what an operator needs to fix the directory.
func notKept(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return "a result was not kept: " + pathErr.Op + ": " + pathErr.Err.Error()
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return "a result was not kept: " + linkErr.Op + ": " + linkErr.Err.Error()
	}
	return "a result was not kept: the results store refused it"
}

// BehindPassword says a password stands in front of this service, so the
// callers are people the operator let in rather than whoever found the
// address.
//
// False is the narrower claim and is the default, for the reason above: a
// server nobody told treats its callers as strangers.
func (s *Server) BehindPassword(guarded bool) {
	s.guarded = guarded
	s.applyView()
}

// operatorOnly reports that whoever is calling is the person who runs this
// installation, or somebody they let in: a password they set stands in front
// of it.
//
// It decides the one capability that cannot be granted by proof of control. A
// domain can be proven with a record in its zone; an address range cannot be
// proven by anything this project can check, so a range is walked for the
// operator and for nobody else (N12).
//
// Until 2026-10-11 a copy nobody but this machine could reach counted too. It
// is not a boundary: another user on the machine, another container, or a web
// application with an SSRF in it reaches loopback as well, and porchd no
// longer starts without a password anywhere.
func (s *Server) operatorOnly() bool {
	return s.guarded
}

// operatorView reports that a report here is read by the person the estate
// belongs to, or by the person running the machine it is read from: a scope
// proved the domain is theirs, or the operator's password stands in front.
//
// It decides what a report carries rather than what may be scanned. The page
// itself, the addresses a security.txt names, the MTA-STS policy, what each
// exchanger answers on port 25, the mailboxes DMARC reports go to, what the
// zone's own servers say, and the addresses a certificate gives for checking
// its own revocation — the command line has always shown all of it to
// the person who ran it, because the report goes to them. A copy of porchd
// behind the operator's password is that same person with a browser in front
// of the command line, and it showed them less:
// every one of these followed the scope alone, a rule written when a service
// without one answered strangers. A copy that answers strangers still shows
// them only what any visitor sees; porchd no longer starts one, since -open
// went and a password became required everywhere, and this does not assume it.
//
// The transparency logs and a certificate's own responder are not here. Both
// name the domain to somebody else, and without a scope the domain may be
// somebody else's; the command line asks both only behind a flag for that
// reason, and the service asks them only for a proven domain.
//
// And the demonstration, whose hosts are compiled in (N6): every report it
// draws is about this project's own estate, which is ours to show whole. It
// showed less than any copy somebody runs until 2026-09-28, which is a
// demonstration misrepresenting the product downwards — the argument the
// inventory settled there the day before.
//
// The revocation addresses joined the list the same day they were first named
// at all. They arrived following the scope alone, set in porchd, which put the
// one decision in two places again and left the demonstration and the
// operator's own copy printing a count of their own certificate's addresses.
// The argument for the count — a stranger's report does not repeat what the
// measured party wrote — is the argument for the security.txt contacts, and it
// ends at the same line.
func (s *Server) operatorView() bool {
	return demo.Enabled || s.scanner.Verify != nil || s.operatorOnly()
}

// applyView hands operatorView to every check that reads it. Called by the
// two setters that change the answer, which porchd calls before it serves,
// like every other piece of configuration here.
func (s *Server) applyView() {
	view := s.operatorView()
	s.web.ReadMarkup = view
	s.web.ShowContacts = view
	s.mail.ReadSTSPolicy = view
	s.mail.ReadExchangers = view
	s.mail.ShowReportAddresses = view
	s.mail.ShowRecords = view
	s.dns.AskServers = view
	if s.scanner != nil {
		s.scanner.ShowRevocationURLs = view
	}
}
