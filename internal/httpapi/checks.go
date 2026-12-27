package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dkim"
	"github.com/denyfirst/porch/internal/dnsscan"
	"github.com/denyfirst/porch/internal/inside"
	"github.com/denyfirst/porch/internal/mailscan"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/scan"
	"github.com/denyfirst/porch/internal/sshscan"
	"github.com/denyfirst/porch/internal/webprobe"
	"github.com/denyfirst/porch/internal/webscan"
)

// A check is one thing this service can be asked to measure.
//
// It exists so that there is one chain of guards rather than one per endpoint.
// Of the eighteen steps between a request arriving and a report being written,
// twelve are identical for every check: the client key, the read allowance,
// the cross-site test, the content type, the scan allowance, the body cap, the
// JSON decode, the exclusion list, the deployment list, the deadline, the
// concurrency cap and the per-target budget. A second handler would copy all
// twelve, and N6 is written about exactly that — a guard in one place is a
// guard somebody walks around by adding an entry point, and adding entry
// points is what this project is now doing.
//
// So the differences are described here and the chain is written once.
type check struct {
	// name is the key this check is counted under. checkTLS or checkWeb.
	name string

	// parse turns what a caller sent into something this check can measure,
	// or the refusal to answer with.
	//
	// Validity before permission (N6): a target is checked for being a target
	// at all before it is checked against any list, because asked the other
	// way round a deployment answers "this is not something we demonstrate"
	// to somebody who simply mistyped, which tells them the wrong thing about
	// their own mistake.
	parse func(string) (target, *refusal)

	// run performs the measurement.
	run func(context.Context, target) (outcome, error)

	// runInside performs it from the operator's own network (internal
	// mode), at the address internal mode located and through its dialer.
	// Nil for a check not made from there, which refuses such a request.
	// insidePorts are the ports it dials, and the only ones its dialer
	// allows. insideTarget, where set, refuses a host this check cannot take
	// from the network before internal mode is asked anything.
	runInside    func(context.Context, target, inside.Located) (outcome, error)
	insidePorts  []string
	insideTarget func(host string) *refusal
}

// target is one thing to measure, after parsing and before permission.
type target struct {
	// host is the folded name (I7). It is what the exclusion list, the
	// deployment list, the limiter and the scanner all see, so that one
	// spelling reaches every one of them.
	host string

	// port is what the caller asked for, or the default. Empty for a check
	// that takes no port.
	port string

	// ranges are the address ranges the caller sent, unparsed. Only the
	// inventory reads them, and it bounds them before it walks one.
	ranges []string

	// names are hosts the caller says they already have, unparsed. Only the
	// inventory takes them, and it bounds them and holds them to the domain
	// before one of them is resolved.
	names []string

	// selectors are the names to look for DKIM signing keys under. Only the
	// mail check takes them; every other check refuses one rather than
	// dropping it.
	selectors []string

	// signIn asks the SSH check which ways of signing in the server takes.
	// Only that check takes it; every other refuses it.
	signIn bool

	// from is policy.FromNetwork for a check from the operator's own
	// network, and empty for one from the internet.
	from string

	// scope is the second dimension of the per-target budget.
	//
	// It is the port for the TLS check, so that scanning one host on two
	// ports is two budgets, which is what a server experiences. The web check
	// passes the HTTPS port rather than a name of its own, and that is a
	// decision rather than a convenience: this is the only limit here that
	// protects the server being measured rather than this service, and it had
	// no say in being measured at all. A separate budget would let one host
	// be made to absorb twice the peak, and would hand a prober two
	// independent questions about it instead of one. A web check is mostly
	// HTTPS, so it spends the HTTPS budget and competes with a TLS scan of
	// the same host, which is the stricter reading and the simpler one.
	scope string
}

// outcome is what a check established, in the terms the handler needs.
type outcome struct {
	verdict policy.Verdict

	// blocked reports that every attempt was refused by safedial: the name
	// resolves only to addresses this service will not connect to. Answered
	// as a refusal with its own code rather than as a report of failures,
	// because it is the only place it can be counted (A7).
	blocked bool

	// body is what is written on success.
	body any

	// policy is the rule set that graded it, and findings are the rule
	// identifiers raised.
	//
	// Both only so that a kept result can be compared against an earlier one.
	// The rule set because a history spanning a rule-set change holds verdicts
	// that are not comparable and only this says where the line falls; the
	// identifiers because they are stable across releases where the prose is
	// deliberately not, so a diff should rest on them.
	policy   string
	findings []string
}

// ruleIDs pulls the identifiers out of a set of findings.
func ruleIDs(findings []policy.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

// refusal is an answer that is not a report.
type refusal struct {
	status  int
	code    string
	message string
}

// FromNetwork reports whether the check of that name can be asked from the
// operator's own network (internal mode). It is read from the checks
// themselves, so a page that offers the choice offers it exactly where this
// service answers it.
func FromNetwork(name string) bool {
	s := &Server{}
	for _, c := range []check{s.tlsCheck(), s.webCheck(), s.mailCheck(), s.dnsCheck(), s.sshCheck()} {
		if c.name == name {
			return c.runInside != nil
		}
	}
	return false
}

// tlsCheck measures the handshake and the certificate behind it.
func (s *Server) tlsCheck() check {
	answer := func(result *scan.Result, err error) (outcome, error) {
		if err != nil {
			return outcome{}, err
		}
		return outcome{
			verdict: result.Verdict,
			blocked: result.TLS != nil && result.TLS.BlockedDestination,
			body: scanResponse{
				Result:   result,
				Findings: result.Findings(),
				Notes:    result.Notes(),
			},
			policy:   result.Policy,
			findings: ruleIDs(result.Findings()),
		}, nil
	}
	return check{
		name:  checkTLS,
		parse: parseTLSTarget,
		run: func(ctx context.Context, t target) (outcome, error) {
			return answer(s.scanner.Scan(ctx, net.JoinHostPort(t.host, t.port)))
		},
		// From the operator's network on 443 alone for now: one host on its
		// one fixed port.
		runInside: func(ctx context.Context, t target, at inside.Located) (outcome, error) {
			return answer(s.scanner.ScanInside(ctx, t.host, scan.DefaultPort,
				scan.Inside{Address: at.Address, Range: at.Range, Dial: at.Dial, CA: at.CA}))
		},
		insidePorts: []string{scan.DefaultPort},
	}
}

// webCheck measures how a site is reached over HTTP.
func (s *Server) webCheck() check {
	answer := func(result *webscan.Result, err error) (outcome, error) {
		if err != nil {
			return outcome{}, err
		}
		return outcome{
			verdict:  result.Verdict,
			policy:   result.Policy,
			findings: ruleIDs(result.Findings),
			blocked:  result.Observed != nil && result.Observed.BlockedDestination,

			// The result is written as it is. Unlike scan.Result it
			// already carries its findings and its notes, so there is
			// nothing for a wrapper to add and a wrapper would only be a
			// second place for the shape to drift.
			body: result,
		}, nil
	}
	return check{
		name:  checkWeb,
		parse: parseWebTarget,
		run: func(ctx context.Context, t target) (outcome, error) {
			return answer(s.web.Scan(ctx, t.host))
		},
		// From the operator's network on 443 and 80, the two ports a browser
		// opens, at the one host internal mode located.
		runInside: func(ctx context.Context, t target, at inside.Located) (outcome, error) {
			return answer(s.web.ScanInside(ctx, t.host,
				webscan.Inside{Address: at.Address, Range: at.Range, Dial: at.Dial, CA: at.CA}))
		},
		insidePorts: []string{scan.DefaultPort, "80"},
		// A site is read by its name, as a browser reaches it, from the
		// network as from the internet.
		insideTarget: func(host string) *refusal {
			if webprobe.CheckHostname(host) != nil {
				return &refusal{http.StatusBadRequest, "invalid_target",
					"Reach reads a site by its name, as a browser does: give a full name such as intranet.corp. " +
						"An address carries no name for a certificate or a cookie to be scoped to."}
			}
			return nil
		},
	}
}

func parseTLSTarget(raw string) (target, *refusal) {
	host, port, _, err := scan.SplitTargetPort(raw)
	if err != nil {
		// The message describes the rule rather than echoing the input, so
		// nothing a caller sent is reflected back (I3).
		return target{}, &refusal{http.StatusBadRequest, "invalid_target",
			"The target must be a hostname, optionally with a port, and must not contain spaces or control characters."}
	}

	if err := scan.CheckPort(port); err != nil {
		// The rule is described rather than the input repeated. SplitHostPort
		// does not require a port to be numeric, so err.Error() would carry
		// back whatever the caller sent.
		return target{}, &refusal{http.StatusBadRequest, "port_not_allowed",
			"That port is not scannable. This service connects only to " +
				strings.Join(scan.AllowedPorts, ", ") + "."}
	}

	if refused := refuseAnAddress(host); refused != nil {
		return target{}, refused
	}

	return target{host: host, port: port, scope: port}, nil
}

func parseWebTarget(raw string) (target, *refusal) {
	host, _, explicit, err := scan.SplitTargetPort(raw)
	if err != nil {
		return target{}, &refusal{http.StatusBadRequest, "invalid_target", webTargetRule}
	}

	// A port is refused rather than dropped.
	//
	// This check reads a site the way a browser does, over 80 and 443, so
	// there is nothing to choose — but somebody who wrote one has to be told
	// the rule. Ignoring it would be the failure target parsing already
	// refuses for a path: discarding part of what somebody typed without
	// saying so, leaving a report that names the right host while the person
	// is still surprised.
	//
	// port_not_allowed is the wrong sentence here. It names the implicit-TLS
	// ports, which is a rule about a different check.
	if explicit {
		return target{}, &refusal{http.StatusBadRequest, "port_not_accepted",
			"The web check takes a bare hostname. It reads a site over HTTP and HTTPS, the way a " +
				"browser reaches the address somebody types, so there is no port to choose."}
	}

	if refused := refuseAnAddress(host); refused != nil {
		return target{}, refused
	}

	// The probe defines what a target is, so the probe is what is asked. It
	// is exported for exactly this (N6).
	//
	// It refuses nothing target parsing has not already refused: checkHostSyntax
	// requires a domain for the same reason this does, and an address is turned
	// away above under a code of its own. A sabotage that disabled this line
	// therefore changed no answer. It stays because that is two definitions
	// agreeing rather than one definition — loosen the parser and this is what
	// keeps the probe from being handed something it will refuse, which reaches
	// a caller as scan_failed and a 502 instead of as the rule they broke.
	// TestTheHandlerNeverAcceptsATargetTheProbeWouldRefuse holds the agreement.
	if err := webprobe.CheckHostname(host); err != nil {
		return target{}, &refusal{http.StatusBadRequest, "invalid_target", webTargetRule}
	}

	// No port travels with a web target, and the budget it spends is the
	// HTTPS one. See target.scope.
	return target{host: host, scope: scan.DefaultPort}, nil
}

// webTargetRule is spelled once because both branches above state it, and two
// copies of a sentence explaining a rule is how the two come to disagree.
const webTargetRule = "The target must be a hostname with a domain, such as example.com. No scheme, no port, " +
	"no path, and no spaces or control characters."

// refuseAnAddress turns away a bare address, for every check.
//
// The command line accepts addresses; this does not. A scan of a name carries
// that name in the client hello, which is what every browser does, and a scan
// of an address carries none, which is what a scanner does. It also declines
// to lend this address to working through a range one entry at a time.
//
// One code and one sentence whichever check was asked, so that the figure an
// operator watches counts one thing.
func refuseAnAddress(host string) *refusal {
	if !scan.IsIPTarget(host) {
		return nil
	}
	return &refusal{http.StatusBadRequest, "hostname_required",
		"Give a hostname rather than an address. A scan of a name looks like " +
			"an ordinary client to the server receiving it, which is how this " +
			"service prefers to appear. The command line tool accepts addresses " +
			"and runs from your own machine."}
}

// mailCheck reads what a domain's DNS says about its mail.
//
// The one check here that opens no connection at all. It still walks the whole
// chain above, and that is deliberate rather than ceremony: the exclusion list
// covers names no deployment asks about whoever is asking and whichever check
// they ask for (N8), the deployment list is the same question (N6), and a
// lookup a stranger caused this service to make is still a lookup this service
// made. What it does not spend is the per-target budget's meaning — see
// target.scope below.
func (s *Server) mailCheck() check {
	return check{
		name:  checkMail,
		parse: parseMailTarget,
		run: func(ctx context.Context, t target) (outcome, error) {
			result, err := s.mailFor(t).Scan(ctx, t.host)
			if err != nil {
				return outcome{}, err
			}
			return outcome{
				verdict:  result.Verdict,
				policy:   result.Policy,
				findings: ruleIDs(result.Findings),

				// Never blocked. safedial refuses destinations and this check
				// has none: the resolver is the one this machine already uses
				// for every other target, and the domain being examined is
				// never connected to.
				body: result,
			}, nil
		},
	}
}

func parseMailTarget(raw string) (target, *refusal) {
	// An address is its domain, and the rest is gone before anything below —
	// a refusal included — can repeat it. The scanner has always taken an
	// address; until the 2026-09-16 audit (A32) this parser refused one first,
	// so the page's natural input was an error on the service alone.
	raw, _ = mailscan.DropLocalPart(raw)

	host, _, explicit, err := scan.SplitTargetPort(raw)
	if err != nil {
		return target{}, &refusal{http.StatusBadRequest, "invalid_target", mailTargetRule}
	}

	// A port is refused rather than dropped, for the reason the web check
	// refuses one: discarding part of what somebody typed without saying so
	// leaves a report that names the right domain while the person is still
	// surprised. There is no port in a DNS record.
	if explicit {
		return target{}, &refusal{http.StatusBadRequest, "port_not_accepted",
			"The mail check takes a bare domain. Everything it reads is in DNS — the sender " +
				"policy, the DMARC record and the TLS reporting record — and none of it has a port."}
	}

	if refused := refuseAnAddress(host); refused != nil {
		return target{}, refused
	}

	// The scanner defines what a target is, so the scanner is what is asked,
	// exactly as the web check asks the probe. Two definitions agreeing rather
	// than one definition: loosen the parser and this is what keeps the
	// scanner from being handed something it will refuse, which would reach a
	// caller as scan_failed and a 502 instead of as the rule they broke.
	if err := mailscan.CheckDomain(host); err != nil {
		return target{}, &refusal{http.StatusBadRequest, "invalid_target", mailTargetRule}
	}

	// The HTTPS budget, like the web check, and for a reason worth stating
	// because this check connects to nothing.
	//
	// The budget exists to stop this service being pointed at one host in
	// bulk. A mail check makes DNS lookups rather than connections, so it
	// costs the domain nothing — but it costs a resolver something, and a
	// separate budget would hand a prober a third independent question about
	// one name. Sharing is the stricter reading and the simpler one.
	return target{host: host, scope: scan.DefaultPort}, nil
}

// mailTargetRule is spelled once because both branches above state it.
const mailTargetRule = "The target must be a domain name, such as example.com. No scheme, no port, no path, " +
	"and no spaces or control characters."

// historyName is what a target's kept results are filed under.
//
// Host and port, kept apart rather than the port dropped: scanning one host on
// two ports is two different measurements — the per-target budget above says so
// in the same words — and folding them into one history would interleave two
// servers' verdicts under one name. A colon is not a filename character on
// every platform this ships to, so the separator is not one.
func (t target) historyName() string {
	if t.port == "" {
		return t.host
	}
	return t.host + "_" + t.port
}

// displayName is what a kept report is listed under: the name as a person
// would type it, with the port only where it is not the one the check assumes.
// The vault names its files at random, so no filename rule applies here.
func (t target) displayName() string {
	if t.port == "" || t.port == scan.DefaultPort {
		return t.host
	}
	return net.JoinHostPort(t.host, t.port)
}

// dnsCheck reads what a domain's own DNS publishes about itself.
//
// It opens no connection at all — every question goes to the resolver this
// service already uses — and it walks the same chain of guards as the rest,
// for the reason the mail check does: a lookup a stranger caused this service
// to make is still a lookup this service made.
func (s *Server) dnsCheck() check {
	return check{
		name:  checkDNS,
		parse: parseDNSTarget,
		run: func(ctx context.Context, t target) (outcome, error) {
			result, err := s.dns.Scan(ctx, t.host)
			if err != nil {
				return outcome{}, err
			}
			return outcome{
				verdict:  result.Verdict,
				policy:   result.Policy,
				findings: ruleIDs(result.Findings),
				body:     result,
			}, nil
		},
	}
}

// parseDNSTarget takes a domain, and an address as the domain it names, the
// way the mail check does: somebody reading a report about their mail and
// asking about their DNS types the same thing into both.
func parseDNSTarget(raw string) (target, *refusal) {
	raw, _ = mailscan.DropLocalPart(raw)

	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if err := dnsscan.CheckDomain(domain); err != nil {
		return target{}, &refusal{http.StatusBadRequest, "invalid_target",
			"The target must be a domain name, such as example.com: no port, no path, and no scheme."}
	}
	if refused := refuseAnAddress(domain); refused != nil {
		return target{}, refused
	}
	return target{host: domain, scope: scan.DefaultPort}, nil
}

// sshCheck reads an SSH server before anybody logs in.
//
// One connection to port 22, through the same chain of guards as the rest,
// closed after the first half of one key exchange (internal/sshscan).
func (s *Server) sshCheck() check {
	answer := func(result *sshscan.Result, err error) (outcome, error) {
		if err != nil {
			return outcome{}, err
		}
		return outcome{
			verdict:  result.Verdict,
			policy:   result.Policy,
			findings: ruleIDs(result.Findings),
			body:     result,
		}, nil
	}
	return check{
		name:  checkSSH,
		parse: parseSSHTarget,
		run: func(ctx context.Context, t target) (outcome, error) {
			return answer(s.sshFor(t).Scan(ctx, t.host))
		},
		runInside: func(ctx context.Context, t target, at inside.Located) (outcome, error) {
			in := sshscan.Inside{Address: at.Address, Range: at.Range, Dial: at.Dial}
			// Only a resolver that is there: a nil client in the interface
			// would read as one given.
			if at.Names != nil {
				in.Resolver = at.Names
			}
			return answer(s.sshFor(t).ScanInside(ctx, t.host, in))
		},
		insidePorts: []string{strconv.Itoa(sshscan.Port)},
	}
}

// parseInsideTarget takes what a check from the operator's own network is
// asked about: one host, as an address or a name, with no port, path or
// scheme. A range is refused before anything is asked (N19): a check names
// one host, and nothing here walks a range.
func parseInsideTarget(raw string) (target, *refusal) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if strings.Contains(host, "/") {
		return target{}, &refusal{http.StatusBadRequest, "one_host",
			"A check from your network asks one host, never a range. Name the host, by its address or its name."}
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return target{host: addr.Unmap().String(), from: policy.FromNetwork}, nil
	}
	if host == "" || len(host) > 253 || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" ||
		strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return target{}, &refusal{http.StatusBadRequest, "invalid_target",
			"Name one host on your network: an address such as 10.0.0.9, or a name such as intranet.corp. No port, path or scheme."}
	}
	return target{host: host, from: policy.FromNetwork}, nil
}

// parseSSHTarget takes a host name: the domain, or a host under it, with no
// port, since the check asks port 22 alone.
//
// The demonstration refuses every one, its own domain included. Its hosts
// are this project's, and the SSH server among them is the machine the
// demonstration runs on: a page anybody can press would have it connect to
// its own port 22 for anybody, which an intrusion prevention in its
// stricter modes counts, and would publish how the server's own way in is
// configured. An installation reads its operator's servers; the
// demonstration shows the other checks.
func parseSSHTarget(raw string) (target, *refusal) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if err := sshscan.CheckHost(host); err != nil {
		if refused := refuseAnAddress(host); refused != nil {
			return target{}, refused
		}
		return target{}, &refusal{http.StatusBadRequest, "invalid_target",
			"The target must be a host name, such as example.com: no port, no path, and no scheme."}
	}
	if demo.Enabled {
		return target{}, &refusal{http.StatusForbidden, "not_demonstrated",
			"This deployment does not read SSH servers, its own included. Run the tool on your " +
				"own machine to read yours: github.com/denyfirst/porch"}
	}
	return target{host: host, scope: strconv.Itoa(sshscan.Port)}, nil
}

// sshFor is the SSH scanner this request runs with: a copy that also asks
// which ways of signing in the server takes, where this request chose that,
// and the shared one otherwise, which never does. A server's log shows the
// question as a sign-in that failed, so it belongs to the request and to no
// setting (internal/sshscan, signin.go).
func (s *Server) sshFor(t target) *sshscan.Scanner {
	if !t.signIn {
		return s.ssh
	}
	with := *s.ssh
	with.AskSignIn = true
	return &with
}

// mailFor is the mail scanner this request runs with.
//
// A copy where the caller named their own DKIM selectors, and the shared one
// otherwise. The copy is a value copy of configuration: every field in it is
// read during a scan and written by nobody, so two requests running at once
// share the resolver, the trust store and the fetchers and disagree about
// nothing but the list of names to look under.
//
// It exists because a signing key is the one thing in this check that cannot
// be discovered. DNS does not list what is beneath a name, so looking only
// under the selectors providers document answers about this project's list
// rather than about the domain — and the person asking has already shown the
// domain is theirs.
//
// Their own first, because the bound cuts from the end: a caller who named
// three selectors and got the documented sixteen instead would have been
// answered about names they did not ask about.
func (s *Server) mailFor(t target) *mailscan.Scanner {
	if len(t.selectors) == 0 {
		return s.mail
	}

	named := dkim.Named(strings.Join(t.selectors, ","))

	with := *s.mail
	with.DKIMSelectors = append(named, s.mail.DKIMSelectors...)
	return &with
}
