// Command porch-scan inspects a server's TLS configuration and
// certificate chain from the command line.
//
// It exists to exercise the whole pipeline against real servers. The library
// packages are tested against certificates generated in memory, which proves
// the logic but not the plumbing; this proves the plumbing.
//
// Usage:
//
//	porch-scan -verification-token example.com
//	porch-scan example.com
//	porch-scan example.com:8443 www.example.com
//	porch-scan -json example.com
//	porch-scan -allow-private intranet.example.com
//
// Every domain is proven to this machine before it is checked, by a TXT record
// derived from a secret kept under this user's configuration directory, and
// read from the zone's own servers (proof.go). -verification-token prints it.
//
// Exit status is the worst verdict found, so the command can gate a pipeline:
// 0 when everything measured was strong, 1 on a weak finding, 2 on an insecure
// one, 3 when the scan itself could not be completed, and 4 when a scan
// finished but graded nothing.
//
// The fourth code is the one worth explaining. A verdict of ungraded is not a
// pass: it means no measurement survived to be graded, and the commonest way
// to reach it is a host that answers a handshake or two and then goes quiet,
// which is something the scanned host chooses. Folding that into 0 would let
// the party being gated turn the gate off, so it has a code of its own.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	licences "github.com/denyfirst/porch"
	"github.com/denyfirst/porch/internal/ctsearch"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/exposure"
	"github.com/denyfirst/porch/internal/ocspquery"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/quicprobe"
	"github.com/denyfirst/porch/internal/renewal"
	"github.com/denyfirst/porch/internal/sarif"
	"github.com/denyfirst/porch/internal/scan"
	"github.com/denyfirst/porch/internal/smtptls"
	"github.com/denyfirst/porch/internal/tlsprobe"
	"github.com/denyfirst/porch/internal/verify"
)

// version is the release this binary was built from, set by scripts/build.sh
// with -ldflags -X. An unset value means it was not built by that script.
//
// A binary cannot otherwise say what it is. -buildvcs=false is deliberate —
// the embedded VCS stamp varies with how the tree was fetched and would make
// two honest builds of one tag differ — and the tag in the filename is lost
// the moment somebody renames or packages the file. So an operator holding
// this program had no way to check whether it was the version that fixed
// anything, which for a tool people run to answer security questions is not a
// cosmetic gap.
//
// It is set from the tag rather than read from the filesystem, so it is
// covered by the hash in SHA256SUMS and cannot be edited without changing it.
var version = "(unknown: not built by scripts/build.sh)"

const (
	exitOK       = 0
	exitWeak     = 1
	exitInsecure = 2
	exitError    = 3
	exitUngraded = 4
)

func main() {
	os.Exit(run())
}

// tlsScanner builds the scanner the flags ask for.
//
// A function rather than a literal inside run(), so that what each switch
// actually reaches can be asserted. run() takes flags, prints a report and
// returns an exit code; nothing in it can be examined, and a flag parsed into a
// variable nobody reads compiles, runs, and silently does nothing. One was
// added and did exactly that: -resolver was declared, documented in the usage
// text, and never assigned, so the sabotage that removed the assignment changed
// no test.
func tlsScanner(timeout time.Duration, allowPrivate bool, resolver string) *scan.Scanner {
	scanner := &scan.Scanner{
		Prober: &tlsprobe.Prober{TotalTimeout: timeout},

		// A local operator scanning their own network is not the abuse the
		// port list guards against, so the command line lifts it. The HTTP
		// service has no equivalent switch.
		AllowAnyPort: true,

		// An operator checking their own server before its name resolves is
		// exactly the case the service refuses and this one should not. This
		// runs on their machine, from their address, so whatever they do is
		// theirs rather than laundered through somebody else's service.
		AllowIPTargets: true,

		// And the report names the addresses a certificate gives for checking
		// its own revocation. The same argument again: those strings are the
		// issuing authority's, and on the operator's own terminal the
		// authority is the one that issued their certificate. When revocation
		// cannot be established, which address failed is the part they act on.
		ShowRevocationURLs: true,
	}

	if resolver != "" {
		// Named rather than discovered. The machine's own configuration is
		// read when this is empty, and on Windows that reading is assembled
		// from the registry with nothing to say which adapter is live — so an
		// operator who knows their network has to be able to say so (R7).
		scanner.Resolver = &dnsclient.Client{Server: resolver}
	}

	// What a scan asks beyond the host itself, of the sources that hold the
	// answer: the transparency monitor which certificates exist for the name,
	// and the certificate's own authority whether it has been revoked. Every
	// name this command checks is one the operator proved, so both are asked
	// every time; until 2026-10-10 each waited for a flag (N12, R3a).
	scanner.Logs = certSpotter(timeout)
	scanner.Responder = &ocspquery.Fetcher{Timeout: timeout}
	scanner.Renewal = &renewal.Fetcher{}

	// And whether the host answers on the ports of services that should
	// never face the internet: a fixed list, one connection each, nothing
	// sent (internal/exposure). Through safedial even with -allow-private:
	// the list is about what the internet can reach.
	scanner.Exposure = &exposure.Prober{}

	// And one QUIC handshake, the way a browser told of HTTP/3 comes in.
	// Through safedial too, for the same reason.
	scanner.HTTP3 = &quicprobe.Prober{}

	if allowPrivate {
		// Deliberate opt-out of the SSRF guard. Reasonable for a local
		// operator scanning their own network; never reachable from the HTTP
		// service, which has no equivalent switch.
		d := &net.Dialer{Timeout: timeout}
		scanner.Prober.Dial = d.DialContext
	}

	return scanner
}

// result pairs a scan with the error that prevented it, so one failed target
// does not stop the rest.
type result struct {
	*scan.Result
	Error string `json:"error,omitempty"`
}

func run() int {
	var (
		asJSON  = flag.Bool("json", false, "emit the report as JSON")
		sarifTo = flag.String("sarif", "",
			"also write the findings to this `file` as SARIF 2.1.0, which GitHub's Security\n"+
				"\ttab and other code scanning tools read. Not written where the check did not\n"+
				"\tfinish or graded nothing: such a list would read as nothing wrong")
		timeout      = flag.Duration("timeout", 30*time.Second, "budget for one target")
		allowPrivate = flag.Bool("allow-private", false,
			"permit private, loopback and link-local addresses; off by default so a\n"+
				"\tmistyped or attacker-supplied name cannot be aimed at internal hosts")

		// Which check runs, and the default is the one that has always run.
		//
		// A default that quietly started running a second check would change
		// the exit status of a pipeline nobody touched: the status is the
		// worst verdict found, and a new check can find something. That is
		// the same argument as versioning the rules, one level up.
		check = flag.String("check", checkTLS,
			"which check to run: `tls` for the transport and its certificates,\n"+
				"\tweb for how the site is reached over HTTP, mail for what the\n"+
				"\tdomain's DNS says about its mail policy, dns for how the domain\n"+
				"\titself is served, ssh for what its SSH server on port 22 offers\n"+
				"\tbefore any login, or names to list the names under a domain that\n"+
				"\tappear in publicly logged certificates and in the domain's own\n"+
				"\trecords, each saying which of them named it. names grades\n"+
				"\tnothing, and asks a monitor this project does not run (N12).\n"+
				"\tlookalikes asks the resolver which names that pass for the domain\n"+
				"\tsomebody holds, and grades nothing either")

		// The third source of names, and the only one that sees behind a
		// wildcard certificate.
		//
		// Off unless it is named here. Every register worth reading wants an
		// account: the key is the operator's, the question names their domain
		// to a company they chose, and the answer is billed to them. Nothing
		// picks one for them, and a build with none named asks nobody.
		//
		// The key is read from the environment rather than taken here, because
		// a credential on a command line is a credential in a shell history
		// and in every process listing on the machine.
		register = flag.String("passive", "",
			"a passive DNS register for -check names to ask as well: `securitytrails`\n"+
				"\tor virustotal. Off unless named. It is the only source that finds names\n"+
				"\ta wildcard certificate hides, and it holds what somebody's resolver saw\n"+
				"\trather than what the domain published. The key is read from\n"+
				"\tSECURITYTRAILS_TOKEN or VIRUSTOTAL_TOKEN (N12)")

		registerURL = flag.String("passive-url", "",
			"the `address` of the register named by -passive, if not its own")

		// The fourth source, and the only one that is the estate itself.
		//
		// Off unless asked for, because it is the one part of this mode that
		// opens a connection to the hosts on purpose: a handshake with each
		// name that answers, and the names on the certificate it presents.
		// What that finds is what a private authority issued, which no public
		// log holds and no register saw.
		// The fifth source, and the only one that starts from an address.
		//
		// The ranges are typed by the operator because nothing here can
		// establish that a range is theirs: a domain can be proven with a
		// record in its zone, and an address range cannot be, by anything this
		// project can check. That is also why no service offers this — one
		// that did would be a reverse-scanner for whoever asked.
		ranges = flag.String("ranges", "",
			"address `ranges` you own, comma separated, read for the names their\n"+
				"\treverse records answer to: 203.0.113.0/24,198.51.100.0/28. Nothing is\n"+
				"\tsent to the addresses themselves. A range wider than /20, or more than\n"+
				"\tfour thousand addresses in total, is refused rather than cut short")

		// The sixth source, and the only one that is complete when it works.
		//
		// Off unless asked for, and the asking is the point: the DNS check
		// reports a zone that transfers to anybody as a finding and reads
		// none of it, because that zone belongs to whoever runs it. This
		// reads one, so it is for an estate that is the reader's — the flag
		// is where somebody says so.
		readZone = flag.Bool("read-zone", false,
			"ask the domain's own name servers to hand over the zone, and keep the\n"+
				"\tnames in it. One AXFR question over TCP to each server until one\n"+
				"\tanswers; almost all of them refuse, which is correct and is reported\n"+
				"\tas such. Use it on a zone that is yours")

		// The names the operator already has, typed or filed.
		//
		// Every other source reads a list somebody else keeps — a
		// transparency log, a register, a zone, an address. There is no DNS
		// query that lists a domain's names, so a host with no publicly
		// logged certificate, under a zone that will not transfer and is not
		// signed, is in none of them however long they are read. It is not
		// secret; it is unlisted. This is where its owner says it exists.
		//
		// Not a wordlist, and the bound is the difference: a list of an
		// estate is in the hundreds, and past that it is a dictionary being
		// tried against somebody's resolver (N7).
		namesGivenFlag = flag.String("names", "",
			"names you already have, comma separated. They are taken as given —\n"+
				"\tnothing here invents a name — then resolved and reported beside\n"+
				"\twhat the other sources found, so a host of yours that no public\n"+
				"\tsource names is a row you can see")

		namesFile = flag.String("names-file", "",
			"a file of names you already have, one to a line. Blank lines and\n"+
				"\tlines beginning with # are skipped, and anything after the first\n"+
				"\tspace on a line is ignored, so an exported list with notes beside\n"+
				"\tit needs no editing first")

		// The other way a zone lists itself, and the one that works where a
		// transfer does not.
		//
		// A signed zone that has not moved to NSEC3 proves a name absent by
		// naming the two it lies between, so following those proofs from the
		// apex reads the zone out of records it serves to any resolver. The
		// DNS check already reports a zone in that state; this is what it
		// exposes. Off unless asked for, and for an estate that is yours: the
		// records are public, and walking somebody else's with them is
		// enumeration all the same.
		walkProofs = flag.Bool("walk-proofs", false,
			"follow the zone's own DNSSEC absence proofs to list the names in it.\n"+
				"\tOne query per name, to the same resolver as everything else. It works\n"+
				"\tonly on a signed zone that has not moved to NSEC3, which is the state\n"+
				"\tthe DNS check reports as walkable. Use it on a zone that is yours")

		readCertificates = flag.Bool("read-certificates", false,
			"ask each name that answers for the certificate it presents, and keep\n"+
				"\tthe names on it. One handshake per host, nothing requested over it,\n"+
				"\tand the certificate is read rather than judged. It finds what a\n"+
				"\tprivate authority issued, which no public log holds")

		// Which resolver the CAA lookup asks. Empty reads this machine's own.
		//
		// It exists because the machine's own answer is assembled rather than
		// read on at least one platform. On unix it comes from resolv.conf,
		// which is the answer; on Windows it is built from the registry, and
		// nothing there says which adapter is the live one. Every configured
		// resolver is tried in order, so a wrong guess costs a timeout rather
		// than the check — but an operator who knows their network should not
		// have to pay even that, and on a machine whose configuration this
		// cannot read there would otherwise be no way to run the check (R7).
		//
		// The operator's choice rather than a default: falling back to a public
		// resolver would quietly move who learns what is being scanned, which
		// is not a decision to make on somebody's behalf.
		resolver = flag.String("resolver", "",
			"`address` of the resolver to ask for CAA records, host:port; empty reads\n"+
				"\tthis machine's own configuration")

		// Which selectors to look for DKIM keys under.
		//
		// Nothing is looked under by default, and that is not caution: DNS
		// cannot list what is beneath a name, so there is no set to discover.
		// A selector is either one the operator names here or one a provider
		// documents, and a scan given neither has looked nowhere and says so.
		heloName = flag.String("helo", "",
			"with -check mail: the name given to each mail exchanger with EHLO. Empty means this "+
				"machine's own fully qualified host name, or its address, as RFC 5321 says")

		sshSignIn = flag.Bool("ssh-sign-in", false,
			"with -check ssh, also ask which ways of signing in the server takes: a\n"+
				"password, a key. Its log then shows one refused sign-in, for the user\n"+
				"porch-check, with no password and no key sent")

		dkimSelectors = flag.String("dkim-selector", "",
			"comma-separated `selectors` to look for DKIM keys under, such as\n"+
				"\ts1,google. You know yours; DNS cannot be asked what they are")

		dkimCommon = flag.Bool("dkim-common", true,
			"look under the selectors mail providers document for their own service,\n"+
				"\tas well as any named above. On by default: a DNS lookup reaches the\n"+
				"\tzone rather than the domain, so it costs nobody anything. Nothing\n"+
				"\tfound under them means those names hold nothing, never that the\n"+
				"\tdomain publishes no key")

		// Every target is checked against it: see proof.go.
		secretFile = flag.String("verification-secret-file", defaultSecretPath(),
			"file holding this user's verification secret, created if absent; every\n"+
				"\tdomain checked has to publish the record derived from it")

		verifyTokenFor = flag.String("verification-token", "",
			"print the TXT records that prove the named domain to this machine, then exit")
	)

	showVersion := flag.Bool("version", false, "print the release and policy versions, then exit")
	showLicences := flag.Bool("licences", false, "print the licences of Porch and of what it is built from, then exit")

	// Needs no network and no page. A report names these and does not repeat
	// them; this is where somebody offline reads them in full.
	showLimits := flag.Bool("limits", false,
		"print the limits of this method — true of every scan — then exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "porch-scan inspects how a host is reached: its TLS configuration\nand certificates, or the way a website answers over HTTP.\n\n")
		if !demo.Enabled {
			fmt.Fprintf(os.Stderr, "It checks only domains proven to this machine: -verification-token\nprints the TXT record a domain publishes to be checked from here.\n\n")
		}
		fmt.Fprintf(os.Stderr, "Usage:\n  %s [flags] host[:port] ...\n\nFlags:\n", os.Args[0])
		flag.PrintDefaults()
	}
	if err := removedFlags(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	flag.Parse()

	// Both, because they answer different questions and neither implies the
	// other. The release says which build this is; the policy version says
	// which rules produced a verdict, and a verdict from one policy is not
	// comparable with a verdict from another.
	if *showVersion {
		// Both rule sets, because this binary carries both and a reader
		// holding one report cannot tell which produced it from the release
		// number alone.
		fmt.Print(versionLine())
		return exitOK
	}
	if *showLicences {
		fmt.Print(licences.Text(version))
		return exitOK
	}

	if err := checkKnown(*check); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return exitError
	}

	if *showLimits {
		limits, page := limitsFor(*check)
		printLimits(os.Stdout, limits, page)
		return exitOK
	}

	// The records a domain publishes to be checked from here, printed on
	// request. Needs no network: the value is derived from the secret and the
	// name, and nothing is asked.
	if *verifyTokenFor != "" {
		if demo.Enabled {
			// Refused rather than ignored: a flag accepted and silently
			// dropped is somebody believing it did something.
			fmt.Fprintln(os.Stderr, "-verification-token: this build checks only the hosts compiled into it, and asks for no proof")
			return exitError
		}
		scope, created, err := proofScope(*secretFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return exitError
		}
		if created {
			fmt.Fprintf(os.Stderr, "a new verification secret was written to %s\n", *secretFile)
		}
		host, err := targetHost(*verifyTokenFor)
		if err != nil {
			fmt.Fprintf(os.Stderr, "-verification-token: %v\n", err)
			return exitError
		}
		printRecords(os.Stdout, scope.Secret, host)
		return exitOK
	}

	targets := flag.Args()
	if len(targets) == 0 {
		flag.Usage()
		return exitError
	}
	if *sarifTo != "" && (*check == checkNames || *check == checkLookalikes) {
		fmt.Fprintf(os.Stderr, "-sarif: the %s check grades nothing, so it has no findings to write\n", *check)
		return exitError
	}
	findings := findingsFile(*sarifTo)

	// A name that would not be sent is refused rather than replaced by this
	// machine's own, which is what setting it was meant to avoid.
	if err := smtptls.CheckHeloName(*heloName); err != nil {
		fmt.Fprintln(os.Stderr, "-helo: "+err.Error())
		return 2
	}

	// Ctrl-C cancels in flight rather than leaving half-open connections.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Every target proven before anything is scanned (proof.go), and the same
	// scope handed to each check, which asks again where it connects. Not on
	// the demonstration, whose hosts are compiled in: a narrower boundary than
	// any proof.
	var scope *verify.Scope
	if !demo.Enabled {
		s, created, err := proofScope(*secretFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return exitError
		}
		if created {
			fmt.Fprintf(os.Stderr, "a new verification secret was written to %s; every domain has to publish its record\n", *secretFile)
		}
		if code := proveTargets(ctx, s, *check, targets, os.Stderr); code != exitOK {
			return code
		}
		scope = s
	}

	switch *check {
	case checkWeb:
		return runWeb(ctx, scope, targets, *timeout, *allowPrivate, *asJSON, findings)
	case checkMail:
		if err := checkSelectors(*dkimSelectors); err != nil {
			fmt.Fprintln(os.Stderr, "-dkim-selector: "+err.Error())
			return 2
		}
		return runMail(ctx, scope, targets, *timeout, *resolver, *asJSON,
			selectorsFrom(*dkimSelectors, *dkimCommon), *heloName, findings)
	case checkDNS:
		return runDNS(ctx, scope, targets, *timeout, *resolver, *asJSON, findings)
	case checkSSH:
		return runSSH(ctx, scope, targets, *timeout, *resolver, *allowPrivate, *sshSignIn, *asJSON, findings)
	case checkLookalikes:
		return runLookalikes(ctx, scope, targets, *timeout, *resolver, *asJSON)
	case checkNames:
		// Not stored. The others keep a verdict per target so that a history
		// can say when a grade moved; this produces no verdict, and filing an
		// inventory under the same machinery would put a row in a history that
		// every reader of it would try to compare with the row above.
		if err := namesTargets(targets); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}

		// Refused here rather than mid-walk. An operator who typed a range too
		// wide to read finds out when they press return, instead of after
		// sixty-five thousand questions have gone to their resolver.
		walk, err := rangesNamed(*ranges)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}

		// Read before the run for the same reason: a file that is not there,
		// or a list longer than an estate, is something to learn on pressing
		// return rather than after the first source has been read.
		given, err := namesGiven(*namesGivenFlag, *namesFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}

		return runNames(ctx, targets, namesOptions{
			Proof:            scope,
			Ranges:           walk,
			Known:            given,
			Timeout:          *timeout,
			Resolver:         *resolver,
			Register:         *register,
			RegisterURL:      *registerURL,
			ReadZone:         *readZone,
			WalkZoneProofs:   *walkProofs,
			ReadCertificates: *readCertificates,
			JSON:             *asJSON,
		})
	}

	scanner := tlsScanner(*timeout, *allowPrivate, *resolver)
	scanner.Verify = scope

	return runTLS(ctx, scanner, targets, *timeout, *asJSON, findings)
}

// runTLS measures each target's transport and certificates.
//
// A function rather than the tail of run(), for the reason tlsScanner() is one:
// run() takes flags, prints and returns a status, so nothing inside it can be
// driven by a test. The other two checks already had runWeb and runMail; this
// did not, and a sabotage that stopped the TLS path filing its results under a
// name anything could read back escaped every test here on 2026-09-13 because
// there was no way to call the code that did it.
func runTLS(ctx context.Context, scanner *scan.Scanner, targets []string, timeout time.Duration, asJSON bool, findings findingsFile) int {
	reports := make([]result, 0, len(targets))

	for _, target := range targets {
		r := runScan(ctx, scanner, target, timeout)
		reports = append(reports, r)

		if !asJSON {
			printReport(os.Stdout, r)
		}
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			fmt.Fprintf(os.Stderr, "encoding output: %v\n", err)
			return exitError
		}
	}

	graded := make([]sarif.Report, 0, len(reports))
	for _, r := range reports {
		// Without the port a report names every time.
		one := sarif.Report{Check: checkTLS, Target: strings.TrimSuffix(r.Target, ":443")}
		if r.Error == "" {
			one.Verdict, one.Body = r.Verdict, r.Result
		}
		graded = append(graded, one)
	}
	return findings.write(os.Stderr, graded, exitCode(outcomes(reports)))
}

// outcome is what a status is decided from: a verdict, and whether the scan
// ran at all.
//
// Both checks produce these, so there is one copy of the decision rather than
// one per check. A second copy of this function is a second place for
// "ungraded is not a pass" to be got wrong, and it was got wrong once already
// in the first.
type outcome struct {
	Verdict policy.Verdict
	Failed  bool
}

func outcomes(results []result) []outcome {
	out := make([]outcome, 0, len(results))
	for _, r := range results {
		out = append(out, outcome{Verdict: r.Verdict, Failed: r.Error != ""})
	}
	return out
}

// exitCode turns a run into a status a shell can act on.
//
// Separate from run so it can be tested without a network, a flag set or a
// process. The decision it makes is the whole value of this command in a
// pipeline, and until this function existed nothing checked it.
//
// Most severe first, and ungraded above clean. policy.Worst deliberately
// ignores ungraded entries — aggregating grades has to skip the ones that are
// not grades — so a run of two targets, one strong and one ungraded, comes out
// of it as strong. Reading the status off that alone published a pass for a
// target nobody measured, and hid it behind one that was fine.
// versionLine is what -version prints.
//
// A function so a test can read it. Printed inline it was untestable, and
// what a binary says it is happens to be the one thing an operator holding it
// has to be able to check.
func versionLine() string {
	return fmt.Sprintf("porch-scan %s\npolicy %s\npolicy %s\npolicy %s\npolicy %s\npolicy %s\n%s\n",
		version, policy.TLSVersion, policy.WebVersion, policy.MailVersion, policy.DNSVersion, policy.SSHVersion, reach())
}

// reach says which hosts this binary will connect to.
//
// Every binary says. porchd said and this did not, which made the deploy
// check's whole argument — read what a binary claims rather than trusting a
// filename — true of one of the two programs this project ships.
//
// It matters less here and it is not nothing. A demonstration build of this
// command exists, it is what scripts/build.sh produces under the tag, and
// somebody holding one has no other way to find out that it will refuse every
// host but ours. Saying so is cheaper than the refusal they would otherwise
// read as a fault in their own configuration.
//
// The ordinary build said "scans whatever it is pointed at" until 2026-10-06,
// a week after it began to ask every domain for proof of control. That is the
// sentence an operator reads as "no boundary", and it had stopped being true;
// it now says what porchd says, and where the scan leaves from.
func reach() string {
	if !demo.Enabled {
		return "scans only domains this user has shown control of, from this machine"
	}
	hosts := demo.Targets()
	if len(hosts) == 0 {
		return "scans nothing: this is a demonstration build with an empty list"
	}
	return "demonstration: scans " + strings.Join(hosts, ", ") + " and nothing else"
}

func exitCode(outcomes []outcome) int {
	worst := policy.Ungraded
	ungraded := false

	for _, o := range outcomes {
		if o.Failed {
			return exitError
		}
		worst = policy.Worst(worst, o.Verdict)
		if o.Verdict == policy.Ungraded {
			ungraded = true
		}
	}

	switch {
	case worst == policy.Insecure:
		return exitInsecure
	case worst == policy.Weak:
		return exitWeak
	case ungraded:
		// Nothing was found wrong and nothing was established either. A gate
		// that treats the two alike can be opened by whatever is behind it.
		return exitUngraded
	default:
		return exitOK
	}
}

func runScan(ctx context.Context, s *scan.Scanner, target string, timeout time.Duration) result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	r, err := s.Scan(ctx, target)
	if err != nil {
		return result{Result: &scan.Result{Target: target}, Error: err.Error()}
	}
	return result{Result: r}
}

// The writer is a parameter for the reason printVersions gives below, and
// this is the function that made it worth doing: everything a person reading
// a terminal ever sees passes through here, and until a test could read it,
// three sentences were wrong at once and all three were found by a person
// looking at a live report rather than by anything in this repository.
func printReport(w io.Writer, r result) {
	fmt.Fprintf(w, "\n%s\n%s\n", r.Target, strings.Repeat("=", len(r.Target)))

	if r.Error != "" {
		fmt.Fprintf(w, "\n  scan failed: %s\n", r.Error)
		return
	}

	// The reason the grade was withheld, where something was measured: a
	// host whose TLS 1.3 was not established read as one nothing could be
	// measured about (R4a).
	verdict := string(r.Verdict)
	switch {
	case verdict != "":
	case r.Withheld != "":
		verdict = "ungraded (" + r.Withheld + ")"
	default:
		verdict = "ungraded (nothing could be measured)"
	}
	fmt.Fprintf(w, "\n  Verdict   %s\n", verdict)
	if r.Verdict == policy.Weak || r.Verdict == policy.Insecure {
		fmt.Fprintf(w, "            %s\n", wrap(policy.WorstCase, 66, "            "))
	}
	fmt.Fprintf(w, "  Policy    %s\n", r.Policy)
	if r.TLS != nil && r.TLS.Address != "" {
		fmt.Fprintf(w, "  Address   %s\n", r.TLS.Address)
	}
	if r.Coverage != "" {
		fmt.Fprintf(w, "  Coverage  %s\n", wrap(r.Coverage, 66, "            "))
	}

	// What to fix, before what was measured, as the page orders it since
	// the report redesign: the reader acts on the first screen.
	printFindings(w, r.Findings(), r.Target)

	printVersions(w, r.TLS)
	printCiphers(w, r.TLS)
	printAddresses(w, r.TLS)

	// A property of the transport rather than of the certificate, so it sits
	// with the suites rather than with the chain. It is the one measurement
	// in this report that costs the scanned server an extra handshake.
	if r.KeyExchangeLine != "" {
		fmt.Fprintf(w, "\n  Key exchange  %s\n", wrap(r.KeyExchangeLine, 60, "                "))
	}
	// How a browser finds the name and whether the name it asks for travels
	// encrypted. Both are the server's sentences (R16), and neither grades.
	if r.HTTPSLine != "" {
		fmt.Fprintf(w, "  HTTPS record  %s\n", wrap(r.HTTPSLine, 60, "                "))
	}
	if r.ECHLine != "" {
		fmt.Fprintf(w, "  ECH           %s\n", wrap(r.ECHLine, 60, "                "))
	}
	if r.HTTP3Line != "" {
		fmt.Fprintf(w, "  HTTP/3        %s\n", wrap(r.HTTP3Line, 60, "                "))
	}
	if r.ExposureLine != "" {
		fmt.Fprintf(w, "\n  Exposed       %s\n", wrap(r.ExposureLine, 60, "                "))
		printChecked(w, "                ", r.ExposureChecked, true)
	}

	printCertificate(w, r)
	printNotes(w, r.Notes(), tlsMethodPage)

	if r.TLS != nil {
		fmt.Fprintf(w, "\n  Completed in %s\n", r.TLS.Duration.Round(time.Millisecond))
	}
}

// The writer is a parameter so a test can read what this prints. Until it
// was, nothing checked a single line of this command's output, which is the
// only thing most of its users ever see.
func printVersions(w io.Writer, t *tlsprobe.Report) {
	if t == nil {
		return
	}

	fmt.Fprint(w, "\n  Protocol versions\n")
	for _, v := range t.Versions {
		switch {
		case v.Supported && v.Grade.Preferred:
			fmt.Fprintf(w, "    %-9s accepted       %s, preferred\n", v.Name, v.Grade.Verdict)
		case v.Supported:
			fmt.Fprintf(w, "    %-9s accepted       %s\n", v.Name, v.Grade.Verdict)
		case v.Refused:
			// The word alone. The probe's sentence beside it only said it
			// again, "server refused TLS 1.0", and the SSL 3.0 row has none.
			fmt.Fprintf(w, "    %-9s refused\n", v.Name)
		default:
			// Not "refused". The word is a claim about the server, and the
			// sentence printed beside it frequently said the opposite —
			// "refused    not tested: this build of Go declined to offer TLS
			// 1.0" was one line of output contradicting itself, and the
			// column is the half a reader takes in.
			fmt.Fprintf(w, "    %-9s not measured   %s\n", v.Name, v.Error)
		}
	}
	printLegacyVersion(w, t.Legacy)
}

func printCiphers(w io.Writer, t *tlsprobe.Report) {
	if t == nil {
		return
	}

	for _, v := range t.Versions {
		if !v.Supported || len(v.Ciphers) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n  Cipher suites accepted at %s\n", v.Name)
		if !v.CipherListComplete {
			// Beside the list rather than only in the notes at the foot of
			// the report. A heading that says "accepted" over a list that
			// stopped early is read as the whole set, and the suites missing
			// from it are the weak ones: enumeration finds them strongest
			// first.
			fmt.Fprint(w, "    (incomplete: the host stopped answering before the list ran out,\n"+
				"     so the weaker end of it was never reached)\n")
		}
		for _, c := range v.Ciphers {
			fmt.Fprintf(w, "    %-9s %-48s %s / %s\n", c.Verdict, c.Name, c.KeyExchange, c.Cipher)
		}
	}

	printLegacySuites(w, t.Legacy)

	// Labelled rather than left as prose.
	//
	// These two sentences sat under the table with nothing in front of them,
	// and the key exchange — the one measurement here that costs the scanned
	// server an extra handshake — was read on the second visit rather than
	// the first. The certificate block's rows are found because they have a
	// label; these now have one too.
	//
	// They stay with the suites and not with the certificate. A key exchange
	// is a property of the transport: the certificate's key is RSA 4096 and
	// the exchange is X25519MLKEM768, and filing one under the other teaches
	// a reader that they are the same thing.
	if t.PreferenceKnown {
		if t.ServerPreference {
			fmt.Fprint(w, "\n  Cipher order  the server imposes its own\n")
		} else {
			fmt.Fprintf(w, "\n  Cipher order  %s\n", wrap(
				"the client's, which lets an outdated client steer the connection "+
					"towards a weaker suite", 60, "                "))
		}
	}
}

func printCertificate(w io.Writer, r result) {
	c := r.Certificate
	if c == nil || len(c.Chain) == 0 {
		return
	}
	leaf := c.Chain[0]

	fmt.Fprintf(w, "\n  Certificate\n")
	fmt.Fprintf(w, "    Subject      %s\n", leaf.Subject)
	fmt.Fprintf(w, "    Issuer       %s\n", leaf.Issuer)
	fmt.Fprintf(w, "    Validation   %s\n", orNone(leaf.Validation, "not stated by the certificate"))
	fmt.Fprintf(w, "    Valid        %s to %s",
		leaf.NotBefore.UTC().Format(time.DateOnly),
		leaf.NotAfter.UTC().Format(time.DateOnly))

	if c.Grade.DaysRemaining >= 0 {
		fmt.Fprintf(w, "  (%d days remaining)\n", c.Grade.DaysRemaining)
	} else {
		fmt.Fprintf(w, "  (expired %d days ago)\n", -c.Grade.DaysRemaining)
	}

	fmt.Fprintf(w, "    Lifetime     %d days, limit at issuance %d days\n",
		c.Grade.ValidityDays, c.Grade.MaxValidityDays)

	if leaf.KeyBits > 0 {
		fmt.Fprintf(w, "    Key          %s %d\n", leaf.KeyAlgorithm, leaf.KeyBits)
	} else {
		fmt.Fprintf(w, "    Key          %s\n", leaf.KeyAlgorithm)
	}
	fmt.Fprintf(w, "    Signature    %s\n", leaf.SignatureAlgorithm)

	fmt.Fprintf(w, "    Names        %s\n", orNone(strings.Join(leaf.DNSNames, ", "), "none"))
	fmt.Fprintf(w, "    Addresses    %s\n", orNone(strings.Join(leaf.IPAddresses, ", "), "none"))

	fmt.Fprintf(w, "    Serial       %s\n", orNone(leaf.SerialHex, "not recorded"))
	fmt.Fprintf(w, "    Fingerprint  %s\n", leaf.FingerprintSHA256)

	fmt.Fprintf(w, "    Name match   %s\n", orNone(c.NameLine, "not checked"))
	if c.Trusted {
		fmt.Fprintf(w, "    Chain        %d certificate(s), trusted\n", len(c.Chain))
	} else {
		fmt.Fprintf(w, "    Chain        %d certificate(s), not trusted: %s\n", len(c.Chain), c.VerifyError)
	}
	// Each certificate above the leaf, in the words the page prints (R16).
	for _, line := range c.ChainLines {
		fmt.Fprintf(w, "                 · %s\n", wrap(line, 58, "                   "))
	}
	if c.StoresLine != "" {
		// The line certinfo writes, printed as it is, so the page and this
		// say the same words (R16).
		fmt.Fprintf(w, "    Stores       %s\n", wrap(c.StoresLine, 60, "                 "))
	}

	// The page has shown this since the row was added and this report never
	// has, so the answer to "who may issue for this name" reached a reader
	// with a browser and nobody at a terminal. It was not hidden in the notes
	// either: it was absent.
	//
	// The sentence is the one the policy package wrote, not one built here.
	// Two renderers composing the same claim from the same facts is how the
	// two come to say different things, which this whole file is now tested
	// against.
	// The same three lines the page shows, in the same order, from the same
	// strings. Two renderers composing one claim from the same facts is how
	// the two come to say different things, so neither builds a sentence here.
	//
	// Each of these is drawn whether or not there is an answer, and an empty
	// one says it was not established rather than disappearing. A row that is
	// not there reads as a question nobody had; a row saying "not checked"
	// reads as what it is, and the difference decides what a reader does next
	// (R4). "Logged" is the one that made the case: empty means nothing
	// searched the transparency logs, and a reader who could not see the row
	// had no way to tell that from "no other certificate exists for this
	// name".
	var issuance string
	if r.Issuance != nil {
		issuance = r.Issuance.Line
	}
	for _, line := range []struct{ label, value, absent string }{
		{"Revocation", r.RevocationLine, "not checked"},
		{"Renewal", r.RenewalLine, "not asked"},
		{"Issuance", issuance, "not read"},
		{"Transparency", r.TransparencyLine, "not read"},
		{"Logged", r.LoggedLine, "not searched: the public logs were not asked what else exists for this name"},
	} {
		fmt.Fprintf(w, "    %-13s%s\n", line.label, wrap(orNone(line.value, line.absent), 60, "                 "))
	}

	// And the certificates the Logged line counts, because a count asking the
	// reader to check a list is no use without the list.
	for _, c := range r.LoggedUnaccounted {
		fmt.Fprintf(w, "                 · %s\n", wrap(c, 58, "                   "))
	}
}

// orNone is a value, or the words that say there was none.
//
// One helper so that a row cannot be dropped by writing the condition slightly
// differently from the row beside it, which is how eight of them came to be
// conditional one at a time.
func orNone(value, absent string) string {
	if value == "" {
		return absent
	}
	return value
}

// The findings and the notes are rendered from slices rather than from a
// result, so that one renderer serves both checks. Two renderers composing
// one claim from the same facts is how the two faces of this report drift.
//
// Each finding carries how to fix it, which the page prints on paper with the
// domain filled in, and so does this (R16).
func printFindings(w io.Writer, findings []policy.Finding, target string) {
	if len(findings) == 0 {
		fmt.Fprintf(w, "\n  Fix first: none found.\n")
		return
	}

	fmt.Fprintf(w, "\n  Fix first\n")
	for _, f := range findings {
		fmt.Fprintf(w, "\n    [%s] %s  (%s)\n", f.Verdict, f.Title, f.RuleID)
		fmt.Fprintf(w, "      %s\n", wrap(f.Rationale, 72, "      "))
		// The rows below that settle it, in the words the page links them
		// by (internal/policy/evidence.go).
		if rows := f.SeenIn(); len(rows) > 0 {
			fmt.Fprintf(w, "      Seen in: %s\n", wrap(strings.Join(rows, ", "), 72, "               "))
		}
		if _, fix := f.Advice(); fix != nil {
			printFix(w, fix, hostOf(target))
		}
		for _, ref := range f.References {
			fmt.Fprintf(w, "      · %s\n        %s\n", ref.Label, ref.URL)
		}
	}
}

// printFix is how to put one finding right: what to do, then configuration
// for each server or record, the domain where the example leaves it blank.
func printFix(w io.Writer, fix *policy.Fix, domain string) {
	fill := func(s string) string { return strings.ReplaceAll(s, "{domain}", domain) }
	fmt.Fprintf(w, "      Fix: %s\n", wrap(fill(fix.Steps), 72, "           "))
	for _, e := range fix.Examples {
		fmt.Fprintf(w, "        %s:\n", e.For)
		for _, line := range strings.Split(fill(e.Text), "\n") {
			fmt.Fprintf(w, "          %s\n", line)
		}
	}
}

// hostOf is the name in a target, without a selector before it or a port
// after it: what an example names.
func hostOf(target string) string {
	if at := strings.LastIndex(target, "@"); at >= 0 {
		target = target[at+1:]
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return host
	}
	return target
}

// noteSections is the order the three kinds are read in, and the words used
// for them. Both faces of the report take the order from here, because a
// reader comparing the two should not have to work out that they match.
//
// The order is deliberate: what was found, then what this host prevented, then
// what this program never claims. It used to be one heading — "What this did
// not measure" — over all three, which told a reader that a scan establishing
// a great deal had established nothing.
var noteSections = []struct {
	kind    policy.NoteKind
	heading string
}{
	{policy.KindObserved, "Observed"},
	{policy.KindUnsettled, "Not established for this host"},
}

// The third kind is not a section. A standing limit is the same on every
// report, so printing them all on every report is how they stop being read —
// and under a heading beside a host's own shortcomings they read as though
// they were some. They are named here and printed in full by -limits, which
// needs no network and no page.
const (
	checksDoc     = "https://github.com/denyfirst/porch/blob/main/docs/checks.md"
	tlsMethodPage = checksDoc + "#tls"
	webMethodPage = checksDoc + "#web"

	mailMethodPage = checksDoc + "#mail"
	dnsMethodPage  = checksDoc + "#dns"
	sshMethodPage  = checksDoc + "#ssh"
)

func printNotes(w io.Writer, notes []policy.Note, page string) {
	for _, section := range noteSections {
		chosen := policy.NotesOfKind(notes, section.kind)
		if len(chosen) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n  %s\n", section.heading)
		for _, n := range chosen {
			fmt.Fprintf(w, "    · %s\n", wrap(n.Text, 70, "      "))
		}
	}

	// Said rather than dropped. The count is the point: a reader has to know
	// there are limits and where they are, or leaving them off the report
	// would be hiding them rather than moving them.
	if standing := policy.NotesOfKind(notes, policy.KindStanding); len(standing) > 0 {
		fmt.Fprintf(w, "\n  Limits of this method\n")

		// A check with no page of its own prints its limits rather than
		// pointing at one. A URL for a page nobody has written is worse than
		// no URL: a reader follows it, and finds out this report was careless
		// about the one section that admits what it could not see.
		if page == "" {
			for _, n := range standing {
				fmt.Fprintf(w, "    · %s\n", wrap(n.Text, 70, "      "))
			}
			return
		}

		fmt.Fprintf(w, "    · %s\n", limitsLine(len(standing)))
		fmt.Fprintf(w, "      porch-scan -limits, or %s\n", page)
	}
}

// limitsLine is the count sentence, which has to read as English at one.
//
// It read "1 apply to every scan" and that is reachable rather than
// theoretical: two of the four limits are conditional, so a host that speaks
// only TLS 1.2 and returns no transparency receipts leaves exactly one.
func limitsLine(n int) string {
	if n == 1 {
		return "1 applies to every scan and is the same here as anywhere."
	}
	return fmt.Sprintf("%d apply to every scan and are the same here as anywhere.", n)
}

// printLimits answers -limits: the standing limits in full, from the same
// declaration the reports and the page read.
func printLimits(w io.Writer, limits []policy.StandingLimit, page string) {
	fmt.Fprintf(w, "\nLimits of this method\n")
	fmt.Fprintf(w, "=====================\n\n")
	fmt.Fprintf(w, "  True of every scan this program runs, whatever server it looks at.\n")

	// A check whose method has no page yet says nothing rather than sending a
	// reader to a page describing a different check. The limits below are the
	// whole of what there is to read, which is what -limits prints anyway.
	if page != "" {
		fmt.Fprintf(w, "  Read alongside %s\n", page)
	}

	for _, limit := range limits {
		fmt.Fprintf(w, "\n  %s\n", limit.Title)
		fmt.Fprintf(w, "    %s\n", wrap(limit.Text, 70, "    "))
	}
	fmt.Fprintln(w)
}

// wrap breaks text at word boundaries so long rationales stay readable in a
// terminal without depending on a formatting library.
func wrap(s string, width int, indent string) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}

	var (
		b    strings.Builder
		line = words[0]
	)
	for _, w := range words[1:] {
		if len(line)+1+len(w) > width {
			b.WriteString(line)
			b.WriteString("\n")
			b.WriteString(indent)
			line = w
			continue
		}
		line += " " + w
	}
	b.WriteString(line)
	return b.String()
}

// removedFlags refuses flags that no longer exist, and says why they went,
// rather than letting the flag package answer that it never heard of them.
//
// The first went on 2026-10-10, when asking the monitor and the authority
// stopped being a choice made per run: every name this command checks is one
// its operator proved, and the answer is held by those sources and nowhere
// else. The plain results store went on 2026-10-11: it kept, in the clear,
// under each checked name, an estate's weaknesses, and nothing this project
// writes is kept that way any more.
func removedFlags(args []string) error {
	for _, arg := range args {
		if arg == "--" {
			return nil
		}
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		switch name {
		case "check-logs":
			return errors.New("-check-logs was removed: every scan asks Cert Spotter which " +
				"certificates exist for the name")
		case "ask-responder":
			return errors.New("-ask-responder was removed: every scan asks a certificate's " +
				"own authority whether it has been revoked")
		case "monitor", "monitor-url":
			return errors.New("-" + name + " was removed: the inventory asks Cert Spotter, " +
				"with the key in CERTSPOTTER_TOKEN if there is one")
		case "results-dir", "results-keep", "history":
			return errors.New("-" + name + " was removed: porch-scan keeps nothing, and a " +
				"copy kept in the clear was the one thing it wrote. porchd keeps every " +
				"report encrypted under its password, under History")
		}
	}
	return nil
}

// certSpotter is the certificate transparency monitor this command asks, for
// the TLS check and the inventory alike.
//
// The key is read from the environment rather than a flag: it identifies
// whoever is running this to the monitor, and a credential on a command line
// is a credential in a shell history and in every process listing.
func certSpotter(timeout time.Duration) *ctsearch.CertSpotter {
	return &ctsearch.CertSpotter{Timeout: timeout, Token: os.Getenv("CERTSPOTTER_TOKEN")}
}
