// Package smtptls asks a domain's mail exchangers whether they accept an
// encrypted connection, and what certificate they present when they do.
//
// # What is said, and nothing more
//
// One SMTP conversation per exchanger, on port 25, in the order RFC 5321 and
// RFC 3207 give it: read the greeting, send EHLO, read what the server offers,
// send STARTTLS if it offers it, negotiate TLS, send QUIT. That is the whole of
// it.
//
// No message is ever composed or sent. There is no DATA, so nothing is
// delivered, nothing is queued and nothing at the other end changes. What an
// exchanger's log records is a client that said hello, asked for encryption,
// and left — which is what every sending server that finds nothing to deliver
// looks like.
//
// A caller may ask for a second, shorter one (ProbeLegacy): the same opening,
// then one hello offering nothing newer than TLS 1.1, the first record of the
// answer read, and the connection closed. It is the only way to learn whether
// a server that speaks TLS 1.3 to a modern client still speaks a version RFC
// 8996 retired to an old one.
//
// # The one question that names anybody
//
// A caller may ask whether the exchanger forwards mail for a domain it does not
// serve: the question that finds an open relay, which is a server spammers use
// as their own until it is listed everywhere. Asking it takes an empty reverse
// path — the one every bounce carries, naming nobody — and a recipient under
// .invalid, which RFC 2606 reserves so that it cannot exist. Then RSET, before
// DATA, so the transaction is abandoned and a server that said yes was never
// given anything to forward.
//
// That question is off unless a caller turns it on, and internal/mailscan turns
// it on for an exchanger inside the domain being checked and for no other. An
// exchanger belonging to a provider is somebody else's server: in their logs the
// conversation reads as a spam probe, and the address it came from is the one
// that gets listed for it.
//
// # The name it gives
//
// EHLO carries a name, and RFC 5321 says it is the client's own: its fully
// qualified host name, or where it has none, its address in brackets. That is
// what is sent. A name the operator configures comes first; then this machine's
// host name, if it is fully qualified; then its address as a literal. Nothing is
// invented to hide who is asking — on a deployment somebody runs to check their
// own mail there is nothing to hide, and a name that does not exist is one a
// correctly configured server may refuse, which would be reported as a server
// that could not be measured.
//
// # What is read
//
// Replies are bounded before they are believed: a line is at most the thousand
// bytes RFC 5321 allows, and a reply at most sixty-four lines. The certificate
// is taken from the handshake and judged against the deployment's own trust
// store, the same store that decides the word "trusted" for the other checks
// (R7).
package smtptls

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/announce"
	"github.com/denyfirst/porch/internal/rawhello"
	"github.com/denyfirst/porch/internal/safedial"
	"github.com/denyfirst/porch/internal/truststore"
)

const (
	// Port is the one port an exchanger is asked on: where mail is delivered
	// to it. Submission ports belong to a domain's users rather than to the
	// senders delivering to it, and are not what MTA-STS or DANE protect;
	// internal/mailports asks those, with this conversation on SubmissionPort.
	Port = "25"

	// SubmissionPort is where a mail program hands over what somebody wrote
	// (RFC 6409).
	SubmissionPort = "587"

	// maxLine is the longest line RFC 5321 §4.5.3.1.5 permits in a reply,
	// CRLF included.
	maxLine = 1000

	// maxLines bounds one multi-line reply. An EHLO reply is a dozen lines;
	// sixty-four is generous and still a bound the server does not choose.
	maxLines = 64

	defaultTimeout = 20 * time.Second

	// connectTimeout bounds opening the connection to one address, apart from
	// the conversation after it. A greeting may be held back on purpose, so the
	// conversation keeps its twenty seconds; a connection that has not opened
	// in eight is a port somebody is dropping. Until 2026-10-05 the dial waited
	// the conversation's twenty for each address, so on a network that blocks
	// port 25 an exchanger with two addresses held the mail check for thirty
	// seconds and its request past its deadline (audit 2026-10-05, F11).
	connectTimeout = 8 * time.Second
)

// NotOpened is the reason given where no connection to SubmissionPort opened.
const NotOpened = "no connection opened"

// OfferedGroups are the key exchanges Porch's mail probe offers when it is not
// asking about particular groups: the groups browsers and mail servers offer.
// They are listed here rather than left to Go's default, which a Go release
// may change: Go 1.27.5 put P-384 ahead of X25519 and made a default client's
// first key share P-384 instead of X25519, which no browser sends, so a
// server without a post-quantum group would have been reported with P-384
// while it gives the people who use it X25519.
//
// With a list set, Go sends key shares for X25519MLKEM768 and for X25519, as
// browsers do, and lists the rest. Go puts the groups in an order of its own
// whatever the order here, so the list says which groups are offered, not in
// what order; a server choosing among the shares it was sent, as most do,
// takes the one a browser's would. It is the set Go 1.27.4 offered by
// default. The same list is in internal/tlsprobe, and
// TestBothProbesOfferTheSameGroups holds the two together.
var OfferedGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

// Result is what one exchanger answered.
//
// Four states and never two, because each is a different sentence: not
// reached, reached and not measured, measured and offering no encryption, and
// encrypted — with a certificate that does or does not verify.
type Result struct {
	Host string

	// Connected is true once a greeting arrived.
	Connected bool

	// Measured is true once the server said what it offers. Without it,
	// Offered false is silence rather than an exchanger offering nothing (R4).
	Measured bool

	// Offered is whether STARTTLS was among what the server offers.
	Offered bool

	// Upgraded is whether a TLS connection was negotiated after STARTTLS.
	Upgraded bool

	// Version and Suite are what was negotiated.
	Version string
	Suite   string

	// KeyExchange is the group the key was agreed over, by the name Go gives
	// it. Go offers the hybrid post-quantum groups first, so this says
	// whether the exchanger takes one when a sender offers it. Empty where
	// the suite agreed no group: RSA key transport, at TLS 1.2 and older.
	KeyExchange string

	// Trusted is whether the chain verifies against the deployment's store,
	// and NameMatches whether the leaf names this exchanger.
	Trusted     bool
	NameMatches bool

	// CertificateReason says why the certificate did not verify, as a phrase
	// that follows "the certificate does not verify:".
	CertificateReason string

	// Chain is the certificates the exchanger presented, in the order it sent
	// them, for a caller checking them against something this package does not
	// read: a DANE record. Never part of a report.
	Chain []*x509.Certificate `json:"-"`

	// Reason says why something was not measured.
	Reason string

	// ConnectTimedOut is true when no connection to port 25 opened before the
	// time ran out — which is what a network blocking outbound port 25 looks
	// like, and is therefore not established as a fact about the exchanger
	// (R3d).
	ConnectTimedOut bool

	// RelayAsked is true when the server was asked whether it forwards mail
	// for a domain it does not serve, and RelayAccepted whether it said yes.
	// Both false where the question was not put, which is not the same as a
	// server that refused (R4).
	RelayAsked    bool
	RelayAccepted bool

	// RelayReason says why the answer was not established, or what the server
	// said when it refused — its reply code and nothing it wrote, because the
	// text is the server's and a report's sentences are this program's.
	RelayReason string

	// OnThisMachine is the scan having run on the server it asked: see
	// SameMachine.
	OnThisMachine bool

	// Software is which mail server the greeting named, from a fixed list,
	// and whether a version came with it. Never the version itself.
	Software []announce.Software

	// ClearAuthOffered is the EHLO reply sent before encryption listing
	// AUTH (RFC 4954), and ClearAuthMechanisms the mechanisms it named that
	// are on knownMechanisms, in that list's order; ClearAuthOthers counts
	// the rest. Read from the reply the conversation already has: nothing
	// is asked for it, and no AUTH command is ever sent.
	ClearAuthOffered    bool
	ClearAuthMechanisms []string
	ClearAuthOthers     int
}

// knownMechanisms are the SASL mechanisms a report names, by the names they
// are registered or used under. A mechanism off this list is counted and
// not named: the name is the server's text, and a report's words are this
// program's.
var knownMechanisms = []string{
	"PLAIN", "LOGIN", "XOAUTH2", "OAUTHBEARER",
	"CRAM-MD5", "DIGEST-MD5", "NTLM", "GSSAPI", "GSS-SPNEGO",
	"SCRAM-SHA-1", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS",
	"EXTERNAL", "ANONYMOUS",
}

// authOffer reads the AUTH keyword from an EHLO reply: "AUTH PLAIN LOGIN",
// as RFC 4954 §3 writes it, and "AUTH=PLAIN LOGIN", the form servers still
// send beside it for clients that predate the RFC. The first line is the
// server's greeting and is not a keyword.
func authOffer(lines []string) (offered bool, known []string, others int) {
	seen := map[string]bool{}
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var names []string
		switch keyword := strings.ToUpper(fields[0]); {
		case keyword == "AUTH":
			names = fields[1:]
		case strings.HasPrefix(keyword, "AUTH="):
			names = append([]string{keyword[len("AUTH="):]}, fields[1:]...)
		default:
			continue
		}
		offered = true
		for _, n := range names {
			n = strings.ToUpper(n)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			if !slices.Contains(knownMechanisms, n) {
				others++
			}
		}
	}
	for _, m := range knownMechanisms {
		if seen[m] {
			known = append(known, m)
		}
	}
	return offered, known, others
}

// Prober asks exchangers. The zero value is usable.
type Prober struct {
	// Dial opens the connection. Nil selects safedial, allowed port 25 alone,
	// which refuses private, loopback and reserved destinations.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// Roots is the trust store a certificate is judged against. Nil means the
	// system store, resolved explicitly rather than left to the platform.
	Roots *x509.CertPool

	// HeloName is the name sent with EHLO. Empty means this machine's own:
	// see heloName.
	HeloName string

	// Timeout bounds the conversation with one exchanger. Zero means twenty
	// seconds.
	Timeout time.Duration

	// Now supplies the time a certificate is judged at. Nil means time.Now.
	Now func() time.Time

	// Submission has the conversation on SubmissionPort in place of Port, and
	// allows that port alone.
	Submission bool

	// CheckRelay asks the exchanger whether it forwards mail for a domain it
	// does not serve — the question that finds an open relay.
	//
	// False by default, and a caller sets it only for an exchanger inside the
	// domain being checked. An exchanger belonging to somebody else — a
	// provider named by an MX record — is not this scan's to put through a
	// relay test: the conversation reads as a spam probe in their logs, and
	// the address it comes from is the one that gets listed for it.
	//
	// What is asked is bounded so that nothing can be delivered by it. The
	// sender is the empty reverse path every bounce uses, which names nobody;
	// the recipient is a name under .invalid, which RFC 2606 reserves so that
	// it can never exist; and the conversation is reset and closed before
	// DATA, so no message is ever composed. A server that says yes has said
	// it would forward for a domain that is not its own, which is what an
	// open relay is.
	CheckRelay bool
}

// relayRecipient is the address the relay question names.
//
// Under .invalid, which RFC 2606 reserves for names that are guaranteed not
// to exist, so that the question cannot deliver anything even to a server
// determined to try. The local part names the tool, so that an operator
// reading their own log sees what it was.
const relayRecipient = "relay-probe@porch-relay-test.invalid"

var (
	errLineTooLong  = errors.New("smtptls: a reply line is longer than rfc 5321 allows")
	errReplyTooLong = errors.New("smtptls: a reply has more lines than this client reads")
	errMalformed    = errors.New("smtptls: a reply is not an smtp reply")
)

// osHostname is os.Hostname, replaceable by a test.
var osHostname = os.Hostname

// Probe holds one conversation with one exchanger.
//
// Never returns an error: an exchanger that could not be measured is a Result
// carrying the reason, because a caller that had to tell a failed conversation
// from an exchanger offering nothing by inspecting an error would eventually
// stop doing it (R4).
func (p *Prober) Probe(ctx context.Context, host string) Result {
	host = strings.TrimSuffix(host, ".")
	out := Result{Host: host}

	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()

	conn, err := p.dialFunc()(ctx, "tcp", net.JoinHostPort(host, p.port()))
	if err != nil {
		out.Reason, out.ConnectTimedOut = dialReason(err)
		if p.Submission {
			// The phrases are about port 25, which networks block.
			out.Reason = NotOpened
		}
		return out
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	r := bufio.NewReaderSize(conn, maxLine)

	code, greeting, err := readReply(r)
	if err != nil {
		out.Reason = conversationReason(err, "the server sent no greeting that could be read")
		return out
	}
	out.Connected = true

	// Which mail server the greeting names, and whether with a version. The
	// greeting itself is not kept: its text is the server's.
	out.Software = announce.FromGreeting(greeting)
	if code != 220 {
		out.Reason = "the server answered the connection with a refusal instead of a greeting, so nothing was asked"
		quit(conn)
		return out
	}

	if err := writeLine(conn, "EHLO "+p.heloName(conn)); err != nil {
		out.Reason = "the connection closed before the greeting could be answered"
		return out
	}
	code, lines, err := readReply(r)
	if err != nil {
		out.Reason = conversationReason(err, "the reply to EHLO could not be read")
		return out
	}
	if code != 250 {
		out.Reason = "the server refused the EHLO greeting, so what it offers was not established"
		if refusedForReverseDNS(lines) {
			out.Reason = "the server refused the EHLO greeting because the address this scan came from " +
				"has no reverse DNS name it accepts, so what it offers was not established"
		}
		quit(conn)
		return out
	}

	out.OnThisMachine = SameMachine(conn)
	relay := p.CheckRelay && !out.OnThisMachine
	if p.CheckRelay && !relay {
		out.RelayReason = "this scan ran on the mail server itself, which takes mail from itself for any domain"
	}
	out.Measured = true
	out.Offered = offersSTARTTLS(lines)
	out.ClearAuthOffered, out.ClearAuthMechanisms, out.ClearAuthOthers = authOffer(lines)
	if !out.Offered {
		if relay {
			askRelay(conn, r, &out)
		}
		quit(conn)
		return out
	}

	if err := writeLine(conn, "STARTTLS"); err != nil {
		out.Reason = "the connection closed before STARTTLS could be asked for"
		return out
	}
	code, _, err = readReply(r)
	if err != nil || code != 220 {
		out.Reason = "the server offered STARTTLS and did not accept it when asked"
		quit(conn)
		return out
	}

	// Anything already waiting was sent before encryption began, and RFC 3207
	// forbids it: it is the shape of a command injected by something on the
	// path, and bytes read here would be read as though they arrived over the
	// encrypted connection. Nothing is negotiated over a conversation that
	// has already been tampered with or is already broken.
	if r.Buffered() > 0 {
		out.Reason = "the server sent more before the encrypted connection began, which RFC 3207 forbids, so nothing was negotiated over it"
		return out
	}

	// Both settings gosec objects to are the purpose of the measurement. The
	// certificate is described rather than trusted, and it is verified below
	// against the deployment's own store; an old version is accepted because
	// reporting that an exchanger still negotiates one requires speaking it.
	//
	// #nosec G402 -- deliberate: a mail exchanger is measured, not trusted
	cfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true,
		CurvePreferences:   OfferedGroups,
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		out.Reason = "STARTTLS was accepted and no encrypted connection could be negotiated with this client"
		return out
	}

	state := tlsConn.ConnectionState()
	out.Upgraded = true
	out.Version = versionName(state.Version)
	out.Suite = tls.CipherSuiteName(state.CipherSuite)
	if state.CurveID != 0 {
		out.KeyExchange = state.CurveID.String()
	}
	out.Chain = state.PeerCertificates
	out.Trusted, out.NameMatches, out.CertificateReason = p.judge(state.PeerCertificates, host)

	// Over the encrypted connection, which is the one the server is having
	// with this client by now. The reader is rebound to it for the same
	// reason: anything read from the old one would be bytes from before
	// encryption began.
	if relay {
		askRelay(tlsConn, bufio.NewReaderSize(tlsConn, maxLine), &out)
	}

	quit(tlsConn)
	return out
}

// Legacy is what asking an exchanger for a version older than TLS 1.2 found.
//
// Three states and never two, as everywhere a question goes unanswered: it
// chose an old version, it declined, or nothing was established — and a
// connection that closed without a word is the last, not a refusal (R4).
type Legacy struct {
	// Asked is true once the hello was sent.
	Asked bool

	Accepted bool
	Refused  bool

	// Version is the version it chose, when it accepted.
	Version string

	// Reason says why nothing was established.
	Reason string
}

// ProbeLegacy asks one exchanger, in a conversation of its own, whether it
// will negotiate TLS 1.1 or older.
//
// RFC 8996 says neither may be negotiated, and Probe cannot tell: Go's client
// offers TLS 1.3 down to 1.0, and a server that speaks 1.3 chooses it. So
// this is a second, shorter conversation: greeting, EHLO, STARTTLS, then one
// hello written by hand (internal/rawhello) that offers nothing newer than
// TLS 1.1, and the first record of the answer. No handshake is completed,
// nothing is encrypted, no command follows, and the connection is closed
// there — what a sender stuck on an old library looks like, and nothing more.
func (p *Prober) ProbeLegacy(ctx context.Context, host string) Legacy {
	host = strings.TrimSuffix(host, ".")

	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()

	conn, err := p.dialFunc()(ctx, "tcp", net.JoinHostPort(host, p.port()))
	if err != nil {
		reason, _ := dialReason(err)
		return Legacy{Reason: reason}
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	r := bufio.NewReaderSize(conn, maxLine)
	const again = "a second conversation, to ask about older versions, "

	if code, _, err := readReply(r); err != nil || code != 220 {
		if err == nil {
			quit(conn)
		}
		return Legacy{Reason: again + "was not greeted"}
	}
	if err := writeLine(conn, "EHLO "+p.heloName(conn)); err != nil {
		return Legacy{Reason: again + "closed before EHLO"}
	}
	code, lines, err := readReply(r)
	if err != nil || code != 250 || !offersSTARTTLS(lines) {
		if err == nil {
			quit(conn)
		}
		return Legacy{Reason: again + "was not offered STARTTLS"}
	}
	if err := writeLine(conn, "STARTTLS"); err != nil {
		return Legacy{Reason: again + "closed before STARTTLS"}
	}
	if code, _, err := readReply(r); err != nil || code != 220 {
		if err == nil {
			quit(conn)
		}
		return Legacy{Reason: again + "was refused STARTTLS"}
	}
	// RFC 3207, as in Probe: nothing may arrive before encryption begins.
	if r.Buffered() > 0 {
		return Legacy{Reason: again + "was sent more before encryption began, which RFC 3207 forbids"}
	}

	got := rawhello.Ask(ctx, conn, rawhello.Hello{
		RecordVersion: tls.VersionTLS10,
		ClientVersion: tls.VersionTLS11,
		Suites:        rawhello.IDs(rawhello.Legacy),
		Extensions:    true,
		ServerName:    host,
	})
	switch got.Answer {
	case rawhello.Accepted:
		switch got.Version {
		case tls.VersionTLS10, tls.VersionTLS11:
			return Legacy{Asked: true, Accepted: true, Version: versionName(got.Version)}
		case 0x0300:
			return Legacy{Asked: true, Accepted: true, Version: "SSL 3.0"}
		}
		// A version it was not offered: whatever that is, it is not an old
		// one accepted.
		return Legacy{Asked: true, Refused: true}
	case rawhello.Refused:
		return Legacy{Asked: true, Refused: true}
	default:
		return Legacy{Asked: true, Reason: "the server closed the connection without answering, which a refusal and a broken connection both look like"}
	}
}

// judge verifies a chain against the deployment's store, and its name.
//
// Two questions, asked separately, because a certificate can fail either one
// alone and the sentence a reader acts on differs: a chain nobody trusts is a
// certificate to replace, a trusted certificate for another name is an
// exchanger pointed at the wrong certificate.
func (p *Prober) judge(chain []*x509.Certificate, host string) (trusted, nameMatches bool, reason string) {
	trusted, nameMatches, reason = Judge(chain, host, p.Roots, p.now())
	if trusted && !nameMatches {
		reason = "it does not name this exchanger"
	}
	return trusted, nameMatches, reason
}

// Judge says whether a chain verifies against roots, whether its leaf names
// host, and why not where it does not verify. Nil roots are the system store.
func Judge(chain []*x509.Certificate, host string, store *x509.CertPool, now time.Time) (trusted, nameMatches bool, reason string) {
	if len(chain) == 0 {
		return false, false, "the server presented no certificate"
	}

	roots, err := truststore.Resolve(store)
	if err != nil {
		return false, false, "no trust store was available to judge it against"
	}

	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}

	_, verifyErr := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	trusted = verifyErr == nil
	nameMatches = chain[0].VerifyHostname(host) == nil

	if !trusted {
		reason = certificateReason(verifyErr)
	}
	return trusted, nameMatches, reason
}

// certificateReason names why a chain did not verify, as a fixed phrase.
func certificateReason(err error) string {
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "it is outside its validity period"
	case errors.As(err, &unknown):
		return "it does not chain to a root this deployment trusts"
	case errors.As(err, &invalid):
		return "it is not valid for this use"
	default:
		return "it did not verify"
	}
}

// heloName is the name sent with EHLO, chosen the way RFC 5321 §4.1.4 says.
//
// The operator's own, if they gave one; this machine's host name, if it is
// fully qualified; this connection's local address as a literal. The last two
// are what the RFC describes, and a configured name is how an operator whose
// machine has neither says what it is.
func (p *Prober) heloName(conn net.Conn) string {
	if name := validName(p.HeloName); name != "" {
		return name
	}
	if hostname, err := osHostname(); err == nil {
		if name := validName(hostname); strings.Contains(name, ".") {
			return name
		}
	}
	if literal := addressLiteral(conn.LocalAddr()); literal != "" {
		return literal
	}

	// Only a connection with no address of its own reaches here — a test's
	// in-memory pipe. A bare host name is better than nothing, and nothing
	// is better than inventing one.
	if hostname, err := osHostname(); err == nil {
		if name := validName(hostname); name != "" {
			return name
		}
	}
	return "localhost"
}

// CheckHeloName refuses a configured EHLO name that would not be sent.
//
// heloName passes over a name it cannot use and falls back to this machine's
// own, which is right for a scan and wrong for a setting: an operator who gave a
// name so as not to send their machine's is owed a refusal at start rather than
// the very disclosure they configured away (audit A26). Empty is not a name,
// and is accepted as the choice of the default.
func CheckHeloName(name string) error {
	if name != "" && validName(name) == "" {
		return errors.New("the EHLO name must be a host name: letters, digits, hyphens and dots")
	}
	return nil
}

// validName returns a name that may be written into an SMTP command, or empty.
//
// The operator's configured name reaches a command line built by hand, so a
// carriage return in it would be a second command. Only what a host name can
// hold is accepted.
func validName(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 || strings.HasPrefix(name, "-") || strings.HasPrefix(name, ".") {
		return ""
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return ""
		}
	}
	return name
}

// addressLiteral writes an address the way RFC 5321 §4.1.3 does: [192.0.2.1],
// or [IPv6:2001:db8::1].
func addressLiteral(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return "[" + ip.String() + "]"
	}
	return "[IPv6:" + ip.String() + "]"
}

// readReply reads one SMTP reply: its code, and the text of each line.
func readReply(r *bufio.Reader) (int, []string, error) {
	var (
		code  int
		lines []string
	)
	for range maxLines {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return 0, nil, errLineTooLong
		}
		if err != nil {
			return 0, nil, err
		}

		text := strings.TrimRight(string(line), "\r\n")
		if len(text) < 3 {
			return 0, nil, errMalformed
		}
		c, err := strconv.Atoi(text[:3])
		if err != nil || c < 200 || c > 599 || (code != 0 && c != code) {
			return 0, nil, errMalformed
		}
		code = c

		if len(text) > 4 {
			lines = append(lines, text[4:])
		} else {
			lines = append(lines, "")
		}

		switch {
		case len(text) == 3 || text[3] == ' ':
			return code, lines, nil
		case text[3] != '-':
			return 0, nil, errMalformed
		}
	}
	return 0, nil, errReplyTooLong
}

// refusedForReverseDNS reports whether a refusal carries the enhanced status
// code RFC 7372 assigns to a failed reverse DNS check, X.7.25.
//
// The most common reason an exchanger turns this scanner away, and the one
// its operator can act on: a machine on a home or VPN address usually has no
// reverse name, and a server somebody runs can be given one. Only the code is
// read. The text after it is the exchanger's own, and the usual one names the
// address the scan came from, which a report has no business carrying.
func refusedForReverseDNS(lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	code, _, _ := strings.Cut(lines[0], " ")
	return code == "4.7.25" || code == "5.7.25"
}

// offersSTARTTLS reports whether an EHLO reply lists the extension.
//
// The first line is the server's greeting and is not a keyword, so a server
// whose name happens to be "starttls" does not count as offering it.
func offersSTARTTLS(lines []string) bool {
	for i, line := range lines {
		if i == 0 {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 && strings.EqualFold(fields[0], "STARTTLS") {
			return true
		}
	}
	return false
}

func writeLine(w io.Writer, line string) error {
	_, err := io.WriteString(w, line+"\r\n")
	return err
}

// quit says goodbye and does not wait for an answer. Waiting would only cost
// time, and nothing the server says next changes the result.
func quit(w io.Writer) { _ = writeLine(w, "QUIT") }

// dialReason turns a failure to connect into a phrase safe to publish, and
// says whether it was the kind a blocked outbound port 25 produces.
func dialReason(err error) (string, bool) {
	var netErr net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, safedial.ErrBlocked):
		return "not contacted: this is not a destination the service will connect to", false
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "no connection to port 25 opened before the time ran out. Many networks block outbound " +
			"port 25, so this may describe the network this scan ran from rather than the exchanger", true
	case strings.Contains(msg, "connection refused"):
		return "the connection to port 25 was refused. Some networks that block outbound port 25 answer " +
			"this way on the exchanger's behalf, so it is not established as the exchanger's refusal", false
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "no addresses"):
		return "the exchanger's name did not resolve", false
	default:
		return "the exchanger could not be reached on port 25", false
	}
}

// conversationReason turns a failure mid-conversation into a phrase.
func conversationReason(err error, fallback string) string {
	var netErr net.Error
	switch {
	case errors.Is(err, errLineTooLong), errors.Is(err, errReplyTooLong), errors.Is(err, errMalformed):
		return "the server's reply was not SMTP this client could read"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "the server stopped answering before the conversation finished"
	default:
		return fallback
	}
}

// VersionName is a TLS version as a report writes it.
func VersionName(v uint16) string { return versionName(v) }

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "an unrecognised version"
	}
}

func (p *Prober) port() string {
	if p.Submission {
		return SubmissionPort
	}
	return Port
}

func (p *Prober) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial
	}
	return p.dialer().DialContext
}

// dialer is the guarded dialler a nil Dial selects: port 25 alone, eight
// seconds to open a connection to one address, and the conversation's own
// timeout over every address together.
func (p *Prober) dialer() *safedial.Dialer {
	return &safedial.Dialer{
		Timeout:      min(connectTimeout, p.timeout()),
		TotalTimeout: p.timeout(),
		AllowedPorts: []string{p.port()},
	}
}

func (p *Prober) timeout() time.Duration {
	if p.Timeout > 0 {
		return p.Timeout
	}
	return defaultTimeout
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// SameMachine reports whether a connection runs from a machine to itself, by
// its two addresses being one. A mail server treats itself as it treats
// nobody else: Postfix forwards what it is handed from its own address
// (permit_mynetworks), and Dovecot takes a password there without encryption.
// What it says to itself is not what it says to the internet, so neither is
// reported from there (found on 2026-12-27, asking a Dovecot that refuses
// passwords in the clear from the machine it ran on).
func SameMachine(conn net.Conn) bool {
	ip := func(a net.Addr) netip.Addr {
		if tcp, ok := a.(*net.TCPAddr); ok {
			return tcp.AddrPort().Addr().Unmap().WithZone("")
		}
		return netip.Addr{}
	}
	local, remote := ip(conn.LocalAddr()), ip(conn.RemoteAddr())
	return local.IsValid() && local == remote
}

// askRelay asks whether the server forwards mail for a domain it does not
// serve, and fills in the answer.
//
// Three lines and then a reset: an empty reverse path, a recipient at a name
// that cannot exist, and RSET, which abandons the transaction. DATA is never
// sent, so no message is composed and nothing can be queued — a relay that
// said yes has said it *would* forward, which is the finding, and has not
// been given anything to forward.
//
// Over the encrypted connection where there is one, because that is the
// conversation the server is having with this client by then.
func askRelay(w io.Writer, r *bufio.Reader, out *Result) {
	out.RelayAsked = true

	if err := writeLine(w, "MAIL FROM:<>"); err != nil {
		out.RelayAsked = false
		out.RelayReason = "the connection closed before the question could be asked"
		return
	}
	code, _, err := readReply(r)
	switch {
	case err != nil:
		out.RelayAsked = false
		out.RelayReason = "the reply to the empty sender could not be read"
		return
	case code != 250:
		// A server that refuses the empty reverse path refuses every bounce,
		// which is a fact about the server and not about relaying. Said as
		// what it is rather than read as a refusal to relay (R4).
		out.RelayAsked = false
		out.RelayReason = "the server did not accept an empty sender (" + strconv.Itoa(code) +
			"), so whether it forwards for other domains was not established"
		return
	}

	if err := writeLine(w, "RCPT TO:<"+relayRecipient+">"); err != nil {
		out.RelayAsked = false
		out.RelayReason = "the connection closed before the recipient could be named"
		return
	}
	code, _, err = readReply(r)
	if err != nil {
		out.RelayAsked = false
		out.RelayReason = "the reply naming the recipient could not be read"
		return
	}

	// 250 and 251 both accept the recipient; 251 says it would be forwarded
	// elsewhere, which is relaying stated outright.
	out.RelayAccepted = code == 250 || code == 251
	if !out.RelayAccepted {
		out.RelayReason = "the server refused it (" + strconv.Itoa(code) + ")"
	}

	// The transaction is abandoned either way, so a server that accepted the
	// recipient is left holding nothing.
	_ = writeLine(w, "RSET")
	_, _, _ = readReply(r)
}

// ProbeRelay is Probe with the relay question asked as well.
//
// A method rather than a field the caller flips, so that one prober serves
// both kinds of exchanger in one scan: the question is for an exchanger inside
// the domain being checked, and the same prober measures the others without
// it.
func (p *Prober) ProbeRelay(ctx context.Context, host string) Result {
	asking := *p
	asking.CheckRelay = true
	return asking.Probe(ctx, host)
}
