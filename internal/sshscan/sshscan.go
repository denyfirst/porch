// Package sshscan reads what an SSH server shows before anybody logs in, and
// grades the part of it a standard rules on.
//
// # What it sends, and to whom
//
// One TCP connection to port 22 of the name, through the guard that refuses
// private, loopback and reserved destinations. On it: this program's
// identification line, then — once the server has sent its own list of
// methods — a list naming one key exchange and one host key type this client
// can check, and the client's half of that exchange. The server's reply
// carries its host key, signed over the exchange, and the connection is
// closed there with a disconnect message. No user name, no authentication
// request and nothing encrypted is ever sent: the keys the exchange agreed
// are not even derived.
//
// Where the server lists nothing this client can run, the list is not sent
// at all: a list the server cannot match is logged as a failed negotiation,
// which some intrusion prevention counts against the address it came from.
//
// One question goes to the resolver every other check uses: whether DNS
// publishes the host key's fingerprint (RFC 4255).
//
// # What it grades
//
// internal/policy says, rule by rule, with the document each rests on.
package sshscan

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/porch/internal/announce"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/exclusion"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/safedial"
	"github.com/denyfirst/porch/internal/verify"
)

// Port is the one port asked (policy.LimitSSHOnePort).
const Port = 22

const (
	// connectTimeout bounds one connection attempt, and readTimeout the
	// whole conversation once connected: an SSH server answers its first
	// line at once, and an 8192-bit exchange takes it well under a second.
	connectTimeout = 10 * time.Second
	readTimeout    = 15 * time.Second

	// maxSSHFP bounds the fingerprint records kept from one answer.
	maxSSHFP = 16
)

// listWait is how long the server's list is waited for before this client
// sends its own. RFC 4253 §7.1 has both sides send one, in either order;
// OpenSSH sends its own at once, and a server that waits for the client's
// would otherwise wait for ever. A variable only so a test need not wait.
var listWait = 5 * time.Second

// Dialer opens the one connection. safedial satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Resolver asks DNS for the host key's fingerprints. internal/dnsclient
// satisfies it.
type Resolver interface {
	LookupSSHFP(ctx context.Context, name string) (dnsclient.SSHFPAnswer, error)
}

// Scanner reads one SSH server.
type Scanner struct {
	// Dial opens the connection. Nil means the guard every other check uses,
	// held to port 22.
	Dial Dialer

	// Resolver asks for the fingerprints. Nil means one reading this
	// machine's own configuration.
	Resolver Resolver

	// Verify is the proof of control this deployment requires, as every
	// other check has it. A connection to port 22 is not something a browser
	// makes, so the proof has to cover any port (verify.AnyPort).
	Verify *verify.Scope

	// AskSignIn also asks which ways of signing in the server takes
	// (signin.go). The server's log shows a sign-in that failed, so it is off
	// unless the person asking chose it for this check.
	AskSignIn bool

	// Now is the clock, for a test that needs a fixed duration.
	Now func() time.Time
}

// Result is one SSH server as it was read.
type Result struct {
	Host   string `json:"host"`
	Policy string `json:"policy"`

	// Verdict is the worst of everything below. Empty means nothing was
	// graded, which is not the same as nothing being wrong (R4).
	Verdict  policy.Verdict   `json:"verdict,omitempty"`
	Findings []policy.Finding `json:"findings,omitempty"`
	Notes    []policy.Note    `json:"notes,omitempty"`
	Withheld string           `json:"withheld,omitempty"`

	// Observed is what the connection and the lookup established.
	Observed *policy.SSHFacts `json:"observed,omitempty"`

	Duration time.Duration `json:"duration"`
}

var errNotAHost = errors.New("the target must be a host name, such as example.com")

// CheckHost accepts what this check can ask about: a name with a dot in it,
// no port, no path, no address, nothing unprintable.
func CheckHost(host string) error {
	switch {
	case host == "", len(host) > 253:
		return errNotAHost
	case strings.ContainsAny(host, `/\ :@[]`):
		return errNotAHost
	case !strings.Contains(host, "."):
		return errNotAHost
	case net.ParseIP(host) != nil:
		return errNotAHost
	}
	for _, r := range host {
		if r < 0x20 || r == 0x7f {
			return errNotAHost
		}
	}
	return nil
}

// Scan reads one host.
//
// An error means the host was refused before anything was sent. A server
// that does not answer, or answers with something other than SSH, is not an
// error: it is a result saying so.
func (s *Scanner) Scan(ctx context.Context, host string) (*Result, error) {
	started := s.now()
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if err := CheckHost(host); err != nil {
		return nil, err
	}

	// The same three sources of authority the other checks ask, in the same
	// order and for the same reasons (N8, N6, N9).
	if exclusion.Covers(host) {
		return nil, exclusion.ErrRefused
	}
	if demo.Refusal(host) {
		return nil, demo.ErrNotATarget
	}
	if s.Verify != nil {
		if err := s.Verify.Covers(ctx, host, verify.AnyPort); err != nil {
			return nil, err
		}
	}

	facts := policy.SSHFacts{Host: host, Port: Port, Policy: policy.SSHVersion}
	s.readServer(ctx, s.dialer(), host, &facts)
	s.readSSHFP(ctx, host, &facts)
	return s.result(host, facts, started), nil
}

// Inside is how a check from the operator's own network is made: the
// address it connects to, already admitted by internal mode's rules, the
// range that admitted it, and the dialer that holds the connection to those
// rules again (safedial.Inside).
type Inside struct {
	Address netip.Addr
	Range   netip.Prefix
	Dial    Dialer

	// Resolver is the operator's own, the one internal mode asked for the
	// host's address, reached by its rules (inside.Located.Names). Nil where
	// the host was given by its address: there is no name to ask about.
	Resolver Resolver
}

// ScanInside reads one host on the operator's own network (internal mode).
//
// host is the name or address the operator gave, for the report. The
// connection goes to in.Address and nowhere else, through in.Dial. The
// sources of authority Scan asks are not asked: the operator's ranges are
// the authority here (N2), and a host inside them is in no public list.
//
// Fingerprints are asked of the operator's resolver alone, for a host named:
// it has been asked for that name's address already, so it learns nothing
// new, and public DNS, which would learn the name, is never asked. Until
// porch-ssh-v2 nothing was asked, and every server checked from the network
// was withheld from strong whatever it offered. A host given by its address
// has no name to ask about, and is graded on the rest.
func (s *Scanner) ScanInside(ctx context.Context, host string, in Inside) (*Result, error) {
	started := s.now()
	if !in.Address.IsValid() || in.Dial == nil {
		return nil, errors.New("a check from your network needs an address and its dialer")
	}
	facts := policy.SSHFacts{
		Host:   host,
		Port:   Port,
		Policy: policy.SSHVersion,
		From:   policy.FromNetwork,
		Range:  in.Range.String(),
	}
	s.readServer(ctx, in.Dial, in.Address.String(), &facts)
	_, err := netip.ParseAddr(host)
	byAddress := err == nil
	switch {
	case byAddress:
		facts.SSHFPNameless = true
	case in.Resolver == nil:
		facts.SSHFPReason = "your resolver was not given to the check"
	default:
		readSSHFPFrom(ctx, in.Resolver, host, &facts)
	}
	return s.result(host, facts, started), nil
}

func (s *Scanner) result(host string, facts policy.SSHFacts, started time.Time) *Result {
	facts.PostQuantum, facts.PostQuantumLine = policy.SSHPostQuantumOffer(facts)
	facts.Rows = policy.SSHRows(facts)

	graded := policy.GradeSSH(facts)
	return &Result{
		Host:     host,
		Policy:   policy.SSHVersion,
		Verdict:  graded.Verdict,
		Findings: graded.Findings,
		Notes:    graded.Notes,
		Withheld: graded.Withheld,
		Observed: &facts,
		Duration: s.now().Sub(started),
	}
}

func (s *Scanner) dialer() Dialer {
	if s.Dial != nil {
		return s.Dial
	}
	return &safedial.Dialer{
		Timeout:      connectTimeout,
		TotalTimeout: connectTimeout + 5*time.Second,
		MaxAddrs:     2,
		AllowedPorts: []string{strconv.Itoa(Port)},
	}
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// readServer opens the connection and reads what it can, filling facts as
// it goes, so that a server that stops halfway leaves what it had said.
func (s *Scanner) readServer(ctx context.Context, dial Dialer, host string, facts *policy.SSHFacts) {
	conn, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(Port)))
	if err != nil {
		facts.Reason = dialReason(err)
		return
	}
	defer func() { _ = conn.Close() }()
	facts.Reached = true
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		facts.Address = a.IP.String()
	}

	deadline := time.Now().Add(readTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if _, err := conn.Write([]byte(identification + "\r\n")); err != nil {
		facts.AlgorithmsReason = readReason(err)
		return
	}
	r := bufio.NewReaderSize(conn, 4096)
	server, err := readIdentification(r)
	if err != nil {
		if errors.Is(err, errNotSSH) {
			facts.NotSSH = true
			return
		}
		facts.AlgorithmsReason = readReason(err)
		return
	}
	facts.ProtocolVersion = server.protocol
	for _, sw := range announce.FromSSHIdentification(server.software, server.comments) {
		facts.Software = append(facts.Software, policy.Software{Name: sw.Name, Where: sw.Where, Versioned: sw.Versioned})
	}
	if server.protocol != "2.0" && server.protocol != "1.99" {
		return
	}

	// The server's list, waited for a while before sending ours unasked.
	in := &counted{Reader: r}
	_ = conn.SetReadDeadline(earlier(time.Now().Add(listWait), deadline))
	theirsRaw, err := readMessage(in)
	sentOurs := false
	var ours []byte
	if isTimeout(err) {
		_ = conn.SetReadDeadline(deadline)
		ours = kexInit{
			kex: names(kexMethods), hostKey: hostKeyTypes,
			ciphersToServer: fallbackCiphers, ciphersToClient: fallbackCiphers,
			macsToServer: fallbackMACs, macsToClient: fallbackMACs,
			compToServer: []string{"none"}, compToClient: []string{"none"},
		}.marshal()
		if _, err := conn.Write(packet(ours)); err != nil {
			facts.AlgorithmsReason = readReason(err)
			return
		}
		sentOurs = true
		theirsRaw, err = readMessage(in)
	}
	if err != nil {
		facts.AlgorithmsReason = readReason(err)
		return
	}
	theirs, err := parseKexInit(theirsRaw)
	if err != nil {
		facts.AlgorithmsReason = readReason(err)
		return
	}
	facts.AlgorithmsRead = true
	facts.KeyExchange = theirs.kex
	facts.HostKeyTypes = theirs.hostKey
	facts.CiphersToServer, facts.CiphersToClient = theirs.ciphersToServer, theirs.ciphersToClient
	facts.MACsToServer, facts.MACsToClient = theirs.macsToServer, theirs.macsToClient
	facts.Compression = offeredOnce(theirs.compToServer, theirs.compToClient)

	s.readHostKey(conn, in, server.line, theirs, theirsRaw, ours, sentOurs, facts)
}

// fallbackCiphers and fallbackMACs are what this client's list carries where
// it has to be sent before the server's has been read: what every server in
// use accepts. Nothing is ever encrypted with them.
var (
	fallbackCiphers = []string{"aes128-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-cbc", "3des-cbc"}
	fallbackMACs    = []string{"hmac-sha2-256", "hmac-sha2-512", "hmac-sha1", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"}
)

// readHostKey runs one exchange and checks the host key's signature.
func (s *Scanner) readHostKey(conn net.Conn, r *counted, vs string, theirs kexInit, is, ours []byte, sentOurs bool, facts *policy.SSHFacts) {
	// Left in the clear, unless the sign-in question has begun to encrypt and
	// left by itself.
	encrypted := false
	defer func() {
		if !encrypted {
			_, _ = conn.Write(packet(disconnect()))
		}
	}()
	if s.AskSignIn {
		facts.SignIn = policy.SSHSignIn{Asked: true, User: SignInUser, Reason: "no key exchange finished"}
	}

	method := firstSharedMethod(theirs.kex)
	keyType := firstShared(hostKeyTypes, theirs.hostKey)
	switch {
	case method == nil:
		facts.HostKeyReason = "the server offers no key exchange this client runs"
		return
	case keyType == "":
		facts.HostKeyReason = "the server offers no host key type this client checks"
		return
	}

	if !sentOurs {
		// One name in each list, the server's own first choice for the ones
		// this client never uses, so the list cannot fail to match.
		mine := kexInit{
			kex: []string{method.name}, hostKey: []string{keyType},
			ciphersToServer: first(theirs.ciphersToServer), ciphersToClient: first(theirs.ciphersToClient),
			macsToServer: first(theirs.macsToServer), macsToClient: first(theirs.macsToClient),
			compToServer: preferNone(theirs.compToServer), compToClient: preferNone(theirs.compToClient),
		}
		if s.AskSignIn {
			// The question travels encrypted, so the list names what this
			// client runs, where the server has it.
			mine.ciphersToServer = shared(suiteNames(), theirs.ciphersToServer, mine.ciphersToServer)
			mine.ciphersToClient = shared(suiteNames(), theirs.ciphersToClient, mine.ciphersToClient)
			mine.macsToServer = shared(macNames(), theirs.macsToServer, mine.macsToServer)
			mine.macsToClient = shared(macNames(), theirs.macsToClient, mine.macsToClient)
		}
		ours = mine.marshal()
		if _, err := conn.Write(packet(ours)); err != nil {
			facts.HostKeyReason = readReason(err)
			return
		}
	}

	x, init, err := start(*method)
	if err != nil {
		facts.HostKeyReason = "this client could not make its key"
		return
	}
	if _, err := conn.Write(packet(init)); err != nil {
		facts.HostKeyReason = readReason(err)
		return
	}

	// A server that guessed its own first method and guessed wrong sends a
	// packet for it, which RFC 4253 §7 has the other side ignore.
	if theirs.firstFollows && len(theirs.kex) > 0 && theirs.kex[0] != method.name {
		if _, err := readMessage(r); err != nil {
			facts.HostKeyReason = readReason(err)
			return
		}
	}
	answer, err := readMessage(r)
	if err != nil {
		facts.HostKeyReason = readReason(err)
		return
	}
	rep, err := x.finish(answer, identification, vs, ours, is)
	if err != nil {
		facts.HostKeyReason = readReason(err)
		return
	}
	facts.KeyExchangeUsed = method.name

	key, err := parseHostKey(rep.hostKey)
	if err != nil || key.keyType != keyTypeFor(keyType) {
		facts.HostKeyReason = "the host key the server sent is not one of the type the two agreed"
		return
	}
	printed, sum1, sum256 := fingerprints(rep.hostKey)
	facts.HostKey = &policy.SSHHostKey{
		Type:           key.keyType,
		Signature:      keyType,
		Bits:           key.bits,
		Fingerprint:    printed,
		SSHFPAlgorithm: key.sshfp,
		SHA1:           sum1,
		SHA256:         sum256,
	}
	// Go does not check signatures made with an RSA key shorter than 1024
	// bits; the key is graded for its size either way.
	if key.keyType == "ssh-rsa" && key.bits < 1024 {
		if s.AskSignIn {
			facts.SignIn.Reason = "the host key's signature was not checked, so the question was not put"
		}
		return
	}
	if err := key.verify(keyType, rep.hash, rep.signature); err == nil {
		facts.HostKey.Verified = true
	} else {
		facts.HostKeyReason = "the host key's signature over the exchange does not verify"
	}

	if !s.AskSignIn {
		return
	}
	if !facts.HostKey.Verified {
		// Whoever answers has not shown it holds the key it presents.
		facts.SignIn.Reason = "the host key's signature did not verify, so the question was not put"
		return
	}
	mine, err := parseKexInit(ours)
	if err != nil {
		return
	}
	encrypted = true
	// Two messages of ours so far: the list, and our half of the exchange.
	facts.SignIn = askSignIn(conn, r, rep, mine, theirs, 2)
}

// shared is the names of ours the server also lists, in our order, or
// otherwise where there is none.
func shared(ours, theirs, otherwise []string) []string {
	var out []string
	for _, n := range ours {
		if slices.Contains(theirs, n) {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return otherwise
	}
	return out
}

// firstSharedMethod is the first exchange this client runs that the server
// lists.
func firstSharedMethod(theirs []string) *kexMethod {
	name := firstShared(names(kexMethods), theirs)
	for i := range kexMethods {
		if kexMethods[i].name == name {
			return &kexMethods[i]
		}
	}
	return nil
}

func names(methods []kexMethod) []string {
	out := make([]string, len(methods))
	for i, m := range methods {
		out[i] = m.name
	}
	return out
}

func first(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	return list[:1]
}

func preferNone(list []string) []string {
	for _, n := range list {
		if n == "none" {
			return []string{"none"}
		}
	}
	return first(list)
}

func offeredOnce(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, n := range l {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// readSSHFP asks DNS for the host key's fingerprints and compares them with
// the key read.
func (s *Scanner) readSSHFP(ctx context.Context, host string, facts *policy.SSHFacts) {
	resolver := s.Resolver
	if resolver == nil {
		resolver = &dnsclient.Client{}
	}
	readSSHFPFrom(ctx, resolver, host, facts)
}

// readSSHFPFrom asks resolver, and nothing else, for host's fingerprints.
func readSSHFPFrom(ctx context.Context, resolver Resolver, host string, facts *policy.SSHFacts) {
	answer, err := resolver.LookupSSHFP(ctx, host)
	if err != nil {
		facts.SSHFPReason = "the resolver did not answer the question"
		return
	}
	facts.SSHFPRead = true
	facts.SSHFPValidated = answer.Validated
	for i, r := range answer.Records {
		if i == maxSSHFP {
			break
		}
		rec := policy.SSHFPRecord{
			Algorithm:       r.Algorithm,
			FingerprintType: r.FingerprintType,
			Fingerprint:     hex.EncodeToString(r.Fingerprint),
		}
		if k := facts.HostKey; k != nil && r.Algorithm == k.SSHFPAlgorithm {
			switch r.FingerprintType {
			case 1:
				rec.Matches = equal(r.Fingerprint, k.SHA1)
			case 2:
				rec.Matches = equal(r.Fingerprint, k.SHA256)
			}
		}
		facts.SSHFP = append(facts.SSHFP, rec)
	}
}

func equal(a, b []byte) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// dialReason says why no connection opened, in words a report can carry.
// Never the error itself: it can name an address the operator did not ask
// to see, and its wording is Go's, not this program's.
func dialReason(err error) string {
	switch {
	case errors.Is(err, safedial.ErrBlocked):
		return "every address the name has is one this program does not connect to"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused"
	case isTimeout(err), errors.Is(err, context.DeadlineExceeded):
		return "the connection timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "the name has no address"
	}
	return "the connection failed"
}

// readReason says why reading stopped.
func readReason(err error) string {
	var d *disconnected
	switch {
	case errors.As(err, &d):
		// The code and not the server's own words, which are free text from
		// the server being measured and would be printed as this report's.
		return "the server disconnected, with code " + strconv.FormatUint(uint64(d.code), 10)
	case errors.Is(err, errTooLarge):
		return "the server sent more than this reader accepts in one message"
	case errors.Is(err, errMalformed):
		return "the server sent a message that does not parse"
	case errors.Is(err, errTooManyMsgs):
		return "the server sent nothing but messages that carry nothing"
	case errors.Is(err, errBadExchange):
		return err.Error()
	case isTimeout(err), errors.Is(err, context.DeadlineExceeded):
		return "the server stopped answering"
	}
	return "the connection closed"
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
