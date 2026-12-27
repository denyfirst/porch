package sshscan

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/safedial"
)

// fakeServer is enough of an SSH server to answer this client: it sends an
// identification line and a KEXINIT, runs curve25519-sha256, and signs with
// an Ed25519 key. Every message type the client sends is recorded, so a test
// can say what was and was not sent.
type fakeServer struct {
	banner   string
	preLines []string

	// waitForList holds the server's KEXINIT until the client's has come.
	waitForList bool

	list   kexInit
	key    ed25519.PrivateKey
	badSig bool
	raw    []byte // sent instead of everything after the identification line

	// What it answers the sign-in question with (signin_test.go).
	signIn signInAnswer
	user   string

	discard bool // close without a word after the identification line

	mu       sync.Mutex
	received []byte
	clientID string

	// done is closed when the first connection has been served.
	done     chan struct{}
	doneOnce sync.Once
}

func newFake(t *testing.T) *fakeServer {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeServer{banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", list: modernList(), key: key, done: make(chan struct{})}
}

func (f *fakeServer) sent(msg byte) {
	f.mu.Lock()
	f.received = append(f.received, msg)
	f.mu.Unlock()
}

// messages is what the client sent, once the server has seen the end of it.
func (f *fakeServer) messages(t *testing.T) []byte {
	t.Helper()
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the server never saw the connection end")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.received...)
}

func (f *fakeServer) clientLine() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clientID
}

func (f *fakeServer) hostKeyBlob() []byte {
	var w writer
	w.str([]byte("ssh-ed25519"))
	w.str(f.key.Public().(ed25519.PublicKey))
	return w.b
}

// serve runs one connection.
func (f *fakeServer) serve(conn net.Conn) {
	defer f.doneOnce.Do(func() { close(f.done) })
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	clientLine, err := readLine(r)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.clientID = clientLine
	f.mu.Unlock()

	for _, l := range f.preLines {
		_, _ = conn.Write([]byte(l + "\r\n"))
	}
	_, _ = conn.Write([]byte(f.banner + "\r\n"))
	if f.discard {
		return
	}
	if f.raw != nil {
		_, _ = conn.Write(f.raw)
		_, _ = readPacket(r)
		return
	}

	is := f.list.marshal()
	if !f.waitForList {
		_, _ = conn.Write(packet(is))
	}
	var ic []byte
	var got uint32
	var x reply
	for {
		payload, err := readPacket(r)
		if err != nil {
			return
		}
		got++
		f.sent(payload[0])
		switch payload[0] {
		case msgKexInit:
			ic = payload
			if f.waitForList {
				_, _ = conn.Write(packet(is))
			}
		case msgKexDHInit:
			x = f.reply(conn, ic, is, payload)
		case msgNewKeys:
			f.answerSignIn(conn, r, ic, x, got)
			return
		case msgDisconnect:
			return
		}
	}
}

// reply answers curve25519-sha256 as RFC 8731 has a server do.
func (f *fakeServer) reply(conn net.Conn, ic, is, init []byte) reply {
	p := parser{b: init[1:]}
	qc, _ := p.str()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	peer, err := ecdh.X25519().NewPublicKey(qc)
	if err != nil {
		return reply{}
	}
	shared, _ := priv.ECDH(peer)
	ks := f.hostKeyBlob()

	var h writer
	f.mu.Lock()
	vc := f.clientID
	f.mu.Unlock()
	h.str([]byte(vc))
	h.str([]byte(f.banner))
	h.str(ic)
	h.str(is)
	h.str(ks)
	h.str(qc)
	h.str(priv.PublicKey().Bytes())
	h.mpintBytes(shared)
	sum := sha256.Sum256(h.b)
	var secret writer
	secret.mpintBytes(shared)
	x := reply{hash: sum[:], secret: secret.b, newHash: sha256.New}
	sig := ed25519.Sign(f.key, sum[:])
	if f.badSig {
		sig[0] ^= 0xff
	}

	var sigBlob writer
	sigBlob.str([]byte("ssh-ed25519"))
	sigBlob.str(sig)
	var w writer
	w.byte(msgKexDHReply)
	w.str(ks)
	w.str(priv.PublicKey().Bytes())
	w.str(sigBlob.b)
	_, _ = conn.Write(packet(w.b))
	return x
}

// listen serves the fake on a loopback port, and returns a dialer that
// reaches it whatever address it is asked for.
func listen(t *testing.T, f *fakeServer) *countingDialer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return &countingDialer{addr: l.Addr().String()}
}

type countingDialer struct {
	addr  string
	mu    sync.Mutex
	asked []string
}

func (d *countingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.addr)
}

type fakeSSHFP struct {
	answer dnsclient.SSHFPAnswer
	err    error
	asked  []string
}

func (r *fakeSSHFP) LookupSSHFP(_ context.Context, name string) (dnsclient.SSHFPAnswer, error) {
	r.asked = append(r.asked, name)
	return r.answer, r.err
}

func scan(t *testing.T, f *fakeServer, dns *fakeSSHFP) *Result {
	t.Helper()
	if dns == nil {
		dns = &fakeSSHFP{answer: dnsclient.SSHFPAnswer{Existed: true}}
	}
	// The demonstration's own domain, so these run in both builds: the
	// connection and the question both go to fakes, and nothing leaves the
	// machine.
	s := &Scanner{Dial: listen(t, f), Resolver: dns}
	res, err := s.Scan(context.Background(), "denyfirst.dev")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

// A server is read whole on one connection: its lists in its own order, its
// host key checked against its signature, and the product it names with no
// version kept. On that connection this client sends its identification,
// one list, the first half of one exchange and a disconnect — and nothing
// else: no service request, no user name, no authentication.
func TestAServerIsReadWholeAndNothingIsSentPastTheExchange(t *testing.T) {
	f := newFake(t)
	res := scan(t, f, nil)
	o := res.Observed
	if !o.Reached || !o.AlgorithmsRead || o.ProtocolVersion != "2.0" {
		t.Fatalf("reached %v, lists read %v, protocol %q", o.Reached, o.AlgorithmsRead, o.ProtocolVersion)
	}
	if strings.Join(o.KeyExchange, ",") != strings.Join(modernList().kex, ",") {
		t.Errorf("key exchange list %v is not the server's, in its order", o.KeyExchange)
	}
	if o.HostKey == nil || !o.HostKey.Verified || o.HostKey.Type != "ssh-ed25519" {
		t.Fatalf("host key %+v (%s)", o.HostKey, o.HostKeyReason)
	}
	sum := sha256.Sum256(f.hostKeyBlob())
	if want := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]); o.HostKey.Fingerprint != want {
		t.Errorf("fingerprint %s, want %s", o.HostKey.Fingerprint, want)
	}
	if o.KeyExchangeUsed != "curve25519-sha256" {
		t.Errorf("exchange used %q", o.KeyExchangeUsed)
	}
	if len(o.Software) != 1 || o.Software[0].Name != "OpenSSH" || !o.Software[0].Versioned {
		t.Errorf("software %+v", o.Software)
	}
	if res.Verdict != policy.Strong || res.Policy != policy.SSHVersion {
		t.Errorf("verdict %q under %q, withheld %q", res.Verdict, res.Policy, res.Withheld)
	}

	if got := f.messages(t); string(got) != string([]byte{msgKexInit, msgKexDHInit, msgDisconnect}) {
		t.Errorf("the client sent messages %v; want its list, its exchange value and a disconnect, and nothing else", got)
	}
	if got := f.clientLine(); got != identification || !strings.Contains(identification, "porch.denyfirst.dev/privacy#stopping") {
		t.Errorf("the client called itself %q", got)
	}
}

// Where the server lists nothing this client can run, no list is sent at
// all: one that cannot match is logged as a failed negotiation, which some
// intrusion prevention counts against the address. The server's own list is
// still read and graded.
func TestNoListIsSentThatTheServerCannotMatch(t *testing.T) {
	for name, change := range map[string]func(*kexInit){
		"key exchange": func(k *kexInit) { k.kex = []string{"diffie-hellman-group-exchange-sha256"} },
		"host key":     func(k *kexInit) { k.hostKey = []string{"ssh-dss"} },
	} {
		f := newFake(t)
		change(&f.list)
		res := scan(t, f, nil)
		o := res.Observed
		if !o.AlgorithmsRead || o.HostKey != nil || o.HostKeyReason == "" {
			t.Errorf("%s: lists read %v, host key %+v, reason %q", name, o.AlgorithmsRead, o.HostKey, o.HostKeyReason)
		}
		if got := f.messages(t); string(got) != string([]byte{msgDisconnect}) {
			t.Errorf("%s: the client sent %v; want a disconnect alone", name, got)
		}
		if res.Verdict == policy.Strong {
			t.Errorf("%s: strong with no host key read", name)
		}
	}
}

// RFC 4253 lets the lists go in either order. A server that waits for the
// client's before sending its own is still read, after a wait.
func TestAServerThatWaitsForTheClientsListIsRead(t *testing.T) {
	defer func(was time.Duration) { listWait = was }(listWait)
	listWait = 200 * time.Millisecond
	f := newFake(t)
	f.waitForList = true
	res := scan(t, f, nil)
	if o := res.Observed; !o.AlgorithmsRead || o.HostKey == nil || !o.HostKey.Verified {
		t.Fatalf("lists read %v, host key %+v (%s; %s)", o.AlgorithmsRead, o.HostKey, o.AlgorithmsReason, o.HostKeyReason)
	}
}

// Lines before the identification are skipped (RFC 4253 §4.2), and what is
// not SSH at all is said to be so rather than read as a broken server.
func TestTheIdentificationIsFoundAndWhatIsNotSSHIsSaid(t *testing.T) {
	f := newFake(t)
	f.preLines = []string{"Welcome to the build host", "Authorised users only"}
	if o := scan(t, f, nil).Observed; !o.AlgorithmsRead || o.NotSSH {
		t.Errorf("a server with a preamble: lists read %v, not SSH %v", o.AlgorithmsRead, o.NotSSH)
	}

	g := newFake(t)
	g.banner = "HTTP/1.1 400 Bad Request"
	g.discard = true
	res := scan(t, g, nil)
	if !res.Observed.NotSSH || res.Verdict != policy.Ungraded || res.Withheld == "" {
		t.Errorf("an HTTP server on port 22: not SSH %v, verdict %q, withheld %q", res.Observed.NotSSH, res.Verdict, res.Withheld)
	}

	h := newFake(t)
	h.banner = "SSH-1.5-OldServer"
	h.discard = true
	if o := scan(t, h, nil).Observed; o.ProtocolVersion != "1.5" || o.AlgorithmsRead {
		t.Errorf("a protocol 1 server: protocol %q, lists read %v", o.ProtocolVersion, o.AlgorithmsRead)
	}
}

// A key whose signature over the exchange does not hold is reported as the
// key presented, and not as one the server was shown to hold.
func TestAKeyWhoseSignatureFailsIsNotVerified(t *testing.T) {
	f := newFake(t)
	f.badSig = true
	res := scan(t, f, nil)
	o := res.Observed
	if o.HostKey == nil || o.HostKey.Verified || !strings.Contains(o.HostKeyReason, "does not verify") {
		t.Fatalf("host key %+v, reason %q", o.HostKey, o.HostKeyReason)
	}
	if res.Verdict == policy.Strong {
		t.Error("strong over a signature that does not verify")
	}
}

// What the server sends is bounded, and a message that does not parse ends
// the reading with a reason; the server's own words in a disconnect are not
// carried into the report.
func TestWhatTheServerSendsIsBoundedAndItsWordsAreNotKept(t *testing.T) {
	huge := []byte{0x7f, 0xff, 0xff, 0xff, 4}
	badPad := []byte{0, 0, 0, 12, 200, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	var bye writer
	bye.byte(msgDisconnect)
	bye.uint32(2)
	bye.str([]byte("visit evil.example for a fix"))
	bye.str(nil)

	cases := []struct {
		name string
		raw  []byte
		says string
	}{
		{"an enormous length", huge, "the server sent more than this reader accepts in one message"},
		{"padding longer than the packet", badPad, "the server sent a message that does not parse"},
		{"a disconnect", packet(bye.b), "the server disconnected, with code 2"},
	}
	for _, c := range cases {
		f := newFake(t)
		f.raw = c.raw
		o := scan(t, f, nil).Observed
		if o.AlgorithmsRead || o.AlgorithmsReason != c.says {
			t.Errorf("%s: lists read %v, reason %q, want %q", c.name, o.AlgorithmsRead, o.AlgorithmsReason, c.says)
		}
		if strings.Contains(o.AlgorithmsReason, "evil") {
			t.Errorf("%s: the server's own words reached the report", c.name)
		}
	}
}

// The fingerprints DNS publishes are compared with the key read, by kind of
// key and digest, and the resolver's validation travels with them.
func TestSSHFPIsComparedWithTheKeyRead(t *testing.T) {
	f := newFake(t)
	sum := sha256.Sum256(f.hostKeyBlob())
	dns := &fakeSSHFP{answer: dnsclient.SSHFPAnswer{Existed: true, Validated: true, Records: []dnsclient.SSHFP{
		{Algorithm: 4, FingerprintType: 2, Fingerprint: sum[:]},
		{Algorithm: 4, FingerprintType: 2, Fingerprint: make([]byte, 32)},
		{Algorithm: 1, FingerprintType: 2, Fingerprint: sum[:]},
	}}}
	res := scan(t, f, dns)
	o := res.Observed
	if !o.SSHFPRead || !o.SSHFPValidated || len(o.SSHFP) != 3 {
		t.Fatalf("read %v, validated %v, records %+v", o.SSHFPRead, o.SSHFPValidated, o.SSHFP)
	}
	if !o.SSHFP[0].Matches || o.SSHFP[1].Matches || o.SSHFP[2].Matches {
		t.Errorf("matches: %v %v %v; want the first alone (the third is for an RSA key)", o.SSHFP[0].Matches, o.SSHFP[1].Matches, o.SSHFP[2].Matches)
	}
	if o.SSHFP[0].Fingerprint != hex.EncodeToString(sum[:]) {
		t.Errorf("the record is kept as %q", o.SSHFP[0].Fingerprint)
	}
	if len(dns.asked) != 1 || dns.asked[0] != "denyfirst.dev" {
		t.Errorf("DNS was asked %v", dns.asked)
	}

	failing := &fakeSSHFP{err: errors.New("servfail")}
	if r := scan(t, newFake(t), failing); r.Observed.SSHFPRead || r.Verdict == policy.Strong {
		t.Errorf("an unanswered SSHFP question: read %v, verdict %q", r.Observed.SSHFPRead, r.Verdict)
	}
}

// A host is refused before anything is sent where it is not a host name.
func TestAnythingButAHostNameIsRefusedBeforeConnecting(t *testing.T) {
	d := &countingDialer{addr: "127.0.0.1:1"}
	s := &Scanner{Dial: d, Resolver: &fakeSSHFP{}}
	for _, bad := range []string{"", "localhost", "192.0.2.1", "example.com:2222", "user@example.com", "example.com/x", "[2001:db8::1]", "exa\x00mple.com"} {
		if _, err := s.Scan(context.Background(), bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if len(d.asked) != 0 {
		t.Errorf("a refused host was connected to: %v", d.asked)
	}
}

// A connection that never opens is a result saying so, not an error, and
// grades nothing.
func TestAServerThatDoesNotAnswerIsAResult(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	s := &Scanner{Dial: &countingDialer{addr: addr}, Resolver: &fakeSSHFP{}}
	res, err := s.Scan(context.Background(), "denyfirst.dev")
	if err != nil {
		t.Fatal(err)
	}
	if res.Observed.Reached || res.Observed.Reason != "the connection was refused" || res.Verdict != policy.Ungraded {
		t.Errorf("reached %v, reason %q, verdict %q", res.Observed.Reached, res.Observed.Reason, res.Verdict)
	}
}

// The groups are the safe primes RFC 3526 describes: a wrong digit would make
// every exchange that uses one fail to verify, and nothing else would say why.
func TestTheGroupsAreTheRFCsSafePrimes(t *testing.T) {
	for _, m := range kexMethods {
		if m.group == nil {
			continue
		}
		p := m.group
		q := new(big.Int).Rsh(p, 1)
		// Baillie-PSW, which has no known counterexample, in a fraction of
		// the time twenty Miller-Rabin rounds take on an 8192-bit number.
		if !p.ProbablyPrime(0) || !q.ProbablyPrime(0) {
			t.Errorf("%s: the group is not a safe prime", m.name)
		}
		if want := map[string]int{"diffie-hellman-group14-sha256": 2048, "diffie-hellman-group14-sha1": 2048,
			"diffie-hellman-group16-sha512": 4096, "diffie-hellman-group18-sha512": 8192}[m.name]; p.BitLen() != want {
			t.Errorf("%s: %d bits, want %d", m.name, p.BitLen(), want)
		}
	}
}

// Without a dialer of its own, the check dials through the guard every other
// check uses, held to port 22: no other port, and no private, loopback or
// reserved address, whatever the name resolves to (N1, N3).
func TestTheDefaultDiallerReachesOnlyPort22OnPublicAddresses(t *testing.T) {
	d, ok := (&Scanner{}).dialer().(*safedial.Dialer)
	if !ok {
		t.Fatalf("the default dialer is %T, not the guard", (&Scanner{}).dialer())
	}
	if len(d.AllowedPorts) != 1 || d.AllowedPorts[0] != "22" {
		t.Errorf("the guard allows ports %v, want 22 alone", d.AllowedPorts)
	}
	for _, address := range []string{"example.com:2222", "example.com:443", "127.0.0.1:22", "10.0.0.1:22", "[::1]:22", "169.254.169.254:22"} {
		if _, err := d.DialContext(context.Background(), "tcp", address); !errors.Is(err, safedial.ErrBlocked) {
			t.Errorf("%s: %v, want it refused before anything is sent", address, err)
		}
	}
}

// From the operator's own network a server is read whole through the dialer
// internal mode hands over, at the address it located and nowhere else. Its
// fingerprints are asked of the operator's resolver alone, the one internal
// mode asked for the name's address, never of the scanner's own, which is
// public DNS and would learn the name (porch-ssh-v2). Given by its address,
// the host has no name to ask about: nothing is asked and nothing is
// withheld for it. Given by name with no resolver handed over, the question
// is left unanswered and says why. The report says where it was asked from,
// and in which range, before anything else.
func TestAServerOnYourNetworkIsReadThroughTheDialerGiven(t *testing.T) {
	f := newFake(t)
	dial := listen(t, f)
	public := &fakeSSHFP{answer: dnsclient.SSHFPAnswer{Existed: true}}
	yours := &fakeSSHFP{answer: dnsclient.SSHFPAnswer{Existed: true}}
	s := &Scanner{Resolver: public}
	in := Inside{
		Address:  netip.MustParseAddr("10.0.0.9"),
		Range:    netip.MustParsePrefix("10.0.0.0/24"),
		Dial:     dial,
		Resolver: yours,
	}
	res, err := s.ScanInside(context.Background(), "intranet.corp", in)
	if err != nil {
		t.Fatalf("ScanInside: %v", err)
	}
	if strings.Join(dial.asked, " ") != "10.0.0.9:22" {
		t.Errorf("dialled %v, want the located address on port 22 alone", dial.asked)
	}
	if len(public.asked) != 0 {
		t.Errorf("public DNS was asked about %v", public.asked)
	}
	if strings.Join(yours.asked, " ") != "intranet.corp" {
		t.Errorf("your resolver was asked about %v, want the name alone", yours.asked)
	}
	o := res.Observed
	if res.Host != "intranet.corp" || o.From != "network" || o.Range != "10.0.0.0/24" || !o.Reached || o.HostKey == nil {
		t.Errorf("the server was not read whole from your network: host %q, %+v", res.Host, o)
	}
	if !o.SSHFPRead || o.SSHFPNameless {
		t.Errorf("fingerprints of a host named: read %v, nameless %v, %q", o.SSHFPRead, o.SSHFPNameless, o.SSHFPReason)
	}
	if len(o.Rows) == 0 || o.Rows[0] != (policy.SSHRow{Label: "Checked from", Value: "your network, inside 10.0.0.0/24"}) {
		t.Errorf("the first row is %+v", o.Rows)
	}

	yours.asked = nil
	byAddress, err := s.ScanInside(context.Background(), "10.0.0.9", in)
	if err != nil {
		t.Fatalf("ScanInside by address: %v", err)
	}
	if len(yours.asked)+len(public.asked) != 0 {
		t.Errorf("a host given by its address had DNS asked about %v %v", yours.asked, public.asked)
	}
	if b := byAddress.Observed; !b.SSHFPNameless || b.SSHFPRead {
		t.Errorf("by address: nameless %v, read %v", b.SSHFPNameless, b.SSHFPRead)
	}
	if strings.Contains(byAddress.Withheld, "fingerprint") {
		t.Errorf("a host with no name is withheld for its fingerprint: %q", byAddress.Withheld)
	}

	in.Resolver = nil
	unasked, err := s.ScanInside(context.Background(), "intranet.corp", in)
	if err != nil {
		t.Fatalf("ScanInside without a resolver: %v", err)
	}
	if u := unasked.Observed; u.SSHFPRead || u.SSHFPNameless || !strings.Contains(u.SSHFPReason, "your resolver was not given") {
		t.Errorf("a name and no resolver: read %v, nameless %v, %q", u.SSHFPRead, u.SSHFPNameless, u.SSHFPReason)
	}
	if len(public.asked) != 0 {
		t.Errorf("public DNS was asked about %v", public.asked)
	}

	if _, err := s.ScanInside(context.Background(), "intranet.corp", Inside{Range: netip.MustParsePrefix("10.0.0.0/24"), Dial: dial}); err == nil {
		t.Error("a check from your network ran without an address")
	}
}
