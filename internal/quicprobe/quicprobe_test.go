package quicprobe

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

// server is a QUIC server for one client: this package's packets around the
// standard library's own server. That the packets are right, and that other
// servers read them, is the standard's vectors' to show (packet_test.go), and
// was shown against quic-go 0.60 and aioquic 1.10 on 2026-12-27.
type server struct {
	pc   net.PacketConn
	conf *tls.Config

	retry, versions, silent bool

	// deaf is how many datagrams it does not hear, twice has it say
	// everything twice, and swap in pairs the wrong way round.
	deaf        int
	twice, swap bool

	mu       sync.Mutex
	heard    int
	complete bool
	left     bool
	small    bool
}

// say is the server's side of the socket.
type say struct {
	net.Conn
	s    *server
	to   net.Addr
	held []byte
}

func (w *say) Write(b []byte) (int, error) {
	out := [][]byte{append([]byte(nil), b...)}
	if w.s.swap {
		if w.held == nil {
			w.held = out[0]
			return len(b), nil
		}
		out = append(out, w.held)
		w.held = nil
	}
	for _, d := range out {
		for range map[bool]int{false: 1, true: 2}[w.s.twice] {
			_, _ = w.s.pc.WriteTo(d, w.to)
		}
	}
	return len(b), nil
}

func (s *server) run() {
	var c *conn
	var w *say
	buffer := make([]byte, 64<<10)
	for {
		n, from, err := s.pc.ReadFrom(buffer)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.heard++
		deaf := s.heard <= s.deaf || s.silent
		s.mu.Unlock()
		if deaf {
			continue
		}
		for b := append([]byte(nil), buffer[:n]...); len(b) > 0; {
			h, err := readLong(b)
			if err != nil {
				break
			}
			b = h.rest
			if c == nil {
				if n < smallest {
					s.mu.Lock()
					s.small = true
					s.mu.Unlock()
				}
				if s.versions {
					list := append([]byte{0x80, 0, 0, 0, 0, byte(len(h.from))}, h.from...)
					list = append(append(list, byte(len(h.to))), h.to...)
					_, _ = s.pc.WriteTo(append(list, 0x6b, 0x33, 0x43, 0xcf), from)
					break
				}
				if s.retry && len(h.token) == 0 {
					_, _ = s.pc.WriteTo(retryFor(h), from)
					break
				}
				w = &say{s: s, to: from}
				c = s.begin(h, w)
			}
			at := initial
			if h.kind == typeHandshake {
				at = handshake
			}
			if err := c.hearPacket(at, h); err != nil {
				s.mu.Lock()
				s.left = s.left || c.out.Reason == "the server ended the handshake"
				s.mu.Unlock()
				var alert tls.AlertError
				if errors.As(err, &alert) {
					c.send(initial, append(appendVarint([]byte{frameClose}, 0x100+uint64(alert)), 0, 0))
				}
			}
			s.mu.Lock()
			s.complete = s.complete || c.done
			s.mu.Unlock()
		}
		if c != nil {
			c.speak()
			if w.held != nil {
				held := w.held
				w.held = nil
				_, _ = s.pc.WriteTo(held, from)
			}
		}
	}
}

func (s *server) begin(h long, w net.Conn) *conn {
	c := &conn{socket: w, ours: []byte("the server's")}
	for i := range c.levels {
		c.levels[i].heard = map[uint64][]byte{}
	}
	read, write, _ := initialKeys(h.to)
	c.levels[initial].read, c.levels[initial].write = read, write
	c.tls = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.conf})
	c.tls.SetTransportParameters(parameters(c.ours))
	_ = c.tls.Start(context.Background())
	_ = c.pump()
	return c
}

func retryFor(h long) []byte {
	out := append([]byte{0xF0, 0, 0, 0, 1, byte(len(h.from))}, h.from...)
	out = append(append(out, 7), "another"...)
	out = append(out, "a token"...)
	block, _ := aes.NewCipher(retryKey)
	aead, _ := cipher.NewGCM(block)
	sealed := append(append([]byte{byte(len(h.to))}, h.to...), out...)
	return append(out, aead.Seal(nil, retryNonce, nil, sealed)...)
}

func certificate(t *testing.T, names int) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	for i := range names {
		tpl.DNSNames = append(tpl.DNSNames, fmt.Sprintf("a-name-that-fills-a-certificate-%d.example.com", i))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// ask runs a server and one probe of it.
func ask(t *testing.T, s *server, timeout time.Duration) Result {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	s.pc = pc
	if s.conf == nil {
		s.conf = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, Certificates: []tls.Certificate{certificate(t, 1)}}
	}
	go s.run()
	return to(pc.LocalAddr().String(), timeout)
}

func to(address string, timeout time.Duration) Result {
	p := &Prober{Timeout: timeout, Dial: func(ctx context.Context, asked string) (net.Conn, error) {
		if asked != "192.0.2.1:443" {
			return nil, errors.New("asked for " + asked)
		}
		return (&net.Dialer{}).DialContext(ctx, "udp", address)
	}}
	return p.Probe(context.Background(), "example.com", netip.MustParseAddr("192.0.2.1"))
}

// A handshake finishes with a server however it begins it and in whatever
// order its packets come, and says which key exchange it chose and which
// certificate it presented.
func TestAHandshakeFinishesHoweverTheServerSpeaks(t *testing.T) {
	config := func(names int, groups ...tls.CurveID) *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, CurvePreferences: groups,
			Certificates: []tls.Certificate{certificate(t, names)}}
	}
	for name, c := range map[string]struct {
		s     *server
		group tls.CurveID
	}{
		"plainly":                           {&server{conf: config(1)}, tls.X25519MLKEM768},
		"with an older key exchange":        {&server{conf: config(1, tls.X25519)}, tls.X25519},
		"after asking for another hello":    {&server{conf: config(1, tls.CurveP384)}, tls.CurveP384},
		"after asking for a token":          {&server{conf: config(1), retry: true}, tls.X25519MLKEM768},
		"with a certificate of 200 names":   {&server{conf: config(200)}, tls.X25519MLKEM768},
		"twice over":                        {&server{conf: config(80), twice: true}, tls.X25519MLKEM768},
		"in the wrong order":                {&server{conf: config(80), swap: true}, tls.X25519MLKEM768},
		"having missed the first datagrams": {&server{conf: config(1), deaf: 2}, tls.X25519MLKEM768},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := ask(t, c.s, 5*time.Second)
			if !got.Answered || !got.Complete || got.Group != c.group || got.Reason != "" || got.OtherVersions || got.NotHTTP3 {
				t.Fatalf("it reads %+v", got)
			}
			leaf, _ := x509.ParseCertificate(c.s.conf.Certificates[0].Certificate[0])
			if len(got.Certificates) != 1 || !got.Certificates[0].Equal(leaf) {
				t.Error("the certificate is not the one presented")
			}

			// The server saw it finish and end, and was not left waiting.
			for range 100 {
				c.s.mu.Lock()
				done := c.s.complete && c.s.left
				c.s.mu.Unlock()
				if done {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			c.s.mu.Lock()
			defer c.s.mu.Unlock()
			if !c.s.complete || !c.s.left {
				t.Errorf("the server saw it finish: %v, and leave: %v", c.s.complete, c.s.left)
			}
			if c.s.small {
				t.Error("a first datagram was smaller than the standard allows")
			}
		})
	}
}

// Every way of not speaking HTTP/3 is said as what it is, and silence as
// silence.
func TestAServerThatDoesNotSpeakItIsSaidToBeThat(t *testing.T) {
	doq := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"doq"}, Certificates: []tls.Certificate{certificate(t, 1)}}
	for name, c := range map[string]struct {
		s    *server
		want Result
	}{
		"another protocol":   {&server{conf: doq}, Result{Answered: true, NotHTTP3: true}},
		"another version":    {&server{versions: true}, Result{Answered: true, OtherVersions: true}},
		"nothing comes back": {&server{silent: true}, Result{Reason: "nothing came back"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := ask(t, c.s, 4*time.Second)
			if got.Answered != c.want.Answered || got.NotHTTP3 != c.want.NotHTTP3 || got.OtherVersions != c.want.OtherVersions ||
				got.Reason != c.want.Reason || got.Complete || got.Certificates != nil {
				t.Errorf("it reads %+v", got)
			}
			c.s.mu.Lock()
			defer c.s.mu.Unlock()
			if c.s.silent && c.s.heard != 2*tries {
				t.Errorf("the hello was said %d times over, want %d", c.s.heard/2, tries)
			}
		})
	}

	if runtime.GOOS == "linux" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := pc.LocalAddr().String()
		_ = pc.Close()
		if got := to(address, 4*time.Second); got.Answered || got.Reason != "nothing takes UDP on port 443 there" {
			t.Errorf("a closed port reads %+v", got)
		}
	}
	if got := (&conn{socket: discard{}}).end(errSuite); got.Complete || !strings.Contains(got.Reason, "cipher") {
		t.Errorf("a suite this cannot open reads %+v", got)
	}
}

// discard is a socket nobody is on the other end of.
type discard struct{ net.Conn }

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// The address comes from the name being checked, so it goes through the guard
// every other connection goes through.
func TestTheHandshakeGoesThroughTheGuard(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"} {
		if got := (&Prober{}).Probe(context.Background(), "example.com", netip.MustParseAddr(address)); got.Answered || got.Reason != "the address could not be asked over UDP" {
			t.Errorf("%s reads %+v", address, got)
		}
		if _, err := (&safedial.Dialer{AllowedPorts: []string{Port}}).DialUDP(context.Background(), net.JoinHostPort(address, Port)); !errors.Is(err, safedial.ErrBlocked) {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// begun is a client that has said its hello, for a test that plays the server
// byte by byte.
func begun(t testing.TB) *conn {
	t.Helper()
	c, err := newConn(discard{}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.tls.Close() })
	if err := c.tls.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.pump(); err != nil {
		t.Fatal(err)
	}
	c.speak()
	return c
}

// What a server that means harm can make this keep and do is bounded: pieces
// that wait for one that never comes, packets without end, a stream past any
// certificate's size.
func TestWhatAServerCanCostIsBounded(t *testing.T) {
	crypto := func(offset, length int) []byte {
		out := appendVarint([]byte{frameCrypto}, uint64(offset))
		return append(appendVarint(out, uint64(length)), make([]byte, length)...)
	}
	c := begun(t)
	var err error
	pieces := 0
	for ; err == nil && pieces < 10000; pieces++ {
		err = c.frames(initial, crypto(100+2*pieces, 1))
	}
	if pieces > maxPieces+1 {
		t.Errorf("%d pieces are kept waiting", pieces)
	}
	if err := begun(t).frames(initial, crypto(maxHello+1, 1)); err == nil {
		t.Error("a piece past any handshake's size is kept")
	}
	c = begun(t)
	if c.frames(initial, crypto(10, maxHello)) == nil && c.frames(initial, crypto(11, maxHello)) == nil {
		t.Error("twice the size of any handshake is kept")
	}
	for range 1000 {
		if err := c.frames(initial, crypto(5, 0)); err != nil {
			break
		}
	}
	if len(c.levels[initial].heard) > maxPieces {
		t.Errorf("%d empty pieces are kept", len(c.levels[initial].heard))
	}

	c = begun(t)
	_, write, _ := initialKeys(c.first)
	read := 0
	for err = nil; err == nil && read < 5*maxPackets; read++ {
		err = c.hear(seal(write, typeInitial, c.ours, []byte("server"), nil, uint64(3*read), []byte{framePing, 0, 0, 0}))
	}
	if read != maxPackets+1 {
		t.Errorf("%d packets are read", read)
	}
	if n := len(acknowledge(c.levels[initial].seen)); n > 300 {
		t.Errorf("an acknowledgement of %d gaps takes %d bytes", read, n)
	}
}

// deafEar is a socket that hears of a refusal when it is read, and counts what
// is written to it.
type deafEar struct {
	net.Conn
	wrote *int
}

func (d deafEar) Write(b []byte) (int, error)   { *d.wrote++; return len(b), nil }
func (deafEar) Read([]byte) (int, error)        { return 0, errors.New("connection refused") }
func (deafEar) SetReadDeadline(time.Time) error { return nil }
func (deafEar) Close() error                    { return nil }

// A refusal heard on a read is the one heard on a write, and a token is
// answered at once and not when patience has run out.
func TestARefusalAndATokenAreAnsweredAtOnce(t *testing.T) {
	wrote := 0
	p := &Prober{Dial: func(context.Context, string) (net.Conn, error) { return deafEar{wrote: &wrote}, nil }}
	if got := p.Probe(context.Background(), "example.com", netip.MustParseAddr("192.0.2.1")); got.Reason != "nothing takes UDP on port 443 there" {
		t.Errorf("a refusal reads %+v", got)
	}

	c := begun(t)
	wrote = 0
	c.socket = deafEar{wrote: &wrote}
	if err := c.hear(retryFor(long{to: c.first, from: c.ours})); err != nil || !c.retried || string(c.theirs) != "another" || string(c.token) != "a token" {
		t.Fatalf("a Retry was answered %v, to %q with %q", err, c.theirs, c.token)
	}
	if c.speak(); wrote < 2 {
		t.Errorf("the whole hello was not said again: %d datagrams", wrote)
	}
}

// An acknowledgement names every number that came and none that did not.
func TestAnAcknowledgementNamesTheGaps(t *testing.T) {
	// 9; then 6 and 5, past a gap of 8 and 7; then 2 to 0, past 4 and 3. A
	// gap is written as one less than it holds, and a range as well.
	want := []byte{frameAck, 9, 0, 2, 0, 1, 1, 1, 2}
	if got := acknowledge([]uint64{0, 1, 2, 5, 6, 9}); string(got) != string(want) {
		t.Errorf("it is written %v, want %v", got, want)
	}
	if got := acknowledge([]uint64{0}); string(got) != string([]byte{frameAck, 0, 0, 0, 0}) {
		t.Errorf("one number is written %v", got)
	}
}

// What is not for this client, or not sealed as it should be, changes nothing.
func TestAPacketFromSomebodyElseIsDropped(t *testing.T) {
	c := begun(t)
	_, write, _ := initialKeys(c.first)
	closing := []byte{frameClose, 0, 0, 0}
	good := seal(write, typeInitial, c.ours, []byte("server"), nil, 0, closing)
	broken := append([]byte(nil), good...)
	broken[len(broken)-1] ^= 1
	listed := append([]byte{0x80, 0, 0, 0, 0, 8}, c.ours...)
	listed = append(listed, 0)
	for name, b := range map[string][]byte{
		"another client's":               seal(write, typeInitial, []byte("somebody"), []byte("server"), nil, 0, closing),
		"one with a broken seal":         broken,
		"one sealed by the client":       seal(c.levels[initial].write, typeInitial, c.ours, []byte("server"), nil, 0, closing),
		"a Retry that does not hold":     append(append([]byte{0xF0, 0, 0, 0, 1, 8}, c.ours...), make([]byte, 40)...),
		"a list with this version on it": binary.BigEndian.AppendUint32(append([]byte(nil), listed...), version1),
		"noise":                          make([]byte, 1200),
	} {
		if err := c.hear(b); err != nil || c.out.Answered || c.retried {
			t.Errorf("%s was heard: %v, %+v", name, err, c.out)
		}
	}
	if err := c.hear(good); err == nil || c.out.Reason != "the server ended the handshake" {
		t.Errorf("the server's own was not: %v, %+v", err, c.out)
	}

	// And once a server has answered, neither a list of versions nor a Retry
	// is believed: neither is sealed with anything secret.
	c = begun(t)
	c.out.Answered = true
	_ = c.hear(binary.BigEndian.AppendUint32(append([]byte(nil), append(append([]byte{0x80, 0, 0, 0, 0, 8}, c.ours...), 0)...), 0x6b3343cf))
	if c.out.OtherVersions {
		t.Error("a list of versions was believed after an answer")
	}
	_ = c.hear(retryFor(long{to: c.first, from: c.ours}))
	if c.retried {
		t.Error("a Retry was believed after an answer")
	}
}

func FuzzHear(f *testing.F) {
	f.Add(standard(f, "server"), false)
	f.Add(standard(f, "retry"), false)
	f.Add(standard(f, "server-payload"), true)
	f.Add([]byte{frameCrypto, 0, 4, 2, 0, 0, 0}, true)
	f.Fuzz(func(t *testing.T, b []byte, opened bool) {
		c := begun(t)
		if opened {
			// As what a server that holds the keys put in its first packet.
			c.levels[initial].seen = []uint64{0}
			_ = c.frames(initial, b)
		} else {
			_ = c.hear(b)
		}
		c.speak()
	})
}
