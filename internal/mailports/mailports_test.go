package mailports

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

const host = "mail.example.test"

// identity is a certificate for the names given, and the store that trusts it.
func identity(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// server is a mail server of one protocol: what it greets with, what it
// answers each command with, and whether it goes on to encrypt.
type server struct {
	greeting string
	answers  map[string]string // by the command's last word, or the whole of a one-word command

	mu    sync.Mutex
	heard []string
	done  sync.WaitGroup
}

func (s *server) commands() []string {
	s.done.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.heard)
}

// serve talks, and encrypts after an answer to STARTTLS or STLS that agreed,
// or at once where implicit.
func (s *server) serve(conn net.Conn, cfg *tls.Config, implicit bool) {
	defer s.done.Done()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	secure := func() bool {
		c := tls.Server(conn, cfg)
		if c.Handshake() != nil {
			return false
		}
		conn = c
		return true
	}
	if implicit && !secure() {
		return
	}
	if _, err := io.WriteString(conn, s.greeting); err != nil {
		return
	}
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimRight(line, "\r\n")
		s.mu.Lock()
		s.heard = append(s.heard, command)
		s.mu.Unlock()
		words := strings.Fields(command)
		if len(words) == 0 {
			return
		}
		key := words[len(words)-1]
		if words[0] == "EHLO" {
			key = "EHLO"
		}
		answer, ok := s.answers[key]
		if !ok {
			return
		}
		_, _ = io.WriteString(conn, answer)
		begins := (key == "STARTTLS" || key == "STLS") && (strings.HasPrefix(answer, "220") || strings.HasPrefix(answer, "+OK") || strings.Contains(answer, " OK"))
		if begins {
			if !secure() {
				return
			}
			r = bufio.NewReader(conn)
		}
	}
}

// network answers each port with its server, and refuses the rest.
type network struct {
	servers map[string]*server
	cfg     *tls.Config

	mu     sync.Mutex
	dialed []string
}

func (n *network) dial(_ context.Context, _, address string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, address)
	n.mu.Unlock()
	_, port, _ := net.SplitHostPort(address)
	s, ok := n.servers[port]
	if !ok {
		return nil, errors.New("connection refused")
	}
	client, far := net.Pipe()
	s.done.Add(1)
	go s.serve(far, n.cfg, port == "465" || port == "993" || port == "995")
	return client, nil
}

const (
	imapGreeting = "* OK [CAPABILITY IMAP4rev1 LITERAL+] ready\r\n"
	popGreeting  = "+OK ready\r\n"
	smtpGreeting = "220 mail.example.test ESMTP\r\n"
)

func imap(capability string) *server {
	return &server{greeting: imapGreeting, answers: map[string]string{
		"CAPABILITY": "* CAPABILITY " + capability + "\r\np1 OK done\r\n", "STARTTLS": "p2 OK begin\r\n"}}
}

func pop3(capa string) *server {
	return &server{greeting: popGreeting, answers: map[string]string{
		"CAPA": "+OK\r\n" + strings.ReplaceAll(capa, "|", "\r\n") + "\r\n.\r\n", "STLS": "+OK begin\r\n"}}
}

func smtp(ehlo string) *server {
	lines := strings.Split("250-mail.example.test|"+ehlo, "|")
	for i := range lines {
		if i > 0 && i < len(lines)-1 {
			lines[i] = "250-" + lines[i]
		} else if i > 0 {
			lines[i] = "250 " + lines[i]
		}
	}
	return &server{greeting: smtpGreeting, answers: map[string]string{
		"EHLO": strings.Join(lines, "\r\n") + "\r\n", "STARTTLS": "220 go\r\n"}}
}

func probe(t *testing.T, n *network, roots *x509.CertPool) map[string]Answer {
	t.Helper()
	out := map[string]Answer{}
	list := (&Prober{Dial: n.dial, Roots: roots, HeloName: "scan.example.test", Timeout: time.Second}).Probe(context.Background(), host+".")
	for i, a := range list {
		if a.Service != Services[i] {
			t.Errorf("answer %d is for %+v, want %+v", i, a.Service, Services[i])
		}
		out[a.Port] = a
	}
	return out
}

// A server set up as RFC 8314 has it: encrypted on all six ports, a valid
// certificate, and no password taken before encryption. Nothing sent to it is
// a sign-in, and each of the six ports is asked once and no other.
func TestAServerSetUpAsTheStandardHasIt(t *testing.T) {
	cert, roots := identity(t, host)
	n := &network{cfg: &tls.Config{Certificates: []tls.Certificate{cert}}, servers: map[string]*server{
		"465": {greeting: smtpGreeting}, "993": {greeting: imapGreeting}, "995": {greeting: popGreeting},
		"587": smtp("STARTTLS|8BITMIME"),
		"143": imap("IMAP4rev1 STARTTLS LOGINDISABLED"),
		"110": pop3("TOP|UIDL|STLS|SASL"),
	}}
	got := probe(t, n, roots)
	for port, a := range got {
		if !a.Open || !a.Measured || !a.Offered || !a.Encrypted || a.Version != "TLS 1.3" || !a.Trusted || !a.NameMatches || a.ClearSignIn || a.Expires.IsZero() || a.Reason != "" {
			t.Errorf("%s: %+v", port, a)
		}
	}
	slices.Sort(n.dialed)
	if want := []string{host + ":110", host + ":143", host + ":465", host + ":587", host + ":993", host + ":995"}; !slices.Equal(n.dialed, want) {
		t.Errorf("connected to %v, want %v", n.dialed, want)
	}
	said := map[string][]string{
		"587": {"EHLO scan.example.test", "STARTTLS", "QUIT"},
		"143": {"p1 CAPABILITY", "p2 STARTTLS", "p9 LOGOUT"},
		"110": {"CAPA", "STLS", "QUIT"},
		"465": {"QUIT"}, "993": {"p9 LOGOUT"}, "995": {"QUIT"},
	}
	for port, want := range said {
		if heard := n.servers[port].commands(); !slices.Equal(heard, want) {
			t.Errorf("%s was sent %q, want %q", port, heard, want)
		}
	}
}

// What a server offers before encryption is read from its own words, however
// they are written: a password taken as it is, encryption not offered, or a
// port that does not say.
func TestWhatIsOfferedBeforeEncryption(t *testing.T) {
	cert, roots := identity(t, host)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	for _, c := range []struct {
		name, port             string
		server                 *server
		measured, offered, clr bool
	}{
		{"IMAP that takes LOGIN", "143", imap("IMAP4rev1 STARTTLS"), true, true, true},
		{"IMAP that takes PLAIN and not LOGIN", "143", imap("IMAP4rev1 STARTTLS LOGINDISABLED AUTH=PLAIN"), true, true, true},
		{"IMAP in small letters", "143", imap("imap4rev1 starttls logindisabled"), true, true, false},
		{"IMAP with a challenge alone", "143", imap("IMAP4rev1 STARTTLS LOGINDISABLED AUTH=SCRAM-SHA-256"), true, true, false},
		{"IMAP with no encryption", "143", imap("IMAP4rev1 AUTH=PLAIN"), true, false, true},
		{"IMAP with no encryption and no sign-in", "143", imap("IMAP4rev1 LOGINDISABLED"), true, false, false},
		{"IMAP that refuses", "143", &server{greeting: "* BYE no\r\n", answers: imap("IMAP4rev1 STARTTLS").answers}, false, false, false},
		{"IMAP that does not say", "143", &server{greeting: imapGreeting, answers: map[string]string{"CAPABILITY": "p1 BAD what\r\n"}}, false, false, false},
		{"IMAP that says nothing in it", "143", &server{greeting: imapGreeting, answers: map[string]string{"CAPABILITY": "p1 OK\r\n"}}, false, false, false},
		{"IMAP that says and then refuses", "143", &server{greeting: imapGreeting, answers: map[string]string{
			"CAPABILITY": "* CAPABILITY IMAP4rev1 STARTTLS\r\np1 NO\r\n", "STARTTLS": "p2 OK\r\n"}}, false, false, false},
		{"IMAP that goes back on it", "143", &server{greeting: imapGreeting, answers: map[string]string{
			"CAPABILITY": "* CAPABILITY IMAP4rev1 STARTTLS\r\np1 OK\r\n", "STARTTLS": "p2 NO not now\r\n"}}, false, false, true},

		{"POP3 that takes USER", "110", pop3("TOP|USER|STLS"), true, true, true},
		{"POP3 that takes PLAIN", "110", pop3("STLS|SASL SCRAM-SHA-256 PLAIN"), true, true, true},
		{"POP3 with a challenge alone", "110", pop3("STLS|SASL SCRAM-SHA-256"), true, true, false},
		{"POP3 with no encryption", "110", pop3("USER|UIDL"), true, false, true},
		{"POP3 that has no CAPA", "110", &server{greeting: popGreeting, answers: map[string]string{"CAPA": "-ERR what\r\n"}}, false, false, false},
		{"POP3 that stops halfway", "110", &server{greeting: popGreeting, answers: map[string]string{"CAPA": "+OK\r\nUSER\r\n"}}, false, false, false},
		{"POP3 that goes back on it", "110", &server{greeting: popGreeting, answers: map[string]string{"CAPA": "+OK\r\nSTLS\r\n.\r\n", "STLS": "-ERR no\r\n"}}, false, false, false},
		{"POP3 that refuses", "110", &server{greeting: "-ERR busy\r\n"}, false, false, false},

		{"sending that takes a password", "587", smtp("STARTTLS|AUTH PLAIN LOGIN"), true, true, true},
		{"sending with a challenge alone", "587", smtp("STARTTLS|AUTH CRAM-MD5"), true, true, false},
		{"sending with no encryption", "587", smtp("AUTH LOGIN|8BITMIME"), true, false, true},
	} {
		n := &network{cfg: cfg, servers: map[string]*server{c.port: c.server}}
		a := probe(t, n, roots)[c.port]
		if !a.Open || a.Measured != c.measured || a.Offered != c.offered || a.ClearSignIn != c.clr {
			t.Errorf("%s: %+v", c.name, a)
		}
		if a.Measured == (a.Reason != "") {
			t.Errorf("%s: measured %t, and the reason is %q", c.name, a.Measured, a.Reason)
		}
		if a.Encrypted != (c.measured && c.offered) {
			t.Errorf("%s: encrypted %t", c.name, a.Encrypted)
		}
		for _, line := range c.server.commands() {
			for _, never := range []string{"LOGIN ", "AUTHENTICATE", "AUTH", "USER", "PASS"} {
				if strings.Contains(line, never) {
					t.Errorf("%s was sent %q", c.name, line)
				}
			}
		}
	}
}

// A port that refuses, and a certificate for another name or from nobody
// trusted, are each said as what they are.
func TestAClosedPortAndABadCertificateAreSaid(t *testing.T) {
	cert, roots := identity(t, "other.example.test")
	n := &network{cfg: &tls.Config{Certificates: []tls.Certificate{cert}}, servers: map[string]*server{"993": {greeting: imapGreeting}}}
	got := probe(t, n, roots)
	for _, port := range []string{"465", "587", "143", "995", "110"} {
		if a := got[port]; a.Open || a.Measured || a.Reason == "" {
			t.Errorf("a closed port %s: %+v", port, a)
		}
	}
	if a := got["993"]; !a.Encrypted || !a.Trusted || a.NameMatches {
		t.Errorf("a certificate for another name: %+v", a)
	}
	_, strangers := identity(t, host)
	n.servers["993"] = &server{greeting: imapGreeting}
	if a := probe(t, n, strangers)["993"]; !a.Encrypted || a.Trusted || a.CertificateReason == "" {
		t.Errorf("a certificate from nobody trusted: %+v", a)
	}
	// What answers and does not speak TLS where TLS begins.
	n.servers["993"] = &server{greeting: imapGreeting}
	plain := func(ctx context.Context, network, address string) (net.Conn, error) {
		if !strings.HasSuffix(address, ":993") {
			return nil, errors.New("refused")
		}
		client, far := net.Pipe()
		go func() {
			defer far.Close()
			_, _ = io.WriteString(far, imapGreeting)
		}()
		return client, nil
	}
	a := (&Prober{Dial: plain, Roots: roots, Timeout: time.Second}).Probe(context.Background(), host)[2]
	if !a.Open || a.Measured || a.Offered || a.Encrypted || a.Reason == "" {
		t.Errorf("a port that speaks no TLS: %+v", a)
	}
}

// Bytes that arrive before encryption begins are never read as though they
// came over it.
func TestNothingFromBeforeEncryptionIsKept(t *testing.T) {
	cert, roots := identity(t, host)
	for port, s := range map[string]*server{
		"143": {greeting: imapGreeting, answers: map[string]string{
			"CAPABILITY": "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\np1 OK\r\n", "STARTTLS": "p2 OK\r\n* CAPABILITY AUTH=PLAIN\r\n"}},
		"110": {greeting: popGreeting, answers: map[string]string{"CAPA": "+OK\r\nSTLS\r\n.\r\n", "STLS": "+OK\r\n+OK injected\r\n"}},
	} {
		n := &network{cfg: &tls.Config{Certificates: []tls.Certificate{cert}}, servers: map[string]*server{port: s}}
		if a := probe(t, n, roots)[port]; a.Encrypted || !strings.Contains(a.Reason, "before the encrypted connection began") {
			t.Errorf("%s: %+v", port, a)
		}
	}
}

// A server cannot make the reader go on for ever, or hold more than a line.
func TestWhatAServerSendsIsBounded(t *testing.T) {
	_, roots := identity(t, host)
	for name, s := range map[string]*server{
		"a line with no end": {greeting: "* OK " + strings.Repeat("x", 3*maxLine)},
		"lines with no end":  {greeting: imapGreeting, answers: map[string]string{"CAPABILITY": strings.Repeat("* OK more\r\n", 5*maxLines)}},
	} {
		n := &network{servers: map[string]*server{"143": s}}
		started := time.Now()
		if a := probe(t, n, roots)["143"]; a.Measured || a.Reason == "" {
			t.Errorf("%s: %+v", name, a)
		}
		if took := time.Since(started); took > 700*time.Millisecond {
			t.Errorf("%s was read for %s", name, took)
		}
	}
}

// Left to itself the prober connects through the guard, each time with the
// one port it is asking allowed and no other.
func TestTheDefaultDiallerAllowsTheOnePortAlone(t *testing.T) {
	for _, s := range Services {
		d := (&Prober{}).dialer(s.Port)
		if !slices.Equal(d.AllowedPorts, []string{s.Port}) {
			t.Errorf("asking %s, the dialler may reach %v", s.Port, d.AllowedPorts)
		}
	}
	for _, a := range (&Prober{Timeout: 2 * time.Second}).Probe(context.Background(), "127.0.0.1") {
		if a.Open || a.Measured {
			t.Errorf("%s: this machine itself was reached: %+v", a.Port, a)
		}
	}
	_, err := (&Prober{}).dialer("993").DialContext(context.Background(), "tcp", "192.0.2.1:22")
	if !errors.Is(err, safedial.ErrBlocked) {
		t.Errorf("another port: %v, want it refused", err)
	}
}

// addressed is a connection between two addresses.
type addressed struct {
	net.Conn
	local, remote string
}

func (a addressed) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(a.local), Port: 40000}
}
func (a addressed) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(a.remote), Port: 143}
}

// A server takes a password without encryption from itself, whatever it says
// to others (Dovecot, asked on 2026-12-27), so a scan that ran on it does not
// report that it does. From anywhere else the same words are reported.
func TestWhatAServerAllowsItselfIsNotReported(t *testing.T) {
	cert, roots := identity(t, host)
	for port, make := range map[string]func() *server{
		"143": func() *server { return imap("IMAP4rev1 STARTTLS AUTH=PLAIN") },
		"110": func() *server { return pop3("USER|STLS") },
		"587": func() *server { return smtp("STARTTLS|AUTH PLAIN") },
	} {
		for local, clear := range map[string]bool{"203.0.113.5": false, "198.51.100.7": true} {
			n := &network{cfg: &tls.Config{Certificates: []tls.Certificate{cert}}, servers: map[string]*server{port: make()}}
			p := &Prober{Roots: roots, HeloName: "scan.example.test", Timeout: time.Second, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := n.dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return addressed{c, local, "203.0.113.5"}, nil
			}}
			for _, a := range p.Probe(context.Background(), host) {
				if a.Port == port && (a.ClearSignIn != clear || a.OnThisMachine == clear || !a.Encrypted) {
					t.Errorf("%s asked from %s: %+v", port, local, a)
				}
			}
		}
	}
}
