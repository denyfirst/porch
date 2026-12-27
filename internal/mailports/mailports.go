// Package mailports asks a domain's own mail server what it offers the people
// who read and send mail through it: on the six ports a mail program connects
// to, whether the connection is encrypted, with what certificate, and whether
// a password may be sent before it is.
//
// # What is said, and nothing more
//
// One connection to each port, all six at once. On 465, 993 and 995 a TLS
// handshake, which is how those ports begin (RFC 8314). On 587 the SMTP
// conversation internal/smtptls has with an exchanger; on 143 the greeting,
// CAPABILITY and STARTTLS (RFC 9051); on 110 the greeting, CAPA and STLS (RFC
// 2449, RFC 2595). Then goodbye. Each asks the server what it offers, which is
// what a mail program asks before it does anything else.
//
// No user name, no password and no sign-in is ever sent, so nothing is learnt
// of any account and nothing counts as a failed one. A server's log shows a
// client that connected and left without signing in.
//
// Six ports and not a sweep: the ones the standards name for this, at a host
// the domain itself names, and only one inside the domain (internal/mailscan).
//
// # What is read
//
// Of what a server says, only whether a few words of its protocol are in it.
// Its greeting and its capabilities are its own text and are not kept.
package mailports

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
	"github.com/denyfirst/porch/internal/smtptls"
)

// Service is one port a mail program connects to.
type Service struct {
	Port string

	// Name is what the port is for, as a report says it.
	Name string

	// Implicit is TLS from the first byte. Elsewhere encryption is asked for
	// in the conversation.
	Implicit bool
}

// Services are the six, in the order a report lists them: for sending, for
// reading with IMAP and for reading with POP3, the encrypted one first.
var Services = []Service{
	{"465", "Sending", true},
	{"587", "Sending", false},
	{"993", "IMAP", true},
	{"143", "IMAP", false},
	{"995", "POP3", true},
	{"110", "POP3", false},
}

// Answer is what one port answered.
type Answer struct {
	Service

	// Open is a connection having opened. Not open is a port that refused or
	// did not answer from here, which a report says and grades neither way.
	Open bool

	// Measured is that what the port offers was established. Without it,
	// Offered false is silence and not a server without encryption (R4).
	Measured bool

	// Offered is encryption being offered, and Encrypted a TLS connection
	// having been negotiated.
	Offered   bool
	Encrypted bool

	Version           string
	Trusted           bool
	NameMatches       bool
	CertificateReason string
	Expires           time.Time

	// ClearSignIn is the server saying, before encryption, that a mail
	// program may sign in with its password as it is. Never true where
	// OnThisMachine is: a server says that to itself whatever it says to
	// others, so there it was not established (smtptls.SameMachine).
	ClearSignIn   bool
	OnThisMachine bool

	// Reason says why something was not measured, as a phrase.
	Reason string
}

const (
	// connectTimeout bounds opening one connection, and talkTimeout a whole
	// conversation, the connection included. The ports are asked at once, so
	// a host that answers on none costs one connectTimeout and not six.
	connectTimeout = 6 * time.Second
	talkTimeout    = 12 * time.Second

	// maxLine and maxLines bound what a server can make this program read: a
	// capability list is a few hundred bytes on one line.
	maxLine  = 8 << 10
	maxLines = 64
)

// Prober asks one host. The zero value is usable.
type Prober struct {
	// Dial opens the connection. Nil selects safedial with the port asked
	// alone, which refuses private, loopback and reserved destinations.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// Roots is the store a certificate is judged against. Nil is the system's.
	Roots *x509.CertPool

	// HeloName is the name given with EHLO on 587; see internal/smtptls.
	HeloName string

	// Now supplies the time a certificate is judged at. Nil is time.Now.
	Now func() time.Time

	// Timeout bounds one conversation. Zero is twelve seconds.
	Timeout time.Duration
}

// Probe asks each of Services at one host, all at once, and returns an answer
// for each in the same order.
//
// Never an error: a port that could not be measured is an answer carrying the
// reason (R4).
func (p *Prober) Probe(ctx context.Context, host string) []Answer {
	host = strings.TrimSuffix(host, ".")
	out := make([]Answer, len(Services))
	var wg sync.WaitGroup
	for i, s := range Services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = p.ask(ctx, host, s)
		}()
	}
	wg.Wait()
	return out
}

func (p *Prober) ask(ctx context.Context, host string, s Service) Answer {
	if s.Port == smtptls.SubmissionPort {
		return p.submission(ctx, host, s)
	}

	out := Answer{Service: s}
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()

	conn, err := p.dial(s.Port)(ctx, "tcp", net.JoinHostPort(host, s.Port))
	if err != nil {
		out.Reason = smtptls.NotOpened
		if errors.Is(err, safedial.ErrBlocked) {
			out.Reason = "not a destination Porch connects to"
		}
		return out
	}
	defer func() { _ = conn.Close() }()
	out.Open = true
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if s.Implicit {
		out.Offered = true
		if p.handshake(ctx, conn, host, &out) != nil {
			out.Offered = false
			out.Reason = "the port answers and no encrypted connection could be negotiated with this client"
			return out
		}
		out.Measured = true
		return out
	}

	out.OnThisMachine = smtptls.SameMachine(conn)
	t := &talk{conn: conn, r: bufio.NewReaderSize(conn, maxLine)}
	begin := t.imap
	if s.Name == "POP3" {
		begin = t.pop3
	}
	reason := begin(&out)
	out.ClearSignIn = out.ClearSignIn && !out.OnThisMachine
	if reason != "" {
		out.Reason = reason
		return out
	}
	out.Measured = true
	if !out.Offered {
		return out
	}
	if t.r.Buffered() > 0 {
		// Bytes from before encryption began would be read as though they
		// came over it: the shape of something on the path adding its own.
		out.Reason = "the server sent more before the encrypted connection began, so nothing was negotiated over it"
		return out
	}
	if p.handshake(ctx, conn, host, &out) != nil {
		out.Reason = "encryption was offered and could not be negotiated with this client"
	}
	return out
}

// submission is the conversation an exchanger is held in, on 587.
func (p *Prober) submission(ctx context.Context, host string, s Service) Answer {
	r := (&smtptls.Prober{
		Submission: true, Dial: p.Dial, Roots: p.Roots, HeloName: p.HeloName, Now: p.Now, Timeout: p.timeout(),
	}).Probe(ctx, host)
	out := Answer{
		Service: s, Open: r.Reason != smtptls.NotOpened, Measured: r.Measured,
		Offered: r.Offered, Encrypted: r.Upgraded, Version: r.Version,
		Trusted: r.Trusted, NameMatches: r.NameMatches, CertificateReason: r.CertificateReason,
		Reason: r.Reason, OnThisMachine: r.OnThisMachine,
	}
	if len(r.Chain) > 0 {
		out.Expires = r.Chain[0].NotAfter
	}
	for _, m := range r.ClearAuthMechanisms {
		out.ClearSignIn = out.ClearSignIn || slices.Contains(clearMechanisms, m)
	}
	out.ClearSignIn = out.ClearSignIn && !out.OnThisMachine
	return out
}

// clearMechanisms are the SASL mechanisms that send a password, or a token as
// good as one, as it is.
var clearMechanisms = []string{"PLAIN", "LOGIN", "XOAUTH2", "OAUTHBEARER"}

// handshake negotiates TLS over conn and says what came of it.
func (p *Prober) handshake(ctx context.Context, conn net.Conn, host string, out *Answer) error {
	// As in internal/smtptls: the certificate is described rather than
	// trusted, and judged below against the deployment's own store, and an
	// old version is accepted because saying a server speaks nothing newer
	// takes speaking it.
	//
	// #nosec G402 -- deliberate: a mail server is measured, not trusted
	c := tls.Client(conn, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true,
		CurvePreferences:   smtptls.OfferedGroups,
	})
	if err := c.HandshakeContext(ctx); err != nil {
		return err
	}
	state := c.ConnectionState()
	out.Encrypted = true
	out.Version = smtptls.VersionName(state.Version)
	out.Trusted, out.NameMatches, out.CertificateReason = smtptls.Judge(state.PeerCertificates, host, p.Roots, p.now())
	if len(state.PeerCertificates) > 0 {
		out.Expires = state.PeerCertificates[0].NotAfter
	}
	// A server that encrypts from the first byte greets first, and is let
	// finish: the line is read and not kept. Then goodbye in the protocol's
	// own word, over the encrypted connection, and no answer waited for.
	if out.Implicit {
		_, _ = bufio.NewReaderSize(c, maxLine).ReadSlice('\n')
	}
	word := "QUIT\r\n"
	if out.Name == "IMAP" {
		word = "p9 LOGOUT\r\n"
	}
	_, _ = io.WriteString(c, word)
	_ = c.CloseWrite()
	return nil
}

// talk is one conversation in lines, before encryption.
type talk struct {
	conn net.Conn
	r    *bufio.Reader
}

func (t *talk) say(line string) { _, _ = io.WriteString(t.conn, line+"\r\n") }

// line reads one line, and false where there was none or it was too long.
func (t *talk) line() (string, bool) {
	b, err := t.r.ReadSlice('\n')
	if err != nil {
		return "", false
	}
	return strings.TrimRight(string(b), "\r\n"), true
}

// imap asks an IMAP server what it offers and, where that is encryption, asks
// for it. The reason it returns is why neither was established.
func (t *talk) imap(out *Answer) string {
	greeting, ok := t.line()
	if !ok {
		return "the server sent no greeting that could be read"
	}
	if !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		// "* PREAUTH" is a session already signed in and "* BYE" a refusal;
		// neither is one a program begins.
		t.say("p1 LOGOUT")
		return "the server answered with a refusal, or with something that is not IMAP"
	}
	t.say("p1 CAPABILITY")
	words := map[string]bool{}
	answered := t.until("P1", func(fields []string) {
		if len(fields) > 1 && fields[0] == "*" && fields[1] == "CAPABILITY" {
			for _, w := range fields[2:] {
				words[w] = true
			}
		}
	})
	if !answered || len(words) == 0 {
		t.say("p2 LOGOUT")
		return "the server did not say what it offers"
	}

	// RFC 9051, 6.2.3: a server that does not take a password as it is says
	// LOGINDISABLED. One that does not say it takes the LOGIN command.
	out.ClearSignIn = !words["LOGINDISABLED"]
	for _, m := range clearMechanisms {
		out.ClearSignIn = out.ClearSignIn || words["AUTH="+m]
	}
	if !words["STARTTLS"] {
		t.say("p2 LOGOUT")
		return ""
	}
	t.say("p2 STARTTLS")
	if !t.until("P2", func([]string) {}) {
		return "the server offered encryption and did not begin it when asked"
	}
	out.Offered = true
	return ""
}

// until reads an IMAP server's lines, each in capitals and split into words,
// to the one that ends the command tagged tag, and says whether that was OK.
func (t *talk) until(tag string, each func(fields []string)) bool {
	for range maxLines {
		line, ok := t.line()
		if !ok {
			return false
		}
		fields := strings.Fields(strings.ToUpper(line))
		if len(fields) > 0 && fields[0] == tag {
			return len(fields) > 1 && fields[1] == "OK"
		}
		each(fields)
	}
	return false
}

// pop3 is imap for a POP3 server.
func (t *talk) pop3(out *Answer) string {
	greeting, ok := t.line()
	if !ok {
		return "the server sent no greeting that could be read"
	}
	if !strings.HasPrefix(greeting, "+OK") {
		t.say("QUIT")
		return "the server answered with a refusal, or with something that is not POP3"
	}
	t.say("CAPA")
	if line, ok := t.line(); !ok || !strings.HasPrefix(line, "+OK") {
		t.say("QUIT")
		return "the server does not say what it offers"
	}
	starts, ended := false, false
	for range maxLines {
		line, ok := t.line()
		if !ok {
			break
		}
		if line == "." {
			ended = true
			break
		}
		fields := strings.Fields(strings.ToUpper(line))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "STLS":
			starts = true
		case "USER":
			out.ClearSignIn = true
		case "SASL":
			for _, m := range fields[1:] {
				out.ClearSignIn = out.ClearSignIn || slices.Contains(clearMechanisms, m)
			}
		}
	}
	if !ended {
		out.ClearSignIn = false
		return "the server did not say what it offers"
	}
	if !starts {
		t.say("QUIT")
		return ""
	}
	t.say("STLS")
	if line, ok := t.line(); ok && strings.HasPrefix(line, "+OK") {
		out.Offered = true
		return ""
	}
	return "the server offered encryption and did not begin it when asked"
}

func (p *Prober) dial(port string) func(context.Context, string, string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial
	}
	return p.dialer(port).DialContext
}

// dialer is the guarded dialler a nil Dial selects: the one port alone.
func (p *Prober) dialer(port string) *safedial.Dialer {
	return &safedial.Dialer{
		Timeout:      connectTimeout,
		TotalTimeout: p.timeout(),
		AllowedPorts: []string{port},
	}
}

func (p *Prober) timeout() time.Duration {
	if p.Timeout > 0 {
		return p.Timeout
	}
	return talkTimeout
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}
