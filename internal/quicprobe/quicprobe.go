// Package quicprobe makes one QUIC handshake with a server, as a browser about
// to speak HTTP/3 makes it, and says what came back.
//
// # Why
//
// HTTP/3 is another door to the same site: another protocol, on UDP port 443,
// often another program, with a certificate of its own to renew. Every other
// look at a site's transport goes in by TCP. A browser that has been told of
// HTTP/3 does not, so what it meets there can be an old certificate or a key
// exchange without post-quantum protection, with nothing to show it.
//
// # What it sends
//
// The packets of one handshake: a hello, padded as the standard asks, the
// acknowledgements, and a packet that says the client is leaving. No request
// and no stream. At most three copies of the hello are sent where nothing comes
// back, which is what a lost packet needs, and a server that is silent is a
// server or a network between that does not answer UDP from here: the two look
// the same and are said as one (R4).
//
// # Written here
//
// The standard library makes the TLS part of a QUIC handshake and leaves the
// packets to the caller, and this project takes no dependency. What is here is
// a handshake's worth: long headers, six frames, no streams, no migration, no
// key updates. The server's words are bounded in number and in size, and what
// does not parse is dropped, since anybody can send a datagram.
package quicprobe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

const (
	// Port is the only one asked.
	Port = "443"

	// smallest is the least a client's first datagrams may hold (RFC 9000,
	// section 14.1), and the most this sends in one.
	smallest = 1200

	// maxDatagrams and maxHello bound what one server can make this read.
	maxDatagrams = 256
	maxPackets   = 1024
	maxHello     = 128 << 10

	// maxPieces bounds how much of it may wait for what comes before it, and
	// maxRanges how many gaps one acknowledgement names. Whoever writes the
	// packets could otherwise make each of them cost more than the last.
	maxPieces = 64
	maxRanges = 32

	// patience is how long a silence is waited out before the last word is
	// said again, doubling, and tries how many times it is said.
	patience = 400 * time.Millisecond
	tries    = 3

	defaultTimeout = 5 * time.Second
)

// Result is what one handshake established.
type Result struct {
	// Answered is a packet having come back that only a QUIC server that read
	// ours could have written.
	Answered bool

	// OtherVersions is a server that speaks QUIC and not version 1.
	OtherVersions bool

	// NotHTTP3 is a server that speaks QUIC and refused HTTP/3 on it.
	NotHTTP3 bool

	// Complete is the handshake having finished, the certificate's key having
	// signed it. Group is the key exchange the server chose, and Certificates
	// what it presented, both only then.
	Complete     bool
	Group        tls.CurveID
	Certificates []*x509.Certificate

	// Reason says why it did not finish, in this project's own words.
	Reason string
}

// Prober makes the handshake.
type Prober struct {
	// Dial opens a UDP socket to one address. Nil selects safedial, which
	// refuses private, loopback and reserved destinations.
	Dial func(ctx context.Context, address string) (net.Conn, error)

	// Timeout bounds the whole handshake. Zero means five seconds.
	Timeout time.Duration
}

// Probe makes one handshake with the server at an address, for a host.
func (p *Prober) Probe(ctx context.Context, host string, address netip.Addr) Result {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dial := p.Dial
	if dial == nil {
		dial = (&safedial.Dialer{Timeout: timeout, AllowedPorts: []string{Port}}).DialUDP
	}
	socket, err := dial(ctx, net.JoinHostPort(address.String(), Port))
	if err != nil {
		return Result{Reason: "the address could not be asked over UDP"}
	}
	defer socket.Close()

	c, err := newConn(socket, host)
	if err != nil {
		return Result{Reason: "the handshake could not be begun"}
	}
	defer c.tls.Close()
	return c.run(ctx)
}

// The levels a handshake's packets are protected at. The third, for what comes
// after it, is never written and never opened.
const (
	initial = iota
	handshake
	levels
)

// level is one of the two, each with packets numbered and keyed apart.
type level struct {
	read, write *keys

	// sent is the next number to write, seen every number read, in order, and
	// owed whether one of those has yet to be acknowledged.
	sent uint64
	seen []uint64
	owed bool

	// said is everything TLS has given to send at this level, and next how
	// much of it has been.
	said []byte
	next int

	// heard is what came out of order, and at how much has been handed to TLS.
	heard map[uint64][]byte
	at    uint64
	kept  int
}

type conn struct {
	socket net.Conn
	tls    *tls.QUICConn

	// theirs and ours are the connection identifiers, and first the one the
	// first packets' keys are made from.
	theirs, ours, first []byte

	token   []byte
	retried bool

	levels [levels]level
	out    Result
	done   bool

	// packets is how many have been read, whole and sealed as they should be.
	packets int

	// refused is the host, or a network on the way, having said that nothing
	// takes UDP there. A socket hears that on whatever it does next, a write
	// as well as a read.
	refused bool
}

func newConn(socket net.Conn, host string) (*conn, error) {
	c := &conn{socket: socket, theirs: make([]byte, 8), ours: make([]byte, 8)}
	for _, id := range [][]byte{c.theirs, c.ours} {
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
	}
	for i := range c.levels {
		c.levels[i].heard = map[uint64][]byte{}
	}
	if err := c.keyInitial(); err != nil {
		return nil, err
	}
	c.tls = tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: host,
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
		// The certificate is read and judged by the caller, by the rules that
		// judge every other one (internal/certinfo); a handshake that stopped
		// at a bad certificate would be one that never saw it.
		InsecureSkipVerify: true, // #nosec G402 -- see above
	}})
	c.tls.SetTransportParameters(parameters(c.ours))
	return c, nil
}

// parameters are what a client has to say of itself (RFC 9000, section 18.2):
// its own identifier, and that it will read nothing: no stream is allowed the
// server, and every limit left out is zero.
func parameters(ours []byte) []byte {
	const (
		maxIdleTimeout  = 0x01
		initialSourceID = 0x0f
	)
	out := appendVarint(nil, maxIdleTimeout)
	idle := appendVarint(nil, 5000)
	out = append(appendVarint(out, uint64(len(idle))), idle...)
	out = appendVarint(out, initialSourceID)
	return append(appendVarint(out, uint64(len(ours))), ours...)
}

func (c *conn) keyInitial() error {
	c.first = c.theirs
	write, read, err := initialKeys(c.first)
	if err != nil {
		return err
	}
	c.levels[initial].write, c.levels[initial].read = write, read
	return nil
}

// run is the handshake: say what there is to say, wait for a datagram, hand
// what it held to TLS, until TLS is done or the time is.
func (c *conn) run(ctx context.Context) Result {
	if err := c.tls.Start(ctx); err != nil {
		c.out.Reason = "the handshake could not be begun"
		return c.out
	}
	if err := c.pump(); err != nil {
		return c.end(err)
	}
	c.speak()

	deadline, _ := ctx.Deadline()
	wait, said := patience, 1
	buffer := make([]byte, 64<<10)
	for read := 0; read < maxDatagrams && !c.refused; {
		until := time.Now().Add(wait)
		if until.After(deadline) {
			until = deadline
		}
		_ = c.socket.SetReadDeadline(until)
		n, err := c.socket.Read(buffer)
		if err != nil {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				c.refused = true
				continue
			}
			if !time.Now().Before(deadline) || said >= tries {
				return c.end(nil)
			}
			c.again()
			wait *= 2
			said++
			continue
		}
		read++
		if err := c.hear(buffer[:n]); err != nil {
			return c.end(err)
		}
		// Said before leaving, so that the server sees a handshake that ended
		// and not one that was broken off.
		c.speak()
		if c.done {
			return c.end(nil)
		}
	}
	return c.end(nil)
}

// end says goodbye where there is anybody to say it to, and what came of it.
func (c *conn) end(err error) Result {
	if c.out.Answered {
		c.leave()
	}
	if c.done {
		state := c.tls.ConnectionState()
		c.out.Complete = true
		c.out.Group = state.CurveID
		c.out.Certificates = state.PeerCertificates
		return c.out
	}
	if c.out.Reason == "" && !c.out.OtherVersions && !c.out.NotHTTP3 {
		switch {
		case errors.Is(err, errSuite):
			c.out.Reason = "the server chose a cipher this does not read packets with"
		case err != nil, c.out.Answered:
			c.out.Reason = "the handshake did not finish"
		case c.refused:
			c.out.Reason = "nothing takes UDP on port 443 there"
		default:
			c.out.Reason = "nothing came back"
		}
	}
	return c.out
}

// pump takes what TLS has to say and to be told, until it has nothing more.
func (c *conn) pump() error {
	at := func(l tls.QUICEncryptionLevel) *level {
		switch l {
		case tls.QUICEncryptionLevelInitial:
			return &c.levels[initial]
		case tls.QUICEncryptionLevelHandshake:
			return &c.levels[handshake]
		}
		return nil
	}
	for {
		e := c.tls.NextEvent()
		switch e.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			l := at(e.Level)
			if l == nil {
				continue
			}
			k, err := newKeys(e.Suite, e.Data)
			if err != nil {
				return err
			}
			if e.Kind == tls.QUICSetReadSecret {
				l.read = k
			} else {
				l.write = k
			}
		case tls.QUICWriteData:
			if l := at(e.Level); l != nil {
				l.said = append(l.said, e.Data...)
			}
		case tls.QUICHandshakeDone:
			c.done = true
		}
	}
}

// speak sends what each level has to say and has not said, and acknowledges
// what it has read.
func (c *conn) speak() {
	for i := range c.levels {
		l := &c.levels[i]
		if l.write == nil {
			continue
		}
		for l.owed || l.next < len(l.said) {
			var payload []byte
			if l.owed {
				payload = acknowledge(l.seen)
				l.owed = false
			}
			if l.next < len(l.said) {
				// What is left of the least a datagram holds, less the header,
				// its token, the seal and the frame's own numbers.
				room := smallest - len(payload) - len(c.token) - 80
				part := l.said[l.next:min(len(l.said), l.next+max(room, 1))]
				payload = appendVarint(append(payload, frameCrypto), uint64(l.next)) // #nosec G115 -- an offset
				payload = append(appendVarint(payload, uint64(len(part))), part...)
				l.next += len(part)
			}
			c.send(i, payload)
		}
	}
}

// again says the last thing once more, for a server that did not hear it: the
// hello until a server has answered, and after that that this is still here.
func (c *conn) again() {
	if l := &c.levels[handshake]; l.write != nil {
		l.next = 0
		c.speak()
		c.send(handshake, []byte{framePing})
		return
	}
	c.levels[initial].next = 0
	c.speak()
}

// send writes one packet in a datagram of its own.
func (c *conn) send(at int, payload []byte) {
	l := &c.levels[at]
	kind, token := byte(typeHandshake), []byte(nil)
	if at == initial {
		kind, token = typeInitial, c.token
		// Padded to the least, which is what keeps a server from being made
		// to send a stranger more than it was sent.
		overhead := len(seal(l.write, kind, c.theirs, c.ours, token, l.sent, payload)) - len(payload)
		if pad := smallest - overhead - len(payload); pad > 0 {
			payload = append(payload, make([]byte, pad)...)
		}
	}
	// The sample the header's protection is taken from has to be there.
	for len(payload) < 4 {
		payload = append(payload, framePadding)
	}
	if _, err := c.socket.Write(seal(l.write, kind, c.theirs, c.ours, token, l.sent, payload)); err != nil {
		c.refused = true
	}
	l.sent++
}

// leave closes the connection on the server's side too, so that it does not
// hold a place for a client that is gone.
func (c *conn) leave() {
	for _, at := range []int{handshake, initial} {
		if c.levels[at].write != nil {
			// No error, about no frame, with no words.
			c.send(at, []byte{frameClose, 0, 0, 0})
			return
		}
	}
}

// The frames that may travel in a handshake (RFC 9000, section 12.4).
const (
	framePadding = 0x00
	framePing    = 0x01
	frameAck     = 0x02
	frameAckECN  = 0x03
	frameCrypto  = 0x06
	frameClose   = 0x1c
)

// refusedProtocol is the error a server closes with where it speaks none of
// the protocols it was offered: TLS's alert 120 (RFC 9001, section 8.1).
const refusedProtocol = 0x0100 + 120

// hear reads one datagram, which may hold several packets.
func (c *conn) hear(b []byte) error {
	for len(b) > 0 {
		h, err := readLong(b)
		if err != nil {
			return nil
		}
		b = h.rest
		if string(h.to) != string(c.ours) {
			continue
		}
		switch {
		case h.version == 0:
			// A list of versions is not sealed. It counts only before anything
			// else came, and where the version asked for is not on it.
			if !c.out.Answered && !offers(h, version1) {
				c.out.Answered, c.out.OtherVersions = true, true
				return errMalformed
			}
			return nil
		case h.version != version1:
			return nil
		case h.kind == typeRetry:
			if err := c.retry(h); err != nil {
				return err
			}
			return nil
		}
		at := initial
		if h.kind == typeHandshake {
			at = handshake
		} else if h.kind != typeInitial {
			continue
		}
		if err := c.hearPacket(at, h); err != nil {
			return err
		}
	}
	return nil
}

func offers(h long, version uint32) bool {
	r := reader{b: h.packet, at: h.at}
	for r.more() {
		if v := r.bytes(4); len(v) == 4 && uint32(v[0])<<24|uint32(v[1])<<16|uint32(v[2])<<8|uint32(v[3]) == version {
			return true
		}
	}
	return false
}

// retry begins again with the token a server gave, which it does to see that
// this address is where the hello came from. Once, and before anything else.
func (c *conn) retry(h long) error {
	if c.retried || c.out.Answered || !h.retryHolds(c.first) || len(h.token) == 0 || len(h.token) > smallest/2 {
		return nil
	}
	c.retried = true
	c.token = append([]byte(nil), h.token...)
	c.theirs = append([]byte(nil), h.from...)
	c.levels[initial].next = 0
	return c.keyInitial()
}

func (c *conn) hearPacket(at int, h long) error {
	l := &c.levels[at]
	if l.read == nil {
		return nil
	}
	largest := int64(-1)
	if n := len(l.seen); n > 0 {
		largest = int64(l.seen[n-1]) // #nosec G115 -- a packet number is below 2^62
	}
	number, payload, err := h.open(l.read, largest)
	if err != nil {
		return nil
	}
	if c.packets++; c.packets > maxPackets {
		return errMalformed
	}
	place, again := slices.BinarySearch(l.seen, number)
	if again {
		// Said twice: what it held was read, and it was not told so.
		l.owed = true
		return nil
	}
	l.seen = slices.Insert(l.seen, place, number)

	if !c.out.Answered {
		// The first packet names the identifier the server goes by from here.
		c.out.Answered = true
		c.theirs = append([]byte(nil), h.from...)
	}
	return c.frames(at, payload)
}

func (c *conn) frames(at int, payload []byte) error {
	l := &c.levels[at]
	r := reader{b: payload}
	for r.more() {
		switch kind := r.varint(); kind {
		case framePadding:
		case framePing:
			l.owed = true
		case frameAck, frameAckECN:
			r.varint() // the largest number acknowledged
			r.varint() // how long it waited
			ranges := r.varint()
			r.varint() // the first range
			for ; ranges > 0 && !r.bad; ranges-- {
				r.varint()
				r.varint()
			}
			if kind == frameAckECN {
				r.varint()
				r.varint()
				r.varint()
			}
		case frameCrypto:
			l.owed = true
			offset := r.varint()
			data := r.bytes(r.varint())
			if r.bad {
				return errMalformed
			}
			if err := c.crypto(at, offset, data); err != nil {
				return err
			}
		case frameClose:
			if r.varint() == refusedProtocol {
				c.out.NotHTTP3 = true
			} else {
				c.out.Reason = "the server ended the handshake"
			}
			return errMalformed
		default:
			return errMalformed
		}
	}
	if r.bad {
		return errMalformed
	}
	return nil
}

// crypto puts the server's side of the handshake in order and hands it on.
func (c *conn) crypto(at int, offset uint64, data []byte) error {
	l := &c.levels[at]
	if offset > maxHello || l.kept+len(data) > maxHello || len(l.heard) >= maxPieces {
		return errMalformed
	}
	if len(data) == 0 {
		return nil
	}
	if have, ok := l.heard[offset]; !ok || len(have) < len(data) {
		l.heard[offset] = append([]byte(nil), data...)
		l.kept += len(data)
	}
	for {
		next, ok := l.piece()
		if !ok {
			return nil
		}
		at := tls.QUICEncryptionLevelInitial
		if l == &c.levels[handshake] {
			at = tls.QUICEncryptionLevelHandshake
		}
		if err := c.tls.HandleData(at, next); err != nil {
			return err
		}
		if err := c.pump(); err != nil {
			return err
		}
	}
}

// piece is the next bytes in order, from whichever piece holds them.
func (l *level) piece() ([]byte, bool) {
	for offset, data := range l.heard {
		end := offset + uint64(len(data))
		if end <= l.at {
			delete(l.heard, offset)
			continue
		}
		if offset <= l.at {
			delete(l.heard, offset)
			out := data[l.at-offset:]
			l.at = end
			return out, true
		}
	}
	return nil, false
}

// acknowledge writes an ACK frame for every number seen, the highest range
// first (RFC 9000, section 19.3).
func acknowledge(seen []uint64) []byte {
	type span struct{ from, to uint64 }
	var spans []span
	for _, n := range slices.Backward(seen) {
		if last := len(spans) - 1; last >= 0 && spans[last].from == n+1 {
			spans[last].from = n
			continue
		}
		if len(spans) == maxRanges {
			break
		}
		spans = append(spans, span{n, n})
	}

	out := appendVarint([]byte{frameAck}, spans[0].to)
	out = appendVarint(out, 0)
	out = appendVarint(out, uint64(len(spans)-1)) // #nosec G115 -- one range at least
	out = appendVarint(out, spans[0].to-spans[0].from)
	for i := 1; i < len(spans); i++ {
		out = appendVarint(out, spans[i-1].from-spans[i].to-2)
		out = appendVarint(out, spans[i].to-spans[i].from)
	}
	return out
}
