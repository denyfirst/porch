package sshscan

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"strings"

	"github.com/denyfirst/porch/internal/policy"
)

// Which ways of signing in a server takes, asked as the standard has a client
// ask it: a request naming a user and the method "none", which carries no
// password and no key, and which a server answers with the methods that can
// go on (RFC 4252 §5.2). It is what every SSH client sends first.
//
// It is still a request to sign in, and one that fails: a server's log says a
// user it does not have was refused, and an intrusion prevention counts one
// failure. So it is asked only where somebody chose it for this check
// (Scanner.AskSignIn), never by Watch, and the user is a name that says who
// asked. The lists of methods are the server's own configuration, the same
// for a user that exists, so no real name is needed and none is ever tried.
//
// The question travels encrypted, so this is the one place this package runs
// a cipher. Only what Go's standard library holds: AES in GCM and in counter
// mode with an HMAC of SHA-2. A server that offers neither is one the
// question is not put to, and the report says so.

// SignInUser is the user the question names.
const SignInUser = "porch-check"

// Message numbers after the keys are agreed (RFC 4250 §4.1.2).
const (
	msgServiceRequest  = 5
	msgServiceAccept   = 6
	msgExtInfo         = 7
	msgNewKeys         = 21
	msgUserauthRequest = 50
	msgUserauthFailure = 51
	msgUserauthSuccess = 52
	msgUserauthBanner  = 53
)

// suite is one cipher this client runs, and mac one MAC beside it. A GCM
// cipher authenticates by itself and takes no MAC.
type suite struct {
	name string
	key  int
	gcm  bool
}

type mac struct {
	name string
	hash func() hash.Hash
	size int

	// etm authenticates what is sent, and not what was meant: the encrypted
	// packet with its length in the clear.
	etm bool
}

var (
	suites = []suite{
		{"aes256-gcm@openssh.com", 32, true}, {"aes128-gcm@openssh.com", 16, true},
		{"aes256-ctr", 32, false}, {"aes192-ctr", 24, false}, {"aes128-ctr", 16, false},
	}
	macs = []mac{
		{"hmac-sha2-256-etm@openssh.com", sha256.New, 32, true}, {"hmac-sha2-512-etm@openssh.com", sha512.New, 64, true},
		{"hmac-sha2-256", sha256.New, 32, false}, {"hmac-sha2-512", sha512.New, 64, false},
	}
)

func suiteNames() []string {
	out := make([]string, len(suites))
	for i, s := range suites {
		out[i] = s.name
	}
	return out
}

func macNames() []string {
	out := make([]string, len(macs))
	for i, m := range macs {
		out[i] = m.name
	}
	return out
}

// agreed is what one direction is encrypted with, by the rule both sides
// follow: the client's first that the server also lists (RFC 4253 §7.1).
// False where that is one this client does not run.
func agreed(ourCiphers, theirCiphers, ourMACs, theirMACs []string) (suite, mac, bool) {
	name := firstShared(ourCiphers, theirCiphers)
	for _, s := range suites {
		if s.name != name {
			continue
		}
		if s.gcm {
			return s, mac{}, true
		}
		name := firstShared(ourMACs, theirMACs)
		for _, m := range macs {
			if m.name == name {
				return s, m, true
			}
		}
	}
	return suite{}, mac{}, false
}

// direction is one way of an encrypted connection.
type direction struct {
	seq uint32

	aead  cipher.AEAD
	nonce []byte

	stream cipher.Stream
	mac    mac
	macKey []byte
}

// newDirection derives one way's keys from the exchange (RFC 4253 §7.2).
// letters are the initial value's, the key's and the integrity key's.
func newDirection(s suite, m mac, x reply, letters [3]byte, seq uint32) (*direction, error) {
	derive := func(letter byte, n int) []byte {
		h := x.newHash()
		h.Write(x.secret)
		h.Write(x.hash)
		h.Write([]byte{letter})
		h.Write(x.hash) // The session's name is the first exchange's hash.
		out := h.Sum(nil)
		for len(out) < n {
			h.Reset()
			h.Write(x.secret)
			h.Write(x.hash)
			h.Write(out)
			out = h.Sum(out)
		}
		return out[:n]
	}
	block, err := aes.NewCipher(derive(letters[1], s.key))
	if err != nil {
		return nil, err
	}
	d := &direction{seq: seq}
	if s.gcm {
		d.aead, err = cipher.NewGCM(block)
		d.nonce = derive(letters[0], 12)
		return d, err
	}
	d.stream = cipher.NewCTR(block, derive(letters[0], aes.BlockSize))
	d.mac, d.macKey = m, derive(letters[2], m.size)
	return d, nil
}

// next moves the nonce on, as RFC 5647 §7.1 has it: four fixed bytes and a
// counter of eight.
func (d *direction) next() {
	binary.BigEndian.PutUint64(d.nonce[4:], binary.BigEndian.Uint64(d.nonce[4:])+1)
}

func (d *direction) sum(parts ...[]byte) []byte {
	h := hmac.New(d.mac.hash, d.macKey)
	var seq [4]byte
	binary.BigEndian.PutUint32(seq[:], d.seq)
	h.Write(seq[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// seal frames and encrypts one message.
func (d *direction) seal(payload []byte) []byte {
	// The length travels in the clear with GCM and with a MAC over what is
	// sent, and then the padding is counted without it.
	clearLength := d.aead != nil || d.mac.etm
	counted := 1 + len(payload)
	if !clearLength {
		counted += 4
	}
	padding := aes.BlockSize - counted%aes.BlockSize
	if padding < 4 {
		padding += aes.BlockSize
	}
	length := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding)) // #nosec G115 -- a message this client composed, a few dozen bytes
	body := append([]byte{byte(padding)}, payload...)
	pad := make([]byte, padding)
	_, _ = rand.Read(pad)
	body = append(body, pad...)
	defer func() { d.seq++ }()

	switch {
	case d.aead != nil:
		// #nosec G407 -- the nonce is derived from the exchange and counted on
		out := d.aead.Seal(length, d.nonce, body, length)
		d.next()
		return out
	case d.mac.etm:
		d.stream.XORKeyStream(body, body)
		return append(append(length, body...), d.sum(length, body)...)
	default:
		plain := append(length, body...)
		sum := d.sum(plain)
		d.stream.XORKeyStream(plain, plain)
		return append(plain, sum...)
	}
}

var errTampered = errors.New("a message that does not authenticate")

// open reads one message, and gives nothing of it back unless it
// authenticates.
func (d *direction) open(r io.Reader) ([]byte, error) {
	defer func() { d.seq++ }()
	var body []byte
	if d.aead != nil || d.mac.etm {
		var head [4]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(head[:])
		if n > maxPacket {
			return nil, errTooLarge
		}
		if n < aes.BlockSize || n%aes.BlockSize != 0 {
			return nil, errMalformed
		}
		size := d.mac.size
		if d.aead != nil {
			size = d.aead.Overhead()
		}
		sealed := make([]byte, int(n)+size)
		if _, err := io.ReadFull(r, sealed); err != nil {
			return nil, err
		}
		if d.aead != nil {
			opened, err := d.aead.Open(nil, d.nonce, sealed, head[:])
			if err != nil {
				return nil, errTampered
			}
			d.next()
			body = opened
		} else {
			body = sealed[:n]
			if !hmac.Equal(sealed[n:], d.sum(head[:], body)) {
				return nil, errTampered
			}
			d.stream.XORKeyStream(body, body)
		}
	} else {
		// The length is encrypted too, so one block is opened to learn it.
		first := make([]byte, aes.BlockSize)
		if _, err := io.ReadFull(r, first); err != nil {
			return nil, err
		}
		d.stream.XORKeyStream(first, first)
		n := binary.BigEndian.Uint32(first)
		if n > maxPacket {
			return nil, errTooLarge
		}
		if n+4 < aes.BlockSize || (n+4)%aes.BlockSize != 0 {
			return nil, errMalformed
		}
		rest := make([]byte, int(n)+4-aes.BlockSize+d.mac.size)
		if _, err := io.ReadFull(r, rest); err != nil {
			return nil, err
		}
		more, sum := rest[:len(rest)-d.mac.size], rest[len(rest)-d.mac.size:]
		d.stream.XORKeyStream(more, more)
		plain := append(first, more...)
		if !hmac.Equal(sum, d.sum(plain)) {
			return nil, errTampered
		}
		body = plain[4:]
	}
	padding := int(body[0])
	if padding+1 >= len(body) {
		return nil, errMalformed
	}
	return body[1 : len(body)-padding], nil
}

// message reads messages until one carries something this question waits for,
// skipping what a server may send at any time and its banner, which is its
// own text and not kept.
func (d *direction) message(r io.Reader) ([]byte, error) {
	for range maxSkipped {
		payload, err := d.open(r)
		if err != nil {
			return nil, err
		}
		switch payload[0] {
		case msgIgnore, msgDebug, msgUnimplemented, msgExtInfo, msgUserauthBanner:
			continue
		case msgDisconnect:
			return nil, parseDisconnect(payload)
		}
		return payload, nil
	}
	return nil, errTooManyMsgs
}

// askSignIn puts the question on a connection whose exchange has just
// finished, and leaves. sent is how many messages this side has sent so far,
// and r has counted the other's: the encrypted ones are numbered on from
// there.
func askSignIn(conn io.Writer, r *counted, x reply, ours, theirs kexInit, sent uint32) policy.SSHSignIn {
	out := policy.SSHSignIn{Asked: true, User: SignInUser}
	toServer, toMAC, ok := agreed(ours.ciphersToServer, theirs.ciphersToServer, ours.macsToServer, theirs.macsToServer)
	toClient, fromMAC, ok2 := agreed(ours.ciphersToClient, theirs.ciphersToClient, ours.macsToClient, theirs.macsToClient)
	if !ok || !ok2 {
		out.Reason = "the server offers no cipher this client runs"
		return out
	}
	for _, c := range [][]string{ours.compToServer, ours.compToClient} {
		// zlib begins with the first encrypted message, and the other form of
		// it only once somebody has signed in, which nobody does here.
		if len(c) > 0 && c[0] == "zlib" {
			out.Reason = "the server offers no connection without compression"
			return out
		}
	}
	fail := func(err error) policy.SSHSignIn {
		if errors.Is(err, errTampered) {
			out.Reason = "the server's answer did not authenticate"
		} else {
			out.Reason = readReason(err)
		}
		return out
	}

	if _, err := conn.Write(packet([]byte{msgNewKeys})); err != nil {
		return fail(err)
	}
	up, err := newDirection(toServer, toMAC, x, [3]byte{'A', 'C', 'E'}, sent+1)
	if err != nil {
		return fail(err)
	}
	theirsNew, err := readMessage(r)
	if err != nil {
		return fail(err)
	}
	if theirsNew[0] != msgNewKeys {
		return fail(errMalformed)
	}
	down, err := newDirection(toClient, fromMAC, x, [3]byte{'B', 'D', 'F'}, r.messages)
	if err != nil {
		return fail(err)
	}
	defer func() { _, _ = conn.Write(up.seal(disconnect())) }()

	var w writer
	w.byte(msgServiceRequest)
	w.str([]byte("ssh-userauth"))
	if _, err := conn.Write(up.seal(w.b)); err != nil {
		return fail(err)
	}
	accepted, err := down.message(r)
	if err != nil {
		return fail(err)
	}
	if accepted[0] != msgServiceAccept {
		return fail(errMalformed)
	}

	w = writer{}
	w.byte(msgUserauthRequest)
	w.str([]byte(SignInUser))
	w.str([]byte("ssh-connection"))
	w.str([]byte("none"))
	if _, err := conn.Write(up.seal(w.b)); err != nil {
		return fail(err)
	}
	answer, err := down.message(r)
	if err != nil {
		return fail(err)
	}
	switch answer[0] {
	case msgUserauthSuccess:
		// Signed in, with nothing. Nothing is opened over it: the question
		// is answered, and this leaves.
		out.Answered, out.Open = true, true
	case msgUserauthFailure:
		p := parser{b: answer[1:]}
		methods, err := p.nameList()
		if err != nil {
			return fail(err)
		}
		out.Answered = true
		for _, m := range methods {
			if len(out.Methods) < maxMethods {
				out.Methods = append(out.Methods, strings.ToLower(m))
			}
		}
	default:
		return fail(errMalformed)
	}
	return out
}

// maxMethods bounds the ways of signing in a report lists. There are six in
// the standards.
const maxMethods = 16

// counted counts the messages read through it, since the encrypted ones are
// numbered on from the first.
type counted struct {
	io.Reader
	messages uint32
}
