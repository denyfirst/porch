package sshscan

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// The SSH binary packet protocol before keys are agreed (RFC 4253 §6): a
// length, a padding length, the payload and the padding, with no encryption
// and no MAC. This program gets further only to ask which ways of signing in
// a server takes, where somebody chose that (signin.go).
//
// Everything read comes from the server being measured, which is hostile by
// assumption (N5): every length is bounded before anything is allocated for
// it, every name is held to the characters RFC 4251 §6 allows, and a message
// that does not parse ends the reading rather than being read around.

// Message numbers this reader sends or expects (RFC 4250 §4.1.2).
const (
	msgDisconnect    = 1
	msgIgnore        = 2
	msgUnimplemented = 3
	msgDebug         = 4
	msgKexInit       = 20
	msgKexDHInit     = 30 // also SSH_MSG_KEX_ECDH_INIT (RFC 5656 §4)
	msgKexDHReply    = 31 // also SSH_MSG_KEX_ECDH_REPLY
)

// disconnectByApplication is the reason given on leaving (RFC 4250 §4.2.2).
const disconnectByApplication = 11

const (
	// maxPacket is the largest packet read. RFC 4253 §6.1 has every
	// implementation handle 35000 bytes, and a key exchange reply with an
	// 8192-bit group and a large RSA key is well under it.
	maxPacket = 35000

	// maxLine, maxLines and maxPreamble bound what is read before the
	// identification line: RFC 4253 §4.2 lets a server send other lines
	// first, and says nothing about how many.
	maxLine     = 1024
	maxLines    = 32
	maxPreamble = 8192

	// maxNames bounds one name-list. OpenSSH offers about forty methods in
	// all; a list of hundreds is not a configuration.
	maxNames = 128

	// maxSkipped bounds the messages a server may send that carry nothing:
	// ignore, debug and unimplemented.
	maxSkipped = 32
)

// identification is what this program says it is: a software name, and in
// the comment the page that says what it does and how to stop it, as every
// request the web check makes carries (RFC 4253 §4.2).
const identification = "SSH-2.0-porch_1 +https://porch.denyfirst.dev/privacy#stopping"

var (
	errNotSSH      = errors.New("not SSH")
	errMalformed   = errors.New("malformed")
	errTooLarge    = errors.New("larger than this reader accepts")
	errTooManyMsgs = errors.New("too many messages carrying nothing")
)

// disconnected is the server ending the connection. Only the code is kept:
// the description is the server's free text.
type disconnected struct {
	code uint32
}

func (d *disconnected) Error() string {
	return fmt.Sprintf("the server disconnected with code %d", d.code)
}

// serverIdentification is the server's identification line, taken apart.
type serverIdentification struct {
	line     string // without CR LF, as the exchange hash takes it
	protocol string
	software string
	comments string
}

// readIdentification reads lines until one begins "SSH-", which is the
// server's identification; anything before it is skipped, within bounds.
//
// Something that sends a line and then closes, or stops, without one of
// them being an identification is not an SSH server: an HTTP server answering
// on port 22 does exactly that, and reporting it as a connection that closed
// would send its reader looking for a broken SSH server.
func readIdentification(r *bufio.Reader) (serverIdentification, error) {
	read := 0
	for i := range maxLines {
		line, err := readLine(r)
		read += len(line) + 2
		if err != nil {
			if i > 0 {
				return serverIdentification{}, errNotSSH
			}
			return serverIdentification{}, err
		}
		if read > maxPreamble {
			break
		}
		if !strings.HasPrefix(line, "SSH-") {
			continue
		}
		return parseIdentification(line)
	}
	return serverIdentification{}, errNotSSH
}

// readLine reads one line ending in LF, with or without the CR RFC 4253 asks
// for, and no longer than maxLine.
func readLine(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(b.String(), "\r"), nil
		}
		if b.Len() >= maxLine {
			return "", errNotSSH
		}
		b.WriteByte(c)
	}
}

// parseIdentification reads "SSH-protoversion-softwareversion SP comments".
//
// The line is kept whole for the exchange hash, which signs it exactly as it
// was sent; only the parts a report uses are taken out, and those are held to
// printable ASCII.
func parseIdentification(line string) (serverIdentification, error) {
	if len(line) > 253 || !printable(line) {
		return serverIdentification{}, errNotSSH
	}
	rest := strings.TrimPrefix(line, "SSH-")
	protocol, rest, ok := strings.Cut(rest, "-")
	if !ok || protocol == "" || len(protocol) > 8 {
		return serverIdentification{}, errNotSSH
	}
	software, comments, _ := strings.Cut(rest, " ")
	return serverIdentification{line: line, protocol: protocol, software: software, comments: comments}, nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// readPacket reads one packet and returns its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(head[:4])
	padding := uint32(head[4])
	switch {
	case length > maxPacket:
		return nil, errTooLarge
	case length < 2 || padding >= length-1:
		// The padding length byte is counted in length, and a payload of
		// nothing is not a message.
		return nil, errMalformed
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if c, ok := r.(*counted); ok {
		c.messages++
	}
	return body[:len(body)-int(padding)], nil
}

// readMessage reads packets until one carries something, skipping what RFC
// 4253 §11 lets either side send at any time, and turning a disconnect into
// the error it is.
func readMessage(r io.Reader) ([]byte, error) {
	for range maxSkipped {
		payload, err := readPacket(r)
		if err != nil {
			return nil, err
		}
		switch payload[0] {
		case msgIgnore, msgDebug, msgUnimplemented:
			continue
		case msgDisconnect:
			return nil, parseDisconnect(payload)
		}
		return payload, nil
	}
	return nil, errTooManyMsgs
}

func parseDisconnect(payload []byte) error {
	p := parser{b: payload[1:]}
	code, _ := p.uint32()
	return &disconnected{code: code}
}

// packet frames a payload, with the random padding RFC 4253 §6 asks for: at
// least four bytes, and the whole a multiple of eight.
func packet(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	out := make([]byte, 5+len(payload)+padding)
	binary.BigEndian.PutUint32(out, uint32(1+len(payload)+padding)) // #nosec G115 -- a message this client composed, at most a few kilobytes
	out[4] = byte(padding)
	copy(out[5:], payload)
	if _, err := rand.Read(out[5+len(payload):]); err != nil {
		// crypto/rand does not fail on any system Go supports; the padding
		// is not secret before keys are agreed, so zeros would do.
		clear(out[5+len(payload):])
	}
	return out
}

// disconnect is the message this program leaves with.
func disconnect() []byte {
	var w writer
	w.byte(msgDisconnect)
	w.uint32(disconnectByApplication)
	w.str(nil)
	w.str(nil)
	return w.b
}

// kexInit is one side's SSH_MSG_KEXINIT (RFC 4253 §7.1).
type kexInit struct {
	kex, hostKey                     []string
	ciphersToServer, ciphersToClient []string
	macsToServer, macsToClient       []string
	compToServer, compToClient       []string
	firstFollows                     bool
}

// parseKexInit reads the server's KEXINIT, refusing a name RFC 4251 §6 does
// not allow rather than carrying it into a report.
func parseKexInit(payload []byte) (kexInit, error) {
	if len(payload) < 17 || payload[0] != msgKexInit {
		return kexInit{}, errMalformed
	}
	p := parser{b: payload[17:]}
	var k kexInit
	for _, list := range []*[]string{
		&k.kex, &k.hostKey,
		&k.ciphersToServer, &k.ciphersToClient,
		&k.macsToServer, &k.macsToClient,
		&k.compToServer, &k.compToClient,
	} {
		names, err := p.nameList()
		if err != nil {
			return kexInit{}, err
		}
		*list = names
	}
	// The two language lists are read and not kept: RFC 4253 has them empty
	// in practice, and they hold nothing a report says.
	for range 2 {
		if _, err := p.nameList(); err != nil {
			return kexInit{}, err
		}
	}
	follows, ok := p.byte()
	if !ok {
		return kexInit{}, errMalformed
	}
	k.firstFollows = follows != 0
	if _, ok := p.uint32(); !ok {
		return kexInit{}, errMalformed
	}
	return k, nil
}

// marshal writes a KEXINIT with a random cookie.
func (k kexInit) marshal() []byte {
	var w writer
	w.byte(msgKexInit)
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])
	w.raw(cookie[:])
	for _, list := range [][]string{
		k.kex, k.hostKey,
		k.ciphersToServer, k.ciphersToClient,
		k.macsToServer, k.macsToClient,
		k.compToServer, k.compToClient,
		nil, nil,
	} {
		w.str([]byte(strings.Join(list, ",")))
	}
	w.byte(0)
	w.uint32(0)
	return w.b
}

// parser reads the SSH wire types (RFC 4251 §5) from a byte slice.
type parser struct{ b []byte }

func (p *parser) byte() (byte, bool) {
	if len(p.b) < 1 {
		return 0, false
	}
	c := p.b[0]
	p.b = p.b[1:]
	return c, true
}

func (p *parser) uint32() (uint32, bool) {
	if len(p.b) < 4 {
		return 0, false
	}
	n := binary.BigEndian.Uint32(p.b)
	p.b = p.b[4:]
	return n, true
}

func (p *parser) str() ([]byte, bool) {
	n, ok := p.uint32()
	if !ok || uint64(n) > uint64(len(p.b)) {
		return nil, false
	}
	s := p.b[:n]
	p.b = p.b[n:]
	return s, true
}

// mpint reads a non-negative multiple-precision integer. A negative one is
// refused: nothing this reader is sent may be one.
func (p *parser) mpint() (*big.Int, bool) {
	s, ok := p.str()
	if !ok || (len(s) > 0 && s[0]&0x80 != 0) {
		return nil, false
	}
	return new(big.Int).SetBytes(s), true
}

// nameList reads a comma-separated name-list (RFC 4251 §5), each name one to
// 64 printable characters with no comma or space (RFC 4251 §6).
func (p *parser) nameList() ([]string, error) {
	s, ok := p.str()
	if !ok {
		return nil, errMalformed
	}
	if len(s) == 0 {
		return nil, nil
	}
	names := strings.Split(string(s), ",")
	if len(names) > maxNames {
		return nil, errTooLarge
	}
	for _, n := range names {
		if n == "" || len(n) > 64 {
			return nil, errMalformed
		}
		for i := 0; i < len(n); i++ {
			if n[i] <= 0x20 || n[i] >= 0x7f {
				return nil, errMalformed
			}
		}
	}
	return names, nil
}

// writer writes the SSH wire types.
type writer struct{ b []byte }

func (w *writer) byte(c byte)     { w.b = append(w.b, c) }
func (w *writer) raw(b []byte)    { w.b = append(w.b, b...) }
func (w *writer) uint32(n uint32) { w.b = binary.BigEndian.AppendUint32(w.b, n) }

func (w *writer) str(s []byte) {
	w.uint32(uint32(len(s))) // #nosec G115 -- a field this client composed, or of a packet read under maxPacket
	w.b = append(w.b, s...)
}

// mpint writes a non-negative integer, with the leading zero RFC 4251 §5
// requires where the top bit would otherwise read as a sign.
func (w *writer) mpint(n *big.Int) { w.mpintBytes(n.Bytes()) }

// mpintBytes writes an unsigned big-endian integer as an mpint: leading
// zeros removed, and one put back where the top bit is set.
func (w *writer) mpintBytes(b []byte) {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) > 0 && b[0]&0x80 != 0 {
		w.uint32(uint32(len(b) + 1)) // #nosec G115 -- an integer of at most 8192 bits
		w.b = append(w.b, 0)
		w.b = append(w.b, b...)
		return
	}
	w.str(b)
}
