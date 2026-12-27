package quicprobe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"hash"
)

// The packets of QUIC version 1 (RFC 9000) and what protects them (RFC 9001),
// as far as a handshake needs them: the long headers, and the six frames that
// may travel in one.

const version1 uint32 = 1

// The types a long header has (RFC 9000, section 17.2).
const (
	typeInitial   = 0
	typeHandshake = 2
	typeRetry     = 3
)

// initialSalt is what the first packets' keys are made from (RFC 9001,
// section 5.2). They hide nothing from anybody who reads the packet, and are
// there so that nothing on the way changes one by accident.
var initialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// retryKey and retryNonce seal a Retry packet (RFC 9001, section 5.8). They
// are in the standard: the seal shows that whoever wrote the packet had seen
// ours, and nothing more.
var (
	retryKey   = []byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
	retryNonce = []byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}
)

// errMalformed is any packet that is not one. It is dropped, as the standard
// has it: anybody on the way can send a datagram.
var errMalformed = errors.New("quicprobe: not a packet this reads")

// errSuite is a cipher suite whose packets this cannot open: ChaCha20, which
// the standard library keeps to itself. The server chose it, and what follows
// its first answer is not read.
var errSuite = errors.New("quicprobe: a cipher this does not read packets with")

// keys protect one direction of one level.
type keys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func newKeys(suite uint16, secret []byte) (*keys, error) {
	var h func() hash.Hash
	var size int
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		h, size = sha256.New, 16
	case tls.TLS_AES_256_GCM_SHA384:
		h, size = sha512.New384, 32
	default:
		return nil, errSuite
	}
	key, err := expandLabel(h, secret, "quic key", size)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(h, secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hp, err := expandLabel(h, secret, "quic hp", size)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	mask, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	return &keys{aead: aead, iv: iv, hp: mask}, nil
}

// initialKeys are the keys of the first packets, both directions, from the
// connection identifier the client chose for the server.
func initialKeys(id []byte) (client, server *keys, err error) {
	secret, err := hkdf.Extract(sha256.New, id, initialSalt)
	if err != nil {
		return nil, nil, err
	}
	one := func(label string) (*keys, error) {
		s, err := expandLabel(sha256.New, secret, label, 32)
		if err != nil {
			return nil, err
		}
		return newKeys(tls.TLS_AES_128_GCM_SHA256, s)
	}
	if client, err = one("client in"); err != nil {
		return nil, nil, err
	}
	if server, err = one("server in"); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

// expandLabel is TLS 1.3's HKDF-Expand-Label with no context (RFC 9846,
// section 7.1).
func expandLabel(h func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(length)) // #nosec G115 -- at most 48
	info = append(info, byte(len(full)))                       // #nosec G115 -- the labels are above
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(h, secret, string(info), length)
}

// nonce is the packet's number laid over the end of the level's own.
func (k *keys) nonce(number uint64) []byte {
	out := append([]byte(nil), k.iv...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], number)
	for i := range n {
		out[len(out)-8+i] ^= n[i]
	}
	return out
}

// mask hides or shows the packet number and the bits beside it: the same
// operation both ways. at is where the number begins.
func (k *keys) mask(packet []byte, at int) (m [5]byte, ok bool) {
	const sample = 16
	if at+4+sample > len(packet) {
		return m, false
	}
	var out [aes.BlockSize]byte
	k.hp.Encrypt(out[:], packet[at+4:at+4+sample])
	copy(m[:], out[:5])
	return m, true
}

// seal writes one packet with a long header around a payload. The number is
// always written in four bytes, which any receiver reads.
func seal(k *keys, kind byte, to, from, token []byte, number uint64, payload []byte) []byte {
	out := []byte{0xC0 | kind<<4 | 0x03}
	out = binary.BigEndian.AppendUint32(out, version1)
	out = append(out, byte(len(to))) // #nosec G115 -- at most 20
	out = append(out, to...)
	out = append(out, byte(len(from))) // #nosec G115 -- at most 20
	out = append(out, from...)
	if kind == typeInitial {
		out = appendVarint(out, uint64(len(token)))
		out = append(out, token...)
	}
	// The four bytes of the number, the payload and its seal.
	out = binary.BigEndian.AppendUint16(out, 0x4000|uint16(4+len(payload)+k.aead.Overhead())) // #nosec G115 -- below 1200
	at := len(out)
	out = binary.BigEndian.AppendUint32(out, uint32(number)) // #nosec G115 -- a few packets are sent
	header := append([]byte(nil), out...)
	out = k.aead.Seal(out, k.nonce(number), payload, header)
	if m, ok := k.mask(out, at); ok {
		out[0] ^= m[0] & 0x0F
		for i := range 4 {
			out[at+i] ^= m[1+i]
		}
	}
	return out
}

// long is the part of a long header that is not protected.
type long struct {
	version  uint32
	kind     byte
	to, from []byte

	// token is an Initial's, or what a Retry gives, and at is where the
	// packet number begins.
	token []byte
	at    int

	// packet is this packet alone, and rest what the datagram holds after it.
	packet, rest []byte
}

// readLong reads the header at the start of a datagram. A short header, which
// only the packets after a handshake have, is not one.
func readLong(b []byte) (long, error) {
	var h long
	if len(b) < 7 || b[0]&0x80 == 0 {
		return h, errMalformed
	}
	h.version = binary.BigEndian.Uint32(b[1:5])
	h.kind = b[0] >> 4 & 0x03
	r := reader{b: b, at: 5}
	h.to = r.bytes(uint64(r.byte()))
	h.from = r.bytes(uint64(r.byte()))
	if r.bad {
		return h, errMalformed
	}
	if h.version != version1 {
		// Nothing after this means the same in another version. In a list of
		// versions, which has version zero, it is the list.
		h.at, h.packet = r.at, b
		return h, nil
	}
	if len(h.to) > 20 || len(h.from) > 20 {
		return h, errMalformed
	}
	switch h.kind {
	case typeRetry:
		// Everything but the seal at the end is the token.
		if len(b)-r.at < 16 {
			return h, errMalformed
		}
		h.token, h.at, h.packet = b[r.at:len(b)-16], len(b)-16, b
		return h, nil
	case typeInitial:
		h.token = r.bytes(r.varint())
	}
	length := r.varint()
	if r.bad || length > uint64(len(b)-r.at) { // #nosec G115 -- at never passes the end
		return h, errMalformed
	}
	h.at = r.at
	end := r.at + int(length) // #nosec G115 -- within the datagram
	h.packet, h.rest = b[:end], b[end:]
	return h, nil
}

// open takes the protection off a packet and returns its number and payload.
// largest is the highest number seen at this level, which the short form a
// number is written in is read against (RFC 9000, appendix A.3).
func (h long) open(k *keys, largest int64) (uint64, []byte, error) {
	m, ok := k.mask(h.packet, h.at)
	if !ok {
		return 0, nil, errMalformed
	}
	p := append([]byte(nil), h.packet...)
	p[0] ^= m[0] & 0x0F
	size := int(p[0]&0x03) + 1
	var short uint64
	for i := range size {
		p[h.at+i] ^= m[1+i]
		short = short<<8 | uint64(p[h.at+i])
	}
	window := uint64(1) << (8 * size)
	expected := uint64(largest + 1) // #nosec G115 -- never below zero
	number := expected&^(window-1) | short
	switch {
	case number+window/2 <= expected:
		number += window
	case number > expected+window/2 && number >= window:
		number -= window
	}
	payload, err := k.aead.Open(nil, k.nonce(number), p[h.at+size:], p[:h.at+size])
	if err != nil {
		return 0, nil, errMalformed
	}
	return number, payload, nil
}

// retryHolds says whether a Retry was written by something that saw the packet
// it answers, whose identifier for the server was id.
func (h long) retryHolds(id []byte) bool {
	block, err := aes.NewCipher(retryKey)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	sealed := append([]byte{byte(len(id))}, id...) // #nosec G115 -- at most 20
	sealed = append(sealed, h.packet[:h.at]...)
	// #nosec G407 -- the standard fixes the key and the nonce and prints both:
	// this seal hides nothing, and nothing of ours is ever sealed with them.
	return subtle.ConstantTimeCompare(aead.Seal(nil, retryNonce, nil, sealed), h.packet[h.at:]) == 1
}

// reader walks bytes somebody else wrote. Reading past the end marks it bad
// and returns nothing from then on, so a caller checks once.
type reader struct {
	b   []byte
	at  int
	bad bool
}

func (r *reader) byte() byte {
	if b := r.bytes(1); len(b) == 1 {
		return b[0]
	}
	return 0
}

func (r *reader) bytes(n uint64) []byte {
	if r.bad || n > uint64(len(r.b)-r.at) { // #nosec G115 -- at never passes the end
		r.bad = true
		return nil
	}
	out := r.b[r.at : r.at+int(n)] // #nosec G115 -- within the slice
	r.at += int(n)                 // #nosec G115 -- within the slice
	return out
}

// varint is a number in one, two, four or eight bytes, which its first two
// bits say (RFC 9000, section 16).
func (r *reader) varint() uint64 {
	first := r.byte()
	v := uint64(first & 0x3F)
	for range 1<<(first>>6) - 1 {
		v = v<<8 | uint64(r.byte())
	}
	return v
}

func (r *reader) more() bool { return !r.bad && r.at < len(r.b) }

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, 0x4000|uint16(v))
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, 0x80000000|uint32(v))
	default:
		return binary.BigEndian.AppendUint64(b, 0xC000000000000000|v)
	}
}
