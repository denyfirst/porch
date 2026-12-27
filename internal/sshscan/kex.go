package sshscan

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	// #nosec G505 -- diffie-hellman-group14-sha1 hashes its exchange with
	// SHA-1, and an ssh-rsa host key signs with it. Both are read so that an
	// old server's key can be checked; nothing this program protects rests
	// on either.
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"hash"
	"math/big"
)

// A key exchange is run here for one reason: the host key comes with its
// reply, signed over the exchange, and that signature is what shows the
// server holds the key it presents (RFC 4253 §8, RFC 5656 §4, RFC 8731 §3).
// The keys it agrees are derived only for the one question that travels
// encrypted (signin.go), and nothing else is.

// kexMethod is one key exchange this client can run.
type kexMethod struct {
	name string
	hash func() hash.Hash

	// curve is set for the elliptic-curve exchanges, and group for the
	// finite-field ones.
	curve ecdh.Curve
	group *big.Int
}

// kexMethods are the exchanges this client offers, in the order it prefers
// them. The server picks the first of these it also lists (RFC 4253 §7.1).
//
// No post-quantum exchange: whether the server offers one is read from its
// list, and reading the host key needs only one exchange that both sides
// speak. No group exchange either (RFC 4419): it costs a round trip more,
// and a server offering it offers a fixed group too.
var kexMethods = []kexMethod{
	{name: "curve25519-sha256", hash: sha256.New, curve: ecdh.X25519()},
	{name: "curve25519-sha256@libssh.org", hash: sha256.New, curve: ecdh.X25519()},
	{name: "ecdh-sha2-nistp256", hash: sha256.New, curve: ecdh.P256()},
	{name: "ecdh-sha2-nistp384", hash: sha512.New384, curve: ecdh.P384()},
	{name: "ecdh-sha2-nistp521", hash: sha512.New, curve: ecdh.P521()},
	{name: "diffie-hellman-group16-sha512", hash: sha512.New, group: groupOf(modp4096)},
	{name: "diffie-hellman-group18-sha512", hash: sha512.New, group: groupOf(modp8192)},
	{name: "diffie-hellman-group14-sha256", hash: sha256.New, group: groupOf(modp2048)},
	{name: "diffie-hellman-group14-sha1", hash: sha1.New, group: groupOf(modp2048)},
}

func groupOf(hexPrime string) *big.Int {
	p, ok := new(big.Int).SetString(hexPrime, 16)
	if !ok {
		panic("sshscan: a group's prime does not parse")
	}
	return p
}

// hostKeyTypes are the host key methods this client verifies, in the order
// it prefers them: what a current OpenSSH client asks for first, and ssh-rsa
// last, so an old server that signs only with SHA-1 still has its key read.
var hostKeyTypes = []string{
	"ssh-ed25519",
	"ecdsa-sha2-nistp256",
	"ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521",
	"rsa-sha2-512",
	"rsa-sha2-256",
	"ssh-rsa",
}

// firstShared is the first name in ours that theirs also lists.
func firstShared(ours, theirs []string) string {
	for _, o := range ours {
		for _, t := range theirs {
			if o == t {
				return o
			}
		}
	}
	return ""
}

// exchange is the client's half of one exchange in progress.
type exchange struct {
	method kexMethod

	ecdhKey *ecdh.PrivateKey
	x, e    *big.Int
}

// start makes the client's key and returns the message that sends it.
func start(m kexMethod) (*exchange, []byte, error) {
	x := &exchange{method: m}
	var w writer
	w.byte(msgKexDHInit)
	if m.curve != nil {
		key, err := m.curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		x.ecdhKey = key
		w.str(key.PublicKey().Bytes())
		return x, w.b, nil
	}

	// x is chosen below q = (p-1)/2, and above 1 (RFC 4253 §8).
	q := new(big.Int).Rsh(m.group, 1)
	for {
		n, err := rand.Int(rand.Reader, q)
		if err != nil {
			return nil, nil, err
		}
		if n.Cmp(big.NewInt(1)) > 0 {
			x.x = n
			break
		}
	}
	x.e = new(big.Int).Exp(big.NewInt(2), x.x, m.group)
	w.mpint(x.e)
	return x, w.b, nil
}

// reply is what the server's SSH_MSG_KEXDH_REPLY carried.
type reply struct {
	hostKey   []byte
	signature []byte
	hash      []byte // the exchange hash H the signature is over

	// secret is the shared secret as RFC 4253 §7.2 hashes it, with its
	// length, and newHash the exchange's hash: what keys are derived from.
	secret  []byte
	newHash func() hash.Hash
}

// finish reads the server's reply and computes the exchange hash.
func (x *exchange) finish(payload []byte, vc, vs string, ic, is []byte) (reply, error) {
	if len(payload) < 1 || payload[0] != msgKexDHReply {
		return reply{}, errMalformed
	}
	p := parser{b: payload[1:]}
	hostKey, ok := p.str()
	if !ok {
		return reply{}, errMalformed
	}

	h := x.method.hash()
	var w, secret writer
	w.str([]byte(vc))
	w.str([]byte(vs))
	w.str(ic)
	w.str(is)
	w.str(hostKey)

	if x.method.curve != nil {
		qs, ok := p.str()
		if !ok {
			return reply{}, errMalformed
		}
		peer, err := x.method.curve.NewPublicKey(qs)
		if err != nil {
			return reply{}, errBadExchange
		}
		// For X25519 this refuses the all-zero result RFC 8731 §3 has a
		// client abort on.
		shared, err := x.ecdhKey.ECDH(peer)
		if err != nil {
			return reply{}, errBadExchange
		}
		w.str(x.ecdhKey.PublicKey().Bytes())
		w.str(qs)
		w.mpintBytes(shared)
		secret.mpintBytes(shared)
	} else {
		f, ok := p.mpint()
		if !ok {
			return reply{}, errMalformed
		}
		// 1 < f < p-1, or the shared secret is one anybody knows (RFC 4253 §8).
		pm1 := new(big.Int).Sub(x.method.group, big.NewInt(1))
		if f.Cmp(big.NewInt(1)) <= 0 || f.Cmp(pm1) >= 0 {
			return reply{}, errBadExchange
		}
		k := new(big.Int).Exp(f, x.x, x.method.group)
		w.mpint(x.e)
		w.mpint(f)
		w.mpint(k)
		secret.mpint(k)
	}

	signature, ok := p.str()
	if !ok {
		return reply{}, errMalformed
	}
	h.Write(w.b)
	return reply{hostKey: hostKey, signature: signature, hash: h.Sum(nil), secret: secret.b, newHash: x.method.hash}, nil
}

var (
	errBadExchange = errors.New("the server's key exchange value is not a valid one")
	errWrongKey    = errors.New("the host key is not of the type the two agreed")
	errBadSig      = errors.New("the host key's signature over the exchange does not verify")
)

// hostKey is a host key taken apart.
type hostKey struct {
	keyType string
	public  crypto.PublicKey
	bits    int
	sshfp   uint8
}

// parseHostKey reads a host key blob in the formats RFC 4253 §6.6, RFC 5656
// §3.1 and RFC 8709 §4 define.
func parseHostKey(blob []byte) (hostKey, error) {
	p := parser{b: blob}
	name, ok := p.str()
	if !ok {
		return hostKey{}, errMalformed
	}
	switch t := string(name); t {
	case "ssh-ed25519":
		key, ok := p.str()
		if !ok || len(key) != ed25519.PublicKeySize {
			return hostKey{}, errMalformed
		}
		return hostKey{keyType: t, public: ed25519.PublicKey(key), bits: 256, sshfp: 4}, nil
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curve, bits := ecdsaCurve(t)
		id, ok := p.str()
		if !ok || "ecdsa-sha2-"+string(id) != t {
			return hostKey{}, errMalformed
		}
		q, ok := p.str()
		if !ok {
			return hostKey{}, errMalformed
		}
		key, err := ecdsa.ParseUncompressedPublicKey(curve, q)
		if err != nil {
			return hostKey{}, errMalformed
		}
		return hostKey{keyType: t, public: key, bits: bits, sshfp: 3}, nil
	case "ssh-rsa":
		e, ok := p.mpint()
		if !ok || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
			return hostKey{}, errMalformed
		}
		n, ok := p.mpint()
		// Bounded both ways: a modulus of a few hundred bits is still a key
		// a server can present, and graded for it; one of tens of thousands
		// is a server spending this program's time.
		if !ok || n.BitLen() < 256 || n.BitLen() > 16384 {
			return hostKey{}, errMalformed
		}
		return hostKey{keyType: t, public: &rsa.PublicKey{N: n, E: int(e.Int64())}, bits: n.BitLen(), sshfp: 1}, nil
	}
	return hostKey{}, errWrongKey
}

func ecdsaCurve(keyType string) (elliptic.Curve, int) {
	switch keyType {
	case "ecdsa-sha2-nistp384":
		return elliptic.P384(), 384
	case "ecdsa-sha2-nistp521":
		return elliptic.P521(), 521
	}
	return elliptic.P256(), 256
}

// keyTypeFor is the key format a host key method signs with.
func keyTypeFor(method string) string {
	switch method {
	case "rsa-sha2-256", "rsa-sha2-512":
		return "ssh-rsa"
	}
	return method
}

// verify checks the host key's signature over the exchange hash, made with
// the method the two agreed (RFC 4253 §6.6, RFC 5656 §3.1.2, RFC 8332 §3,
// RFC 8709 §6).
func (k hostKey) verify(method string, h, blob []byte) error {
	p := parser{b: blob}
	name, ok := p.str()
	if !ok {
		return errMalformed
	}
	sig, ok := p.str()
	if !ok || string(name) != method {
		return errBadSig
	}
	switch key := k.public.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(key, h, sig) {
			return errBadSig
		}
		return nil
	case *ecdsa.PublicKey:
		sp := parser{b: sig}
		r, ok1 := sp.mpint()
		s, ok2 := sp.mpint()
		if !ok1 || !ok2 {
			return errBadSig
		}
		var digest []byte
		switch k.keyType {
		case "ecdsa-sha2-nistp384":
			d := sha512.Sum384(h)
			digest = d[:]
		case "ecdsa-sha2-nistp521":
			d := sha512.Sum512(h)
			digest = d[:]
		default:
			d := sha256.Sum256(h)
			digest = d[:]
		}
		if !ecdsa.Verify(key, digest, r, s) {
			return errBadSig
		}
		return nil
	case *rsa.PublicKey:
		var (
			id     crypto.Hash
			digest []byte
		)
		switch method {
		case "rsa-sha2-512":
			d := sha512.Sum512(h)
			id, digest = crypto.SHA512, d[:]
		case "rsa-sha2-256":
			d := sha256.Sum256(h)
			id, digest = crypto.SHA256, d[:]
		default:
			d := sha1.Sum(h) // #nosec G401 -- ssh-rsa signs with SHA-1; see the import.
			id, digest = crypto.SHA1, d[:]
		}
		if err := rsa.VerifyPKCS1v15(key, id, digest, sig); err != nil {
			return errBadSig
		}
		return nil
	}
	return errWrongKey
}

// fingerprints are the digests of a host key blob: SHA-256 as OpenSSH prints
// it, and both digests an SSHFP record can carry (RFC 4255, RFC 6594).
func fingerprints(blob []byte) (printed string, sum1, sum256 []byte) {
	s256 := sha256.Sum256(blob)
	s1 := sha1.Sum(blob) // #nosec G401 -- SSHFP fingerprint type 1 is SHA-1 by definition.
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s256[:]), s1[:], s256[:]
}
