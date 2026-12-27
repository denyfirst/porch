// Package sshsig checks an SSH signature the way `ssh-keygen -Y verify` does,
// and makes one the way `ssh-keygen -Y sign` does, for the one kind this
// project uses: an Ed25519 key signing a file.
//
// The format is OpenSSH's PROTOCOL.sshsig. A release's SHA256SUMS is signed
// with `ssh-keygen -Y sign` on the maintainer's machine, in `file` before
// v0.46.0 and in `porch-release@denyfirst.dev` from it on, and every stranger
// checks it with `ssh-keygen -Y verify`. This is the same check,
// written so that porchd can make it without a shell, a binary on the PATH,
// or a dependency: the standard library has Ed25519 and SHA-512, and the
// envelope around them is a few length-prefixed strings.
//
// # What it accepts, and nothing else
//
// One key type (ssh-ed25519), one hash (sha512, ssh-keygen's default and the
// one the release is signed with), one namespace, given by the caller, and
// one key, given by the caller and compared byte for byte with the key the
// signature names. Anything else is refused rather than understood: a
// verifier that grew a second key type or a second hash would be one whose
// security is the weaker of the two, and nothing here needs either.
//
// Input is bounded before it is read, every length is checked against what
// is left, and a signature with anything after it is refused, so a parser
// fed whatever a server chose to send fails closed (see FuzzVerify).
//
// # What it signs
//
// Sign makes the same kind, for one thing: the report an installation hands
// to an auditor (internal/audit), with a key of that installation's own. The
// release key is not in this program and nothing here signs for it.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

// MaxArmored bounds the armored signature read. An Ed25519 signature is a
// little over 300 bytes armored; anything near this is not one.
const MaxArmored = 4 << 10

const (
	magic      = "SSHSIG"
	version    = 1
	keyType    = "ssh-ed25519"
	hashName   = "sha512"
	beginArmor = "-----BEGIN SSH SIGNATURE-----"
	endArmor   = "-----END SSH SIGNATURE-----"
)

// ErrInvalid is every way a signature can fail to verify. The reasons are
// not told apart to the caller: what it does is the same for each, and a
// reason is a hint to whoever is trying to make one pass.
var ErrInvalid = errors.New("the signature does not verify with the release key")

// ParseKey reads the base64 body of an OpenSSH ed25519 public key, the
// middle field of a line in allowed_signers or authorized_keys.
func ParseKey(b64 string) (ed25519.PublicKey, error) {
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, errors.New("sshsig: the key is not base64")
	}
	r := reader{b: blob}
	typ, ok1 := r.string()
	key, ok2 := r.string()
	if !ok1 || !ok2 || string(typ) != keyType || len(key) != ed25519.PublicKeySize || len(r.b) != 0 {
		return nil, errors.New("sshsig: the key is not an ssh-ed25519 public key")
	}
	return ed25519.PublicKey(key), nil
}

// Verify reports whether armored is a signature by key over message, in
// namespace. It returns nil only for a signature that verifies, and
// ErrInvalid for everything else.
func Verify(key ed25519.PublicKey, namespace string, message, armored []byte) error {
	if len(key) != ed25519.PublicKeySize || namespace == "" || len(armored) > MaxArmored {
		return ErrInvalid
	}
	blob, ok := unarmor(armored)
	if !ok {
		return ErrInvalid
	}

	r := reader{b: blob}
	if !r.literal(magic) {
		return ErrInvalid
	}
	if v, ok := r.uint32(); !ok || v != version {
		return ErrInvalid
	}
	pub, ok := r.string()
	if !ok || !sameKey(pub, key) {
		return ErrInvalid
	}
	ns, ok := r.string()
	if !ok || string(ns) != namespace {
		return ErrInvalid
	}
	reserved, ok := r.string()
	if !ok {
		return ErrInvalid
	}
	hash, ok := r.string()
	if !ok || string(hash) != hashName {
		return ErrInvalid
	}
	sigBlob, ok := r.string()
	if !ok || len(r.b) != 0 {
		return ErrInvalid
	}

	s := reader{b: sigBlob}
	typ, ok1 := s.string()
	sig, ok2 := s.string()
	if !ok1 || !ok2 || string(typ) != keyType || len(sig) != ed25519.SignatureSize || len(s.b) != 0 {
		return ErrInvalid
	}

	if !ed25519.Verify(key, signedBytes(ns, reserved, message), sig) {
		return ErrInvalid
	}
	return nil
}

// signedBytes is what an SSH signature is a signature over: the magic, then
// the namespace, the reserved field, the hash's name and the hash of the
// message, each length-prefixed.
func signedBytes(namespace, reserved, message []byte) []byte {
	digest := sha512.Sum512(message)
	var b bytes.Buffer
	b.WriteString(magic)
	putString(&b, namespace)
	putString(&b, reserved)
	putString(&b, []byte(hashName))
	putString(&b, digest[:])
	return b.Bytes()
}

// maxNamespace bounds the namespace Sign takes, well under MaxArmored.
const maxNamespace = 256

// Sign returns an armored signature by key over message, in namespace, as
// `ssh-keygen -Y sign` writes one and `ssh-keygen -Y verify` reads it.
//
// The namespace is what keeps a signature made for one purpose from being
// shown as one made for another, so an empty one is refused here as it is
// there.
func Sign(key ed25519.PrivateKey, namespace string, message []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("sshsig: the key is not an Ed25519 private key")
	}
	if namespace == "" || len(namespace) > maxNamespace {
		return nil, errors.New("sshsig: the namespace is empty or too long")
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("sshsig: the key is not an Ed25519 private key")
	}

	var sig bytes.Buffer
	putString(&sig, []byte(keyType))
	putString(&sig, ed25519.Sign(key, signedBytes([]byte(namespace), nil, message)))

	var blob bytes.Buffer
	blob.WriteString(magic)
	blob.Write([]byte{0, 0, 0, version})
	putString(&blob, keyBlob(pub))
	putString(&blob, []byte(namespace))
	putString(&blob, nil)
	putString(&blob, []byte(hashName))
	putString(&blob, sig.Bytes())

	var out bytes.Buffer
	out.WriteString(beginArmor + "\n")
	body := base64.StdEncoding.EncodeToString(blob.Bytes())
	for len(body) > armorWidth {
		out.WriteString(body[:armorWidth] + "\n")
		body = body[armorWidth:]
	}
	out.WriteString(body + "\n" + endArmor + "\n")
	return out.Bytes(), nil
}

// armorWidth is where ssh-keygen breaks the lines of a signature.
const armorWidth = 70

// PublicKey writes a public key as OpenSSH does, its type and its base64,
// which is what a line of an allowed signers file ends with.
func PublicKey(key ed25519.PublicKey) string {
	return keyType + " " + base64.StdEncoding.EncodeToString(keyBlob(key))
}

// Fingerprint is a public key's fingerprint as `ssh-keygen -l` prints it.
func Fingerprint(key ed25519.PublicKey) string {
	sum := sha256.Sum256(keyBlob(key))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// keyBlob is a public key in SSH's wire format: its type, then the key.
func keyBlob(key ed25519.PublicKey) []byte {
	var b bytes.Buffer
	putString(&b, []byte(keyType))
	putString(&b, key)
	return b.Bytes()
}

// sameKey reports whether a public key blob is the ssh-ed25519 key given.
func sameKey(blob []byte, key ed25519.PublicKey) bool {
	r := reader{b: blob}
	typ, ok1 := r.string()
	k, ok2 := r.string()
	return ok1 && ok2 && len(r.b) == 0 && string(typ) == keyType && bytes.Equal(k, key)
}

// unarmor takes the base64 between the armor lines. The lines have to be
// there, in order, and nothing but whitespace may surround them.
func unarmor(armored []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(armored))
	body, ok := strings.CutPrefix(text, beginArmor)
	if !ok {
		return nil, false
	}
	body, ok = strings.CutSuffix(body, endArmor)
	if !ok {
		return nil, false
	}
	body = strings.Join(strings.Fields(body), "")
	blob, err := base64.StdEncoding.DecodeString(body)
	if err != nil || len(blob) == 0 {
		return nil, false
	}
	return blob, true
}

// reader takes SSH wire-format fields off the front of b.
type reader struct{ b []byte }

func (r *reader) literal(s string) bool {
	if len(r.b) < len(s) || string(r.b[:len(s)]) != s {
		return false
	}
	r.b = r.b[len(s):]
	return true
}

func (r *reader) uint32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

// string reads a length-prefixed field, refusing a length longer than what
// is left: the length is read from the input and is not to be trusted.
func (r *reader) string() ([]byte, bool) {
	n, ok := r.uint32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s, true
}

// putString writes a length-prefixed field. Every field written is a slice
// of a blob Verify bounded to MaxArmored before decoding, a digest, a key or a
// signature of a fixed size, or a namespace Sign bounded.
func putString(w *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s))) // #nosec G115 -- bounded, see above
	w.Write(n[:])
	w.Write(s)
}
