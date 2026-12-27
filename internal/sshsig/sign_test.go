package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func someKey(t *testing.T, fill byte) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{fill}, ed25519.SeedSize))
}

// What Sign makes, Verify accepts, and only for that key, that namespace and
// those bytes.
func TestASignatureMadeHereVerifiesAndNothingElseDoes(t *testing.T) {
	key, other := someKey(t, 1), someKey(t, 2)
	pub, _ := key.Public().(ed25519.PublicKey)
	notIt, _ := other.Public().(ed25519.PublicKey)
	message := []byte("a report\n")

	sig, err := Sign(key, "porch-report@denyfirst.dev", message)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, "porch-report@denyfirst.dev", message, sig); err != nil {
		t.Fatalf("a signature made here does not verify: %v", err)
	}
	if Verify(notIt, "porch-report@denyfirst.dev", message, sig) == nil {
		t.Error("the signature verifies with a key that did not make it")
	}
	if Verify(pub, "porch-release@denyfirst.dev", message, sig) == nil {
		t.Error("a signature on a report verifies as one on a release")
	}
	if Verify(pub, "porch-report@denyfirst.dev", []byte("a report"), sig) == nil {
		t.Error("the signature verifies over other bytes")
	}
}

func TestOnlyAWholeKeyAndANamedPurposeSign(t *testing.T) {
	key := someKey(t, 1)
	for name, try := range map[string]func() ([]byte, error){
		"no key":                 func() ([]byte, error) { return Sign(nil, "x", nil) },
		"half a key":             func() ([]byte, error) { return Sign(key[:32], "x", nil) },
		"no namespace":           func() ([]byte, error) { return Sign(key, "", nil) },
		"a namespace of a novel": func() ([]byte, error) { return Sign(key, strings.Repeat("x", maxNamespace+1), nil) },
	} {
		if sig, err := try(); err == nil || sig != nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, err := Sign(key, strings.Repeat("x", maxNamespace), nil); err != nil {
		t.Errorf("a namespace of the longest length is refused: %v", err)
	}
}

// The person who checks a report does it with OpenSSH and not with this
// program, so OpenSSH is what has to accept it: the signature, the line the
// signers file holds, and the fingerprint they compare.
func TestOpenSSHAcceptsWhatIsSignedHere(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on this machine")
	}
	dir := t.TempDir()
	key := someKey(t, 7)
	pub, _ := key.Public().(ed25519.PublicKey)
	message := []byte("what was found\n")
	sig, err := Sign(key, "porch-report@denyfirst.dev", message)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	signers := write("signers", []byte(`porch namespaces="porch-report@denyfirst.dev" `+PublicKey(pub)+"\n"))
	sigFile := write("report.sig", sig)

	check := func(message []byte) ([]byte, error) {
		// #nosec G204 -- the test's own files, and a program found on the PATH
		cmd := exec.Command(keygen, "-Y", "verify", "-f", signers, "-I", "porch", "-n", "porch-report@denyfirst.dev", "-s", sigFile)
		cmd.Stdin = bytes.NewReader(message)
		return cmd.CombinedOutput()
	}
	out, err := check(message)
	if err != nil {
		t.Fatalf("ssh-keygen refuses a signature made here: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), Fingerprint(pub)) {
		t.Errorf("ssh-keygen names another fingerprint than %s: %s", Fingerprint(pub), out)
	}
	if out, err := check([]byte("what was not found\n")); err == nil {
		t.Errorf("ssh-keygen accepts it over other bytes: %s", out)
	}

	// The same bytes ssh-keygen writes for the same key and message: Ed25519
	// signs one way, so anything that differs is this program's.
	private := write("key", opensshPrivateKey(t, key))
	// #nosec G204 -- the test's own files, and a program found on the PATH
	cmd := exec.Command(keygen, "-Y", "sign", "-q", "-f", private, "-n", "porch-report@denyfirst.dev")
	cmd.Stdin = bytes.NewReader(message)
	theirs, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh-keygen did not sign: %v", err)
	}
	if !bytes.Equal(theirs, sig) {
		t.Errorf("ssh-keygen writes\n%s\nand this program\n%s", theirs, sig)
	}
}

// opensshPrivateKey writes a private key as OpenSSH keeps one without a
// passphrase, for the test above to sign with.
func opensshPrivateKey(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	pub, _ := key.Public().(ed25519.PublicKey)
	var secret bytes.Buffer
	secret.Write([]byte{0, 0, 0, 1, 0, 0, 0, 1})
	putString(&secret, []byte(keyType))
	putString(&secret, pub)
	putString(&secret, key)
	putString(&secret, nil)
	for i := byte(1); secret.Len()%8 != 0; i++ {
		secret.WriteByte(i)
	}
	var b bytes.Buffer
	b.WriteString("openssh-key-v1\x00")
	putString(&b, []byte("none"))
	putString(&b, []byte("none"))
	putString(&b, nil)
	b.Write([]byte{0, 0, 0, 1})
	putString(&b, keyBlob(pub))
	putString(&b, secret.Bytes())
	return []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" + wrap(b.Bytes()) + "-----END OPENSSH PRIVATE KEY-----\n")
}

func wrap(b []byte) string {
	body := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(body) > armorWidth {
		out.WriteString(body[:armorWidth] + "\n")
		body = body[armorWidth:]
	}
	return out.String() + body + "\n"
}
