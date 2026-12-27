package sshscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/policy"
)

// signInAnswer is what the fake server says to the question.
type signInAnswer struct {
	methods string
	letIn   bool

	// first are messages sent before the answer, and raw is sent in place of
	// it. tamper changes a byte of the answer on its way.
	first  [][]byte
	raw    []byte
	tamper bool
	where  func(length int) int
	silent bool
}

// answerSignIn is the server's side of an encrypted connection: it counts and
// derives for itself, takes the service request and one request to sign in,
// and records every message by its number, and the user and method named.
func (f *fakeServer) answerSignIn(conn net.Conn, r io.Reader, ic []byte, x reply, got uint32) {
	client, err := parseKexInit(ic)
	if err != nil {
		return
	}
	in, inMAC, ok := agreed(client.ciphersToServer, f.list.ciphersToServer, client.macsToServer, f.list.macsToServer)
	out, outMAC, ok2 := agreed(client.ciphersToClient, f.list.ciphersToClient, client.macsToClient, f.list.macsToClient)
	if !ok || !ok2 {
		return
	}
	_, _ = conn.Write(packet([]byte{msgNewKeys}))
	// Three of the server's messages so far: its list, its reply, new keys.
	down, _ := newDirection(out, outMAC, x, [3]byte{'B', 'D', 'F'}, 3)
	up, _ := newDirection(in, inMAC, x, [3]byte{'A', 'C', 'E'}, got)
	for {
		payload, err := up.open(r)
		if err != nil {
			return
		}
		f.sent(payload[0])
		switch payload[0] {
		case msgServiceRequest:
			var w writer
			w.byte(msgServiceAccept)
			w.str([]byte("ssh-userauth"))
			_, _ = conn.Write(down.seal(w.b))
		case msgUserauthRequest:
			p := parser{b: payload[1:]}
			name, _ := p.str()
			_, _ = p.str()
			method, _ := p.str()
			f.mu.Lock()
			f.user = string(name) + " " + string(method) + " " + strconv.Itoa(len(p.b))
			f.mu.Unlock()
			for _, m := range f.signIn.first {
				_, _ = conn.Write(down.seal(m))
			}
			answer := f.signIn.raw
			if answer == nil {
				var w writer
				if f.signIn.letIn {
					w.byte(msgUserauthSuccess)
				} else {
					w.byte(msgUserauthFailure)
					w.str([]byte(f.signIn.methods))
					w.byte(0)
				}
				answer = w.b
			}
			if f.signIn.silent {
				return
			}
			sealed := down.seal(answer)
			if f.signIn.tamper {
				sealed[f.signIn.where(len(sealed))] ^= 1
			}
			_, _ = conn.Write(sealed)
		case msgDisconnect:
			// Nothing follows a goodbye.
			if n, _ := r.Read(make([]byte, 1)); n > 0 {
				f.sent(0xff)
			}
			return
		}
	}
}

func ask(t *testing.T, f *fakeServer) *Result {
	t.Helper()
	s := &Scanner{Dial: listen(t, f), Resolver: &fakeSSHFP{answer: dnsclient.SSHFPAnswer{Existed: true}}, AskSignIn: true}
	res, err := s.Scan(context.Background(), "denyfirst.dev")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The question is one request, for a user that says who asked, with the
// method "none" and nothing after it: no password and no key. It travels
// encrypted by whatever the server has that this client runs, and the
// connection is left after the answer, with nothing opened over it.
func TestTheQuestionAboutSigningInCarriesNothingToSignInWith(t *testing.T) {
	for _, c := range []struct{ cipher, mac string }{
		{"aes128-gcm@openssh.com", "none-needed"}, {"aes256-gcm@openssh.com", "none-needed"},
		{"aes128-ctr", "hmac-sha2-256-etm@openssh.com"}, {"aes192-ctr", "hmac-sha2-512-etm@openssh.com"},
		{"aes256-ctr", "hmac-sha2-256"}, {"aes128-ctr", "hmac-sha2-512"},
	} {
		f := newFake(t)
		f.list.ciphersToServer = []string{"chacha20-poly1305@openssh.com", c.cipher}
		f.list.ciphersToClient = f.list.ciphersToServer
		f.list.macsToServer = []string{"umac-128@openssh.com", c.mac}
		f.list.macsToClient = f.list.macsToServer
		f.signIn.methods = "publickey,password"
		got := ask(t, f).Observed.SignIn
		if !got.Asked || !got.Answered || got.Open || !slices.Equal(got.Methods, []string{"publickey", "password"}) || got.User != "porch-check" || got.Reason != "" {
			t.Errorf("%s with %s: %+v", c.cipher, c.mac, got)
		}
		want := []byte{msgKexInit, msgKexDHInit, msgNewKeys, msgServiceRequest, msgUserauthRequest, msgDisconnect}
		if sent := f.messages(t); !bytes.Equal(sent, want) {
			t.Errorf("%s: this client sent %v, want %v", c.cipher, sent, want)
		}
		if f.user != "porch-check none 0" {
			t.Errorf("%s: the request named %q: user, method and bytes after it", c.cipher, f.user)
		}
	}
}

// It is not put unless it was chosen, nor to a server that has not shown it
// holds the key it presents, nor where the two share no cipher this client
// runs; and each of those is said.
func TestTheQuestionAboutSigningInIsPutOnlyWhereItWasChosen(t *testing.T) {
	f := newFake(t)
	res := scan(t, f, nil)
	if res.Observed.SignIn.Asked {
		t.Errorf("not chosen, and asked: %+v", res.Observed.SignIn)
	}
	if sent := f.messages(t); !bytes.Equal(sent, []byte{msgKexInit, msgKexDHInit, msgDisconnect}) {
		t.Errorf("not chosen, and this client sent %v", sent)
	}

	for name, c := range map[string]struct {
		change func(*fakeServer)
		says   string
	}{
		"a signature that does not hold": {func(f *fakeServer) { f.badSig = true }, "the host key's signature did not verify"},
		"no cipher in common": {func(f *fakeServer) {
			f.list.ciphersToServer = []string{"chacha20-poly1305@openssh.com"}
			f.list.ciphersToClient = []string{"chacha20-poly1305@openssh.com"}
		}, "no cipher this client runs"},
		"a cipher one way alone": {func(f *fakeServer) {
			f.list.ciphersToServer = []string{"aes128-gcm@openssh.com"}
			f.list.ciphersToClient = []string{"chacha20-poly1305@openssh.com"}
		}, "no cipher this client runs"},
		"no exchange in common": {func(f *fakeServer) { f.list.kex = []string{"sntrup761x25519-sha512"} }, "no key exchange finished"},
		"compression from the start": {func(f *fakeServer) {
			f.list.compToServer, f.list.compToClient = []string{"zlib"}, []string{"zlib"}
		}, "without compression"},
	} {
		f := newFake(t)
		c.change(f)
		got := ask(t, f).Observed.SignIn
		if !got.Asked || got.Answered || !strings.Contains(got.Reason, c.says) {
			t.Errorf("%s: %+v", name, got)
		}
		if sent := f.messages(t); slices.Contains(sent, msgUserauthRequest) {
			t.Errorf("%s: a request to sign in was sent", name)
		}
	}
}

// What comes back is believed only where it authenticates and reads as an
// answer. A server's banner is its own text and is passed over, unkept; the
// names it lists are bounded; and one that lets anybody in is graded.
func TestTheAnswerAboutSigningInIsReadForWhatItIs(t *testing.T) {
	banner := func(text string) []byte {
		var w writer
		w.byte(msgUserauthBanner)
		w.str([]byte(text))
		w.str(nil)
		return w.b
	}
	many := make([]string, 60)
	for i := range many {
		many[i] = "way" + strconv.Itoa(i)
	}
	for name, c := range map[string]struct {
		answer  signInAnswer
		want    policy.SSHSignIn
		verdict policy.Verdict
	}{
		"a key alone":         {signInAnswer{methods: "publickey"}, policy.SSHSignIn{Answered: true, Methods: []string{"publickey"}}, policy.Strong},
		"in capitals":         {signInAnswer{methods: "PublicKey"}, policy.SSHSignIn{Answered: true, Methods: []string{"publickey"}}, policy.Strong},
		"no way at all":       {signInAnswer{}, policy.SSHSignIn{Answered: true}, policy.Strong},
		"anybody":             {signInAnswer{letIn: true}, policy.SSHSignIn{Answered: true, Open: true}, policy.Insecure},
		"after a banner":      {signInAnswer{methods: "publickey", first: [][]byte{banner("secret notice"), {msgIgnore, 0, 0, 0, 0}, {msgExtInfo, 0, 0, 0, 0}}}, policy.SSHSignIn{Answered: true, Methods: []string{"publickey"}}, policy.Strong},
		"not an answer":       {signInAnswer{raw: []byte{msgKexInit, 1, 2, 3}}, policy.SSHSignIn{Reason: "the server sent a message that does not parse"}, policy.Strong},
		"a name not allowed":  {signInAnswer{methods: "public\x1bkey"}, policy.SSHSignIn{Reason: "the server sent a message that does not parse"}, policy.Strong},
		"closed instead":      {signInAnswer{silent: true}, policy.SSHSignIn{Reason: "the connection closed"}, policy.Strong},
		"told to go":          {signInAnswer{raw: append([]byte{msgDisconnect, 0, 0, 0, 2}, make([]byte, 8)...)}, policy.SSHSignIn{Reason: "the server disconnected, with code 2"}, policy.Strong},
		"nothing but banners": {signInAnswer{first: slices.Repeat([][]byte{banner("x")}, maxSkipped+1)}, policy.SSHSignIn{Reason: "the server sent nothing but messages that carry nothing"}, policy.Strong},
		"more ways than fit":  {signInAnswer{methods: strings.Join(many, ",")}, policy.SSHSignIn{Answered: true, Methods: many[:maxMethods]}, policy.Strong},
	} {
		f := newFake(t)
		f.signIn = c.answer
		res := ask(t, f)
		got := res.Observed.SignIn
		if got.Answered != c.want.Answered || got.Open != c.want.Open || got.Reason != c.want.Reason || !slices.Equal(got.Methods, c.want.Methods) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
		if res.Verdict != c.verdict {
			t.Errorf("%s: %s, want %s", name, res.Verdict, c.verdict)
		}
	}
}

// An answer changed on its way is not believed, whichever byte of it changed
// and whatever it travelled under: the last of what authenticates it, or one
// in the middle of what it says.
func TestAnAnswerChangedOnItsWayIsNotBelieved(t *testing.T) {
	for _, c := range []struct{ cipher, mac string }{
		{"aes128-gcm@openssh.com", ""}, {"aes128-ctr", "hmac-sha2-256-etm@openssh.com"}, {"aes256-ctr", "hmac-sha2-512"},
	} {
		for name, where := range map[string]func(int) int{
			"its end":    func(n int) int { return n - 1 },
			"its middle": func(int) int { return 14 },
		} {
			f := newFake(t)
			f.list.ciphersToServer, f.list.ciphersToClient = []string{c.cipher}, []string{c.cipher}
			f.list.macsToServer, f.list.macsToClient = []string{c.mac}, []string{c.mac}
			if c.mac == "" {
				f.list.macsToServer, f.list.macsToClient = []string{"hmac-sha2-256"}, []string{"hmac-sha2-256"}
			}
			f.signIn = signInAnswer{methods: "publickey", tamper: true, where: where}
			if got := ask(t, f).Observed.SignIn; got.Answered || got.Reason != "the server's answer did not authenticate" {
				t.Errorf("%s %s, %s changed: %+v", c.cipher, c.mac, name, got)
			}
		}
	}
}

// A length a server chooses is bounded before anything is made for it, with
// each way of framing.
func TestAnEncryptedMessagesLengthIsBounded(t *testing.T) {
	x := reply{hash: make([]byte, 32), secret: make([]byte, 36), newHash: sha256.New}
	for _, c := range []struct {
		s suite
		m mac
	}{{suites[0], mac{}}, {suites[4], macs[0]}, {suites[4], macs[2]}} {
		for _, n := range []uint32{0, 1, 15, 33, maxPacket + 1, 1 << 31, ^uint32(0)} {
			d, err := newDirection(c.s, c.m, x, [3]byte{'A', 'C', 'E'}, 3)
			if err != nil {
				t.Fatal(err)
			}
			sent := binary.BigEndian.AppendUint32(nil, n)
			sent = append(sent, make([]byte, 60)...)
			if !c.s.gcm && !c.m.etm {
				// The length is under the cipher, so it is put there.
				same, _ := newDirection(c.s, c.m, x, [3]byte{'A', 'C', 'E'}, 3)
				same.stream.XORKeyStream(sent, sent)
			}
			if _, err := d.open(bytes.NewReader(sent)); err == nil || (n > maxPacket && err != errTooLarge) {
				t.Errorf("%s %s: a length of %d gave %v", c.s.name, c.m.name, n, err)
			}
		}
	}
}

// The fake above runs this package's own cipher code on both sides, so what
// both got wrong it would not show. Where this machine has an OpenSSH server
// it is asked too, once with each cipher and MAC, without root and on a port
// of its own.
func TestARealOpenSSHAnswersTheQuestion(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("another system's own build of OpenSSH starts by its own rules")
	}
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		if sshd = "/usr/sbin/sshd"; !exists(sshd) {
			t.Skip("this machine has no OpenSSH server")
		}
	}
	if u, err := user.Current(); err != nil || (u.Uid == "0" && !exists("/run/sshd")) {
		t.Skip("OpenSSH does not start as root here without its directory")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("no key could be made: %s", out)
	}
	type trial struct{ cipher, mac string }
	trials := []trial{{"aes128-gcm@openssh.com", ""}, {"aes256-gcm@openssh.com", ""}, {"aes192-ctr", ""}, {"aes256-ctr", ""}}
	for _, m := range macs {
		trials = append(trials, trial{"aes128-ctr", m.name})
	}
	for _, c := range trials {
		t.Run(c.cipher+" "+c.mac, func(t *testing.T) {
			t.Parallel()
			// The server is handed each connection rather than a port to
			// listen on. A port found free and let go is anybody's until the
			// server takes it, and beside other tests somebody did take it:
			// one run in two hundred asked a server that was not there.
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"-i", "-e", "-f", "/dev/null", "-h", key,
				"-o", "PasswordAuthentication=yes", "-o", "KbdInteractiveAuthentication=no", "-o", "Ciphers=" + c.cipher}
			if c.mac != "" {
				args = append(args, "-o", "MACs="+c.mac)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var log bytes.Buffer
			served := make(chan struct{})
			go func() {
				defer close(served)
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					handOver(ctx, conn, sshd, args, &log)
				}
			}()
			// Nothing is written to the log, and no server is left, once this
			// returns.
			stop := sync.OnceFunc(func() { _ = l.Close(); cancel(); <-served })
			defer stop()
			s := &Scanner{Dial: &countingDialer{addr: l.Addr().String()}, Resolver: &fakeSSHFP{answer: dnsclient.SSHFPAnswer{Existed: true}}, AskSignIn: true}
			res, err := s.Scan(ctx, "denyfirst.dev")
			if err != nil {
				t.Fatal(err)
			}
			if !res.Observed.Reached {
				stop()
				t.Skipf("OpenSSH did not serve the connection: %s", log.String())
			}
			if got := res.Observed.SignIn; !got.Answered || !slices.Equal(got.Methods, []string{"publickey", "password"}) {
				stop()
				t.Errorf("%+v\n%s", got, log.String())
			}
		})
	}
}

// handOver has OpenSSH serve one connection, as inetd would, and waits for it.
func handOver(ctx context.Context, conn net.Conn, sshd string, args []string, log *bytes.Buffer) {
	defer func() { _ = conn.Close() }()
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	f, err := tcp.File()
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	// #nosec G204 -- a server this test starts, with arguments of its own
	server := exec.CommandContext(ctx, sshd, args...)
	server.Stdin, server.Stdout, server.Stderr = f, f, log
	_ = server.Run()
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
