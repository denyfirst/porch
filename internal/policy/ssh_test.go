package policy

import (
	"slices"
	"strings"
	"testing"
)

// modernSSH is what OpenSSH 9.6 offers out of the box, read whole: its own
// lists, an Ed25519 key whose signature held, and a name with no SSHFP.
func modernSSH() SSHFacts {
	return SSHFacts{
		Host:            "example.org",
		Port:            22,
		Address:         "192.0.2.10",
		Reached:         true,
		ProtocolVersion: "2.0",
		Software:        []Software{{Name: "OpenSSH", Where: "identification", Versioned: true}},
		AlgorithmsRead:  true,
		KeyExchange: []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
			"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
			"ext-info-s", "kex-strict-s-v00@openssh.com"},
		HostKeyTypes:    []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
		CiphersToServer: []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
		CiphersToClient: []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
		MACsToServer:    []string{"umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"},
		MACsToClient:    []string{"umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"},
		Compression:     []string{"none", "zlib@openssh.com"},
		HostKey: &SSHHostKey{Type: "ssh-ed25519", Signature: "ssh-ed25519", Bits: 256,
			Fingerprint: "SHA256:NX8tXzGuLERHF1hrvhHLlHTtbpaXigyV/qMda9065Fo", Verified: true, SSHFPAlgorithm: 4},
		KeyExchangeUsed: "curve25519-sha256",
		SSHFPRead:       true,
		Policy:          SSHVersion,
	}
}

func sshRuleIDs(g SSHFinding) []string {
	var out []string
	for _, f := range g.Findings {
		out = append(out, f.RuleID)
	}
	return out
}

func noteTexts(g SSHFinding, kind NoteKind) string {
	return strings.Join(Texts(NotesOfKind(g.Notes, kind)), "\n")
}

// A server offering what current OpenSSH offers, read whole, is strong, and
// what it offers beyond the rules is said beside the verdict.
func TestACurrentSSHServerIsStrong(t *testing.T) {
	g := GradeSSH(modernSSH())
	if g.Verdict != Strong || len(g.Findings) != 0 || g.Withheld != "" {
		t.Fatalf("verdict %q, findings %v, withheld %q", g.Verdict, sshRuleIDs(g), g.Withheld)
	}
	observed := noteTexts(g, KindObserved)
	for _, want := range []string{
		"The server names itself OpenSSH, with its version.",
		"It offers strict key exchange, the countermeasure to Terrapin.",
		"It offers a post-quantum key exchange: sntrup761x25519-sha512@openssh.com.",
		"Its host key is ssh-ed25519, SHA256:NX8tXzGuLERHF1hrvhHLlHTtbpaXigyV/qMda9065Fo.",
		"No SSHFP record is published for example.org",
	} {
		if !strings.Contains(observed, want) {
			t.Errorf("the report does not say %q; it says:\n%s", want, observed)
		}
	}
}

// Each rule is raised by what it reads and by nothing else, with the verdict
// its document's word gives it.
func TestEachSSHRuleIsRaisedByItsOwnCondition(t *testing.T) {
	cases := []struct {
		name    string
		change  func(*SSHFacts)
		rule    string
		verdict Verdict
	}{
		{"rsa1024-sha1", func(f *SSHFacts) { f.KeyExchange = append(f.KeyExchange, "rsa1024-sha1") },
			"ssh.kex-disallowed", Insecure},
		{"group1", func(f *SSHFacts) { f.KeyExchange = append(f.KeyExchange, "diffie-hellman-group1-sha1") },
			"ssh.kex-deprecated", Weak},
		{"gex-sha1", func(f *SSHFacts) { f.KeyExchange = append(f.KeyExchange, "diffie-hellman-group-exchange-sha1") },
			"ssh.kex-deprecated", Weak},
		{"gss sha1", func(f *SSHFacts) { f.KeyExchange = append(f.KeyExchange, "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==") },
			"ssh.kex-deprecated", Weak},
		{"dss", func(f *SSHFacts) { f.HostKeyTypes = append(f.HostKeyTypes, "ssh-dss") },
			"ssh.hostkey-dsa", Insecure},
		{"ssh-rsa", func(f *SSHFacts) { f.HostKeyTypes = append(f.HostKeyTypes, "ssh-rsa") },
			"ssh.hostkey-sha1", Weak},
		{"none cipher", func(f *SSHFacts) { f.CiphersToClient = append(f.CiphersToClient, "none") },
			"ssh.cipher-none", Insecure},
		{"arcfour", func(f *SSHFacts) { f.CiphersToServer = append(f.CiphersToServer, "arcfour256") },
			"ssh.cipher-rc4", Insecure},
		{"3des", func(f *SSHFacts) { f.CiphersToServer = append(f.CiphersToServer, "3des-cbc") },
			"ssh.cipher-3des", Insecure},
		{"des", func(f *SSHFacts) { f.CiphersToServer = append(f.CiphersToServer, "des-cbc") },
			"ssh.cipher-des", Insecure},
		{"aes cbc", func(f *SSHFacts) { f.CiphersToServer = append(f.CiphersToServer, "aes128-cbc") },
			"ssh.cipher-cbc", Weak},
		{"lysator", func(f *SSHFacts) { f.CiphersToServer = append(f.CiphersToServer, "rijndael-cbc@lysator.liu.se") },
			"ssh.cipher-cbc", Weak},
		{"none mac", func(f *SSHFacts) { f.MACsToServer = append(f.MACsToServer, "none") },
			"ssh.mac-none", Insecure},
		{"short rsa", func(f *SSHFacts) {
			f.HostKey = &SSHHostKey{Type: "ssh-rsa", Signature: "rsa-sha2-512", Bits: 1024, Fingerprint: "SHA256:x", Verified: true, SSHFPAlgorithm: 1}
		}, "ssh.hostkey-short-rsa", Insecure},
		{"terrapin", func(f *SSHFacts) {
			f.KeyExchange = slices.DeleteFunc(slices.Clone(f.KeyExchange), func(n string) bool { return n == sshStrictKex })
		},
			"ssh.terrapin", Weak},
		{"sshfp mismatch", func(f *SSHFacts) {
			f.SSHFP = []SSHFPRecord{{Algorithm: 4, FingerprintType: 2, Fingerprint: "00"}}
		}, "ssh.sshfp-mismatch", Weak},
	}
	for _, c := range cases {
		f := modernSSH()
		c.change(&f)
		g := GradeSSH(f)
		ids := sshRuleIDs(g)
		if len(ids) != 1 || ids[0] != c.rule {
			t.Errorf("%s: raised %v, want %s alone", c.name, ids, c.rule)
			continue
		}
		if g.Findings[0].Verdict != c.verdict || g.Verdict != c.verdict {
			t.Errorf("%s: %s is %q and the verdict %q, want %q", c.name, c.rule, g.Findings[0].Verdict, g.Verdict, c.verdict)
		}
		if g.Findings[0].Policy != SSHVersion || len(g.Findings[0].References) == 0 {
			t.Errorf("%s: the finding names rule set %q and %d references", c.name, g.Findings[0].Policy, len(g.Findings[0].References))
		}
		if !strings.Contains(g.Findings[0].Rationale, ".") {
			t.Errorf("%s: the rationale is not a sentence", c.name)
		}
	}
}

// Terrapin needs its conditions, all of them: ChaCha20-Poly1305 alone, or a
// CBC cipher beside an encrypt-then-MAC MAC, and no strict key exchange. A
// server with strict key exchange, or with CBC and no such MAC, does not have
// them.
func TestTerrapinIsRaisedOnlyWhereItsConditionsArePresent(t *testing.T) {
	noStrict := func(f *SSHFacts) {
		f.KeyExchange = slices.DeleteFunc(slices.Clone(f.KeyExchange), func(n string) bool { return n == sshStrictKex })
	}
	noChaCha := func(f *SSHFacts) {
		drop := func(n string) bool { return n == "chacha20-poly1305@openssh.com" }
		f.CiphersToServer = slices.DeleteFunc(slices.Clone(f.CiphersToServer), drop)
		f.CiphersToClient = slices.DeleteFunc(slices.Clone(f.CiphersToClient), drop)
	}
	cbc := func(f *SSHFacts) { f.CiphersToServer = append(f.CiphersToServer, "aes256-cbc") }
	noETM := func(f *SSHFacts) {
		f.MACsToServer = slices.DeleteFunc(slices.Clone(f.MACsToServer), sshETM)
		f.MACsToClient = slices.DeleteFunc(slices.Clone(f.MACsToClient), sshETM)
	}

	cases := []struct {
		name    string
		changes []func(*SSHFacts)
		want    bool
	}{
		{"strict kex with ChaCha20", nil, false},
		{"ChaCha20 without strict kex", []func(*SSHFacts){noStrict}, true},
		{"CBC and EtM without strict kex", []func(*SSHFacts){noStrict, noChaCha, cbc}, true},
		{"CBC without EtM", []func(*SSHFacts){noStrict, noChaCha, cbc, noETM}, false},
		{"EtM without CBC", []func(*SSHFacts){noStrict, noChaCha}, false},
		{"CBC and EtM with strict kex", []func(*SSHFacts){noChaCha, cbc}, false},
	}
	for _, c := range cases {
		f := modernSSH()
		for _, change := range c.changes {
			change(&f)
		}
		got := slices.Contains(sshRuleIDs(GradeSSH(f)), "ssh.terrapin")
		if got != c.want {
			t.Errorf("%s: Terrapin raised %v, want %v", c.name, got, c.want)
		}
	}
}

// A method a document keeps is reported and not graded, however old it looks
// (R21): diffie-hellman-group14-sha1 is MAY in RFC 9142, and no SSH document
// deprecates HMAC-MD5.
func TestWhatADocumentKeepsIsReportedAndNotGraded(t *testing.T) {
	f := modernSSH()
	f.KeyExchange = append(f.KeyExchange, "diffie-hellman-group14-sha1")
	f.MACsToClient = append(f.MACsToClient, "hmac-md5", "hmac-md5-96")
	g := GradeSSH(f)
	if g.Verdict != Strong || len(g.Findings) != 0 {
		t.Fatalf("verdict %q with %v", g.Verdict, sshRuleIDs(g))
	}
	observed := noteTexts(g, KindObserved)
	for _, want := range []string{"diffie-hellman-group14-sha1", "hmac-md5 and hmac-md5-96"} {
		if !strings.Contains(observed, want) {
			t.Errorf("the report does not mention %s", want)
		}
	}
}

// Nothing measured is not graded, and something measured in part is not
// strong (R4): each gap says what it is.
func TestAnSSHVerdictIsWithheldWhereSomethingWasNotRead(t *testing.T) {
	cases := []struct {
		name     string
		change   func(*SSHFacts)
		withheld string
		says     string
	}{
		{"nothing answered", func(f *SSHFacts) { *f = SSHFacts{Host: "example.org", Port: 22, Reason: "the connection timed out"} },
			"", "Nothing answered on port 22 from here: the connection timed out."},
		{"not SSH", func(f *SSHFacts) { f.NotSSH, f.AlgorithmsRead = true, false },
			"port 22 answers, and not with SSH", "did not say it speaks SSH"},
		{"protocol 1", func(f *SSHFacts) { f.ProtocolVersion, f.AlgorithmsRead = "1.5", false },
			"the server speaks only SSH protocol 1, which this check does not read", "protocol 1.5"},
		{"no lists", func(f *SSHFacts) { f.AlgorithmsRead, f.AlgorithmsReason = false, "the connection closed" },
			"what the server offers was not read", "What the server offers was not read: the connection closed."},
		{"no host key", func(f *SSHFacts) { f.HostKey, f.HostKeyReason = nil, "no key exchange this client speaks" },
			"the host key was not read", "The host key was not read: no key exchange this client speaks."},
		{"signature unchecked", func(f *SSHFacts) { f.HostKey.Verified = false },
			"the host key's signature over the exchange was not checked", "Its signature over the exchange was not checked here."},
		{"no SSHFP answer", func(f *SSHFacts) { f.SSHFPRead, f.SSHFPReason = false, "the resolver did not answer" },
			"whether DNS publishes the key's fingerprint was not read", "the resolver did not answer"},
	}
	for _, c := range cases {
		f := modernSSH()
		c.change(&f)
		g := GradeSSH(f)
		if g.Verdict != Ungraded || g.Withheld != c.withheld {
			t.Errorf("%s: verdict %q, withheld %q; want ungraded, withheld %q", c.name, g.Verdict, g.Withheld, c.withheld)
		}
		if all := noteTexts(g, KindUnsettled) + noteTexts(g, KindObserved); !strings.Contains(all, c.says) {
			t.Errorf("%s: the report does not say %q:\n%s", c.name, c.says, all)
		}
	}

	// A finding still stands where a gap would withhold strong: a server that
	// offers RC4 is insecure whether or not its host key was read.
	f := modernSSH()
	f.HostKey = nil
	f.CiphersToServer = append(f.CiphersToServer, "arcfour")
	if g := GradeSSH(f); g.Verdict != Insecure || g.Withheld != "" {
		t.Errorf("RC4 with no host key read: verdict %q, withheld %q", g.Verdict, g.Withheld)
	}
}

// A published fingerprint is compared only with a key of its own kind, and
// only by a digest this program computes; what it found is said either way.
func TestSSHFPIsComparedOnlyWithItsOwnKindOfKey(t *testing.T) {
	cases := []struct {
		name      string
		records   []SSHFPRecord
		validated bool
		mismatch  bool
		says      string
	}{
		{"another kind of key", []SSHFPRecord{{Algorithm: 1, FingerprintType: 2, Fingerprint: "00"}}, true, false,
			"none of them for a ssh-ed25519 key"},
		{"a digest type nobody defined", []SSHFPRecord{{Algorithm: 4, FingerprintType: 9, Fingerprint: "00"}}, true, false,
			"none of them for a ssh-ed25519 key"},
		{"matching and validated", []SSHFPRecord{{Algorithm: 4, FingerprintType: 2, Fingerprint: "ab", Matches: true}}, true, false,
			"matches the host key, and the resolver says the answer was validated"},
		{"matching and not validated", []SSHFPRecord{{Algorithm: 4, FingerprintType: 2, Fingerprint: "ab", Matches: true}}, false, false,
			"RFC 4255 has clients not trust it"},
		{"one stale record beside a matching one", []SSHFPRecord{
			{Algorithm: 4, FingerprintType: 2, Fingerprint: "00"},
			{Algorithm: 4, FingerprintType: 1, Fingerprint: "ab", Matches: true},
		}, true, false, "matches the host key"},
		{"no record matches", []SSHFPRecord{{Algorithm: 4, FingerprintType: 1, Fingerprint: "00"}}, true, true, ""},
	}
	for _, c := range cases {
		f := modernSSH()
		f.SSHFP, f.SSHFPValidated = c.records, c.validated
		g := GradeSSH(f)
		if got := slices.Contains(sshRuleIDs(g), "ssh.sshfp-mismatch"); got != c.mismatch {
			t.Errorf("%s: mismatch raised %v, want %v", c.name, got, c.mismatch)
		}
		if c.says != "" && !strings.Contains(noteTexts(g, KindObserved), c.says) {
			t.Errorf("%s: the report does not say %q", c.name, c.says)
		}
	}
}

// Every SSH result carries what no SSH check here can see, in the words the
// checks document prints, whatever else it says.
func TestEverySSHResultCarriesItsLimits(t *testing.T) {
	for _, f := range []SSHFacts{modernSSH(), {Host: "example.org", Port: 22}} {
		standing := noteTexts(GradeSSH(f), KindStanding)
		for _, l := range SSHStandingLimits() {
			if !strings.Contains(standing, l.Text) {
				t.Errorf("a result does not carry the limit %s", l.ID)
			}
		}
	}
}

// A finding's sentence is true of what was offered: the 1024-bit group is
// named only where it is offered, and a refused connection is not described
// as a dropped one.
func TestAnSSHSentenceIsTrueOfWhatWasOffered(t *testing.T) {
	f := modernSSH()
	f.KeyExchange = append(f.KeyExchange, "diffie-hellman-group-exchange-sha1")
	g := GradeSSH(f)
	if r := g.Findings[0].Rationale; strings.Contains(r, "1024") || !strings.Contains(r, "it rests on SHA-1") {
		t.Errorf("group exchange alone: %q", r)
	}
	f.KeyExchange = append(f.KeyExchange, "diffie-hellman-group1-sha1")
	if r := GradeSSH(f).Findings[0].Rationale; !strings.Contains(r, "each rests on SHA-1") || !strings.Contains(r, "group1-sha1's 1024-bit group") {
		t.Errorf("both: %q", r)
	}

	refused := GradeSSH(SSHFacts{Host: "example.org", Port: 22, Reason: "the connection was refused"})
	if text := noteTexts(refused, KindUnsettled); strings.Contains(text, "drops") {
		t.Errorf("a refusal is described as a drop: %q", text)
	}
}

// Whether an SSH server offers a post-quantum key exchange is said from the
// list it sent, and nothing is said where the list was not read (R4).
func TestTheSSHPostQuantumOfferIsReadFromTheList(t *testing.T) {
	pq, line := SSHPostQuantumOffer(SSHFacts{AlgorithmsRead: true,
		KeyExchange: []string{"mlkem768x25519-sha256", "curve25519-sha256", "sntrup761x25519-sha512@openssh.com"}})
	if len(pq) != 2 || line != "offered: mlkem768x25519-sha256, sntrup761x25519-sha512@openssh.com" {
		t.Errorf("offered: %q %q", pq, line)
	}
	if pq, line := SSHPostQuantumOffer(SSHFacts{AlgorithmsRead: true, KeyExchange: []string{"curve25519-sha256"}}); pq != nil ||
		line != "not offered: the server lists no post-quantum key exchange" {
		t.Errorf("none offered: %q %q", pq, line)
	}
	if pq, line := SSHPostQuantumOffer(SSHFacts{KeyExchange: []string{"mlkem768x25519-sha256"}}); pq != nil || line != "" {
		t.Errorf("not read: %q %q", pq, line)
	}
}

// From the operator's network a host given by its address has no name a
// fingerprint could be published under, so the question does not arise and
// the server is graded on the rest: strong where everything else is
// (porch-ssh-v2). Under v1 it was withheld, so no server checked from the
// network was ever strong. A name whose fingerprints were not read is still
// withheld, from the network or not, and a nameless host is said to be one,
// as a note rather than something not established.
func TestAHostGivenByItsAddressIsGradedWithoutAFingerprint(t *testing.T) {
	f := modernSSH()
	f.Host, f.From, f.Range = "10.0.0.9", FromNetwork, "10.0.0.0/24"
	f.SSHFPRead, f.SSHFPNameless = false, true
	g := GradeSSH(f)
	if g.Verdict != Strong || g.Withheld != "" {
		t.Errorf("a clean server given by its address: verdict %q, withheld %q", g.Verdict, g.Withheld)
	}
	if !strings.Contains(noteTexts(g, KindObserved), "10.0.0.9 was given by its address") ||
		strings.Contains(noteTexts(g, KindUnsettled), "fingerprint") {
		t.Errorf("what is said of the fingerprint:\nobserved %s\nunsettled %s", noteTexts(g, KindObserved), noteTexts(g, KindUnsettled))
	}
	rows := SSHRows(f)
	var said string
	for _, r := range rows {
		if r.Label == "Fingerprint (SSHFP)" {
			said = r.Value
		}
	}
	if !strings.HasPrefix(said, "not asked: the host was given by its address") {
		t.Errorf("the fingerprint row says %q", said)
	}

	named := modernSSH()
	named.Host, named.From, named.Range = "intranet.corp", FromNetwork, "10.0.0.0/24"
	named.SSHFPRead, named.SSHFPReason = false, "your resolver did not answer the question"
	if g := GradeSSH(named); g.Verdict != Ungraded || g.Withheld != "whether DNS publishes the key's fingerprint was not read" {
		t.Errorf("a name with no fingerprints read: verdict %q, withheld %q", g.Verdict, g.Withheld)
	}
}

// The row about signing in says which state it is: not asked, which is the
// ordinary one, asked and not answered, let in with nothing, or the ways the
// server names, in words. Only the third is graded; a password is said, with
// what to do about it.
func TestTheRowSaysHowAServerSignsPeopleIn(t *testing.T) {
	for _, c := range []struct {
		signIn   SSHSignIn
		row      string
		password bool
	}{
		{SSHSignIn{}, "not asked: it is asked only where you choose it, because the server's log shows it", false},
		{SSHSignIn{Asked: true, Reason: "a reason"}, "not answered: a reason", false},
		{SSHSignIn{Asked: true, Answered: true, Open: true, User: "porch-check"}, "with nothing: it let in porch-check, with no password and no key", false},
		{SSHSignIn{Asked: true, Answered: true, Methods: []string{"publickey"}}, "with a key (publickey)", false},
		{SSHSignIn{Asked: true, Answered: true, Methods: []string{"publickey", "password"}}, "with a key, or a password (publickey, password)", true},
		{SSHSignIn{Asked: true, Answered: true, Methods: []string{"keyboard-interactive"}}, "with a password or a code it asks for (keyboard-interactive)", true},
		{SSHSignIn{Asked: true, Answered: true, Methods: []string{"gssapi-with-mic", "gssapi-keyex", "x@y"}}, "with Kerberos, or a way this check does not know (gssapi-with-mic, gssapi-keyex, x@y)", false},
		{SSHSignIn{Asked: true, Answered: true}, "in no way it names", false},
		// Not answered, whatever else is in it.
		{SSHSignIn{Asked: true, Reason: "a reason", Methods: []string{"password"}}, "not answered: a reason", false},
	} {
		f := SSHFacts{Port: 22, Reached: true, ProtocolVersion: "2.0", AlgorithmsRead: true, SSHFPRead: true,
			HostKey: &SSHHostKey{Type: "ssh-ed25519", Verified: true}, SignIn: c.signIn}
		if got := c.signIn.TakesPassword(); got != c.password {
			t.Errorf("%+v takes a password: %t", c.signIn, got)
		}
		var row string
		for _, r := range SSHRows(f) {
			if r.Label == "Signing in" {
				row = r.Value
			}
		}
		if row != c.row {
			t.Errorf("%+v reads %q, want %q", c.signIn, row, c.row)
		}
		got := GradeSSH(f)
		if open := got.Verdict == Insecure && len(got.Findings) == 1 && got.Findings[0].RuleID == "ssh.no-authentication"; open != c.signIn.Open {
			t.Errorf("%+v: %s, %+v", c.signIn, got.Verdict, got.Findings)
		}
		if !c.signIn.Open && got.Verdict != Strong {
			t.Errorf("%+v was graded: %s", c.signIn, got.Verdict)
		}
		var says string
		for _, n := range got.Notes {
			says += n.Text + "\n"
		}
		if strings.Contains(says, "The server takes a password.") != c.password {
			t.Errorf("%+v: a password is said to be taken: %t", c.signIn, !c.password)
		}
		if strings.Contains(says, "One request to sign in was sent") != c.signIn.Asked {
			t.Errorf("%+v: what was sent is not said, or said and not sent", c.signIn)
		}
		if c.signIn.Asked && !c.signIn.Answered && !strings.Contains(says, "asked and not answered: a reason") {
			t.Errorf("%+v: the silence is not said", c.signIn)
		}
	}
}
