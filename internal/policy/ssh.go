package policy

import (
	"strconv"
	"strings"
)

// The rules for what an SSH server shows before anybody logs in.
//
// Everything graded here is in the server's first two messages and the key
// exchange that follows them: the line naming the protocol it speaks, the
// lists of algorithms it is willing to use, and its host key. A client that
// connects sees all of it, and so does whoever stands between the two. Nothing
// here asks for a user name or an authentication method, so nothing here can
// say how logging in works (LimitSSHNoLogin).
//
// The line is the one the other rule sets draw. A method is graded where a
// document says not to use it, and the verdict follows the document's word:
// MUST NOT, or a published break, is insecure; SHOULD NOT, or a known
// structural weakness, is weak (R21). Where a document keeps a method for old
// clients — diffie-hellman-group14-sha1 is MAY in RFC 9142 — the report says
// it is there and grades nothing, however old it looks.
//
// Offered is enough. An SSH client takes the first method in its own list
// that the server also lists, so a method the server offers is one an old or
// badly configured client will use, and one a client can be pushed towards.
// The worst one offered sets the verdict, as the worst suite does for TLS.

// SSHVersion identifies this rule set, which moves independently of the
// others.
//
// v1, 2026-12-18. The first SSH rules: key exchanges RFC 9142 deprecates or
// disallows, RC4 (RFC 8758), triple DES and single DES, CBC, no encryption and
// no integrity, the prefix truncation called Terrapin where its conditions are
// present, SHA-1 and DSA host key signatures, an RSA host key shorter than
// 2048 bits, and a published fingerprint that does not match the key.
// v2, 2026-12-21. From the operator's network the fingerprint question is
// answered too. For a host named, the operator's resolver is asked, the one
// already asked for its address, so ssh.sshfp-mismatch can be raised there.
// For a host given by its address there is no name to ask about, and the
// server is graded on the rest. Under v1 neither was asked, and every server
// checked from the network was withheld from strong whatever it offered.
//
// v3, 2026-12-27. ssh.no-authentication: a server that signs in a user it was
// never told of, with nothing, is insecure. Raised only where somebody chose
// to have the question asked.
const SSHVersion = "porch-ssh-v3"

var (
	// RFC 9142 updates RFC 4250, RFC 4253, RFC 4432 and RFC 4462; the RFC
	// Editor lists nothing obsoleting or updating it (read 2026-12-18). Its
	// Table 12 is where each method name's requirement is.
	rfc9142 = Reference{"RFC 9142 — Key Exchange (KEX) Method Updates and Recommendations for SSH", "https://www.rfc-editor.org/rfc/rfc9142"}
	// RFC 8758 §2: arcfour, arcfour128 and arcfour256 MUST NOT be used.
	rfc8758 = Reference{"RFC 8758 (BCP 227) — Deprecating RC4 in Secure Shell", "https://www.rfc-editor.org/rfc/rfc8758"}
	// RFC 8332 §5.1 and §5.2: RSA and DSA keys shorter than 2048 bits and SHA-1
	// signatures are disallowed by NIST, and servers SHOULD start to disable
	// "ssh-rsa".
	rfc8332 = Reference{"RFC 8332 — Use of RSA Keys with SHA-256 and SHA-512 in SSH", "https://www.rfc-editor.org/rfc/rfc8332"}
	// RFC 4253 §6.3 and §6.4 list "none" for encryption and for integrity as
	// NOT RECOMMENDED.
	rfc4253 = Reference{"RFC 4253 — The Secure Shell (SSH) Transport Layer Protocol", "https://www.rfc-editor.org/rfc/rfc4253"}
	// RFC 4252 §5.2: a server must not accept a request with the method "none"
	// unless no authentication is needed.
	rfc4252 = Reference{"RFC 4252 — The Secure Shell (SSH) Authentication Protocol", "https://www.rfc-editor.org/rfc/rfc4252"}
	// RFC 4255 §2.3: the algorithm and the fingerprint MUST match; §2.4: a
	// record not authenticated by DNSSEC MUST NOT be trusted.
	rfc4255 = Reference{"RFC 4255 — Using DNS to Securely Publish SSH Key Fingerprints", "https://www.rfc-editor.org/rfc/rfc4255"}

	terrapin   = Reference{"Terrapin — CVE-2023-48795", "https://nvd.nist.gov/vuln/detail/CVE-2023-48795"}
	sshCBCLeak = Reference{"SSH CBC plaintext recovery — CVE-2008-5161", "https://nvd.nist.gov/vuln/detail/CVE-2008-5161"}
)

// SSHHostKey is the host key one key exchange received, and what it is.
type SSHHostKey struct {
	// Type is the key's own format name: ssh-ed25519, ecdsa-sha2-nistp256,
	// ssh-rsa. Signature is the method it signed the exchange with, which for
	// an RSA key is rsa-sha2-512, rsa-sha2-256 or ssh-rsa.
	Type      string `json:"type"`
	Signature string `json:"signature"`

	// Bits is the size of the key: the modulus for RSA, the curve for ECDSA,
	// 256 for Ed25519.
	Bits int `json:"bits"`

	// Fingerprint is the SHA-256 of the key, as OpenSSH prints it:
	// "SHA256:" and the digest in base64 without padding. A reader compares
	// it with what their own client showed on first connecting.
	Fingerprint string `json:"fingerprint"`

	// Verified is the key's signature over the exchange checked here and
	// holding, which is what shows the server holds the key it presented.
	Verified bool `json:"verified"`

	// SSHFPAlgorithm is the number an SSHFP record carries for this kind of
	// key (RFC 4255, RFC 6594, RFC 7479); 0 for none.
	SSHFPAlgorithm uint8 `json:"sshfpAlgorithm,omitempty"`

	// SHA1 and SHA256 are the two digests an SSHFP record can carry, kept
	// for the comparison and not printed.
	SHA1   []byte `json:"-"`
	SHA256 []byte `json:"-"`
}

// SSHFPRecord is one fingerprint published in DNS, as it was read.
type SSHFPRecord struct {
	Algorithm       uint8  `json:"algorithm"`
	FingerprintType uint8  `json:"fingerprintType"`
	Fingerprint     string `json:"fingerprint"`

	// Matches is true where this record is for the key read and its digest
	// is that key's.
	Matches bool `json:"matches,omitempty"`
}

// SSHFacts is what one connection to one SSH server established.
type SSHFacts struct {
	Host string `json:"host"`
	Port int    `json:"port"`

	// Address is the address that answered, where one did.
	Address string `json:"address,omitempty"`

	// Reached is a connection opening. Reason says why none did, where none
	// did, or why nothing could be read from one that did.
	Reached bool   `json:"reached"`
	Reason  string `json:"reason,omitempty"`

	// NotSSH is something answering on the port and not saying it speaks SSH.
	NotSSH bool `json:"notSSH,omitempty"`

	// ProtocolVersion is what the server's identification line says it
	// speaks: "2.0", or "1.99" for 2.0 and the older protocol 1 both, or a
	// 1.x for protocol 1 alone.
	ProtocolVersion string `json:"protocolVersion,omitempty"`

	// Software is the product the identification line names, from a fixed
	// list, and whether a version came with it. The version is never kept
	// (internal/announce).
	Software []Software `json:"software,omitempty"`

	// The server's algorithm lists, in its own order, as its KEXINIT gave
	// them (RFC 4253 §7.1). Each direction has a list of its own, and they
	// are almost always the same; both are kept, because a report that
	// merged them could not say which direction a method was offered for.
	AlgorithmsRead   bool     `json:"algorithmsRead"`
	AlgorithmsReason string   `json:"algorithmsReason,omitempty"`
	KeyExchange      []string `json:"keyExchange,omitempty"`
	HostKeyTypes     []string `json:"hostKeyTypes,omitempty"`
	CiphersToServer  []string `json:"ciphersToServer,omitempty"`
	CiphersToClient  []string `json:"ciphersToClient,omitempty"`
	MACsToServer     []string `json:"macsToServer,omitempty"`
	MACsToClient     []string `json:"macsToClient,omitempty"`
	Compression      []string `json:"compression,omitempty"`

	// HostKey is the key one exchange received, where it did; HostKeyReason
	// says why not, where not. KeyExchangeUsed is the method that exchange
	// used, which this client chose and the server accepted.
	HostKey         *SSHHostKey `json:"hostKey,omitempty"`
	HostKeyReason   string      `json:"hostKeyReason,omitempty"`
	KeyExchangeUsed string      `json:"keyExchangeUsed,omitempty"`

	// SSHFP is what DNS publishes for the name. SSHFPRead is the question
	// answered at all, so an empty list can be told from one never asked
	// (R4); Validated is the resolver's AD bit on the answer, its word and
	// not this program's.
	SSHFPRead   bool   `json:"sshfpRead"`
	SSHFPReason string `json:"sshfpReason,omitempty"`
	// SSHFPNameless is that there was no name to ask about: a check from
	// the operator's network given the host by its address. A fingerprint
	// is published under a name, so the question does not arise, which is
	// not the same as one asked and left unanswered: the server is graded
	// on the rest (porch-ssh-v2). Never set on a check from the internet,
	// which always has a name.
	SSHFPNameless  bool          `json:"sshfpNameless,omitempty"`
	SSHFP          []SSHFPRecord `json:"sshfp,omitempty"`
	SSHFPValidated bool          `json:"sshfpValidated,omitempty"`

	// PostQuantum is the post-quantum key exchanges the server offers, and
	// PostQuantumLine says whether it offers one, in the words the report's
	// band and the Overview show (R16). Both empty where the algorithms were
	// not read, and in a report kept from before they were recorded, which
	// is no answer either way (R4). Reported, not graded.
	PostQuantum     []string `json:"postQuantum,omitempty"`
	PostQuantumLine string   `json:"postQuantumLine,omitempty"`

	// SignIn is which ways of signing in the server takes, where that was
	// asked: only where somebody chose it for this check.
	SignIn SSHSignIn `json:"signIn,omitzero"`

	// From is "network" for a check made from the operator's own network
	// (internal mode), and empty for one made from the internet. Range is
	// the operator's range that allowed it.
	From  string `json:"from,omitempty"`
	Range string `json:"range,omitempty"`

	// Rows are what the server showed, as both faces print it (R16): built
	// here once from the fields above, so the page and the command line cannot
	// word the same fact two ways.
	Rows []SSHRow `json:"rows,omitempty"`

	Policy string `json:"policy"`
}

// SSHSignIn is what a server answered to a request to sign in with nothing.
type SSHSignIn struct {
	// Asked is the question having been chosen, and Answered the server
	// having answered it; Reason says why it did not.
	Asked    bool   `json:"asked"`
	Answered bool   `json:"answered,omitempty"`
	Reason   string `json:"reason,omitempty"`

	// User is the user the request named, which is what the server's log
	// shows.
	User string `json:"user,omitempty"`

	// Open is the server having let it in, with no password and no key, and
	// Methods the ways it says can go on where it did not.
	Open    bool     `json:"open,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// FromNetwork marks a check made from the operator's own network.
const FromNetwork = "network"

// SSHRow is one labelled line of what the server showed.
type SSHRow struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// SSHRows says what the server showed, a line for each thing, in the order a
// reader asks: whether it answered and what it is, what it offers, and the
// key it presented.
func SSHRows(f SSHFacts) []SSHRow {
	var out []SSHRow
	row := func(label, value string) { out = append(out, SSHRow{label, value}) }
	port := "Port " + strconv.Itoa(f.Port)

	// Where it was asked from comes first, so a reader can tell an answer
	// from inside the operator's network from a public one before reading
	// either.
	if f.From == FromNetwork {
		row("Checked from", "your network, inside "+f.Range)
	}

	switch {
	case !f.Reached:
		reason := f.Reason
		if reason == "" {
			reason = "no connection opened"
		}
		row(port, "no answer from here: "+reason)
		return out
	case f.Address != "":
		row(port, "answered at "+f.Address)
	default:
		row(port, "answered")
	}
	switch {
	case f.NotSSH:
		row("Protocol", "not SSH")
		return out
	case f.ProtocolVersion == "2.0":
		row("Protocol", "SSH 2")
	case f.ProtocolVersion == "1.99":
		row("Protocol", "SSH 2, and SSH 1 (1.99)")
	case f.ProtocolVersion != "":
		row("Protocol", "SSH 1 only ("+f.ProtocolVersion+")")
	}
	if len(f.Software) == 0 {
		row("Software", "none this check knows")
	}
	for _, s := range f.Software {
		value := s.Name
		if s.Versioned {
			value += ", with its version"
		}
		row("Software", value)
	}

	if !f.AlgorithmsRead {
		if f.AlgorithmsReason != "" {
			row("Offers", "not read: "+f.AlgorithmsReason)
		}
		return out
	}
	row("Key exchanges", listOrNone(f.KeyExchange))
	row("Host key types", listOrNone(f.HostKeyTypes))
	row("Ciphers", directions(f.CiphersToServer, f.CiphersToClient))
	row("MACs", directions(f.MACsToServer, f.MACsToClient))
	row("Compression", listOrNone(f.Compression))

	if k := f.HostKey; k != nil {
		value := k.Type
		if k.Type != "ssh-ed25519" && k.Bits > 0 {
			value += ", " + strconv.Itoa(k.Bits) + " bits"
		}
		value += ", " + k.Fingerprint
		if !k.Verified {
			value += " (its signature was not checked)"
		}
		row("Host key", value)
		row("Read with", f.KeyExchangeUsed+" and "+k.Signature)
	} else {
		reason := f.HostKeyReason
		if reason == "" {
			reason = "no key exchange finished"
		}
		row("Host key", "not read: "+reason)
	}

	switch {
	case f.SSHFPNameless:
		row("Fingerprint (SSHFP)", "not asked: the host was given by its address, and a fingerprint is published under a name")
	case !f.SSHFPRead:
		reason := f.SSHFPReason
		if reason == "" {
			reason = "it was not asked"
		}
		row("Fingerprint (SSHFP)", "not read: "+reason)
	case len(f.SSHFP) == 0:
		row("Fingerprint (SSHFP)", "none published")
	default:
		matched := 0
		for _, r := range f.SSHFP {
			if r.Matches {
				matched++
			}
		}
		value := strconv.Itoa(len(f.SSHFP)) + " published, "
		if matched == 0 {
			value += "none of them this key's"
		} else {
			value += strconv.Itoa(matched) + " of them this key's"
		}
		if f.SSHFPValidated {
			value += "; validated"
		} else {
			value += "; not validated"
		}
		row("Fingerprint (SSHFP)", value)
	}
	row("Signing in", signInLine(f.SignIn))
	return out
}

// signInLine is which ways of signing in the server takes, or why that is not
// known. Not asked is the ordinary answer and says so: a row that was not
// there would read as a question nobody had (R4).
func signInLine(s SSHSignIn) string {
	switch {
	case !s.Asked:
		return "not asked: it is asked only where you choose it, because the server's log shows it"
	case !s.Answered:
		return "not answered: " + s.Reason
	case s.Open:
		return "with nothing: it let in " + s.User + ", with no password and no key"
	case len(s.Methods) == 0:
		return "in no way it names"
	}
	names := map[string]string{
		"publickey": "a key", "password": "a password", "keyboard-interactive": "a password or a code it asks for",
		"hostbased": "the machine it comes from", "gssapi-with-mic": "Kerberos", "gssapi-keyex": "Kerberos",
	}
	var ways []string
	for _, m := range s.Methods {
		if way, ok := names[m]; ok && !inList(ways, way) {
			ways = append(ways, way)
		} else if !ok {
			ways = append(ways, "a way this check does not know")
		}
	}
	return "with " + strings.Join(ways, ", or ") + " (" + strings.Join(s.Methods, ", ") + ")"
}

// TakesPassword is the server saying a password signs in, by either of the
// two ways that carry one.
func (s SSHSignIn) TakesPassword() bool {
	return s.Answered && (inList(s.Methods, "password") || inList(s.Methods, "keyboard-interactive"))
}

// directions is one list where both directions offer the same, and both
// where they do not.
func directions(toServer, toClient []string) string {
	if strings.Join(toServer, ",") == strings.Join(toClient, ",") {
		return listOrNone(toServer)
	}
	return "to the server: " + listOrNone(toServer) + "; to the client: " + listOrNone(toClient)
}

func listOrNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// Offered is every cipher, or every MAC, the server lists in either
// direction, each once, in the order first seen.
func offered(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lists {
		for _, n := range l {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// SSHFinding is the graded result.
type SSHFinding struct {
	Verdict  Verdict   `json:"verdict"`
	Findings []Finding `json:"findings,omitempty"`
	Notes    []Note    `json:"notes,omitempty"`

	// Withheld says why no verdict was given where something was measured,
	// as DNSFinding does.
	Withheld string `json:"withheld,omitempty"`
}

// sshKexDisallowed are the key exchanges RFC 9142 Table 12 marks MUST NOT,
// and sshKexDeprecated those it marks SHOULD NOT. The gss- names carry a
// suffix naming the mechanism, so they are matched by prefix.
var (
	sshKexDisallowed = []string{"rsa1024-sha1"}
	sshKexDeprecated = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"}
	sshKexGSSSHA1    = []string{"gss-group1-sha1-", "gss-group14-sha1-", "gss-gex-sha1-"}
)

// sshKexDeprecatedName is one of the SHOULD NOT methods.
func sshKexDeprecatedName(n string) bool {
	if inList(sshKexDeprecated, n) {
		return true
	}
	for _, p := range sshKexGSSSHA1 {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// sshPostQuantum are the key exchanges that hold against a quantum computer:
// RFC 9941's sntrup761x25519-sha512, under its name and the one OpenSSH
// shipped it under first, and RFC 10042's three ML-KEM hybrids. Reported and
// not graded, as the TLS check reports its post-quantum groups: no document
// these rules follow requires one yet.
var sshPostQuantum = []string{
	"mlkem768x25519-sha256",
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
}

// SSHPostQuantum is whether a key exchange method name is one of them.
func SSHPostQuantum(name string) bool { return inList(sshPostQuantum, name) }

// SSHPostQuantumOffer is which post-quantum key exchanges the server offers,
// and the line that says so. Nothing where its algorithms were not read.
func SSHPostQuantumOffer(f SSHFacts) ([]string, string) {
	if !f.AlgorithmsRead {
		return nil, ""
	}
	if pq := pick(f.KeyExchange, SSHPostQuantum); len(pq) > 0 {
		return pq, "offered: " + strings.Join(pq, ", ")
	}
	return nil, "not offered: the server lists no post-quantum key exchange"
}

// The ciphers, each name as RFC 4253 §6.3, RFC 4344 and the implementations
// that added their own spell it.
func sshRC4(n string) bool  { return strings.HasPrefix(n, "arcfour") }
func sshNone(n string) bool { return n == "none" }
func ssh3DES(n string) bool { return strings.HasPrefix(n, "3des-") }
func sshDES(n string) bool  { return n == "des" || strings.HasPrefix(n, "des-") }

// sshCBC is a block cipher in CBC mode: every name ending -cbc, and the one
// that spells it differently.
func sshCBC(n string) bool {
	return strings.HasSuffix(n, "-cbc") || strings.HasSuffix(n, "-cbc@ssh.com") || n == "rijndael-cbc@lysator.liu.se"
}

// sshTerrapinCipher is a cipher whose use Terrapin breaks on its own
// (ChaCha20-Poly1305), and sshETM a MAC that, beside a CBC cipher, does the
// same (CVE-2023-48795).
func sshTerrapinCipher(n string) bool { return n == "chacha20-poly1305@openssh.com" }
func sshETM(n string) bool            { return strings.HasSuffix(n, "-etm@openssh.com") }

// sshStrictKex is the marker a server lists among its key exchanges to say
// it does strict key exchange, OpenSSH's countermeasure to Terrapin, which
// other servers have adopted under the same name.
const sshStrictKex = "kex-strict-s-v00@openssh.com"

// sshMD5MAC is a MAC built on MD5. Reported: RFC 6151 says HMAC-MD5 is not
// broken as a MAC, and no SSH document deprecates it.
func sshMD5MAC(n string) bool { return strings.HasPrefix(n, "hmac-md5") }

// GradeSSH applies the rules above.
func GradeSSH(f SSHFacts) SSHFinding {
	out := SSHFinding{Verdict: Strong}

	add := func(id string, v Verdict, title, rationale string, refs ...Reference) {
		out.Findings = append(out.Findings, Finding{
			RuleID:     id,
			Verdict:    v,
			Title:      title,
			Rationale:  rationale,
			References: refs,
			Policy:     SSHVersion,
		})
		out.Verdict = Worst(out.Verdict, v)
	}
	note := func(text string) { out.Notes = append(out.Notes, Observed(text)) }
	unsettled := func(text string) { out.Notes = append(out.Notes, Unsettled(text)) }

	port := strconv.Itoa(f.Port)

	// ── What answered ────────────────────────────────────────────────

	switch {
	case !f.Reached:
		// Nothing measured, so nothing graded and nothing withheld: the
		// report says why, and that is the whole of it (R4).
		out.Verdict = Ungraded
		reason := f.Reason
		if reason == "" {
			reason = "no connection opened"
		}
		unsettled("Nothing answered on port " + port + " from here: " + reason + ". This does not " +
			"say no SSH server is there: a firewall may let in only the addresses it knows.")
		return withSSHLimits(out)
	case f.NotSSH:
		out.Verdict = Ungraded
		out.Withheld = "port " + port + " answers, and not with SSH"
		unsettled("Port " + port + " answers, and what answered did not say it speaks SSH.")
		return withSSHLimits(out)
	case f.ProtocolVersion != "" && f.ProtocolVersion != "2.0" && f.ProtocolVersion != "1.99":
		out.Verdict = Ungraded
		out.Withheld = "the server speaks only SSH protocol 1, which this check does not read"
		unsettled("The server says it speaks only protocol " + f.ProtocolVersion + ", the first " +
			"version of SSH, which nothing here reads. OpenSSH removed it in 2017.")
		return withSSHLimits(out)
	}

	if f.ProtocolVersion == "1.99" {
		note("The server also accepts protocol 1, the first version of SSH, beside protocol 2. " +
			"Protocol 1 was not asked.")
	}
	for _, s := range f.Software {
		text := "The server names itself " + s.Name
		if s.Versioned {
			text += ", with its version"
		}
		note(text + ".")
	}

	if !f.AlgorithmsRead {
		out.Verdict = Ungraded
		out.Withheld = "what the server offers was not read"
		reason := f.AlgorithmsReason
		if reason == "" {
			reason = "the server sent no list"
		}
		unsettled("What the server offers was not read: " + reason + ".")
		return withSSHLimits(out)
	}

	ciphers := offered(f.CiphersToServer, f.CiphersToClient)
	macs := offered(f.MACsToServer, f.MACsToClient)

	// ── Graded: key exchange ─────────────────────────────────────────

	if names := pick(f.KeyExchange, func(n string) bool { return inList(sshKexDisallowed, n) }); len(names) > 0 {
		add("ssh.kex-disallowed", Insecure,
			"A key exchange RFC 9142 disallows",
			"The server offers "+joinNames(names)+", which RFC 9142 says MUST NOT be "+
				"implemented: a 1024-bit RSA key and SHA-1 give about 80 bits of security, "+
				"below the 112 it sets as the least.",
			rfc9142)
	}
	if names := pick(f.KeyExchange, sshKexDeprecatedName); len(names) > 0 {
		why := "it rests on SHA-1"
		if len(names) > 1 {
			why = "each rests on SHA-1"
		}
		if inList(names, "diffie-hellman-group1-sha1") {
			why += ", and diffie-hellman-group1-sha1's 1024-bit group gives about 80 bits of " +
				"security, below the 112 it sets as the least"
		}
		add("ssh.kex-deprecated", Weak,
			"A key exchange RFC 9142 deprecates",
			"The server offers "+joinNames(names)+", which RFC 9142 says SHOULD NOT be "+
				"implemented: "+why+".",
			rfc9142)
	}

	// ── Graded: host key types ───────────────────────────────────────

	if inList(f.HostKeyTypes, "ssh-dss") {
		add("ssh.hostkey-dsa", Insecure,
			"DSA host key",
			"The server offers ssh-dss, which is 1024-bit DSA signing with SHA-1. RFC 8332 "+
				"calls it deficient, and NIST disallows both the key size and SHA-1 for "+
				"signatures, so a forged host key signature is within reach.",
			rfc8332, nist800131a)
	}
	if inList(f.HostKeyTypes, "ssh-rsa") {
		add("ssh.hostkey-sha1", Weak,
			"Host key signatures with SHA-1",
			"The server will sign with ssh-rsa if a client asks, which hashes with SHA-1. RFC 8332 asks "+
				"servers to start disabling it now that rsa-sha2-256 and rsa-sha2-512 are "+
				"widely supported; the same key signs with those.",
			rfc8332)
	}

	// ── Graded: ciphers and integrity ────────────────────────────────

	if names := pick(ciphers, sshNone); len(names) > 0 {
		add("ssh.cipher-none", Insecure,
			"No encryption",
			"The server accepts the cipher called none, so a client that asks for it sends "+
				"everything in the clear. RFC 4253 marks it NOT RECOMMENDED.",
			rfc4253)
	}
	if names := pick(ciphers, sshRC4); len(names) > 0 {
		add("ssh.cipher-rc4", Insecure,
			"RC4 stream cipher",
			"The server offers "+joinNames(names)+". Biases in the RC4 keystream allow "+
				"plaintext recovery, and RFC 8758 says it MUST NOT be used in SSH.",
			rfc8758)
	}
	if names := pick(ciphers, ssh3DES); len(names) > 0 {
		add("ssh.cipher-3des", Insecure,
			"Triple DES",
			"The server offers "+joinNames(names)+". A 64-bit block size makes collisions "+
				"practical on long-lived connections, and NIST disallowed the algorithm after 2023.",
			sweet32, nist800131a)
	}
	if names := pick(ciphers, sshDES); len(names) > 0 {
		add("ssh.cipher-des", Insecure,
			"Single DES",
			"The server offers "+joinNames(names)+". A 56-bit key has been brute-forceable "+
				"with commodity hardware for over two decades.",
			nist800131a)
	}
	if names := pick(ciphers, func(n string) bool { return sshCBC(n) && !ssh3DES(n) && !sshDES(n) }); len(names) > 0 {
		add("ssh.cipher-cbc", Weak,
			"CBC mode",
			"The server offers "+joinNames(names)+". SSH's use of CBC lets an attacker on "+
				"the path recover parts of the plaintext; the CTR modes and AEAD ciphers replace it.",
			sshCBCLeak)
	}
	if names := pick(macs, sshNone); len(names) > 0 {
		add("ssh.mac-none", Insecure,
			"No integrity protection",
			"The server accepts the MAC called none, so with a cipher that does not "+
				"authenticate, anyone on the path can change what is sent. RFC 4253 marks it NOT RECOMMENDED.",
			rfc4253)
	}

	// ── Graded: Terrapin ─────────────────────────────────────────────

	strict := inList(f.KeyExchange, sshStrictKex)
	chacha := pick(ciphers, sshTerrapinCipher)
	etmCBC := len(pick(macs, sshETM)) > 0 && len(pick(ciphers, sshCBC)) > 0
	if !strict && (len(chacha) > 0 || etmCBC) {
		what := "ChaCha20-Poly1305"
		if len(chacha) == 0 {
			what = "a CBC cipher with an encrypt-then-MAC MAC"
		}
		add("ssh.terrapin", Weak,
			"Open to Terrapin",
			"The server offers "+what+" and does not offer strict key exchange, so an "+
				"attacker on the path can remove messages at the start of the connection "+
				"without either side noticing, and with them security features the two agreed.",
			terrapin)
	}

	// ── Graded: the host key read ────────────────────────────────────

	if k := f.HostKey; k != nil && k.Type == "ssh-rsa" && k.Bits > 0 && k.Bits < 2048 {
		add("ssh.hostkey-short-rsa", Insecure,
			"RSA host key shorter than 2048 bits",
			"The host key is "+strconv.Itoa(k.Bits)+"-bit RSA. NIST disallows RSA keys "+
				"shorter than 2048 bits, as RFC 8332 says, so a key this size can be factored "+
				"and the server impersonated.",
			rfc8332, nist800131a)
	}

	// ── Graded: what DNS publishes about the key ─────────────────────

	sshfpAbout(f, add, note, unsettled)

	// ── Graded: a way in that asks for nothing ───────────────────────
	//
	// Not a judgement on how a server is run: it let in a user it was never
	// told of, who gave it nothing. Which of the other ways it takes is
	// reported below and not graded, because no document these rules follow
	// says a server may not take a password.
	if f.SignIn.Open {
		add("ssh.no-authentication", Insecure,
			"The server lets anybody in",
			"Asked to sign in as "+f.SignIn.User+", a user no server has, with no password and no "+
				"key, the server said yes. RFC 4252 has a server answer that only where no "+
				"authentication is needed. Nothing was opened over the connection.",
			rfc4252)
	}

	// ── Reported ─────────────────────────────────────────────────────

	switch {
	case f.SignIn.Asked && !f.SignIn.Answered:
		unsettled("Which ways of signing in the server takes was asked and not answered: " + f.SignIn.Reason + ".")
	case f.SignIn.TakesPassword():
		note("The server takes a password. Whoever finds it can try one after another for as long as it " +
			"answers, and a password that was ever reused or leaked is a way in; a key cannot be guessed. " +
			"Once everybody who signs in has a key, set PasswordAuthentication no and " +
			"KbdInteractiveAuthentication no in sshd_config, unless the second is where a one-time code " +
			"is asked for, and keep your session open until a new one connects.")
	case f.SignIn.Answered && !f.SignIn.Open:
		note("The server takes no password.")
	}
	if f.SignIn.Asked {
		note("One request to sign in was sent, as " + f.SignIn.User + ", with no password and no key. The " +
			"server's log shows a user it does not have, and an intrusion prevention counts one failure.")
	}

	if strict {
		note("It offers strict key exchange, the countermeasure to Terrapin.")
	}
	if pq := pick(f.KeyExchange, SSHPostQuantum); len(pq) > 0 {
		note("It offers a post-quantum key exchange: " + joinNames(pq) + ".")
	} else {
		note("It offers no post-quantum key exchange. RFC 9941 and RFC 10042 define them, and " +
			"OpenSSH offers one by default since 9.0; not graded, because no document these rules " +
			"follow requires one yet.")
	}
	if inList(f.KeyExchange, "diffie-hellman-group14-sha1") {
		note("It offers diffie-hellman-group14-sha1, which rests on SHA-1. RFC 9142 keeps it, " +
			"as MAY, for old clients, at the end of the list.")
	}
	if md5 := pick(macs, sshMD5MAC); len(md5) > 0 {
		note("It offers MACs built on MD5: " + joinNames(md5) + ". RFC 6151 does not count " +
			"HMAC-MD5 broken as a MAC, and no SSH document deprecates it, so it is not graded.")
	}
	if k := f.HostKey; k != nil {
		text := "Its host key is " + k.Type
		if k.Bits > 0 && k.Type != "ssh-ed25519" {
			text += ", " + strconv.Itoa(k.Bits) + " bits"
		}
		text += ", " + k.Fingerprint + "."
		if !k.Verified {
			text += " Its signature over the exchange was not checked here."
		}
		note(text)
	}

	// ── Strong needs everything graded to have been read ─────────────

	if out.Verdict == Strong {
		switch {
		case f.HostKey == nil:
			out.Verdict = Ungraded
			out.Withheld = "the host key was not read"
		case !f.HostKey.Verified:
			out.Verdict = Ungraded
			out.Withheld = "the host key's signature over the exchange was not checked"
		case !f.SSHFPRead && !f.SSHFPNameless:
			out.Verdict = Ungraded
			out.Withheld = "whether DNS publishes the key's fingerprint was not read"
		}
	}
	if f.HostKey == nil {
		reason := f.HostKeyReason
		if reason == "" {
			reason = "no key exchange finished"
		}
		unsettled("The host key was not read: " + reason + ".")
	}
	return withSSHLimits(out)
}

// sshfpAbout grades and describes what DNS publishes about the host key.
//
// Graded only where it can be wrong: a record for this kind of key whose
// digest is not this key's. A record for another kind of key says nothing
// about this one — a server can hold an RSA and an Ed25519 key, and this read
// one of them — and a name with no records at all is reported.
func sshfpAbout(f SSHFacts, add func(string, Verdict, string, string, ...Reference), note, unsettled func(string)) {
	if f.SSHFPNameless {
		note("No fingerprint was asked for: " + f.Host + " was given by its address, and an SSHFP " +
			"record is published under a name. A client connecting by address has none to check either.")
		return
	}
	if !f.SSHFPRead {
		reason := f.SSHFPReason
		if reason == "" {
			reason = "it was not asked"
		}
		unsettled("Whether DNS publishes the host key's fingerprint was not read: " + reason + ".")
		return
	}
	if len(f.SSHFP) == 0 {
		note("No SSHFP record is published for " + f.Host + ", so a client cannot check the host key against DNS.")
		return
	}
	k := f.HostKey
	if k == nil || k.SSHFPAlgorithm == 0 {
		note("DNS publishes " + strconv.Itoa(len(f.SSHFP)) + " SSHFP records for " + f.Host +
			"; none could be compared, because no host key was read that a record can describe.")
		return
	}

	var forKey, matched int
	for _, r := range f.SSHFP {
		if r.Algorithm != k.SSHFPAlgorithm || (r.FingerprintType != 1 && r.FingerprintType != 2) {
			continue
		}
		forKey++
		if r.Matches {
			matched++
		}
	}
	switch {
	case forKey == 0:
		note("DNS publishes SSHFP records for " + f.Host + ", none of them for a " + k.Type +
			" key, so the key read could not be compared.")
	case matched == 0:
		add("ssh.sshfp-mismatch", Weak,
			"The fingerprint in DNS is not the host key's",
			"DNS publishes an SSHFP record for this kind of key, and its fingerprint is not "+
				"the key the server presented. RFC 4255 has them match; a client that checks "+
				"DNS warns that the server may be an impostor, and teaches whoever reads the "+
				"warning to ignore it.",
			rfc4255)
	case f.SSHFPValidated:
		note("The SSHFP record in DNS matches the host key, and the resolver says the answer " +
			"was validated with DNSSEC.")
	default:
		note("The SSHFP record in DNS matches the host key, and the answer was not validated " +
			"with DNSSEC, so RFC 4255 has clients not trust it.")
	}
}

// LimitSSHOnePort is that the server was looked for in one place.
var LimitSSHOnePort = StandingLimit{
	ID:    "ssh-one-port",
	Title: "Only port 22 was asked",
	Text: "The SSH server was looked for on port 22 at the first address of the name that " +
		"answered. A server on another port, or only at another address, was not asked.",
}

// LimitSSHOneKey is that one host key is read, of the several a server can
// hold.
var LimitSSHOneKey = StandingLimit{
	ID:    "ssh-one-key",
	Title: "One host key was read",
	Text: "A server can hold several host keys. The one a client preferring Ed25519, then " +
		"ECDSA, then RSA receives was read, and its signature over the exchange checked; the " +
		"others are listed by type and not read.",
}

// LimitSSHNoLogin is that nothing is ever tried to get in with.
var LimitSSHNoLogin = StandingLimit{
	ID:    "ssh-no-login",
	Title: "No password and no key was tried",
	Text: "Nobody is signed in and no account is asked about. Unless you choose the question " +
		"about signing in, the connection is closed once the key exchange has been answered, " +
		"and which ways of signing in the server takes is not known.",
}

// SSHStandingLimits are true of every SSH check this program runs.
func SSHStandingLimits() []StandingLimit {
	return []StandingLimit{LimitSSHOnePort, LimitSSHOneKey, LimitSSHNoLogin}
}

func withSSHLimits(out SSHFinding) SSHFinding {
	for _, l := range SSHStandingLimits() {
		out.Notes = append(out.Notes, l.Note())
	}
	return out
}

// pick is the names in a list a test holds for, in the list's order.
func pick(names []string, test func(string) bool) []string {
	var out []string
	for _, n := range names {
		if test(n) {
			out = append(out, n)
		}
	}
	return out
}

func inList(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}
