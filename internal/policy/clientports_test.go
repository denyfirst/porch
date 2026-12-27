package policy

import (
	"strings"
	"testing"
	"time"
)

// goodPort is a port as RFC 8314 has it.
func goodPort(port, forWhat string, implicit bool) ClientPort {
	return ClientPort{Host: "mail.example.org", Port: port, For: forWhat, Implicit: implicit, Open: true, Measured: true,
		Offered: true, Encrypted: true, Version: "TLS 1.3", Trusted: true, NameMatches: true,
		Expires: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
}

// The rules about the ports mail programs use are RFC 8314's own words: no
// encryption and nothing newer than TLS 1.1 are insecure, a certificate that
// does not verify and a password taken before encryption are weak. Which
// ports are open is not graded, and a port with no encryption is one finding
// and not two.
func TestMailProgramsPortsAreGradedByTheStandard(t *testing.T) {
	change := func(p ClientPort, f func(*ClientPort)) ClientPort { f(&p); return p }
	imap, imaps := goodPort("143", "IMAP", false), goodPort("993", "IMAP", true)
	for _, c := range []struct {
		name  string
		ports []ClientPort
		rule  string
		v     Verdict
		says  string
	}{
		{"as the standard has it", []ClientPort{imaps, imap, goodPort("465", "Sending", true)}, "", "", ""},
		{"closed", []ClientPort{{Host: "mail.example.org", Port: "110", For: "POP3"}}, "", "", ""},
		{"answered and not measured", []ClientPort{{Host: "mail.example.org", Port: "110", For: "POP3", Open: true, Reason: "a reason"}}, "", "", ""},
		{"no encryption", []ClientPort{change(imap, func(p *ClientPort) { p.Offered, p.Encrypted, p.ClearSignIn = false, false, true })},
			"mail.client-port-no-encryption", Insecure, "mail.example.org on 143 offers no encryption"},
		{"old TLS alone", []ClientPort{change(imaps, func(p *ClientPort) { p.Version = "TLS 1.1" })},
			"mail.client-port-only-legacy-tls", Insecure, "mail.example.org on 993 (TLS 1.1)"},
		{"a certificate nobody trusts", []ClientPort{change(imaps, func(p *ClientPort) { p.Trusted, p.CertificateReason = false, "it is outside its validity period" })},
			"mail.client-port-certificate", Weak, "mail.example.org on 993: it is outside its validity period"},
		{"a certificate for another name", []ClientPort{change(imaps, func(p *ClientPort) { p.NameMatches = false })},
			"mail.client-port-certificate", Weak, "it does not name this server"},
		{"a password before encryption", []ClientPort{change(imap, func(p *ClientPort) { p.ClearSignIn = true })},
			"mail.client-port-password-in-clear", Weak, "RFC 9051 that an IMAP server"},
		{"a password on a port that begins encrypted", []ClientPort{change(imaps, func(p *ClientPort) { p.ClearSignIn = true })}, "", "", ""},
		{"encryption offered and not negotiated", []ClientPort{change(imap, func(p *ClientPort) { p.Encrypted, p.ClearSignIn = false, true })}, "", "", ""},
	} {
		var found []Finding
		gradeClientPorts(MailFacts{ClientPorts: c.ports}, func(id string, v Verdict, title, rationale string, refs ...Reference) {
			found = append(found, Finding{RuleID: id, Verdict: v, Title: title, Rationale: rationale, References: refs})
		})
		if c.rule == "" {
			if len(found) != 0 {
				t.Errorf("%s: %+v", c.name, found)
			}
			continue
		}
		if len(found) != 1 || found[0].RuleID != c.rule || found[0].Verdict != c.v || !strings.Contains(found[0].Rationale, c.says) || len(found[0].References) == 0 {
			t.Errorf("%s: %+v", c.name, found)
		}
	}

	// RFC 9051 is named for IMAP alone.
	pop := change(goodPort("110", "POP3", false), func(p *ClientPort) { p.ClearSignIn = true })
	got := GradeMail(MailFacts{ClientPorts: []ClientPort{pop}})
	for _, f := range got.Findings {
		if f.RuleID == "mail.client-port-password-in-clear" && (strings.Contains(f.Rationale, "9051") || len(f.References) != 1) {
			t.Errorf("POP3 is held to the IMAP standard: %+v", f)
		}
	}
}

// A port that answered and did not settle what it offers keeps the domain
// from strong, and says which question that leaves open; one that did not
// answer does neither.
func TestAPortThatDidNotSayIsNotAPass(t *testing.T) {
	facts := func(p ClientPort) MailFacts {
		return MailFacts{MXRead: true, NullMX: true, SPFRecords: 1, SPFAll: "-", DMARCRecords: 1, DMARCPolicy: "reject", DMARCPercent: 100,
			ClientHosts: []string{p.Host}, ClientPorts: []ClientPort{p}}
	}
	if got := GradeMail(facts(goodPort("993", "IMAP", true))); got.Verdict != Strong {
		t.Fatalf("a domain set up well is %q: %s", got.Verdict, got.Withheld)
	}
	closed := ClientPort{Host: "mail.example.org", Port: "993", For: "IMAP"}
	got := GradeMail(facts(closed))
	if got.Verdict != Strong {
		t.Errorf("a closed port withheld the grade: %s", got.Withheld)
	}
	var said bool
	for _, n := range got.Notes {
		said = said || strings.Contains(n.Text, "mail.example.org answered on none of the six ports")
	}
	if !said {
		t.Error("a server that answered on none of the ports is not said to have")
	}
	for name, p := range map[string]ClientPort{
		"not measured":   {Host: "mail.example.org", Port: "143", For: "IMAP", Open: true, Reason: "a reason"},
		"not negotiated": {Host: "mail.example.org", Port: "143", For: "IMAP", Open: true, Measured: true, Offered: true, Reason: "a reason"},
	} {
		got := GradeMail(facts(p))
		if got.Verdict != Ungraded || !strings.Contains(got.Withheld, "a port mail programs use answered") {
			t.Errorf("%s: %q, withheld for %q", name, got.Verdict, got.Withheld)
		}
		if len(got.Unanswered) != 1 || got.Unanswered[0] != InTransit {
			t.Errorf("%s: leaves open %v", name, got.Unanswered)
		}
	}
}

// Each state of a port is its own line, and a scan that ran on the server
// itself says what that leaves unknown.
func TestAPortsLineSaysWhichStateItIs(t *testing.T) {
	change := func(p ClientPort, f func(*ClientPort)) ClientPort { f(&p); return p }
	imap := goodPort("143", "IMAP", false)
	for want, p := range map[string]ClientPort{
		"no answer from here":                                                                            {},
		"answers, and was not measured: a reason":                                                        {Open: true, Reason: "a reason"},
		"offers no encryption":                                                                           {Open: true, Measured: true},
		"offers no encryption, and takes a password as it is":                                            {Open: true, Measured: true, ClearSignIn: true},
		"offers encryption, and it was not negotiated: a reason":                                         {Open: true, Measured: true, Offered: true, Reason: "a reason"},
		"TLS 1.3 from the first byte, certificate verifies, runs out 2027-03-01":                         goodPort("993", "IMAP", true),
		"TLS 1.3 after STARTTLS, certificate verifies, runs out 2027-03-01; takes no password before it": imap,
		"TLS 1.3 after STARTTLS, certificate verifies, runs out 2027-03-01; takes a password before it":  change(imap, func(p *ClientPort) { p.ClearSignIn = true }),
		"TLS 1.3 after STARTTLS, certificate verifies, runs out 2027-03-01; whether it takes a password before it was not established, because Porch runs on this server": change(imap, func(p *ClientPort) { p.OnThisMachine = true }),
		"TLS 1.3 after STARTTLS, certificate does not verify: a reason; takes no password before it":                                                                      change(imap, func(p *ClientPort) { p.Trusted, p.CertificateReason = false, "a reason" }),
		"TLS 1.3 after STARTTLS, certificate does not name this server; takes no password before it":                                                                      change(imap, func(p *ClientPort) { p.NameMatches = false }),
	} {
		if got := ClientPortLine(p); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
