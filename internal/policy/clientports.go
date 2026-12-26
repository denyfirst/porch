package policy

import (
	"slices"
	"strings"
	"time"
)

// The ports people's mail programs use.
//
// Port 25 is where servers hand each other mail, and encryption there is
// opportunistic: a sender that cannot have it delivers without. The ports a
// person's own program connects to are different in both halves. A password
// crosses them, every time the program looks for mail; and RFC 8314 leaves
// nothing to opportunity: a provider must support TLS on each, TLS 1.2 or
// newer, with a valid certificate, and should stop accepting anything in the
// clear. So the rules here are the RFC's own words.
//
// Which ports are open is not graded. A server that offers POP3 to nobody has
// closed it, and one that answers only its own network has too.

// ClientPort is what one port of one of the domain's own mail servers
// answered, reduced from internal/mailports.
type ClientPort struct {
	Host string `json:"host"`
	Port string `json:"port"`

	// For is what the port is for: "Sending", "IMAP" or "POP3".
	For string `json:"for"`

	// Implicit is encryption from the first byte.
	Implicit bool `json:"implicit,omitempty"`

	Open      bool `json:"open"`
	Measured  bool `json:"measured,omitempty"`
	Offered   bool `json:"offered,omitempty"`
	Encrypted bool `json:"encrypted,omitempty"`

	Version           string    `json:"version,omitempty"`
	Trusted           bool      `json:"trusted,omitempty"`
	NameMatches       bool      `json:"nameMatches,omitempty"`
	CertificateReason string    `json:"certificateReason,omitempty"`
	Expires           time.Time `json:"expires,omitzero"`

	// ClearSignIn is the server saying, before encryption, that a program may
	// send its password as it is.
	ClearSignIn bool `json:"clearSignIn,omitempty"`

	// OnThisMachine is the scan having run on the server itself, which a
	// server treats as it treats nobody else: whether it takes a password
	// before encryption was then not established.
	OnThisMachine bool `json:"onThisMachine,omitempty"`

	Reason string `json:"reason,omitempty"`

	// Line says it all in the words both faces print (R16).
	Line string `json:"line"`
}

// ClientPortsLabel is the title both faces draw them under.
const ClientPortsLabel = "What mail programs connect to"

// ClientPortsLine says which servers were asked, and which the domain names
// and were not, in the words both faces print above the ports.
func ClientPortsLine(f MailFacts) string {
	if len(f.ClientHosts) == 0 {
		if f.ClientPortsReason == "" {
			return ""
		}
		return "Not asked: " + f.ClientPortsReason + "."
	}
	line := "Asked at " + namedHosts(f.ClientHosts) + ", without signing in."
	if len(f.ClientElsewhere) > 0 {
		line += " Not asked at " + namedHosts(f.ClientElsewhere) + ": outside the domain or behind an alias, so somebody else's."
	}
	return line
}

// ClientPortLine is one port's line.
func ClientPortLine(p ClientPort) string {
	switch {
	case !p.Open:
		return "no answer from here"
	case !p.Measured:
		return "answers, and was not measured: " + p.Reason
	case !p.Offered && p.ClearSignIn:
		return "offers no encryption, and takes a password as it is"
	case !p.Offered:
		return "offers no encryption"
	case !p.Encrypted:
		return "offers encryption, and it was not negotiated: " + p.Reason
	}
	line := p.Version
	if p.Implicit {
		line += " from the first byte"
	} else {
		line += " after STARTTLS"
	}
	switch {
	case !p.Trusted:
		line += ", certificate does not verify: " + p.CertificateReason
	case !p.NameMatches:
		line += ", certificate does not name this server"
	default:
		line += ", certificate verifies"
		if !p.Expires.IsZero() {
			line += ", runs out " + p.Expires.UTC().Format("2006-01-02")
		}
	}
	if !p.Implicit {
		switch {
		case p.ClearSignIn:
			line += "; takes a password before it"
		case p.OnThisMachine:
			line += "; whether it takes a password before it was not established, because Porch runs on this server"
		default:
			line += "; takes no password before it"
		}
	}
	return line
}

// clientRules are the rules about these ports, for the questions they answer.
var clientRules = []string{"mail.client-port-no-encryption", "mail.client-port-only-legacy-tls",
	"mail.client-port-certificate", "mail.client-port-password-in-clear"}

// gradeClientPorts applies them.
func gradeClientPorts(f MailFacts, add func(id string, v Verdict, title, rationale string, refs ...Reference)) {
	var none, old, bad, clear []string
	imap := false
	for _, p := range f.ClientPorts {
		if !p.Open || !p.Measured {
			continue
		}
		name := p.Host + " on " + p.Port
		switch {
		case !p.Offered:
			none = append(none, name)
			continue
		case !p.Encrypted:
			continue
		}
		if legacyVersion(p.Version) {
			old = append(old, name+" ("+p.Version+")")
		}
		if !p.Trusted || !p.NameMatches {
			why := p.CertificateReason
			if p.Trusted {
				why = "it does not name this server"
			}
			bad = append(bad, name+": "+why)
		}
		if !p.Implicit && p.ClearSignIn {
			clear = append(clear, name)
			imap = imap || p.For == "IMAP"
		}
	}

	if len(none) > 0 {
		add("mail.client-port-no-encryption", Insecure,
			"A mail program can only connect in the clear",
			strings.Join(none, ", ")+" "+offerOrOffers(none)+" no encryption, so whoever signs in there sends their "+
				"password and their mail where anyone on the path can read both. RFC 8314 says a provider "+
				"must support TLS on each of these services.",
			rfc8314)
	}
	if len(old) > 0 {
		add("mail.client-port-only-legacy-tls", Insecure,
			"A mail program is offered nothing newer than TLS 1.1",
			strings.Join(old, ", ")+" offered nothing newer to a client offering TLS 1.3. RFC 8314 says these "+
				"servers must support TLS 1.2 or later, and RFC 8996 that the older versions must not be "+
				"negotiated: a current mail program refuses to connect.",
			rfc8314, rfc8996)
	}
	if len(bad) > 0 {
		add("mail.client-port-certificate", Weak,
			"A mail program is shown a certificate it has to refuse",
			"The certificate does not verify at "+strings.Join(bad, "; ")+". RFC 8314 says a provider must keep valid "+
				"certificates on these servers, and a program must check them. People who are taught to accept "+
				"the warning accept it from an impostor too.",
			rfc8314, rfc7817)
	}
	if len(clear) > 0 {
		refs := []Reference{rfc8314}
		imapToo := ""
		if imap {
			refs = append(refs, rfc9051)
			imapToo = ", and RFC 9051 that an IMAP server should not take a password without it"
		}
		add("mail.client-port-password-in-clear", Weak,
			"A mail program may send its password before encryption",
			strings.Join(clear, ", ")+" "+offerOrOffers(clear)+" encryption and "+takeOrTakes(clear)+
				" a password without it. A program set up without encryption, or one that somebody on the path "+
				"keeps from seeing the offer, sends the password as it is. RFC 8314 says to stop taking "+
				"mail and passwords in the clear"+imapToo+". No sign-in was attempted.",
			refs...)
	}
}

func offerOrOffers(names []string) string {
	if len(names) == 1 {
		return "offers"
	}
	return "offer"
}

func takeOrTakes(names []string) string {
	if len(names) == 1 {
		return "takes"
	}
	return "take"
}

// clientPortsIncomplete is a port having answered and what it offers not
// having been established: the rules above read each one, and silence is not
// passing (R4). A port that did not answer is not that.
func clientPortsIncomplete(f MailFacts) bool {
	return slices.ContainsFunc(f.ClientPorts, func(p ClientPort) bool {
		return p.Open && (!p.Measured || (p.Offered && !p.Encrypted))
	})
}

// describeClientPorts says which servers were asked and answered nothing.
func describeClientPorts(f MailFacts) []Note {
	var out []Note
	open := map[string]bool{}
	for _, p := range f.ClientPorts {
		open[p.Host] = open[p.Host] || p.Open
	}
	for _, host := range f.ClientHosts {
		if !open[host] {
			out = append(out, Unsettled(host+" answered on none of the six ports a mail program uses, from here. "+
				"It may offer none, or offer them only to addresses it knows."))
		}
	}
	return out
}
