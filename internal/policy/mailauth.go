package policy

import (
	"slices"
	"strconv"
	"strings"
)

// Whether a mail exchanger offers to take a password before the connection
// is encrypted.
//
// Read from the EHLO reply the STARTTLS conversation already has, which is
// the server's own list of what it accepts at that point (RFC 4954 §3).
// Nothing is asked for it and no AUTH command is ever sent: what is graded is
// the offer, which is what a client acts on.
//
// Graded only for the mechanisms that put a credential on the wire as it is.
// RFC 4954 §4 says a server site SHOULD NOT permit a plaintext password
// mechanism on a connection not protected from snooping, and RFC 7628 §3
// says TLS MUST protect an OAUTHBEARER token. The other mechanisms send no
// password as written, and no document the rules follow forbids offering
// them first, so they are reported. Weak rather than insecure, as a SHOULD
// NOT is graded everywhere here.
var (
	rfc4954 = Reference{
		"RFC 4954 — SMTP Service Extension for Authentication",
		"https://www.rfc-editor.org/rfc/rfc4954",
	}
	rfc7628 = Reference{
		"RFC 7628 — A Set of SASL Mechanisms for OAuth",
		"https://www.rfc-editor.org/rfc/rfc7628",
	}
)

// clearCredentialMechanisms send a password, or a bearer token that is as
// good as one, readable by whoever is on the path: PLAIN and LOGIN encode
// the password, XOAUTH2 and OAUTHBEARER carry the token.
var clearCredentialMechanisms = []string{"PLAIN", "LOGIN", "XOAUTH2", "OAUTHBEARER"}

// tokenMechanisms are the two that carry a bearer token, which RFC 7628
// covers rather than RFC 4954.
var tokenMechanisms = []string{"XOAUTH2", "OAUTHBEARER"}

// ClearCredentials is the mechanisms an exchanger offered before encryption
// that send a credential readable on the path, in the order the probe lists
// them.
func ClearCredentials(x ExchangerTLS) []string {
	var out []string
	for _, m := range x.ClearAuthMechanisms {
		if slices.Contains(clearCredentialMechanisms, m) {
			out = append(out, m)
		}
	}
	return out
}

// ExchangerClearAuthLine says what one exchanger offered for signing in
// before encryption, in the line both faces show (R16). Empty where the
// EHLO reply was not read, which is no answer either way.
func ExchangerClearAuthLine(x ExchangerTLS) string {
	if !x.Measured {
		return ""
	}
	when := "before encryption"
	if !x.Offered {
		when = "on a connection that offers no encryption"
	}
	if !x.ClearAuthOffered {
		return "no sign-in offered " + when
	}

	names := mechanismList(x.ClearAuthMechanisms, x.ClearAuthOthers)
	clear := ClearCredentials(x)
	switch {
	case len(clear) > 0:
		return "offers " + names + " " + when + "; with " + strings.Join(clear, " or ") +
			" a password or token crosses the network readable"
	case names == "":
		return "offers sign-in " + when + ", naming no mechanism"
	default:
		return "offers " + names + " " + when + "; none of these sends the password as written"
	}
}

// mechanismList names the mechanisms the probe knows and counts the rest.
func mechanismList(known []string, others int) string {
	parts := append([]string(nil), known...)
	switch {
	case others == 1 && len(parts) > 0:
		parts = append(parts, "1 more")
	case others > 1 && len(parts) > 0:
		parts = append(parts, strconv.Itoa(others)+" more")
	case others == 1:
		parts = append(parts, "1 mechanism this check does not name")
	case others > 1:
		parts = append(parts, strconv.Itoa(others)+" mechanisms this check does not name")
	}
	return strings.Join(parts, ", ")
}
