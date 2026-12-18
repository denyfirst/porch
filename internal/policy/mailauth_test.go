package policy

import (
	"slices"
	"strings"
	"testing"
)

// A password sign-in offered before encryption is graded weak, naming each
// exchanger and what it offered, citing RFC 4954 and, where a bearer token
// is offered, RFC 7628. Any other mechanism, no offer, and an exchanger that
// was not measured are not graded.
func TestAPasswordSignInBeforeEncryptionIsGradedWeak(t *testing.T) {
	base := MailFacts{MXRead: true, MXHosts: []string{"a", "b", "c", "d", "e"}, ExchangersContacted: true}
	tls := func(host string) ExchangerTLS {
		return ExchangerTLS{Host: host, Measured: true, Offered: true, Upgraded: true, Version: "TLS 1.3"}
	}

	plain := base
	a, b := tls("a"), tls("b")
	a.ClearAuthOffered, a.ClearAuthMechanisms = true, []string{"PLAIN", "LOGIN", "CRAM-MD5"}
	b.ClearAuthOffered, b.ClearAuthMechanisms = true, []string{"XOAUTH2"}
	plain.Exchangers = []ExchangerTLS{a, b}
	got := GradeMail(plain)
	if !hasRule(got.Findings, "mail.exchanger-auth-in-clear", Weak) {
		t.Fatalf("PLAIN and LOGIN before encryption were not graded: %+v", got.Findings)
	}
	for _, f := range got.Findings {
		if f.RuleID != "mail.exchanger-auth-in-clear" {
			continue
		}
		for _, want := range []string{"a (PLAIN, LOGIN)", "b (XOAUTH2)", "RFC 4954", "No sign-in was attempted"} {
			if !strings.Contains(f.Rationale, want) {
				t.Errorf("the rationale does not say %q: %s", want, f.Rationale)
			}
		}
		if strings.Contains(f.Rationale, "CRAM-MD5") {
			t.Errorf("a mechanism that sends no password as written is named in the finding: %s", f.Rationale)
		}
		var refs []string
		for _, r := range f.References {
			refs = append(refs, r.URL)
		}
		if !slices.Contains(refs, rfc4954.URL) || !slices.Contains(refs, rfc7628.URL) {
			t.Errorf("the references are %v", refs)
		}
	}

	quiet := base
	c, d, e := tls("c"), tls("d"), tls("e")
	c.ClearAuthOffered, c.ClearAuthMechanisms = true, []string{"CRAM-MD5", "SCRAM-SHA-256"}
	d.ClearAuthOffered = false
	e.Measured, e.ClearAuthOffered, e.ClearAuthMechanisms = false, true, []string{"PLAIN"}
	quiet.Exchangers = []ExchangerTLS{c, d, e}
	for _, f := range GradeMail(quiet).Findings {
		if f.RuleID == "mail.exchanger-auth-in-clear" {
			t.Errorf("graded without a password mechanism offered on a measured exchanger: %+v", f)
		}
	}

	only := base
	o := tls("a")
	o.ClearAuthOffered, o.ClearAuthMechanisms = true, []string{"LOGIN"}
	only.Exchangers = []ExchangerTLS{o}
	for _, f := range GradeMail(only).Findings {
		if f.RuleID == "mail.exchanger-auth-in-clear" && len(f.References) != 1 {
			t.Errorf("RFC 7628 is cited where no token mechanism was offered: %+v", f.References)
		}
	}
}

// The row says what was offered and when, in this program's words, for every
// exchanger whose reply was read, and nothing for one whose reply was not.
func TestTheSignInOfferIsSaidAsItIs(t *testing.T) {
	cases := []struct {
		name string
		x    ExchangerTLS
		want string
	}{
		{"not measured", ExchangerTLS{ClearAuthOffered: true, ClearAuthMechanisms: []string{"PLAIN"}}, ""},
		{"none", ExchangerTLS{Measured: true, Offered: true}, "no sign-in offered before encryption"},
		{"none, and no encryption", ExchangerTLS{Measured: true}, "no sign-in offered on a connection that offers no encryption"},
		{"plain", ExchangerTLS{Measured: true, Offered: true, ClearAuthOffered: true, ClearAuthMechanisms: []string{"PLAIN", "LOGIN", "CRAM-MD5"}, ClearAuthOthers: 2},
			"offers PLAIN, LOGIN, CRAM-MD5, 2 more before encryption; with PLAIN or LOGIN a password or token crosses the network readable"},
		{"no password as written", ExchangerTLS{Measured: true, Offered: true, ClearAuthOffered: true, ClearAuthMechanisms: []string{"SCRAM-SHA-256"}},
			"offers SCRAM-SHA-256 before encryption; none of these sends the password as written"},
		{"unknown only", ExchangerTLS{Measured: true, Offered: true, ClearAuthOffered: true, ClearAuthOthers: 1},
			"offers 1 mechanism this check does not name before encryption; none of these sends the password as written"},
		{"naming none", ExchangerTLS{Measured: true, Offered: true, ClearAuthOffered: true},
			"offers sign-in before encryption, naming no mechanism"},
	}
	for _, c := range cases {
		if got := ExchangerClearAuthLine(c.x); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
