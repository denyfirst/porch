package smtptls

import (
	"slices"
	"strings"
	"testing"
)

// What an exchanger offers for signing in before encryption is read from the
// EHLO reply it already sent, in both spellings, case aside, and nothing is
// sent for it: no AUTH command, no name and no password.
func TestTheSignInOfferedBeforeEncryptionIsReadAndNeverTaken(t *testing.T) {
	cert, roots := certificateFor(t, exchanger)
	s := offering(cert)
	s.ehlo = "250-mx.example.test greets you\r\n250-PIPELINING\r\n250-auth plain LOGIN CRAM-MD5 X-SECRET-THING\r\n" +
		"250-AUTH=LOGIN PLAIN\r\n250-STARTTLS\r\n250 8BITMIME\r\n"

	got := probe(t, pipeProber(s, roots))
	if !got.Measured || !got.Upgraded {
		t.Fatalf("the conversation did not go as far as it should: %+v", got)
	}
	if !got.ClearAuthOffered || !slices.Equal(got.ClearAuthMechanisms, []string{"PLAIN", "LOGIN", "CRAM-MD5"}) || got.ClearAuthOthers != 1 {
		t.Errorf("read %v %q and %d more", got.ClearAuthOffered, got.ClearAuthMechanisms, got.ClearAuthOthers)
	}
	for _, command := range s.commands() {
		switch strings.ToUpper(strings.SplitN(command, " ", 2)[0]) {
		case "EHLO", "STARTTLS", "QUIT":
		default:
			t.Errorf("the exchanger heard %q; only EHLO, STARTTLS and QUIT are sent", command)
		}
	}
}

// The first line of the reply is the server's name, not a keyword; a reply
// without AUTH offers none; AUTH with nothing after it is an offer naming
// nothing.
func TestOnlyAnAUTHKeywordIsAnOffer(t *testing.T) {
	cases := []struct {
		name   string
		lines  []string
		offer  bool
		known  []string
		others int
	}{
		{"a server named AUTH", []string{"AUTH PLAIN", "STARTTLS"}, false, nil, 0},
		{"none", []string{"mx greets you", "STARTTLS", "8BITMIME"}, false, nil, 0},
		{"bare", []string{"mx", "AUTH"}, true, nil, 0},
		{"a keyword that only starts with AUTH", []string{"mx", "AUTHX PLAIN"}, false, nil, 0},
		{"repeated", []string{"mx", "AUTH PLAIN plain", "AUTH=PLAIN"}, true, []string{"PLAIN"}, 0},
	}
	for _, c := range cases {
		offer, known, others := authOffer(c.lines)
		if offer != c.offer || !slices.Equal(known, c.known) || others != c.others {
			t.Errorf("%s: %v %q %d", c.name, offer, known, others)
		}
	}
}
