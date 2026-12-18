package policy

import (
	"strings"
	"testing"
)

// Each answer reads as what it means to a browser, and a question not put
// draws no line at all.
func TestTheECHLineSaysWhatABrowserDoes(t *testing.T) {
	asked := HTTPSRecordFacts{Asked: true, Records: []HTTPSRecordSummary{{Priority: 1, Target: ".", ALPN: []string{"h3", "h2"}, ECH: true}}}
	cases := []struct {
		name string
		h    HTTPSRecordFacts
		e    ECHFacts
		want string
	}{
		{"not asked", HTTPSRecordFacts{}, ECHFacts{}, ""},
		{"no key", HTTPSRecordFacts{Asked: true}, ECHFacts{}, "not offered: no HTTPS record carries an ECH key"},
		{"record unread", HTTPSRecordFacts{Asked: true, Reason: "the resolver did not answer the question"}, ECHFacts{}, "not established: the HTTPS record was not read"},
		{"accepted", asked, ECHFacts{Asked: true, Accepted: true, PublicName: "cloudflare-ech.com"}, "accepted: the name a visitor asks for travels encrypted; the hello names cloudflare-ech.com on the outside"},
		{"stale key", asked, ECHFacts{Asked: true, Retry: true, PublicName: "p.example", PublicNameChecked: true, PublicNameCovered: true}, "declined with a key of the server's own: the one in DNS is out of date"},
		{"no ECH", asked, ECHFacts{Asked: true, NotSupported: true, PublicName: "p.example", PublicNameChecked: true, PublicNameCovered: true}, "declined: the server does not do ECH"},
		{"broken", asked, ECHFacts{Asked: true, Retry: true, PublicName: "p.example", PublicNameChecked: true}, "a browser that uses ECH cannot connect at all (RFC 9848 §4)"},
		{"unanswered", asked, ECHFacts{Asked: true, Reason: "the connection timed out"}, "not established: the connection timed out"},
	}
	for _, c := range cases {
		got := ECHLine(c.h, c.e)
		if c.want == "" && got != "" || c.want != "" && !strings.HasPrefix(got, c.want) && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The record line names what the best endpoint says, an alias as an alias,
// and nothing where the question was not put.
func TestTheHTTPSRecordLineNamesTheBestEndpoint(t *testing.T) {
	cases := []struct {
		h    HTTPSRecordFacts
		want string
	}{
		{HTTPSRecordFacts{}, ""},
		{HTTPSRecordFacts{Asked: true}, "none published"},
		{HTTPSRecordFacts{Asked: true, Reason: "the resolver did not answer the question"}, "not read: the resolver did not answer the question"},
		{HTTPSRecordFacts{Asked: true, Records: []HTTPSRecordSummary{{Priority: 0, Target: "cdn.example"}}}, "an alias to cdn.example, which is not followed here"},
		{HTTPSRecordFacts{Asked: true, Records: []HTTPSRecordSummary{
			{Priority: 2, Target: "backup.example", ALPN: []string{"h2"}},
			{Priority: 1, Target: ".", ALPN: []string{"h3", "h2"}, Port: 8443, ECH: true},
		}}, "published: speaks h3, h2, on port 8443, with an ECH key; and 1 more"},
	}
	for _, c := range cases {
		if got := HTTPSRecordLine(c.h); got != c.want {
			t.Errorf("%+v: %q, want %q", c.h, got, c.want)
		}
	}
}

// A refusal whose public-name handshake did not complete says so, and does
// not say a browser cannot connect: a certificate that was not read is no
// evidence about the server.
func TestAnUnreadPublicNameCertificateAccusesNobody(t *testing.T) {
	asked := HTTPSRecordFacts{Asked: true, Records: []HTTPSRecordSummary{{Priority: 1, Target: ".", ECH: true}}}
	for _, e := range []ECHFacts{
		{Asked: true, Retry: true, PublicName: "p.example"},
		{Asked: true, NotSupported: true, PublicName: "p.example"},
	} {
		got := ECHLine(asked, e)
		if strings.Contains(got, "cannot connect") || !strings.HasSuffix(got, "whether the certificate names the public name was not established") {
			t.Errorf("%+v: %q", e, got)
		}
	}
}
