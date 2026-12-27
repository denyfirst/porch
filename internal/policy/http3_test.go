package policy

import (
	"strings"
	"testing"
)

// The row says what answered on UDP 443, and never that HTTP/3 is not there
// where all that is known is that nothing came back.
func TestTheHTTP3RowSaysWhatAnswered(t *testing.T) {
	for _, c := range []struct {
		facts HTTP3Facts
		want  string
	}{
		{HTTP3Facts{}, ""},
		{HTTP3Facts{Asked: true, Answered: true, Complete: true, SameCertificate: true, Group: "X25519MLKEM768"},
			"answers on UDP 443, with the certificate TLS over TCP presents, and chose X25519MLKEM768, which is post-quantum"},
		{HTTP3Facts{Asked: true, Answered: true, Complete: true, Group: "X25519"},
			"answers on UDP 443, with another certificate than TLS over TCP presents, and chose X25519, which is not post-quantum"},
		{HTTP3Facts{Asked: true, Answered: true, NotHTTP3: true}, "not offered: what answers on UDP 443 speaks QUIC and not HTTP/3"},
		{HTTP3Facts{Asked: true, Answered: true, OtherVersions: true}, "not read: the server speaks QUIC in versions this does not, and not in version 1"},
		{HTTP3Facts{Asked: true, Answered: true, Reason: "the handshake did not finish"}, "answers on UDP 443; what it presents was not read: the handshake did not finish"},
		{HTTP3Facts{Asked: true, Reason: "nothing came back"}, "not offered, or not reached from here: nothing came back"},
		{HTTP3Facts{Asked: true, Announced: true, Reason: "nothing came back"}, "announced in the HTTPS record, and not reached from here: nothing came back"},
	} {
		if got := HTTP3Line(c.facts); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}

// Two things are for a reader to act on: a record that sends browsers where
// nothing answers, and a door without the protection the other one has.
func TestWhatToDoAboutHTTP3IsSaid(t *testing.T) {
	tcp, without := PostQuantumFacts{Measured: true, Offered: true}, PostQuantumFacts{Measured: true}
	classic := HTTP3Facts{Asked: true, Announced: true, Answered: true, Complete: true, Group: "X25519"}
	hybrid := classic
	hybrid.Group = "X25519MLKEM768"
	silent := HTTP3Facts{Asked: true, Announced: true, Reason: "nothing came back"}
	quiet := silent
	quiet.Announced = false
	for name, c := range map[string]struct {
		facts HTTP3Facts
		tcp   PostQuantumFacts
		want  string
	}{
		"announced and silent":             {silent, tcp, "tells browsers to try HTTP/3"},
		"silent and not announced":         {quiet, tcp, ""},
		"less protected than TCP":          {classic, tcp, "post-quantum over TCP and was not over HTTP/3, where the server chose X25519"},
		"as little protected as TCP":       {classic, without, ""},
		"as well protected as TCP":         {hybrid, tcp, ""},
		"nothing asked, whatever was read": {HTTP3Facts{Announced: true}, tcp, ""},
	} {
		got := DescribeHTTP3(c.facts, c.tcp)
		if (c.want == "") != (len(got) == 0) || len(got) > 1 || (len(got) == 1 && !strings.Contains(got[0].Text, c.want)) {
			t.Errorf("%s: %+v", name, got)
		}
	}

	if !AnnouncesHTTP3(HTTPSRecordFacts{Records: []HTTPSRecordSummary{{Priority: 1, ALPN: []string{"h2", "h3"}}}}) {
		t.Error("a record that names h3 announces nothing")
	}
	for name, h := range map[string]HTTPSRecordFacts{
		"no record": {}, "a record without it": {Records: []HTTPSRecordSummary{{Priority: 1, ALPN: []string{"h2"}}}},
		"an alias": {Records: []HTTPSRecordSummary{{Priority: 0, ALPN: []string{"h3"}}}},
	} {
		if AnnouncesHTTP3(h) {
			t.Errorf("%s announces it", name)
		}
	}
}
