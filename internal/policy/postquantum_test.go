package policy

import (
	"strings"
	"testing"
)

// Four groups on the table and a refusal names all four; a group taken names
// itself, and says when it has no classical half.
func TestThePostQuantumLineNamesWhatWasOfferedAndWhatWasTaken(t *testing.T) {
	asked := []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}

	declined := PostQuantumLine(PostQuantumFacts{Measured: true, Asked: asked})
	if !strings.Contains(declined, "declined") {
		t.Errorf("a refusal does not say so: %q", declined)
	}
	for _, g := range asked {
		if !strings.Contains(declined, g) {
			t.Errorf("a refusal does not name %s: %q", g, declined)
		}
	}

	if got := PostQuantumLine(PostQuantumFacts{Measured: true, Offered: true, Group: "SecP384r1MLKEM1024", Asked: asked}); got != "the hybrid post-quantum group SecP384r1MLKEM1024 was accepted" {
		t.Errorf("a hybrid taken reads %q", got)
	}
	alone := PostQuantumLine(PostQuantumFacts{Measured: true, Offered: true, Group: "MLKEM1024", Asked: asked})
	if strings.Contains(alone, "hybrid") || !strings.Contains(alone, "no classical group") {
		t.Errorf("ML-KEM alone is not said to be alone: %q", alone)
	}

	// A report kept from before v0.43.0 offered one group and named it on a
	// refusal, with nothing in Asked; it still reads as it did.
	if got := PostQuantumLine(PostQuantumFacts{Measured: true, Group: "X25519MLKEM768"}); got != "the hybrid post-quantum group X25519MLKEM768 was declined" {
		t.Errorf("a kept refusal reads %q", got)
	}
}

// What a group taken protects is said of that group: a hybrid pairs two, and
// ML-KEM alone is not called a hybrid.
func TestThePostQuantumNoteSaysWhatTheGroupPairs(t *testing.T) {
	for group, want := range map[string]string{
		"X25519MLKEM768":     "X25519 with ML-KEM-768",
		"SecP256r1MLKEM768":  "P-256 with ML-KEM-768",
		"SecP384r1MLKEM1024": "P-384 with ML-KEM-1024",
		"MLKEM1024":          "ML-KEM-1024 alone",
	} {
		note := DescribePostQuantum(PostQuantumFacts{Measured: true, Offered: true, Group: group})[0]
		if !strings.Contains(note.Text, want) || !strings.Contains(note.Text, "not graded") {
			t.Errorf("%s: the note does not say %q, or that it is not graded:\n%s", group, want, note.Text)
		}
	}
	declined := DescribePostQuantum(PostQuantumFacts{Measured: true, Asked: []string{"X25519MLKEM768", "MLKEM1024"}})[0]
	if !strings.Contains(declined.Text, "took none of them") {
		t.Errorf("a refusal of several does not say none was taken:\n%s", declined.Text)
	}
}

// Each exchanger's group, beside its STARTTLS answer, and nothing where no
// encrypted connection was made.
func TestAnExchangersKeyExchangeSaysWhetherItIsPostQuantum(t *testing.T) {
	for _, c := range []struct {
		x    ExchangerTLS
		want string
	}{
		{ExchangerTLS{Upgraded: true, KeyExchange: "X25519MLKEM768"}, "X25519MLKEM768, post-quantum"},
		{ExchangerTLS{Upgraded: true, KeyExchange: "X25519"}, "X25519, not post-quantum"},
		{ExchangerTLS{Upgraded: true}, ""},
		{ExchangerTLS{Offered: true, KeyExchange: "X25519MLKEM768"}, ""},
	} {
		if got := ExchangerKeyExchangeLine(c.x); got != c.want {
			t.Errorf("%+v reads %q, want %q", c.x, got, c.want)
		}
	}
}

// The mail line counts what was measured, and keeps an exchanger that was not
// apart from one that chose a classical group (R4).
func TestTheMailPostQuantumLineCountsWhatWasMeasured(t *testing.T) {
	pq := ExchangerTLS{Upgraded: true, Version: "TLS 1.3", KeyExchange: "X25519MLKEM768"}
	classical := ExchangerTLS{Upgraded: true, Version: "TLS 1.3", KeyExchange: "X25519"}
	old := ExchangerTLS{Upgraded: true, Version: "TLS 1.2", KeyExchange: "CurveP256"}
	unreached := ExchangerTLS{Measured: false}
	blocked := ExchangerTLS{ConnectTimedOut: true}

	for _, c := range []struct {
		name             string
		exchangers       []ExchangerTLS
		measured, chosen int
		want             string
	}{
		{"one, taking it", []ExchangerTLS{pq}, 1, 1, "a post-quantum group was chosen by the one exchanger: X25519MLKEM768"},
		{"two, both taking it", []ExchangerTLS{pq, pq}, 2, 2, "a post-quantum group was chosen by both exchangers: X25519MLKEM768"},
		{"three, all taking it", []ExchangerTLS{pq, pq, pq}, 3, 3, "a post-quantum group was chosen by all 3 exchangers: X25519MLKEM768"},
		{"one of two", []ExchangerTLS{pq, classical}, 2, 1, "a post-quantum group was chosen by 1 of the 2 exchangers measured: X25519MLKEM768"},
		{"none, one at TLS 1.2", []ExchangerTLS{classical, old}, 2, 0, "no post-quantum group was chosen by any of the 2 exchangers measured"},
		{"one, declining", []ExchangerTLS{classical}, 1, 0, "no post-quantum group was chosen by the one exchanger"},
		{"one taking it, one not reached", []ExchangerTLS{pq, unreached}, 1, 1, "a post-quantum group was chosen by the one exchanger measured: X25519MLKEM768; 1 not measured"},
		{"none reached", []ExchangerTLS{unreached}, 0, 0, "not measured: no exchanger completed a TLS handshake with this client"},
		// Port 25 opened at none: that is the reason, and the line says it.
		{"port 25 blocked at every one", []ExchangerTLS{blocked, blocked}, 0, 0, "not measured: port 25 could not be reached from here, which many networks block"},
		// At some only, it is not the whole reason, and the line does not say it is.
		{"port 25 blocked at one of two", []ExchangerTLS{blocked, unreached}, 0, 0, "not measured: no exchanger completed a TLS handshake with this client"},
		{"one taking it, port 25 blocked at the other", []ExchangerTLS{pq, blocked}, 1, 1, "a post-quantum group was chosen by the one exchanger measured: X25519MLKEM768; 1 not measured"},
	} {
		measured, chosen, line := MailPostQuantum(MailFacts{ExchangersContacted: true, Exchangers: c.exchangers})
		if measured != c.measured || chosen != c.chosen || line != c.want {
			t.Errorf("%s: %d measured, %d chose, %q; want %d, %d, %q", c.name, measured, chosen, line, c.measured, c.chosen, c.want)
		}
	}

	// Not contacted at all: nothing here, and the STARTTLS rows say why.
	if m, ch, line := MailPostQuantum(MailFacts{Exchangers: []ExchangerTLS{pq}}); m != 0 || ch != 0 || line != "" {
		t.Errorf("exchangers nobody spoke to produced %d, %d, %q", m, ch, line)
	}
}

// Said as an observation, once, and only where something was measured.
func TestTheMailPostQuantumNoteIsAnObservation(t *testing.T) {
	if got := describeMailPostQuantum(MailFacts{}); got != nil {
		t.Errorf("nothing measured and a note anyway: %v", got)
	}
	for _, f := range []MailFacts{
		{PostQuantumMeasured: 2, PostQuantumChosen: 2},
		{PostQuantumMeasured: 2, PostQuantumChosen: 1},
		{PostQuantumMeasured: 2},
	} {
		notes := describeMailPostQuantum(f)
		if len(notes) != 1 || notes[0].Kind != KindObserved {
			t.Fatalf("%+v: %v", f, notes)
		}
		for _, want := range []string{"harvest now, decrypt later", "not graded"} {
			if !strings.Contains(notes[0].Text, want) {
				t.Errorf("%+v: the note does not say %q:\n%s", f, want, notes[0].Text)
			}
		}
	}
}
