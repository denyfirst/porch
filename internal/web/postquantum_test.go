package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/tlsprobe"
)

// The post-quantum band answers in the accent and never in a verdict's
// colour. Nothing a rule set follows requires a post-quantum key exchange
// yet, so a colour the graded answers wear would be a grade by another name.
func TestThePostQuantumBandIsNotGraded(t *testing.T) {
	src := script(t)
	band := functionBody(t, src, "pqBand")
	if !strings.Contains(band, `"not graded"`) {
		t.Error("the band no longer says it is not graded")
	}
	for _, body := range []string{band, functionBody(t, src, "pqSay"), functionBody(t, src, "overviewPQ")} {
		if strings.Contains(body, "verdictClass") || strings.Contains(body, "VERDICT") {
			t.Errorf("the post-quantum answer is drawn as a verdict:\n%s", body)
		}
	}

	sheet := stylesheet(t)
	if rule := cssRule(t, sheet, ".report-pq-yes .report-pq-word"); !strings.Contains(rule, "var(--link)") {
		t.Errorf("a Yes is not in the accent: %s", rule)
	}
	if rule := cssRule(t, sheet, ".overview-pq-yes"); !strings.Contains(rule, "var(--link)") {
		t.Errorf("the Overview's Post-quantum is not in the accent: %s", rule)
	}
	for _, selector := range []string{".report-pq", ".report-pq-word", ".report-pq-yes .report-pq-word", ".overview-pq", ".overview-pq-yes"} {
		rule := cssRule(t, sheet, selector)
		for _, verdict := range []string{"var(--strong)", "var(--weak)", "var(--insecure)"} {
			if strings.Contains(rule, verdict) {
				t.Errorf("%s wears %s, a verdict's colour", selector, verdict)
			}
		}
	}
}

// The band is filled each time a check finishes, wherever the questions are,
// and from the sentences the server built (R16).
func TestThePostQuantumBandSaysTheServersSentences(t *testing.T) {
	src := script(t)
	if n := strings.Count(src, "questionsSay(frame, firstOf);\n    pqSay(frame);") +
		strings.Count(src, "questionsSay(frame, firstOf);\n  pqSay(frame);"); n != 2 {
		t.Errorf("the band is filled in %d of the two places the questions are", n)
	}
	if !strings.Contains(functionBody(t, src, "pqOfTransport"), "data.keyExchangeLine") {
		t.Error("the band's Transport row does not print the key exchange line")
	}
	mail := functionBody(t, src, "pqOfMail")
	for _, want := range []string{"o.postQuantumLine", "o.postQuantumMeasured", "o.postQuantumChosen", "o.exchangersReason"} {
		if !strings.Contains(mail, want) {
			t.Errorf("the band's Mail row does not read %s", want)
		}
	}
	// A report kept before the exchangers' group was recorded says so, and
	// is not read as exchangers that refused (R4).
	if !strings.Contains(mail, "kept before Porch recorded it") {
		t.Error("a report kept before v0.43.0 is no longer told apart")
	}
	if !strings.Contains(functionBody(t, src, "exchangerSays"), "x.keyExchangeLine") {
		t.Error("an exchanger's STARTTLS row does not name the group its key was agreed over")
	}
}

// Nothing measured, nothing said: a name whose reports did not measure it has
// no word under it, so an absence never reads as Not post-quantum (R4).
func TestTheOverviewSaysPostQuantumOnlyWhereMeasured(t *testing.T) {
	body := functionBody(t, script(t), "overviewPQ")
	for _, want := range []string{`a.tone !== "open"`, "if (!measured.length) return null;"} {
		if !strings.Contains(body, want) {
			t.Errorf("overviewPQ no longer contains %s", want)
		}
	}
}

// And the page reads the field names the service sends. Marshalled rather than
// written out, so a field renamed in Go is a field this notices.
func TestThePageReadsThePostQuantumFieldsTheAPISends(t *testing.T) {
	src := script(t)
	encoded := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	pq := encoded(tlsprobe.PostQuantum{Measured: true, Offered: true, Group: "X25519MLKEM768"})
	facts := encoded(policy.MailFacts{PostQuantumMeasured: 1, PostQuantumChosen: 1, PostQuantumLine: "x"})
	x := encoded(policy.ExchangerTLS{KeyExchange: "X25519MLKEM768", KeyExchangeLine: "x"})
	for _, c := range []struct{ json, field string }{
		{pq, "measured"}, {pq, "offered"},
		{facts, "postQuantumMeasured"}, {facts, "postQuantumChosen"}, {facts, "postQuantumLine"},
		{x, "keyExchangeLine"},
	} {
		if !strings.Contains(c.json, `"`+c.field+`"`) {
			t.Errorf("the service no longer sends %s: %s", c.field, c.json)
		}
		if !strings.Contains(src, "."+c.field) {
			t.Errorf("the page never reads %s", c.field)
		}
	}
}

// A key exchange that moved between two kept reports is said where History and
// the Overview compare them, and only where both measured it (R4): no finding
// says it, because no rule grades it.
func TestAPostQuantumAnswerThatMovedIsCompared(t *testing.T) {
	src := script(t)
	changes := functionBody(t, src, "reportChanges")
	for _, want := range []string{`pqNow.tone !== "open" && pqBefore.tone !== "open"`, "changes.pqMoved = "} {
		if !strings.Contains(changes, want) {
			t.Errorf("reportChanges no longer contains %s", want)
		}
	}
	if !strings.Contains(functionBody(t, src, "changesBlock"), "changes.pqMoved") {
		t.Error("a comparison no longer says the key exchange moved")
	}
	if !strings.Contains(functionBody(t, src, "overviewChanges"), "!changes.pqMoved") {
		t.Error("the Overview no longer lists a name whose key exchange moved")
	}
}
