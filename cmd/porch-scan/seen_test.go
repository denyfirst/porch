package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
)

// A finding on the command line says where it was seen, in the words the
// page links by: the rows its rule names, after what is wrong and before the
// fix, as the page orders them (R16). A rule that names none prints no line.
func TestTheTerminalSaysWhereAFindingWasSeen(t *testing.T) {
	var out bytes.Buffer
	printFindings(&out, []policy.Finding{
		{RuleID: "hsts.preload-ineffective", Verdict: policy.Weak, Title: "Preloading is requested but the requirements are not met", Rationale: "The policy asks for preload."},
		{RuleID: "no.such-rule", Verdict: policy.Weak, Title: "Nothing names its rows", Rationale: "A rule this build does not know."},
	}, "example.org")
	got := out.String()

	line := "      Seen in: Strict-Transport-Security, " + policy.PreloadLabel + "\n"
	seen := strings.Index(got, line)
	if seen < 0 {
		t.Fatalf("the finding does not say where it was seen as %q:\n%s", line, got)
	}
	rationale := strings.Index(got, "The policy asks for preload.")
	fix := strings.Index(got, "Fix: ")
	if !(rationale < seen && seen < fix) {
		t.Errorf("Seen in is not between what is wrong and the fix:\n%s", got)
	}
	if strings.Count(got, "Seen in:") != 1 {
		t.Errorf("a rule that names no rows printed a Seen in line:\n%s", got)
	}

	// The page's words, so the two faces say the same.
	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"report-item-seen", "Seen in: "`, `document.createTextNode(", ")`} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page no longer says where a finding was seen as the terminal does: no %s", want)
		}
	}
}
