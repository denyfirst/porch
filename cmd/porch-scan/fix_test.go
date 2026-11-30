package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
)

// A finding is printed with how to fix it, as the page prints it on paper:
// the step, then each example with the name that was checked in it, and
// nothing left for the reader to fill in (R16).
func TestAFindingIsPrintedWithItsFix(t *testing.T) {
	var buf bytes.Buffer
	printFindings(&buf, []policy.Finding{
		{RuleID: "mail.dmarc-not-enforcing", Verdict: policy.Weak, Title: "The DMARC policy asks receivers to do nothing", Rationale: "Receivers deliver mail that fails."},
		{RuleID: "made.up", Verdict: policy.Weak, Title: "A rule nothing speaks for", Rationale: "It has no fix."},
	}, "selector@example.org:443")
	out := buf.String()
	for _, want := range []string{
		"      Fix: Publish a DMARC policy",
		"        DNS record:\n",
		"          _dmarc.example.org.  3600  IN  TXT  \"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.org\"\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the fix is not printed as %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "{domain}") || strings.Contains(out, ":443") || strings.Contains(out, "selector@") {
		t.Errorf("the example names something other than the domain:\n%s", out)
	}
	if strings.Count(out, "Fix:") != 1 {
		t.Errorf("a finding with no fix printed one, or the one with a fix did not:\n%s", out)
	}
}
