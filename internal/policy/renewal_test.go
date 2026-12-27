package policy

import (
	"strings"
	"testing"
	"time"
)

// The row says when, and whether that is ahead, now or gone by; and where
// there is no window it says why.
func TestTheRenewalRowSaysWhenAndWhetherItHasGoneBy(t *testing.T) {
	day := func(d, h int) time.Time { return time.Date(2027, 1, d, h, 0, 0, 0, time.UTC) }
	window := RenewalFacts{Authority: "Let's Encrypt", Start: day(10, 6), End: day(12, 6)}
	same := RenewalFacts{Authority: "Let's Encrypt", Start: day(10, 6), End: day(10, 18)}
	late := window
	late.Overdue = true
	why := late
	why.Explanation = "https://example.org/incident"

	for _, c := range []struct {
		facts RenewalFacts
		now   time.Time
		want  string
	}{
		{window, day(1, 0), "its authority asks for it between 2027-01-10 and 2027-01-12"},
		{same, day(1, 0), "its authority asks for it on 2027-01-10"},
		{window, day(10, 6), "due now: its authority asks for it by 2027-01-12"},
		{window, day(11, 0), "due now: its authority asks for it by 2027-01-12"},
		{late, day(20, 0), "overdue: its authority asked for it by 2027-01-12"},
		{why, day(20, 0), "overdue: its authority asked for it by 2027-01-12, and says why at https://example.org/incident"},
		{RenewalFacts{Reason: "its authority did not answer"}, day(1, 0), "not known: its authority did not answer"},
	} {
		if got := RenewalLine(c.facts, c.now); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}

	if n := DescribeRenewal(window); n != nil {
		t.Errorf("a renewal that has not gone by is noted: %+v", n)
	}
	n := DescribeRenewal(late)
	if len(n) != 1 || n[0].Kind != KindObserved || !strings.Contains(n[0].Text, "Let's Encrypt asked for this certificate to be renewed by 2027-01-12") {
		t.Errorf("a renewal that has gone by is noted as %+v", n)
	}
}
