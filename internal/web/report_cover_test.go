package web

import (
	"strings"
	"testing"
)

// Every fix is folded. The first was open, which put one fix open and the
// next closed between two findings of the same weight (reported 2026-12-03);
// a question card's link opens the one it leads to.
func TestEveryFixIsFoldedAndTheCardOpensItsOwn(t *testing.T) {
	src := script(t)
	if body := functionBody(t, src, "reportFix"); strings.Contains(body, ".open = true") {
		t.Error("a fix is opened before anybody asked for it")
	}
	if strings.Contains(functionBody(t, src, "reportTally"), "i === 0") {
		t.Error("the first finding is treated apart from the rest again")
	}
	cards := functionBody(t, src, "questionsSay")
	for _, want := range []string{`document.querySelector("#" + id + " details.report-fix")`, "fix.open = true;"} {
		if !strings.Contains(cards, want) {
			t.Errorf("a card's How to fix it no longer opens the fix it leads to: missing %s", want)
		}
	}
}

// A check that did not run or graded nothing found nothing insecure because
// it looked at nothing, so the cover says what it says of what was graded
// (R4), with findings as without them (reported 2026-12-03).
func TestTheCoverSaysNothingInsecureOnlyOfWhatWasGraded(t *testing.T) {
	tally := functionBody(t, script(t), "reportTally")
	qualified := strings.Index(tally, `"Nothing insecure in what could be graded."`)
	plain := strings.Index(tally, `"Nothing is insecure."`)
	if qualified < 0 || plain < 0 || qualified > plain {
		t.Error("the cover can say Nothing is insecure while a check graded nothing")
	}
	if !strings.Contains(tally, "} else if (weak && (unrun || ungraded)) {") {
		t.Error("the qualified sentence is no longer chosen where a check did not run or graded nothing")
	}
}

// The installation's New check goes to its report as it starts, as the
// demonstration's form does: the button is at the foot of a long form, and the
// report filled in out of sight (reported 2026-12-03).
func TestANewCheckGoesToItsReport(t *testing.T) {
	src := script(t)
	at := strings.Index(src, "const frame = reportFrame(consoleResults, target, CHECK_ORDER, chosen);")
	if at < 0 {
		t.Fatal("the console no longer draws its report in consoleResults")
	}
	next := src[at : at+700]
	if !strings.Contains(next, "consoleResults.scrollIntoView(") || !strings.Contains(next, "prefers-reduced-motion: reduce") {
		t.Error("a New check no longer goes to its report, or ignores a reader who asked for no motion")
	}
}
