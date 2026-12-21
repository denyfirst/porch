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

// A run on an installation's check page goes to its report as it starts, as
// the demonstration's form does: the button is at the foot of a long form, and
// the report filled in out of sight (reported 2026-12-03, on New check).
func TestARunGoesToItsReportAsItStarts(t *testing.T) {
	src := script(t)
	at := strings.Index(src, "const frame = reportFrame(consoleResults, target, offered, chosen, { network: fromNetwork });")
	if at < 0 {
		t.Fatal("the console no longer draws its report in consoleResults")
	}
	next := src[at : at+700]
	if !strings.Contains(next, "consoleResults.scrollIntoView(") || !strings.Contains(next, "prefers-reduced-motion: reduce") {
		t.Error("a run no longer goes to its report, or ignores a reader who asked for no motion")
	}
}

// A good answer that rests on part of what reads it is decided once, for the
// report's cards and the Overview's cells, and a card says it beside its
// answer: a green Yes over a check that measured nothing read as the whole
// answer (reported 2026-12-03; R4, R25).
func TestACardSaysAnAnswerInPartAsTheOverviewDoes(t *testing.T) {
	src := script(t)
	if !strings.Contains(functionBody(t, src, "questionAnswer"),
		`return { verdict: "strong", answer: q.says.strong, worst: null, count: 0, graded, missing, partial: missing.length > 0 };`) {
		t.Error("questionAnswer no longer decides when a good answer is one in part")
	}
	cards := functionBody(t, src, "questionsSay")
	for _, want := range []string{"if (said.partial) {", `answer.appendChild(el("span", "report-question-part", "in part"));`} {
		if !strings.Contains(cards, want) {
			t.Errorf("a card no longer says an answer in part: missing %s", want)
		}
	}
	rule := cssRule(t, stylesheet(t), ".report-question-part")
	for _, verdict := range []string{"var(--strong)", "var(--weak)", "var(--insecure)"} {
		if strings.Contains(rule, verdict) {
			t.Errorf("in part wears %s, a verdict's colour", verdict)
		}
	}
}

// The run bar is held at the window's foot while the form is longer than the
// window, still naming what will run and on which name (2026-12-03), and its
// shadow says when it is held.
func TestTheRunBarIsHeldInViewWithTheNameOnIt(t *testing.T) {
	sheet := stylesheet(t)
	if !strings.Contains(sheet, ".composer-run {\n  position: sticky;\n  bottom: 1rem;") {
		t.Error("the run bar is no longer held at the window's foot")
	}
	if !strings.Contains(sheet, "bottom: calc(0.5rem + env(safe-area-inset-bottom, 0px));") {
		t.Error("on a phone the run bar no longer keeps clear of the home bar")
	}
	if rule := cssRule(t, sheet, ".composer-run.composer-run-held"); !strings.Contains(rule, "box-shadow") {
		t.Error("a held run bar no longer lifts off the form")
	}
	src := script(t)
	if !strings.Contains(src, `bar.classList.toggle("composer-run-held",`) {
		t.Error("nothing marks the run bar as held")
	}
	if !strings.Contains(functionBody(t, src, "consoleRunSays"), `line.appendChild(el("strong", null, name));`) {
		t.Error("the run bar no longer names the domain it will run on")
	}
}

// A page's one check goes to where it draws as it starts: Names drew its list
// below the domains and the button, out of sight (reported 2026-12-03).
func TestAPagesOneCheckGoesToItsResult(t *testing.T) {
	src := script(t)
	if !strings.Contains(functionBody(t, src, "resultInView"), "result.scrollIntoView(") {
		t.Fatal("resultInView no longer goes to the result")
	}
	at := strings.Index(src, `if (form) form.addEventListener("submit", async event => {`)
	if at < 0 {
		t.Fatal("the scan form's handler is not where it was")
	}
	handler := src[at:]
	if end := strings.Index(handler, "\n});"); end > 0 {
		handler = handler[:end]
	}
	if n := strings.Count(handler, "resultInView();"); n != 2 {
		t.Errorf("the scan form goes to its result in %d of its two paths (a check's report, and the names list)", n)
	}
	if !strings.Contains(cssRule(t, stylesheet(t), ".console-results,\n.result"), "scroll-margin-top") {
		t.Error("a result gone to lands against the window's edge")
	}
}
