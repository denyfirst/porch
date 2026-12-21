package web

import (
	"strings"
	"testing"
)

// A finding on a report this page ran can be checked again: the check it came
// from, and only that one, for the same name, one at a time, never while
// anything else runs. The button names the check it runs, since one rule
// cannot be asked on its own. What it found is said in a live line, matched
// by rule, and a check that could not run again does not read as the finding
// gone (R4).
func TestAFindingCanBeCheckedAgainByItsOwnCheck(t *testing.T) {
	src := script(t)
	item := functionBody(t, src, "reportItem")
	for _, want := range []string{
		"if (frame && entry.again) {",
		`el("button", "report-again", "Check " + entry.spec.label + " again")`,
		"again.disabled = Boolean(frame.againBusy) || frame.entries.some((e) => !e.done);",
		"reportAgain(frame, entry, f)",
	} {
		if !strings.Contains(item, want) {
			t.Errorf("reportItem no longer contains %s", want)
		}
	}

	again := functionBody(t, src, "reportAgain")
	for _, want := range []string{
		"if (frame.againBusy || !entry.again || frame.entries.some((e) => !e.done)) return;",
		"frame.items = frame.items.filter((i) => i.entry !== entry);",
		"entry.data = null;",
		"await reportRun(frame, entry, entry.again);",
		`(f.ruleId ? x.ruleId === f.ruleId : x.title === f.title)`,
		`" is still found."`,
		`" is no longer found."`,
		`" could not be checked again; its card says why. "`,
		`" is not known to be gone."`,
		`stale.classList.contains("history-changes")`,
	} {
		if !strings.Contains(again, want) {
			t.Errorf("reportAgain no longer contains %s", want)
		}
	}

	// How to ask again is the request the report was made with, and a check
	// page's is made without the run's stop signal, so a stopped run does not
	// stop a later recheck. Its run, and the one it remembers, point at the
	// new report afterwards.
	if !strings.Contains(functionBody(t, src, "reportRun"), "if (!entry.again) entry.again = run;") {
		t.Error("reportRun no longer keeps how to run the check again")
	}
	if n := strings.Count(src, "entry.again = () => check(target, entry.spec, askedFor(entry.name, "); n != 2 {
		t.Errorf("a check's page sets how to ask again in %d of its two places", n)
	}
	if n := strings.Count(src, "frame.remembers = true;"); n != 2 {
		t.Errorf("a check's page remembers a recheck in %d of its two places", n)
	}

	// A kept report is History's record, and is never asked again from where
	// it is read: nothing there sets how.
	for _, name := range []string{"overviewOpen"} {
		if strings.Contains(functionBody(t, src, name), "again") {
			t.Errorf("%s offers to check a kept report again", name)
		}
	}
	history := src[strings.Index(src, "frame = reportFrame(historyReport"):]
	history = history[:strings.Index(history, "\n}\n")]
	if strings.Contains(history, "again") {
		t.Error("History offers to check a kept report again")
	}

	// A card drawn twice has one foot.
	if !strings.Contains(functionBody(t, src, "reportShow"), `const drawn = entry.section.querySelector(":scope > .report-check-foot");`) {
		t.Error("a card drawn again would carry two feet")
	}

	// The status is read out, and neither it nor the button is on paper.
	if !strings.Contains(src, `frame.againSay.setAttribute("role", "status");`) {
		t.Error("what checking again found is not read out")
	}
	sheet := stylesheet(t)
	if !strings.Contains(sheet, ".report-item-again, .report-again-say { display: none !important; }") {
		t.Error("the button and its line are printed")
	}
}
