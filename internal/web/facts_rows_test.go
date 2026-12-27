package web

import (
	"strings"
	"testing"
)

// Every labelled value in a report is drawn one way: a band of names down the
// left, of one width in every card, and each value beside its own. The
// transport check drew its values as cells of two widths while the other
// checks drew rows, and the bands of those were each as wide as its longest
// name, so no two cards of one report lined up.
func TestEveryLabelledValueIsDrawnInOneBand(t *testing.T) {
	sheet := stylesheet(t)
	if !strings.Contains(cssRule(t, sheet, ".report-body, .report-names"), "--fact-label: min(18rem, 42%);") {
		t.Error("the band of names has no width of its own")
	}
	for selector, want := range map[string]string{
		".report-fact":                   "grid-template-columns: var(--fact-label) minmax(0, 1fr);",
		".report-body .grid-labelled th": "width: var(--fact-label);",
		".report-fact dd":                "overflow-wrap: anywhere;",
		".report-fact dt:empty":          "display: none;",
	} {
		if rule := cssRule(t, sheet, selector); !strings.Contains(rule, want) {
			t.Errorf("%s does not say %q: %s", selector, want, rule)
		}
	}
	narrow, ok := inside(sheet, "@container (max-width: 34rem) {\n  .report-check-says")
	if !ok || !strings.Contains(narrow, ".report-fact { grid-template-columns: minmax(0, 1fr); }") {
		t.Error("on a phone a value stands beside its name, where the labelled tables set it under")
	}
	if body := functionBody(t, script(t), "reportFacts"); strings.Contains(body, "wide") {
		t.Error("a value is still given a cell by its length")
	}
}
