package web

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// comments are the stylesheet's, taken out before its rules are read.
var comments = regexp.MustCompile(`(?s)/\*.*?\*/`)

// inside is the body of the first at-rule that begins with open.
func inside(sheet, open string) (string, bool) {
	_, rest, ok := strings.Cut(sheet, open)
	if !ok {
		return "", false
	}
	body, _, ok := strings.Cut(rest, "\n}")
	return body, ok
}

// History and Domains are tables of five and four columns with two buttons a
// row. On a phone, and beside the rail on a tablet, they were wider than the
// page and took the page with them: it scrolled sideways, with Open and
// Delete off the screen. There a row is a card. A table put away with hidden
// stays put away, which a display of its own would undo.
func TestALongListIsNotWiderThanAPhone(t *testing.T) {
	sheet := comments.ReplaceAllString(stylesheet(t), "")
	_, after, ok := strings.Cut(sheet, "#history-report {")
	if !ok {
		t.Fatal("the stylesheet has no history")
	}
	cards, ok := inside(after, "@container workspace (max-width: 44rem) {")
	if !ok {
		t.Fatal("History and Domains have no layout for a narrow page")
	}
	for _, want := range []string{
		".history-table:not([hidden]),\n  .history-table tbody { display: block; }",
		"grid-template-columns: auto auto minmax(0, 1fr) auto;",
		".history-table td.history-target { grid-row: 1; grid-column: 1 / 4;",
		// Every row in one shape: what was found beside the name, and the
		// buttons on the line under it, whatever the check is called.
		`.history-table td[class^="mark-"] { grid-row: 1; grid-column: 4;`,
		".history-table td.history-actions { grid-column: 3 / -1; }",
	} {
		if !strings.Contains(cards, want) {
			t.Errorf("on a narrow page a row of History is not a card: no %q", want)
		}
	}
	for path, name := range map[string]string{"history-table": "assets/history.html", "domain-table": "assets/domains.html"} {
		if !strings.Contains(asset(t, name), `<table class="rows history-table" id="`+path+`" hidden>`) {
			t.Errorf("%s has no %s laid out as these are", name, path)
		}
	}
}

// What has no space to break at breaks anyway: a name, a fingerprint, an
// account's address in a note, a path in a step. Each of these pushed its
// page wider than a phone.
func TestLongWordsBreakBeforeThePageDoes(t *testing.T) {
	sheet := stylesheet(t)
	for _, selector := range []string{
		".history-table td.history-target",
		".workspace .state-grid dd",
		".report-body .notes li",
		".history-changes li",
		".suite-name",
	} {
		if !strings.Contains(cssRule(t, sheet, selector), "overflow-wrap: anywhere;") {
			t.Errorf("%s does not break a long word, and the page scrolls sideways for it", selector)
		}
	}
	// A suite accepted in a table of one row a family is named in a sentence,
	// and until v0.50.1 its forty-five characters held the column open.
	src := script(t)
	if !strings.Contains(functionBody(t, src, "gradedSuite"), `el("span", "suite-name", name)`) ||
		strings.Count(functionBody(t, src, "legacy"), "gradedSuite(") != 1 || strings.Count(functionBody(t, src, "versions"), "gradedSuite(") != 1 {
		t.Error("a suite's name in the obsolete suites or the versions is set where it cannot break")
	}
	if !strings.Contains(sheet, ".watch-step-list p code { white-space: normal; overflow-wrap: anywhere; }") {
		t.Error("a path in Watch's steps does not break on a narrow page")
	}
	// The facts beside a kept date are blocks in their line, so it breaks
	// between two of them.
	if !strings.Contains(cssRule(t, sheet, ".overview-watched,\n.overview-pq"), "display: inline-block;") {
		t.Error("the Overview's line of facts breaks only after its first word")
	}
	// The hops of a redirect, on the narrowest phones: an address in a
	// column a letter wide is a page of letters.
	hops, ok := inside(comments.ReplaceAllString(sheet, ""), "@media (max-width: 22.5rem) {\n  .chain,")
	if !ok || !strings.Contains(hops, "td.address { flex: 0 0 100%; }") {
		t.Error("on the narrowest phones a hop's address does not have a line of its own")
	}
}

// A name is set with proportional figures: tabular ones give a full stop a
// digit's width, and "example.org" read as "example . org".
func TestAFullStopInANameIsAFullStop(t *testing.T) {
	rule := cssRule(t, stylesheet(t), ".history-target,\n.history-table td[class^=\"mark-\"],\n.overview-domain")
	if !strings.Contains(rule, "font-variant-numeric: normal;") {
		t.Error("names in History, Domains and the Overview are set with tabular figures")
	}
}

// What changed since the report before is inset with the rest of a check's
// card, not from edge to edge of it.
func TestTheComparisonSitsInsideItsCard(t *testing.T) {
	if !strings.Contains(cssRule(t, stylesheet(t), ".report-check > .history-changes"), "margin: 1.2rem var(--card-pad);") {
		t.Error("the comparison runs into the card's edge")
	}
}

// The links in the bars and the ? beside a row's name are at least the 24
// pixels WCAG 2.2 asks of a target (2.5.8), whatever they look like.
func TestSmallTargetsHaveRoomToPress(t *testing.T) {
	sheet := stylesheet(t)
	for _, selector := range []string{".masthead-nav a", ".colophon-links a"} {
		if !strings.Contains(cssRule(t, sheet, selector), "padding-block: 0.3rem;") {
			t.Errorf("%s has no room above and below its words to press", selector)
		}
	}
	if !strings.Contains(cssRule(t, sheet, ".explain-open::after"), "inset: -0.35rem;") {
		t.Error("the ? is 19 pixels to press")
	}
}

// What takes another colour under the pointer takes it over a moment: every
// button and link of the bars that changes its ground, its border or its text
// when it is hovered has a transition for that. And a reader who asked for
// less motion is given the change at once.
func TestWhatChangesColourUnderThePointerFades(t *testing.T) {
	sheet := comments.ReplaceAllString(stylesheet(t), "")
	rule := regexp.MustCompile(`([^{};]+)\{([^{}]*)\}`)
	transition := regexp.MustCompile(`(?s)\btransition:([^;]*);`)
	colour := regexp.MustCompile(`(?:^|[;\s])(color|background|background-color|border-color):`)

	// The same element under another selector's name.
	same := map[string]string{
		".button-primary":              ".button",
		".button-secondary":            ".button",
		".workspace .update-check":     ".update-check",
		".report-keep .download":       ".download",
		".workspace .submit":           ".submit",
		".check-grid .check-elsewhere": ".check-grid .check",
	}
	// Words in running text, and a row of a table: not buttons.
	words := []string{"a.report-row-title", ".notes-section", "button.overview-name", "a.card", ".report-body .rows tbody tr"}

	fades := map[string]string{}
	for _, m := range rule.FindAllStringSubmatch(sheet, -1) {
		if v := transition.FindStringSubmatch(m[2]); v != nil && strings.TrimSpace(v[1]) != "none" {
			for _, s := range strings.Split(m[1], ",") {
				fades[strings.TrimSpace(s)] = v[1]
			}
		}
	}
	seen := 0
	for _, m := range rule.FindAllStringSubmatch(sheet, -1) {
		for _, s := range strings.Split(m[1], ",") {
			s = strings.TrimSpace(s)
			thing, _, hovered := strings.Cut(s, ":hover")
			if !hovered || slices.Contains(words, thing) || strings.Contains(thing, ":disabled") || strings.Contains(thing, "aria-disabled") {
				continue
			}
			thing = strings.TrimSuffix(thing, ".submit-stop")
			if other, ok := same[thing]; ok {
				thing = other
			}
			for _, c := range colour.FindAllStringSubmatch(m[2], -1) {
				seen++
				property := strings.TrimSuffix(c[1], "-color")
				if property != "color" {
					property += "-color"
				}
				if !regexp.MustCompile(`(?:^|[,\s])` + property + ` [\d.]+m?s`).MatchString(fades[thing]) {
					t.Errorf("%s changes its %s at once: %s has no transition for it", s, property, thing)
				}
			}
		}
	}
	if seen < 40 {
		t.Errorf("found %d colours that change under the pointer, and there are more: the check reads too little", seen)
	}

	// And each of them is still for a reader who asked for less motion.
	_, group, ok := strings.Cut(sheet, ".update-how > summary { transition: background-color 200ms")
	if !ok {
		t.Fatal("the buttons have no transition of their own")
	}
	_, group, _ = strings.Cut(group, "\n")
	names, _, _ := strings.Cut(group, "{ transition: color")
	still, ok := inside(group, "@media (prefers-reduced-motion: reduce) {")
	if !ok || !strings.Contains(still, "{ transition: none; }") {
		t.Fatal("the buttons fade for a reader who asked for less motion")
	}
	for _, name := range append(strings.Split(names, ","), ".submit", ".button", ".update-check", ".update-how > summary") {
		if name = strings.TrimSpace(name); !strings.Contains(still, "  "+name+",") && !strings.Contains(still, "  "+name+" {") {
			t.Errorf("%s still fades for a reader who asked for less motion", name)
		}
	}
}
