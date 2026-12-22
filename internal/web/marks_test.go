package web

import (
	"regexp"
	"strings"
	"testing"
)

// The wordmark ends in the brand's red, and so does it begin.
//
// The full stop was white for a while. It sat inside the pale half of the word
// with nothing to attach it to and read as a typo: an eye running along the
// name stopped at "first" and left a dot behind it. Red at both ends closes the
// word — the mark ends the sentence it begins, which is the whole of what the
// name says.
func TestTheWordmarkEndsInTheBrandColour(t *testing.T) {
	sheet := stylesheet(t)

	if !strings.Contains(cssRule(t, sheet, ".wordmark-deny, .wordmark-stop"), "color: var(--brand)") {
		t.Error("the first half and the full stop are not both the brand's red")
	}

	// And the mark carries the element for the rule to reach.
	body, err := assets.ReadFile("assets/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	markup := string(body)
	if strings.Contains(markup, `<span class="wordmark-deny">deny</span>first.`) {
		t.Error("the full stop is still plain text, so no rule can colour it")
	}
	// Twice since v0.37.0, in the two footers: the demonstration's, where the
	// mark leads to denyfirst.dev, and an installation's "by denyfirst".
	if n := strings.Count(markup, `first<span class="wordmark-stop">.</span>`); n != 2 {
		t.Errorf("the stop is marked up %d times, and the name appears twice in this file", n)
	}
}

// The colour scheme switch is a mark, not a word.
//
// The label said "Dark" while the page was light and "Light" while it was dark,
// which is correct and reads backwards to anybody who does not stop to think
// about it. A circle with one half filled says what pressing it gives without
// being read at all: a shape cut by a straight line.
//
// The word stays in aria-label, because an icon with no name is a button nobody
// using a screen reader can describe.
func TestTheColourSwitchIsAMarkAndKeepsItsName(t *testing.T) {
	body, err := assets.ReadFile("assets/theme.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)

	for _, want := range []string{
		`const TO_DARK = "M12 4a8 8 0 0 1 0 16Z";`,
		`const TO_LIGHT = "M12 4a8 8 0 0 0 0 16Z";`,
		`half.setAttribute("d", toLight ? TO_LIGHT : TO_DARK);`,
		// Set, and set on its own line: a name added behind a condition is a
		// name a button may not have.
		"\n    button.setAttribute(\"aria-label\",\n",
		// The page follows the system until the switch is used, and the
		// switch has to say so when the system changes under it.
		`if (system && system.addEventListener) system.addEventListener("change", () => label(button));`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("theme.js no longer carries %s", want)
		}
	}

	// The words are gone from the face of it: a button holding both a mark and
	// a word is the state this change was made to leave.
	if strings.Contains(src, `button.textContent = current() === "dark" ? "Light" : "Dark";`) {
		t.Error("the switch still writes a word on itself")
	}

	sheet := stylesheet(t)
	if !strings.Contains(cssRule(t, sheet, ".theme-toggle .theme-half"), "fill: currentColor") {
		t.Error("the filled half does not take the button's colour")
	}
	// Square, so the mark is not stretched by a label that is no longer there.
	if rule := cssRule(t, sheet, ".theme-toggle"); !strings.Contains(rule, "width: 34px") ||
		!strings.Contains(rule, "height: 34px") {
		t.Errorf("the switch is not a square target: %q", rule)
	}
}

// Nothing to publish is nothing to show.
//
// A name that was refused produced the proof card with an empty chooser, two
// Copy buttons for nothing, and a Check again for a domain that does not exist.
// And a chooser holding one item asks a question with one answer: above
// example.com there is nothing to offer, so the name is shown as text.
func TestTheProofCardIsShownOnlyWhenThereIsARecord(t *testing.T) {
	body, err := assets.ReadFile("assets/domains.html")
	if err != nil {
		t.Fatal(err)
	}
	markup := string(body)
	if !strings.Contains(markup, `<div id="domain-proof" hidden>`) {
		t.Error("the record is not in a block that can be hidden, or is not hidden to begin with")
	}
	if !strings.Contains(markup, `<p class="proof-single" id="domain-single" hidden></p>`) {
		t.Error("there is nowhere to write a single choice as text")
	}
	// And the dialog a check's page opens for the same record says it the same
	// way: on 2026-10-20 it still offered a menu of one.
	dialog, err := assets.ReadFile("assets/console.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dialog), `<p class="proof-single" id="proof-single" hidden></p>`) {
		t.Error("the proof dialog has nowhere to write a single choice as text")
	}

	src := script(t)
	for _, want := range []string{
		`proof.hidden = records.length === 0;`,
		`if (records.length === 0) return;`,
		`document.getElementById("domain-proof").hidden = true;`,
		`level.hidden = only;`,
		`level.hidden = alone;`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js does not carry %s", want)
		}
	}
}

// What a sheet of paper gets, and that every rule for it reaches something.
//
// A report is the thing somebody hands to an auditor, and the only way to take
// one away was the JSON, which is a file for a program. The browser prints what
// is on the screen; the print block decides what "on the screen" means when the
// screen is A4. No PDF is written here: writing one would mean a library, and
// there are none, or a PDF writer limited to the fonts a reader already has —
// which would produce a document in different type from the report it claims
// to be.
//
// Each selector is checked against the assets, because a rule naming a class
// that does not exist does nothing and reads as though it does. Two of them did
// exactly that when this block was written.
func TestWhatPrintsIsTheReportAndNotTheInstallation(t *testing.T) {
	sheet := stylesheet(t)

	start := strings.LastIndex(sheet, "@media print {")
	if start < 0 {
		t.Fatal("the stylesheet says nothing about paper")
	}
	block := sheet[start:]

	// The light values, restated rather than referenced: a report printed from
	// the dark scheme is a black rectangle that empties a cartridge, and the
	// dark values are set on an attribute a media query cannot unset.
	for _, want := range []string{
		`:root, :root[data-theme="dark"]`,
		"--paper:      #ffffff",
		"--ink:        #16181d",
		"color-scheme: light",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("paper does not carry %q, so a dark page prints dark", want)
		}
	}

	// The rail's column goes with the rail. Until 2026-10-06 it stayed, and an
	// installation's report printed fifteen ems wide down the left of the sheet.
	if !strings.Contains(block, ".workspace { display: block;") {
		t.Error("on paper the workspace keeps the rail's column, and the report prints in it")
	}

	// Paper gets neither header nor rail, so the sheet is headed with Porch's
	// own mark, and the mark is on every page a report can be printed from.
	if !strings.Contains(block, ".print-mark {\n    display: block;") ||
		!strings.Contains(cssRule(t, sheet, ".print-mark"), "display: none") {
		t.Error("the printed report carries no mark, or the screen shows the printed one")
	}
	layout, err := assets.ReadFile("assets/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(layout), "\n"+`<p class="print-mark">porch<span class="wordmark-porch-stop">.</span><span class="print-date" id="print-date"></span></p>`+"\n") {
		t.Error("Porch's pages do not carry the mark a printed report is headed with")
	}

	// And the sheet says when it was printed: a fresh report on an
	// installation carries no time of its own, and a PDF is read days later.
	app, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(app), `window.addEventListener("beforeprint", () => {`) ||
		!strings.Contains(string(app), `stamp.textContent = "Printed " + new Date().toISOString()`) {
		t.Error("a printed report does not say when it was printed")
	}

	// And everything it folds is printed open. Paper has no summary to press:
	// a PDF on 2026-10-23 carried the DNS card's "6 measured, not graded" and
	// none of the six, because only the checked lists were opened for print.
	// Every details element the script makes is named in the one list
	// beforeprint opens, whether its class is written where it is made or
	// comes from the note sections' table.
	printed := regexp.MustCompile(`const PRINTED_OPEN = "([^"]+)";`).FindStringSubmatch(string(app))
	if printed == nil || !strings.Contains(string(app), "document.querySelectorAll(PRINTED_OPEN)") {
		t.Fatal("app.js names no list of what a report folds for beforeprint to open")
	}
	var folded []string
	for _, m := range regexp.MustCompile(`el\("details", "([^"]+)"\)`).FindAllStringSubmatch(string(app), -1) {
		folded = append(folded, strings.Fields(m[1])[0])
	}
	if strings.Contains(string(app), `el("details", section.box)`) {
		for _, m := range regexp.MustCompile(`box: "([^"]+)"`).FindAllStringSubmatch(string(app), -1) {
			folded = append(folded, strings.Fields(m[1])[0])
		}
	}
	if len(folded) < 2 || strings.Contains(string(app), `createElement("details")`) {
		t.Fatalf("the folded parts of a report were not all found (%v); read this test against app.js", folded)
	}
	for _, class := range folded {
		if !strings.Contains(printed[1], "details."+class) {
			t.Errorf("a report folds details.%s, and beforeprint does not open it, so paper loses what it holds", class)
		}
	}

	// The way around the installation and the things that are pressed do not
	// belong to the document.
	hidden := []string{
		".rail", ".theme-toggle", ".work-heading",
		".report-keep", ".composer", ".checks", ".colophon-links",
		".ask > h1", ".ask-form",
	}

	// And the dark scheme is the screen's alone, so a report printed from a
	// dark system is not pale ink on white paper.
	if !strings.Contains(sheet, "@media screen and (prefers-color-scheme: dark) {") ||
		!strings.Contains(sheet, "@media screen {\n  :root[data-theme=\"dark\"] {") ||
		strings.Contains(sheet, "@media (prefers-color-scheme: dark)") {
		t.Error("the dark scheme reaches paper")
	}
	for _, class := range hidden {
		if !strings.Contains(block, class) {
			t.Errorf("%s is printed, and it is part of the installation rather than the report", class)
		}
	}

	// And every class the block names is one the pages use, read out of the
	// block itself rather than from a list beside it: a list is a second place
	// to forget, and the rule that does nothing is the one nobody added to it.
	assets := assetText(t)
	for _, class := range classesIn(block) {
		if !strings.Contains(assets, class) {
			t.Errorf("the print block styles .%s, which nothing on any page carries", class)
		}
	}

	// The button that reaches it, which exists only where a report is the
	// reader's own to keep.
	src := script(t)
	if !strings.Contains(src, "button.addEventListener(\"click\", () => window.print());") {
		t.Error("nothing on the page opens the print dialogue")
	}
}

// assetText is every page and script this package serves, read as one string,
// for asking whether a class name is used anywhere at all.
func assetText(t *testing.T) string {
	t.Helper()

	names, err := assets.ReadDir("assets")
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, name := range names {
		if strings.HasSuffix(name.Name(), ".css") {
			continue
		}
		body, err := assets.ReadFile("assets/" + name.Name())
		if err != nil {
			t.Fatal(err)
		}
		all.Write(body)
	}
	return all.String()
}

// classesIn returns every class name a stylesheet fragment selects on.
//
// Written out rather than taken from a list beside the block, because a list is
// a second place to forget: the rule that does nothing is precisely the one
// nobody thought to add.
func classesIn(block string) []string {
	// Comments first: this block explains itself in prose, and two names in that
	// prose are there precisely because they select nothing.
	block = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(block, " ")

	var out []string
	seen := map[string]bool{}
	for _, match := range regexp.MustCompile(`\.([a-z][a-z0-9-]*)`).FindAllStringSubmatch(block, -1) {
		if !seen[match[1]] {
			seen[match[1]] = true
			out = append(out, match[1])
		}
	}
	return out
}
