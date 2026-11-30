//go:build !demo

package web

import (
	"strings"
	"testing"
)

// A label sits on the line of what it labels. Every label and its value on
// Watch and This installation are one row, laid out on their first lines, and
// the Overview's answers sit on their name's line in equal columns: a label
// set at the top of a taller row, a column as wide as its longest word and an
// answer at the top of its cell put each at its own height and distance
// (reported on 2026-11-30).
func TestEveryLabelIsOnTheLineOfWhatItLabels(t *testing.T) {
	for _, path := range []string{"/watch", "/installation"} {
		page := guardedAs(t, path)
		_, main, _ := strings.Cut(page, "<main>")
		labels := strings.Count(main, "<dt>") + strings.Count(main, "<dt ")
		rows := strings.Count(main, `<div class="state-row">`)
		if labels == 0 || labels != rows {
			t.Errorf("%s has %d labels and %d rows: each label and its value are one row", path, labels, rows)
		}
		if strings.Contains(strings.ReplaceAll(main, "\n", ""), "</dd>      <dt>") {
			t.Errorf("%s has a label outside a row", path)
		}
	}

	sheet := stylesheet(t)
	for selector, want := range map[string]string{
		".workspace .state-row":                         "align-items: baseline;",
		".watch-way-head":                               "align-items: baseline;",
		".watch-way-test":                               "align-items: baseline;",
		".state-grid .update-toggle":                    "align-items: baseline;",
		".overview-table th.overview-col-q":             "width: clamp(",
		".overview-answer,\n.overview-key":              "align-items: baseline;",
		".overview-table tbody th,\n.overview-table td": "vertical-align: baseline;",
	} {
		if rule := cssRule(t, sheet, selector); !strings.Contains(rule, want) {
			t.Errorf("%s no longer has %s", selector, want)
		}
	}
	if !strings.Contains(cssRule(t, sheet, ".overview-table"), "table-layout: fixed;") {
		t.Error("the Overview's columns are sized by their contents again")
	}
}

// After a restart Watch says how much its last run checked, and that what it
// found is in History: the count of what it found was never written outside
// the vault.
func TestAfterARestartWatchSaysHowMuchItCheckedAndNotWhatItFound(t *testing.T) {
	module := watchModule(t)
	for _, want := range []string{
		`remembered: d.last.remembered === true,`,
		`parts.push("What it found is in History, and on the Overview.");`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Watch script no longer contains %s", want)
		}
	}
}
