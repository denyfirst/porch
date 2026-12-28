package web

import (
	"strings"
	"testing"
)

// An installation's pages line up where a browser found they did not.
//
// Walked page by page on 2026-09-28, at 1280 and 390 pixels, signed in and
// not: the console's two text fields ended on different lines on different
// grounds; a flag broke at its leading hyphen ("-" at the end of one line,
// "verification-secret-file" at the start of the next); the sign-in card had
// twice the room under its button that it had over its title, for an empty
// status line; and History's empty panel kept a paragraph margin under its
// last sentence because a hidden table followed it.
func TestTheInstallationsPagesLineUp(t *testing.T) {
	css := asset(t, "assets/style.css")
	for want, why := range map[string]string{
		".composer-field {\n  width: 100%;\n  max-width: var(--measure);": "the domain field ends short of the selector field under it",
		".composer .field { background: var(--input); }":                  "the composer's fields sit on different grounds",
		"code.flag { white-space: nowrap; }":                              "a flag may break at its leading hyphen",
		".signin-status:empty { position: absolute; }":                    "an empty status line holds room under the sign-in button",
		".panel p:not(:has(~ :not([hidden]))) { margin-bottom: 0; }":      "a panel's last shown paragraph keeps its margin when a hidden element follows",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css no longer has %q: %s", want, why)
		}
	}

	// Every flag on every page is marked as one, so the rule above reaches it.
	entries, err := assets.ReadDir("assets")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".html") {
			continue
		}
		if body := asset(t, "assets/"+e.Name()); strings.Contains(body, "<code>-") {
			t.Errorf("%s shows a flag that is not marked as one, so it can break at its hyphen", e.Name())
		}
	}
}

// The rows of the Porch page's checks share their columns, so every name and
// every sentence starts on one line, and every check it speaks of is in the
// window's menu.
//
// Each row was a grid of its own and sized its name column to its own name:
// "Transport" pushed its sentence two pixels right of the rest, and the row
// that opens the inventory, with no box to put first, began a whole column
// early. Measured in a browser on 2026-09-28. The columns are of fixed sizes
// now, the same in every row, and the inventory has a page of its own in the
// window, as in the product.
func TestTheCheckRowsShareTheirColumns(t *testing.T) {
	front := asset(t, "assets/front.css")
	row := cssRule(t, front, ".po-row")
	if !strings.Contains(row, "grid-template-columns: 1.1rem minmax(0, 1fr) 7.5rem 8.4rem;") {
		t.Errorf("a row of the checks sizes its columns to what is in it:\n%s", row)
	}

	page := frontPage(t, "")
	menu := page[strings.Index(page, `<fieldset class="f-menu po-menu">`):]
	menu = menu[:strings.Index(menu, "</fieldset>")]
	checks := append(demonstratedChecks(), ownServerChecks()...)
	for _, c := range checks {
		if !strings.Contains(menu, `</svg>`+c.Label+` <i class="po-light" id="porch-light-`+c.ID+`">`) {
			t.Errorf("the window's menu does not name the %s check", c.Label)
		}
	}
	// And the report, which is not a check.
	if n := strings.Count(menu, `type="radio"`); n != len(checks)+1 {
		t.Errorf("the window's menu has %d entries for %d checks and the report", n, len(checks))
	}

	css := asset(t, "assets/style.css")

	// The note beside a band's title is centred on the heading beside it; it
	// hung from the bottom edge and read as having slipped down the page.
	if !strings.Contains(css, ".band-head {\n  display: flex;\n  flex-wrap: wrap;\n  align-items: center;") {
		t.Error("a band's note no longer sits centred on its heading")
	}

	// A note under rows of anything is given room. The section note is pulled
	// up to sit under its heading, and under the DNS report's table of name
	// servers that pull put "Their addresses are in 4 networks" four pixels
	// into the last row; measured at -4px before, 12px after.
	if !strings.Contains(css, ":is(table, .rows, .pairs, ul, ol, dl) + :is(.section-note, .group-note) {\n  margin-top: 0.75rem;") {
		t.Error("a note that follows a table is pulled up into it again")
	}
}
