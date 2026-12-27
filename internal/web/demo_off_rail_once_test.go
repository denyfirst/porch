//go:build !demo

package web

import (
	"strings"
	"testing"
)

// The menu lists each check once on every page. A page that depends on how the
// installation was started is rendered a second time once that is known, and
// the names page then listed every check twice, from v0.49.0 to v0.50.1.
func TestTheMenuListsEachCheckOnce(t *testing.T) {
	configured(t, Installation{})
	Configure(Installation{})
	for _, path := range []string{
		"/overview", "/check/tls", "/check/mail", "/domains", "/names", "/lookalikes",
		"/history", "/watch", "/security", "/installation", "/privacy", "/terms",
	} {
		body := get(t, path).Body.String()
		_, rail, ok := strings.Cut(body, `<div class="rail-sub"`)
		rail, _, closed := strings.Cut(rail, "</div>")
		if !ok || !closed {
			t.Errorf("%s has no list of checks in its menu", path)
			continue
		}
		listed := 0
		for _, c := range consoleChecks() {
			if c.Page != "" {
				continue
			}
			listed++
			if n := strings.Count(rail, `href="/check/`+c.ID+`"`); n != 1 {
				t.Errorf("%s lists %s %d times", path, c.Label, n)
			}
		}
		if listed == 0 {
			t.Error("there are no checks to list; this test checks nothing")
		}
	}

	// And a rule set is one that grades: the inventory of names has none.
	page := guardedAs(t, "/installation")
	_, sets, _ := strings.Cut(page, "<dt>Rule sets</dt>")
	sets, _, _ = strings.Cut(sets, "</dd>")
	if strings.Count(sets, "state-policy") != 5 || strings.Contains(sets, "informational") {
		t.Errorf("the rule sets are listed as %s", sets)
	}
}
