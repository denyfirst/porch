//go:build !demo

package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func served(t *testing.T, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s answered %d", path, rec.Code)
	}
	return rec.Body.String()
}

var (
	checkBox   = regexp.MustCompile(`<input type="checkbox" name="check" value="([a-z]+)" checked>`)
	checkField = regexp.MustCompile(`<input type="hidden" name="check" value="([a-z]+)" data-label="([A-Za-z]+)">`)
)

// Each check in the console's list has a page of its own, and only those do:
// the name inventory, which is opened rather than run, already has /names.
// A check added to the list without a page, or a page left for a check that
// is gone, fails here.
func TestEveryCheckHasItsOwnPage(t *testing.T) {
	want := map[string]bool{}
	for _, c := range consoleChecks() {
		if c.Page == "" {
			want[c.ID] = true
		}
	}
	got := map[string]bool{}
	for path, id := range checkPages {
		if path != "/check/"+id {
			t.Errorf("the %s check's page is at %s, not /check/%s", id, path, id)
		}
		got[id] = true
	}
	for id := range want {
		if !got[id] {
			t.Errorf("the %s check has no page of its own", id)
		}
	}
	for id := range got {
		if !want[id] {
			t.Errorf("/check/%s is a page for a check the console's list does not hold", id)
		}
	}
}

// A check's page runs that check and no other, names it, says what it reaches
// before the button, and asks for DKIM selectors only where the mail check
// would use them. It draws no Checks section and no box to tick: with one
// check there is no choice, and the button runs it (asked for on 2026-12-18).
// New check, which ran every check at once, went in v0.49.0: what the checks
// found together is the Overview's, and each page names the rule set that
// grades it, as New check's list did.
func TestACheckPageRunsThatCheckAlone(t *testing.T) {
	for _, c := range consoleChecks() {
		if c.Page != "" {
			continue
		}
		body := served(t, "/check/"+c.ID)
		if boxes := checkBox.FindAllStringSubmatch(body, -1); len(boxes) != 0 {
			t.Errorf("/check/%s draws boxes to tick: %v", c.ID, boxes)
		}
		fields := checkField.FindAllStringSubmatch(body, -1)
		if len(fields) != 1 || fields[0][1] != c.ID || fields[0][2] != c.Label {
			t.Errorf("/check/%s sends %v, want the %s check alone", c.ID, fields, c.ID)
		}
		// The parts are numbered where there are two, and one part alone is
		// not the first of anything.
		want := 0
		if c.ID == "mail" || c.ID == "ssh" {
			want = 2
		}
		if n := strings.Count(body, `<span class="composer-num">`); n != want {
			t.Errorf("/check/%s numbers %d parts, want %d", c.ID, n, want)
		}
		if strings.Contains(body, `<span class="composer-num">02</span>Checks</legend>`) {
			t.Errorf("/check/%s still draws a Checks section", c.ID)
		}
		if !strings.Contains(body, `id="console-submit">Run the check</button>`) {
			t.Errorf("/check/%s does not offer to run the check", c.ID)
		}
		if !strings.Contains(body, "<h1>"+c.Label+"</h1>") {
			t.Errorf("/check/%s is not headed %s", c.ID, c.Label)
		}
		reaches := checkReaches[c.ID]
		if reaches == "" || !strings.Contains(body, `<p class="check-reaches" id="check-reaches"><strong>Reaches:</strong> `+escapeForPage(reaches)+`</p>`) {
			t.Errorf("/check/%s does not say what it reaches", c.ID)
		}
		if has := strings.Contains(body, `id="selectors"`); has != (c.ID == "mail") {
			t.Errorf("/check/%s asks for DKIM selectors: %v", c.ID, has)
		}
		if !strings.Contains(body, `id="console-submit"`) || !strings.Contains(body, `id="console-results"`) {
			t.Errorf("/check/%s lacks the form's button or the place its report goes", c.ID)
		}
		if !strings.Contains(body, `graded by <code class="check-policy-name">`+c.Policy+`</code>. What every check found is on the <a href="/overview">Overview</a>.`) {
			t.Errorf("/check/%s does not name its rule set, or point at the Overview for what every check found", c.ID)
		}
		if strings.Contains(body, "New check") || strings.Contains(body, "Run the checks") {
			t.Errorf("/check/%s still speaks of running every check at once", c.ID)
		}
	}
}

// The rail lists each check's page under Checks, which opens the first, and
// marks the one being read, and only it.
func TestTheRailListsEachCheckUnderChecks(t *testing.T) {
	for _, c := range consoleChecks() {
		if c.Page != "" {
			continue
		}
		path := "/check/" + c.ID
		body := served(t, path)
		if !strings.Contains(body, `<a class="rail-item rail-subitem" href="`+path+`" aria-current="page"><span class="rail-label">`+c.Label+`</span></a>`) {
			t.Errorf("%s does not mark its own row in the rail", path)
		}
		if n := strings.Count(body, `aria-current="page"`); n != 1 {
			t.Errorf("%s marks %d rail items, want 1", path, n)
		}
		for _, other := range []string{"/overview", "/domains", "/history"} {
			rail := served(t, other)
			if !strings.Contains(rail, `<a class="rail-item rail-subitem" href="`+path+`"><span class="rail-label">`+c.Label+`</span></a>`) {
				t.Errorf("%s does not list %s in its rail", other, path)
			}
			if !strings.Contains(rail, `<a class="rail-item rail-group" href="/check/tls">`) ||
				!strings.Contains(rail, `<span class="rail-label">Checks</span></a>`) {
				t.Errorf("%s has no Checks above the checks in its rail", other)
			}
		}
	}
}

// escapeForPage writes a sentence the way html/template writes it into the
// page: apostrophes and the like as entities.
func escapeForPage(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(s)
}
