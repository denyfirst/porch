//go:build !demo

package web

import (
	"strings"
	"testing"
)

// The signed report is asked for by the names of kept reports, once every
// report on the page is known to be one that was kept, and nothing on the page
// goes with the request: what is signed is what the installation kept.
func TestASignedReportIsOfferedForWhatIsKeptAndSendsNothing(t *testing.T) {
	src := script(t)
	link := functionBody(t, src, "signedLink")
	for _, want := range []string{
		`anchor.href = "/api/v1/signed?" + ids.map((id) => "report=" + encodeURIComponent(id)).join("&");`,
		`el("a", "download", "Signed, for an auditor")`,
	} {
		if !strings.Contains(link, want) {
			t.Errorf("signedLink does not carry %s", want)
		}
	}
	for _, never := range []string{"fetch(", "JSON.stringify", "data", "target"} {
		if strings.Contains(link, never) {
			t.Errorf("signedLink uses %q: it is to name reports and send nothing", never)
		}
	}

	keep := functionBody(t, src, "reportKeep")
	if !strings.Contains(keep, "if (answered.every((e) => e.kept)) {\n    actions.appendChild(signedLink(answered.map((e) => e.kept)));") {
		t.Error("the signed report is offered for a report that is not known to be kept")
	}

	// A check drawn anew is not the report the last one was kept as.
	show := functionBody(t, src, "reportShow")
	if clear, offer := strings.Index(show, "entry.kept = null;"), strings.Index(show, "reportKeep(frame);"); clear < 0 || offer < clear {
		t.Error("a check asked again would be offered signed as the report before it")
	}

	// Every page that draws a kept report says which one it is: History, the
	// Overview, a check's page after a run, after its last run is drawn again,
	// and after one check of it is asked again.
	for name, want := range map[string]string{
		"historyRow":      "reportKept(frame, new Map([[record.check, entry.id]]));",
		"overviewOpen":    "reportKept(frame, new Map(run.map(({ e }) => [e.check, e.id])));",
		"consoleRemember": "reportKept(frame, kept);",
		"consoleLast":     "reportKept(frame, new Map(run.map((r) => [r.check, r.id])));",
		"reportAgain":     "if (kept) reportKept(frame, new Map([[entry.name, kept]]));",
	} {
		if !strings.Contains(functionBody(t, src, name), want) {
			t.Errorf("%s does not say which kept report it drew", name)
		}
	}

	// The key an auditor compares is under This installation, and looking at
	// the page is not what makes one.
	page := guardedAs(t, "/installation")
	if !strings.Contains(page, `<dt>Signs reports with</dt>`) || !strings.Contains(page, `id="signing-key"`) {
		t.Error("This installation does not show the key reports are signed with")
	}
	if !strings.Contains(src, `historyRequest("GET", "/api/v1/signed/key")`) {
		t.Error("This installation does not ask for the key")
	}
}
