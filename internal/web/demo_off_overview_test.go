//go:build !demo

package web

import (
	"strings"
	"testing"
)

// overviewModule is the part of app.js that draws the Overview, from its
// first line to the line that starts it.
func overviewModule(t *testing.T) string {
	t.Helper()
	src := script(t)
	start := strings.Index(src, "const overviewBox = ")
	end := strings.Index(src, "if (overviewBox && overviewReport) overviewLoad();")
	if start < 0 || end < start {
		t.Fatal("app.js has no Overview module")
	}
	return src[start:end]
}

// Behind a password the Overview is a part of the workspace, first in the
// rail, and carries nothing of what is kept: the list and the table are asked
// for once the page has loaded, through the gate.
func TestTheOverviewIsAPartOfTheWorkspace(t *testing.T) {
	page := guardedAs(t, "/overview")
	rail, _, _ := strings.Cut(page, "<main>")
	for _, want := range []string{
		`<a class="rail-item" href="/overview" aria-current="page">`,
		`<span class="rail-label">Overview</span>`,
	} {
		if !strings.Contains(rail, want) {
			t.Errorf("the rail lacks %q", want)
		}
	}
	if strings.Index(rail, `href="/overview"`) > strings.Index(rail, `<a class="rail-item rail-group" href="/check/tls"`) {
		t.Error("Overview is not the first part of the workspace in the rail")
	}
	for _, want := range []string{
		"<h1>Overview</h1>",
		`<script src="/app.js"></script>`,
		`<thead id="overview-head"></thead>`,
		`<tbody id="overview-rows"></tbody>`,
		`<ol class="overview-change-list" id="overview-change-list" hidden></ol>`,
		`<span class="overview-key overview-key-part">`,
		`id="overview-report"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Overview lacks %q", want)
		}
	}

	// Every other page leads to it and does not mark it.
	for _, path := range []string{"/check/tls", "/domains", "/history", "/security"} {
		other := guardedAs(t, path)
		if !strings.Contains(other, `<a class="rail-item" href="/overview">`) {
			t.Errorf("%s does not lead to the Overview, or marks it as the page being read", path)
		}
	}
}

// The Overview answers as a report answers. The table's answers come from the
// function a report's cards use, from the newest report of each check on each
// name; a question no kept report reads says so, and one that could not be
// measured is not established (R4, R25). What changed is History's
// comparison, and a pair in which either report measured nothing is not
// compared, and said not to be.
func TestTheOverviewAnswersAsAReportAnswers(t *testing.T) {
	module := overviewModule(t)
	for _, want := range []string{
		// The newest of each check on each name, read in a report's order,
		// a row for each name: the domain, and each name under it beneath.
		`const newest = runs.filter((run) => records.has(run[0].id)).map((run) => ({ e: run[0], r: records.get(run[0].id) }));`,
		`return out.sort((a, b) => CHECK_ORDER.indexOf(a[0].check) - CHECK_ORDER.indexOf(b[0].check));`,
		`return overviewRow(name, name !== domain, newest, unopened, watched.has(name));`,
		// A name Watch checks every day says so, only where Watch is on.
		`if (watch && watch.on === true) {`,
		`line.appendChild(el("span", "overview-watched", "Watched daily"));`,
		// The names under a domain hang from it.
		`rows[0].row.classList.add("overview-row-parent");`,
		// Answered by the cards' own function, with the cards' own verdict.
		`verdict: verdictOf(r.report),`,
		`const said = questionAnswer(q, read, found);`,
		`.flatMap(({ r }) => findings(r).filter((f) => f && f.concern === q.concern));`,
		// A good answer that rests on part of what reads it is drawn as one.
		`return { q, verdict: said.verdict, partial: said.partial, answer: said.answer, why };`,
		`(a.partial ? " overview-cell-partial" : "")`,
		// A cell is its answer; why is said to a screen reader and on hover.
		`if (a.why) cell.appendChild(el("span", "visually-hidden", (a.partial ? " In part: " : " ") + a.why));`,
		// The dates a row and the page give are those of the newest reports.
		`for (const { e } of newest) dates.push(e.date);`,
		// Every row says when what it rests on was kept.
		`head.appendChild(overviewKept("overview-kept", "Kept ", newest.map(({ e }) => e.date).sort()));`,
		// A report on a name goes to the proven domain that name is under.
		`if ((name === d || name.endsWith("." + d)) && d.length > owner.length) owner = d;`,
		// What changed, as History says it, and only where both measured.
		`const changes = reportChanges(now.report, before.report);`,
		`item.appendChild(changesBlock(reportChanges(now, before), now, before, previous.date));`,
		`if (!changes.measured && !changes.keyMoved && !codeMoved) {`,
		" not compared, because one of its two reports measured nothing.",
		// A month-old answer is said to be one.
		`lead += " Some are more than a month old: a check's page brings a name up to date.";`,
		// A report that did not open is said, not passed over, and the
		// questions it would have answered say why they have no answer.
		`could not be opened, and what `,
		`lost.length ? labels(lost) + ": the kept report did not open." : "",`,
		// Opened in the frame every report is drawn in.
		`const frame = reportFrame(overviewReport, target, CHECK_ORDER, checks, { when: when });`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Overview no longer contains %s", want)
		}
	}
	// A domain not proven is not shown as one that is.
	if !strings.Contains(module, `.filter((d) => d && typeof d.name === "string" && d.proven !== false)`) {
		t.Error("the Overview shows domains that are not proven")
	}
}

// A domain with nothing kept says so and leads to a check's page. It led to
// the root until v0.49.0, New check then; on an installation the root stands
// in for the Overview now, so the link led back to the page it was on.
func TestADomainNotYetCheckedLeadsToACheckPage(t *testing.T) {
	module := overviewModule(t)
	if !strings.Contains(module, `const go = el("a", "overview-check", "Check it");`) ||
		!strings.Contains(module, `go.href = "/check/tls";`) {
		t.Error("a domain with nothing kept does not lead to a check's page")
	}
	if strings.Contains(module, `.href = "/";`) {
		t.Error("the Overview links the root, which on an installation is the Overview")
	}
	if checkPages["/check/tls"] != "tls" {
		t.Error("the check page a domain not yet checked leads to is gone")
	}
}

// The Overview asks the installation for nothing new and keeps nothing: the
// domain list, History, read one report at a time, and what Watch checks,
// through the gate. It
// runs no check, writes to no store of the browser's, and sends nothing to the
// clipboard.
func TestTheOverviewAsksNothingNew(t *testing.T) {
	module := overviewModule(t)
	for _, want := range []string{
		`await historyRequest("GET", "/api/v1/domains");`,
		`await historyRequest("GET", "/api/v1/history");`,
		`await historyRequest("GET", "/api/v1/history/" + encodeURIComponent(e.id));`,
		`await historyRequest("GET", "/api/v1/watch");`,
		"for (const e of wanted) {",
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Overview no longer reads %s", want)
		}
	}
	if n := strings.Count(module, "historyRequest("); n != 4 {
		t.Errorf("the Overview makes %d kinds of request, want the four reads", n)
	}
	for _, never := range []string{
		"fetch(", `"POST"`, `"PUT"`, `"DELETE"`, "check(", "reportRun(", "sessionLast(",
		"localStorage", "sessionStorage", "indexedDB", "document.cookie", "clipboard",
		"innerHTML", "insertAdjacentHTML", "sendBeacon", "Promise.all(",
	} {
		if strings.Contains(module, never) {
			t.Errorf("the Overview contains %q", never)
		}
	}
}
