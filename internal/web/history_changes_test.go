package web

import (
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
)

// A report opened from History says what changed since the one kept before
// it, and says nothing where the comparison would mean nothing.
//
// Three conditions, each one a way a comparison would mislead. A verdict set
// beside one graded under another rule set says the server changed when the
// rules did. A finding missing from a report that measured nothing is not a
// finding that went away (R4). And the report compared with must be of the
// same check against the same host, or the list is of differences between two
// different things.
//
// Read from the source, as every script test here is: this project has no
// toolchain that runs JavaScript.
func TestAReportIsComparedOnlyWhereTheComparisonMeansSomething(t *testing.T) {
	source := script(t)
	at := func(needle string) int {
		i := strings.Index(source, needle)
		if i < 0 {
			t.Fatalf("app.js no longer contains %q, so this test has stopped checking anything", needle)
		}
		return i
	}

	// Verdicts side by side only under one rule set.
	at(`samePolicy: typeof now.policy === "string" && now.policy !== "" && now.policy === before.policy,`)
	block := source[at("function changesBlock("):]
	if same, verdict := strings.Index(block, "if (changes.samePolicy) {"), strings.Index(block, `"Verdict: "`); same < 0 || verdict < same {
		t.Error("changesBlock writes a verdict line outside the branch that requires one rule set")
	}
	// And "then and now" is said only of one verdict. A condition that drew
	// every pair that way passed everything above.
	if !strings.Contains(block, "    if (changes.verdictNow === changes.verdictBefore) {\n"+
		"      verdict.appendChild(el(\"span\", markClass(changes.verdictNow), changes.verdictNow));\n"+
		"      verdict.appendChild(document.createTextNode(\" then and now.\"));\n"+
		"    } else {") {
		t.Error("changesBlock says a verdict held \"then and now\" on some condition other than the two being equal")
	}

	// Nothing measured, nothing compared — and the return comes before the
	// findings are read.
	at(`measured: graded(now) && graded(before),`)
	if ret, read := at("if (!changes.measured) return changes;"), at("const a = reportFindings(now);"); ret > read {
		t.Error("reportChanges reads the findings before it has asked whether both reports measured anything")
	}
	if ret, lists := strings.Index(block, "if (!changes.measured) {"), strings.Index(block, "const list = "); ret < 0 || lists < ret {
		t.Error("changesBlock lists findings before it has asked whether both reports measured anything")
	}

	// The same check, the same host, checked from the same place: a host read
	// from your network is never compared with a name read from the internet.
	at("if (other.id === entry.id || other.check !== entry.check || other.target !== entry.target ||\n        !sameFrom(other, entry.from === \"network\")) continue;")
	at(`return (entry && entry.from === "network") === Boolean(network);`)

	// Asked for when a report is opened, through the gate, and not when the
	// list is drawn: the list is one request, as it was.
	open := source[at(`open.addEventListener("click", async () => {`):]
	open = open[:strings.Index(open, "remove.addEventListener(")]
	if !strings.Contains(open, `historyRequest("GET", "/api/v1/history/" + previous.id)`) {
		t.Error("the earlier report is not asked for when a report is opened")
	}
	// And under a check just run on its page, through the same comparison,
	// on the same three conditions: the same check, the same host, and a rule
	// set on both. Those two places and no third.
	since := source[at("async function reportSince(entry, target, network) {"):]
	since = since[:strings.Index(since, "\n}\n")]
	for _, want := range []string{
		`if (!data || typeof data.policy !== "string" || data.policy === "") return;`,
		`e.check === entry.name && String(e.target).toLowerCase() === host`,
		// And checked from the same place.
		`sameFrom(e, network)`,
		`const previous = earlierEntry(newest, same);`,
		`if (!previous || !previous.policy) return;`,
		`historyRequest("GET", "/api/v1/history/" + previous.id)`,
		`changesBlock(reportChanges(data, before.report), data, before.report, previous.date)`,
	} {
		if !strings.Contains(since, want) {
			t.Errorf("reportSince no longer says %s", want)
		}
	}
	if n := strings.Count(source, `"/api/v1/history/" + previous.id`); n != 2 {
		t.Errorf("the earlier report is asked for in %d places, want History's and a check page's", n)
	}
}

// Reports are compared by the finding of each version, and the one that names
// both retired versions is passed over, in the title the program gives it:
// otherwise every server that accepts both would read as changed by the
// update that put them in one finding.
func TestTheFindingForBothRetiredVersionsIsNotCompared(t *testing.T) {
	source := script(t)
	body := source[strings.Index(source, "function reportFindings(report) {"):]
	body = body[:strings.Index(body, "\n}\n")]
	skip := strings.Index(body, `if (node.title === "`+policy.BothDeprecatedTitle+`") return;`)
	if skip < 0 {
		t.Fatal("reportFindings compares the finding that names both retired versions, or knows it by another title")
	}
	if key := strings.Index(body, "found.set("); key < skip {
		t.Error("the finding is passed over only after it was counted")
	}
}

// An SSH server's host key is its identity, and no rule grades it changing,
// so the comparison says it: the key of each report, wherever both read one,
// before the findings and whether or not either was graded. A key one of the
// two did not read is no key, and not another one (R4). The Overview lists a
// name whose key changed though nothing else did.
func TestAnotherHostKeyIsSaidWhereTwoReportsAreCompared(t *testing.T) {
	source := script(t)
	body := func(name string) string {
		i := strings.Index(source, "function "+name+"(")
		if i < 0 {
			t.Fatalf("app.js has no %s", name)
		}
		rest := source[i:]
		return rest[:strings.Index(rest, "\n}\n")]
	}
	key := body("hostKeyOf")
	for _, want := range []string{
		`startsWith("porch-ssh-")) return "";`,
		`return key && key.type && key.fingerprint ? key.type + " " + key.fingerprint : "";`,
	} {
		if !strings.Contains(key, want) {
			t.Errorf("hostKeyOf no longer says %s", want)
		}
	}
	changes := body("reportChanges")
	moved := strings.Index(changes, `changes.keyMoved = changes.keyNow !== "" && changes.keyBefore !== "" && changes.keyNow !== changes.keyBefore;`)
	if ret := strings.Index(changes, "if (!changes.measured) return changes;"); moved < 0 || ret < moved {
		t.Error("the host keys are compared only where both reports were graded, or are not compared")
	}
	block := body("changesBlock")
	said := strings.Index(block, `if (changes.keyMoved) {`)
	if ret := strings.Index(block, "if (!changes.measured) {"); said < 0 || ret < said {
		t.Error("another host key is said only where both reports were graded, or is not said")
	}
	for _, want := range []string{
		`"The host key is another one: " + changes.keyBefore + " then, " +`,
		`"that only claims to be yours. If nobody changed it, find out why before anybody signs in over SSH."`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the comparison no longer says %s", want)
		}
	}
	overview := body("overviewChanges")
	for _, want := range []string{
		`const ungraded = changes.keyMoved || codeMoved || changes.overdue !== "";`,
		`if (!changes.measured && !ungraded) {`,
		`!changes.pqMoved && !ungraded) continue;`,
	} {
		if !strings.Contains(overview, want) {
			t.Errorf("the Overview no longer says %s", want)
		}
	}
}

// A certificate that has become overdue for renewal is said where two reports
// are compared, whether or not either was graded, once for each certificate.
func TestACertificateOverdueForRenewalIsSaid(t *testing.T) {
	source := script(t)
	for _, want := range []string{
		`if (!r || r.overdue !== true) return null;`,
		`if (late && late.certificate !== (overdueOf(before) || {}).certificate) changes.overdue = late.by;`,
		`"The certificate is overdue for renewal: its authority asked for it by " +`,
	} {
		if !strings.Contains(source, want) {
			t.Errorf("the comparison no longer says %s", want)
		}
	}
	if said, ret := strings.Index(source, "changes.overdue = late.by;"), strings.Index(source, "if (!changes.measured) return changes;"); said < 0 || ret < said {
		t.Error("a certificate overdue for renewal is said only where both reports were graded")
	}
}

// Code that appeared in the page since the report before is said by the host
// it is from, and so is code that went, though no rule grades either: only
// where both reports list who else is on the page whole, since a page read in
// part does not say what is not on it (R4).
func TestCodeThatAppearedInThePageIsSaid(t *testing.T) {
	source := script(t)
	body := func(name string) string {
		i := strings.Index(source, "function "+name+"(")
		if i < 0 {
			t.Fatalf("app.js has no %s", name)
		}
		rest := source[i:]
		return rest[:strings.Index(rest, "\n}\n")]
	}
	for name, wants := range map[string][]string{
		"codeInPage": {
			`if (!e || e.read !== true || e.partial === true) return null;`,
			`.filter((h) => h && h.code === true)`,
		},
		"reportChanges": {
			`if (codeNow && codeBefore) {`,
			`changes.codeAppeared = codeNow.filter((h) => !codeBefore.includes(h));`,
			`changes.codeGone = codeBefore.filter((h) => !codeNow.includes(h));`,
		},
		"changesBlock": {
			`"Code from " + changes.codeAppeared.join(", ") + " is in the page now, and was not then. " +`,
			`"If nobody put it there, somebody else can change the page."`,
			`"Code from " + changes.codeGone.join(", ") + " was in the page then, and is not now."`,
		},
		"overviewChanges": {
			`const codeMoved = changes.codeAppeared.length > 0 || changes.codeGone.length > 0;`,
		},
	} {
		text := body(name)
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s no longer says %s", name, want)
			}
		}
	}
}
