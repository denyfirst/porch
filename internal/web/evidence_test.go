package web

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
)

// builders is the function in app.js that draws each check's card.
var builders = map[string]string{
	"tls":  "buildTLS",
	"web":  "buildWeb",
	"mail": "buildMail",
	"dns":  "buildDNS",
	"ssh":  "buildSSH",
}

// checkOfRule is the check whose card draws a rule's evidence, by the
// rule's prefix.
func checkOfRule(id string) string {
	prefix, _, _ := strings.Cut(id, ".")
	switch prefix {
	case "version", "cipher", "cert", "chain", "exposure":
		return "tls"
	case "reach", "hsts", "headers", "cookie", "content", "web":
		return "web"
	case "mail", "dns", "ssh":
		return prefix
	}
	return ""
}

// drawnBy is every label and section title each check's card draws: what
// its builder in app.js writes, through every function it calls, read by
// the patterns reportLabels reads them by, and the rows written in Go that
// the web and SSH cards print as they come.
func drawnBy(t *testing.T) map[string]map[string]bool {
	t.Helper()
	script, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// Each top-level function, from its first line to its closing brace
	// at the start of a line.
	lines := strings.Split(string(script), "\n")
	start := regexp.MustCompile(`^(?:async )?function (\w+)\(`)
	bodies := map[string]string{}
	for i, line := range lines {
		m := start.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			if lines[j] == "}" {
				bodies[m[1]] = strings.Join(lines[i:j+1], "\n")
				break
			}
		}
	}

	called := regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
	reached := func(root string) []string {
		seen := map[string]bool{}
		todo := []string{root}
		var out []string
		for len(todo) > 0 {
			name := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			body, ok := bodies[name]
			if !ok || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
			for _, m := range called.FindAllStringSubmatch(body, -1) {
				todo = append(todo, m[1])
			}
		}
		return out
	}

	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\brow\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bpair\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bfact\(\s*"([^"]+)"`),
		regexp.MustCompile(`el\("dt", null, "([^"]+)"\)`),
		regexp.MustCompile(`sectionTitle\(\s*"([^"]+)"\)`),
		regexp.MustCompile(`\bchain\(\s*"([^"]+)"`),
	}
	collect := func(into map[string]bool, source string, re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatch(source, -1) {
			into[m[1]] = true
		}
	}

	drawn := map[string]map[string]bool{}
	for check, builder := range builders {
		if _, ok := bodies[builder]; !ok {
			t.Fatalf("app.js has no function %s, which draws the %s card", builder, check)
		}
		drawn[check] = map[string]bool{}
		for _, name := range reached(builder) {
			for _, re := range patterns {
				collect(drawn[check], bodies[name], re)
			}
		}
	}

	declared, err := os.ReadFile("../policy/declared.go")
	if err != nil {
		t.Fatal(err)
	}
	collect(drawn["web"], string(declared), regexp.MustCompile(`Label: "([^"]+)"`))
	collect(drawn["web"], string(declared), regexp.MustCompile(`\{"([^"]+)", "[^"]+"\},`))
	drawn["web"][policy.LeaksLabel] = true
	drawn["web"][policy.PreloadLabel] = true

	ssh, err := os.ReadFile("../policy/ssh.go")
	if err != nil {
		t.Fatal(err)
	}
	collect(drawn["ssh"], string(ssh), regexp.MustCompile(`\brow\("([^"]+)"`))

	for check, least := range map[string]int{"tls": 20, "web": 20, "mail": 10, "dns": 15, "ssh": 8} {
		if len(drawn[check]) < least {
			t.Fatalf("read %d labels for the %s card: the patterns no longer find them", len(drawn[check]), check)
		}
	}
	return drawn
}

// Every row a finding names is one its own check's card draws, so "Seen in"
// links to something a reader can see, and a label renamed on the page
// without its rules fails here rather than leaving a finding pointing at
// nothing (the report redesign, phase 2).
func TestEveryRowAFindingNamesIsOneItsCheckDraws(t *testing.T) {
	drawn := drawnBy(t)
	rows := policy.SeenInRows()
	if len(rows) < 100 {
		t.Fatalf("only %d rules name rows, which is too few to be right", len(rows))
	}
	for id, labels := range rows {
		check := checkOfRule(id)
		if check == "" {
			t.Errorf("%s belongs to no check this test knows; add its prefix to checkOfRule", id)
			continue
		}
		for _, label := range labels {
			if !drawn[check][label] {
				t.Errorf("%s names %q, which the %s card does not draw", id, label, check)
			}
		}
	}
}

// A finding says where it was seen, after what is wrong and before its fix,
// each row a link to its place in the card below: found where explainReport
// finds labels, read without what explainReport adds, and said as text, not
// linked, when the card does not draw it this time. Every word is set as
// text, never parsed.
func TestAFindingLinksToTheRowsThatSettleIt(t *testing.T) {
	src, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	page := string(src)
	body := func(name string) string {
		i := strings.Index(page, "\nfunction "+name+"(")
		if i < 0 {
			t.Fatalf("app.js has no function %s", name)
		}
		end := strings.Index(page[i+1:], "\n}\n")
		return page[i : i+1+end]
	}

	item := body("reportItem")
	rationale := strings.Index(item, "f.rationale")
	seen := strings.Index(item, "reportSeenIn(f, entry)")
	fix := strings.Index(item, "reportFix(")
	if rationale < 0 || seen < 0 || fix < 0 || !(rationale < seen && seen < fix) {
		t.Error("reportItem does not say where a finding was seen between what is wrong and its fix")
	}

	line := body("reportSeenIn")
	for _, want := range []string{
		`Array.isArray(f.seenIn)`,
		`el("p", "report-item-seen", "Seen in: ")`,
		`document.createTextNode(", ")`,
		`reportRow(entry, label)`,
		`el("span", null, label)`,
		`to.href = "#" + row.id;`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("reportSeenIn no longer has %s", want)
		}
	}
	if strings.Contains(line, "innerHTML") {
		t.Error("reportSeenIn parses what it sets")
	}

	if !strings.Contains(page, `const REPORT_LABELS = "h2.section-title, table.grid > tbody > tr > th, dl dt";`) ||
		!strings.Contains(body("explainReport"), "querySelectorAll(REPORT_LABELS)") ||
		!strings.Contains(body("reportRow"), "querySelectorAll(REPORT_LABELS)") {
		t.Error("a finding's rows are not looked for where explainReport reads the labels")
	}
	row := body("reportRow")
	if !strings.Contains(row, "drawnLabel(nodes[i]) !== label") || !strings.Contains(row, `"report-" + entry.name + "-row-"`) {
		t.Error("reportRow does not match a label as drawn, or does not give its row an id of the card's")
	}
	drawnLabel := body("drawnLabel")
	for _, added := range []string{`"explain-open"`, `"explain-about"`} {
		if !strings.Contains(drawnLabel, added) {
			t.Errorf("drawnLabel reads %s as part of the label", added)
		}
	}

	css, err := assets.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		".report-item-seen {",
		".report-navved .report-check :is(h2.section-title, th, dt)[id] { scroll-margin-top: 5rem; }",
		".report-check :is(h2.section-title, th, dt):target {",
	} {
		if !strings.Contains(string(css), want) {
			t.Errorf("style.css has no %s", want)
		}
	}
}
