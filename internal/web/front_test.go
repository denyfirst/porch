package web

import (
	"encoding/json"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/policy"
)

// frontPage renders Porch's front page as the demonstration does, for either
// build: the page is the demonstration's, and its source is in both.
func frontPage(t *testing.T, release string) string {
	t.Helper()
	body, err := render(&page{Title: "t", Fragment: "assets/porch.html", Data: porchPage{
		Hosts:  []demo.Host{{Host: "one.test", Shows: "a"}},
		Checks: demonstratedChecks(), Own: ownServerChecks(), MadeUp: madeUp(),
		ImageDigest: pageImageDigest(), Release: release,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// The made-up domain is graded by the rules that grade a real one, and its
// page says what those findings come to: the count, the worst, and an answer
// to each of the five questions, in the words a report answers them in.
func TestTheMadeUpDomainIsGradedByTheRules(t *testing.T) {
	found := madeUp()
	if len(found) != 3 {
		t.Fatalf("the rules find %d things on the made-up domain, and the page shows three", len(found))
	}
	count := map[policy.Verdict]int{}
	worst := map[policy.Concern]policy.Verdict{}
	order := map[policy.Verdict]int{policy.Weak: 1, policy.Insecure: 2}
	for i, f := range found {
		if f.Title == "" || f.Standard == "" || f.Steps == "" || f.For == "" || f.Text == "" || f.Concern == "" {
			t.Errorf("a finding of the made-up domain is not whole: %+v", f)
		}
		if strings.Contains(f.Steps+f.Text, "{domain}") {
			t.Errorf("the fix for %q leaves the domain blank", f.Title)
		}
		if i > 0 && order[f.Verdict] > order[found[i-1].Verdict] {
			t.Error("the worst finding is not the first")
		}
		count[f.Verdict]++
		if order[f.Verdict] > order[worst[f.Concern]] {
			worst[f.Concern] = f.Verdict
		}
	}
	if count[policy.Insecure] != 1 || count[policy.Weak] != 2 {
		t.Errorf("the page says 1 insecure and 2 weak, and the rules say %v", count)
	}

	page := frontPage(t, "")
	_, example, ok := strings.Cut(page, `po-example-report">`)
	if !ok {
		t.Fatal("the made-up domain has no report")
	}
	example, _, _ = strings.Cut(example, `po-example-tls">`)
	for _, want := range []string{"1 thing is insecure.", "1 insecure, 2 weak", "3, the worst on top"} {
		if !strings.Contains(example, want) {
			t.Errorf("the made-up report does not say %q", want)
		}
	}

	// The questions and what each verdict answers, from the script's table.
	questions := regexp.MustCompile(`\{ concern: "([^"]+)", ask: "([^"]+)",.*\n\s+says: \{ insecure: "([^"]+)", weak: "([^"]+)", strong: "([^"]+)" \} \}`).
		FindAllStringSubmatch(script(t), -1)
	if len(questions) != 5 {
		t.Fatalf("%d questions were read from app.js", len(questions))
	}
	live := page[strings.Index(page, `id="porch-five"`):]
	for _, q := range questions {
		verdict, answer := policy.Strong, q[5]
		switch worst[policy.Concern(q[1])] {
		case policy.Insecure:
			verdict, answer = policy.Insecure, q[3]
		case policy.Weak:
			verdict, answer = policy.Weak, q[4]
		}
		if want := `<li class="po-is-` + string(verdict) + `"><span>` + q[2] + `</span> <b>` + answer + `</b></li>`; !strings.Contains(example, want) {
			t.Errorf("the made-up report does not answer %q with %q, as a report with these findings would", q[2], answer)
		}
		if !strings.Contains(live, `<li><span>`+q[2]+`</span> <b>?</b></li>`) {
			t.Errorf("the live report has no place for the answer to %q", q[2])
		}
	}
	// And a word about each check, no better and no worse than its findings.
	for _, f := range found {
		id := map[string]string{"Transport": "tls", "Mail": "mail"}[f.Check]
		_, own, _ := strings.Cut(page, `po-example-`+id+`">`)
		own, _, _ = strings.Cut(own, "</section>")
		if !strings.Contains(own, `po-bad po-is-`+string(f.Verdict)) {
			t.Errorf("the made-up %s page shows no row that %q rests on", f.Check, f.Title)
		}
	}
}

// Nothing on the page is made up about anybody. The domain with the faults,
// and every name around it, is under .example, which RFC 2606 set aside so
// that nobody can hold it; and the page says, beside the name and over its
// report, that it was made up.
func TestTheMadeUpDomainIsNobodys(t *testing.T) {
	page := frontPage(t, "")
	for _, want := range []string{
		madeUpDomain + ` <small>Made up</small>`,
		"A made-up domain, to show what a broken rule looks like.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say that its broken domain is made up: %q", want)
		}
	}
	// The names a command fetches from, and Debian's package, are not claims
	// about anybody.
	text := strings.NewReplacer("ghcr.io/denyfirst/", "", "docker.io docker-", "").Replace(shownText(page))
	for _, m := range regexp.MustCompile(`(?i)\b[\pL\d-]+(?:\.[\pL\d-]+)*\.(?:com|net|org|io|co|az|dev|test|example)\b`).FindAllString(text, -1) {
		switch {
		case strings.HasSuffix(m, ".example"), m == "one.test", m == "denyfirst.dev", strings.HasSuffix(m, ".denyfirst.dev"), m == "github.com":
		default:
			t.Errorf("the page names %s, which is somebody's", m)
		}
	}
	if !strings.HasSuffix(madeUpDomain, ".example") {
		t.Errorf("%s is not a name nobody can hold", madeUpDomain)
	}
}

// The rows of the made-up checks are the report's: a label the glossary knows
// is explained on this page in the glossary's own words.
func TestTheMadeUpRowsAreTheReportsOwn(t *testing.T) {
	src := asset(t, "assets/explain.js")
	var known map[string]struct {
		About string `json:"about"`
	}
	start, end := strings.Index(src, "Object.freeze(")+len("Object.freeze("), strings.LastIndex(src, ")")
	if err := json.Unmarshal([]byte(src[start:end]), &known); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, m := range regexp.MustCompile(`<dt>([^<]+) <small>([^<]+)</small></dt>`).FindAllStringSubmatch(frontPage(t, ""), -1) {
		label, about := m[1], strings.ReplaceAll(m[2], "&rsquo;", "'")
		if entry, ok := known[label]; ok && entry.About != "" {
			seen++
			if entry.About != about {
				t.Errorf("%s is %q on the front page and %q in a report", label, about, entry.About)
			}
		}
	}
	if seen < 12 {
		t.Errorf("only %d rows were held to the glossary", seen)
	}
}

// The window over the report never reads an answer for itself. It is drawn
// from the report once that is drawn, by the labels the report uses, so the
// two cannot say different things of one check (R16).
func TestTheWindowIsDrawnFromTheReport(t *testing.T) {
	src := script(t)
	facts, draw := functionBody(t, src, "porchFacts"), functionBody(t, src, "porchDraw")
	for _, m := range regexp.MustCompile(`\bdata\.\w+`).FindAllString(facts+draw, -1) {
		if m != "data.producedAt" {
			t.Errorf("the window reads %s from the answer, and not from the report", m)
		}
	}
	for _, want := range []string{"REPORT_LABELS", "drawnLabel(node) === label", "f.seenIn", "porchText(said)"} {
		if !strings.Contains(facts, want) {
			t.Errorf("a check's page in the window no longer rests on %q", want)
		}
	}
	for _, want := range []string{"frame.say.textContent", "frame.keys.children", "frame.questions.children", "frame.pq.rows", "entry.count.textContent", "producedAt(made)"} {
		if !strings.Contains(draw, want) {
			t.Errorf("the window no longer takes %q from the report", want)
		}
	}
	// The report says when it has something new, and the window listens: a
	// check asked again from the report changes both.
	if !strings.Contains(functionBody(t, src, "reportSaid"), "if (frame.told) frame.told(frame);") || !strings.Contains(src, "frame.told = porchDraw;") {
		t.Error("the window is not told when the report changes")
	}

	// Every row it shows is one the report draws.
	rows := src[strings.Index(src, "const WINDOW_ROWS = {"):]
	rows = rows[:strings.Index(rows, "};")]
	// Two are named by the check itself, in Go, and drawn as they come.
	known := asset(t, "assets/explain.js") + src + `"` + policy.LeaksLabel + `" "` + policy.PreloadLabel + `"`
	labels := regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(rows, -1)
	if len(labels) < 20 {
		t.Fatalf("only %d rows were read", len(labels))
	}
	outside := strings.Replace(known, rows, "", 1)
	for _, l := range labels {
		if !strings.Contains(outside, `"`+l[1]+`"`) {
			t.Errorf("the window looks for a row called %q, which no report draws", l[1])
		}
	}

	// And the whole report is there, one press away, wherever it is short.
	page := frontPage(t, "")
	if !strings.Contains(page, `<section class="porch-report" id="porch-results" aria-label="The whole report" tabindex="-1" hidden></section>`) ||
		!strings.Contains(page, `<a class="f-b f-b-two" id="porch-open" href="#porch-results" hidden>Whole report</a>`) {
		t.Error("the whole report cannot be opened from the window")
	}
	if !strings.Contains(facts, `"Everything " + entry.spec.label + " read"`) {
		t.Error("a check's page in the window does not lead to everything it read")
	}
}

// Every key on the page shows something, and what it shows is there. The page
// works without a script, so this is the stylesheet's to say.
func TestEveryPressOnTheFrontPageShowsSomething(t *testing.T) {
	type document = page
	page, css := frontPage(t, ""), asset(t, "assets/front.css")
	ids := regexp.MustCompile(`<input type="radio" name="([^"]+)" id="([^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(ids) < 35 {
		t.Fatalf("the page has %d keys", len(ids))
	}
	groups := map[string][]string{}
	for _, m := range ids {
		if groups[m[1]] == nil && !regexp.MustCompile(`id="`+m[2]+`" checked`).MatchString(page) && m[1] != "po-night" {
			t.Errorf("%s has no key pressed when the page opens", m[1])
		}
		groups[m[1]] = append(groups[m[1]], strings.TrimPrefix(m[2], m[1]+"-"))
		if !regexp.MustCompile(`<label (?:class="f-(?:btn|again)" )?for="` + m[2] + `">`).MatchString(page) {
			t.Errorf("the key %s has no words of its own", m[2])
		}
	}
	for _, see := range groups["po-see"] {
		for _, whose := range groups["po-domain"] {
			class := "po-" + whose + "-" + see
			if !strings.Contains(page, `class="f-page `+class+`"`) {
				t.Errorf("the window has no %s page for the %s domain", see, whose)
			}
			if !strings.Contains(css, `.f-app:not(:has(#po-domain-`+whose+`:checked):has(#po-see-`+see+`:checked)) .`+class+`,`) {
				t.Errorf("%s is drawn whichever page is open", class)
			}
		}
	}
	for group, holder := range map[string]string{"po-ask": ".po-ask", "po-check": ".po-seven", "po-step": ".po-steps"} {
		for _, key := range groups[group] {
			id := group + "-" + key
			if !strings.Contains(page, `class="f-knock-one `+id+`"`) || !regexp.MustCompile(regexp.QuoteMeta(holder+`:not(:has(#`+id+`:checked)) .f-knock-one.`+id)+`(?:,| \{)`).MatchString(css) {
				t.Errorf("pressing %s shows nothing", id)
			}
		}
	}
	for _, f := range madeUp() {
		if !strings.Contains(css, `.po-fix:not(:has(#po-fix-`+f.ID+`:checked)) .po-how-`+f.ID+`,`) {
			t.Errorf("the fix for %q is drawn whichever finding is pressed", f.Title)
		}
	}
	// What only an installation runs is shown, and said to be so.
	for _, c := range ownServerChecks() {
		_, own, _ := strings.Cut(page, `po-ours-`+c.ID+`">`)
		own, _, _ = strings.Cut(own, "</section>")
		if !strings.Contains(own, "On your own server") || !strings.Contains(own, "This page does not run it") {
			t.Errorf("the %s page does not say that this deployment does not run it", c.Label)
		}
	}
	// And no box is drawn for one, whatever list the page is given: a box here
	// would be a check that always fails.
	whole, err := render(&document{Title: "t", Fragment: "assets/porch.html", Data: porchPage{Hosts: []demo.Host{{Host: "one.test"}}, Checks: consoleChecks()}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range consoleChecks() {
		if box := strings.Contains(string(whole), `name="check" id="porch-check-`+c.ID+`"`); box != (c.Page == "" && !c.InstallationOnly) {
			t.Errorf("a box for the %s check: %v", c.Label, box)
		}
	}
	// Its label and words are the ones the script has for it.
	if own := ownServerChecks(); !strings.Contains(script(t), `label: "`+own[len(own)-1].Label+`",`+"\n    says: \""+own[len(own)-1].Says+`",`) {
		t.Error("the page's Lookalikes is not described as the check describes itself")
	}
}

// The page is laid out as the family's others are. Its name stands once at the
// top; what we say about a part is a comment beside our mark; what a step is
// pressed by stands in the step, which is as tall as the phone beside it; and
// a question opens on its answer, which its own line already gives in short.
func TestTheFrontPageIsLaidOutAsTheFamilysAre(t *testing.T) {
	page, css := frontPage(t, ""), asset(t, "assets/front.css")
	_, hero, _ := strings.Cut(page, `<h1`)
	before, _, _ := strings.Cut(page, `<h1`)
	if _, top, ok := strings.Cut(before, "<main"); !ok || strings.Contains(top, "porch<span") {
		t.Error("the page's name stands over its heading a second time")
	}
	if hero == "" {
		t.Fatal("the page has no heading")
	}
	said := regexp.MustCompile(`<p class="((?:band-note|f-more|f-how)[^"]*)"`).FindAllStringSubmatch(page, -1)
	if len(said) < 7 {
		t.Errorf("the page says %d things beside its parts, and this test holds at least 7", len(said))
	}
	for _, m := range said {
		if !strings.HasSuffix(m[1], " f-comment") {
			t.Errorf("%q is not set as a comment", m[1])
		}
	}
	for _, want := range []string{
		`.f-comment::before { content: ""; position: absolute; top: 0.55rem; left: -2.7rem; width: 2rem; height: 2rem; background: url("/icon-porch.svg")`,
		".f-stage { grid-area: 2 / 1;",
		".f-stops .f-press { grid-area: 2 / 1; z-index: 1; align-self: end;",
		".disclosure-key code { display: block; box-sizing: border-box; width: fit-content; max-width: 100%; margin: 0.6rem 0 0.8rem; padding: 0.85rem 1.2rem; font-family: var(--mono); font-size: 1.1rem; font-weight: 700;",
		"@supports selector(:has(*)) {\n  @media screen {",
		"    .answer:not(:has(input:checked)) .answer-says { display: none; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("the stylesheet does not say %q", want)
		}
	}
	// On paper no ground of a band lies over the part that follows it.
	if _, paper, _ := strings.Cut(css, "\n@media print {"); !strings.Contains(paper, "  .band-tint { background: none; box-shadow: none; clip-path: none; }") {
		t.Error("the ground of a tinted band is printed, over what follows it")
	}
	if strings.Count(css, ".answer-says { display: none; }") != 1 {
		t.Error("an answer is hidden by more than its question not being pressed")
	}
	for _, a := range strings.Split(page, `<article class="answer">`)[1:] {
		line := regexp.MustCompile(`<h3><input type="radio" name="po-question" id="(po-question-[a-z]+)"(?: checked)?><label for="(po-question-[a-z]+)">[^<]+\? <b aria-hidden="true">([^<]+)</b></label></h3>`).FindStringSubmatch(a)
		_, short, _ := strings.Cut(a, `<p class="answer-short">`)
		short, _, _ = strings.Cut(short, "</p>")
		if line == nil || line[1] != line[2] || line[3] != short {
			t.Errorf("a question is not pressed by its own line, or gives another short answer there: %.160q", a)
		}
	}
}

// The phone is the family's, the same one denyfirst.dev's pages draw: as a
// phone is now, twice as tall as it is wide, with an island and not a notch.
func TestThePhoneIsTheFamilys(t *testing.T) {
	css := asset(t, "assets/front.css")
	phone := cssRule(t, css, ".f-phone")
	for _, want := range []string{"height: calc(var(--w) * 2.06);", "border-radius: calc(var(--w) * 0.18);", "var(--phone-metal)"} {
		if !strings.Contains(phone, want) {
			t.Errorf("the phone is not drawn as the family's is: it lacks %q", want)
		}
	}
	if island := cssRule(t, css, ".f-phone::before"); !strings.Contains(island, "width: 29%;") || !strings.Contains(island, "border-radius: 999px;") {
		t.Errorf("the phone has no island:\n%s", island)
	}
	page := frontPage(t, "")
	if n, lines := strings.Count(page, `<div class="f-phone">`), strings.Count(page, `<div class="f-phone"><i class="f-line" aria-hidden="true">`); n != 1 || lines != n {
		t.Errorf("%d phones, %d with the line over the screen", n, lines)
	}
	// What stands beside it is the page it is about, and what waits for its
	// turn is the same page without its words: never a sign on an empty card.
	watch, _, _ := strings.Cut(page[strings.Index(page, `id="watch"`):], "</section>")
	if n := strings.Count(watch, `<p class="f-view-bar">`); n != 3 || strings.Count(watch, `<div class="f-view`) < n || !strings.Contains(watch, `<div class="f-bones" aria-hidden="true"><i></i>`) {
		t.Errorf("a night passes over %d pages, and each stop beside the phone shows one", n)
	}
	first := madeUp()[0]
	if !strings.HasPrefix(first.Steps, first.First()) || !strings.HasSuffix(first.First(), ".") || strings.Contains(first.First(), ". ") {
		t.Errorf("the fix opens with %q, which is not its first sentence", first.First())
	}
	for _, want := range []string{html.EscapeString(first.Title), first.First(), html.EscapeString(first.Text), first.Standard} {
		if !strings.Contains(watch, want) {
			t.Errorf("the report that is read after the night does not say %q, as the rule does", want)
		}
	}
	// The arrow that starts the night again has no words, and says them aloud.
	if !strings.Contains(watch, `<label class="f-again" for="po-night-calm"><svg class="f-i" aria-hidden="true"><use href="#i-renew"/></svg><span class="visually-hidden">Start again</span></label>`) {
		t.Error("the arrow that starts the night again has no name")
	}
	// The message on it is the one Watch sends, and names nothing.
	if !strings.Contains(page, "porch: 1 thing to look at on 1 domain. Sign in to read it.") {
		t.Error("the phone shows a message Watch does not send")
	}
}

// The front page's sheet holds what the page draws and nothing else, in the
// colours style.css defines and checks.
func TestTheFrontPagesSheetIsItsOwn(t *testing.T) {
	css := comments.ReplaceAllString(asset(t, "assets/front.css"), "")
	page, both := frontPage(t, "v1.2.3"), css+stylesheet(t)
	written := page + script(t)

	used := map[string]bool{}
	_, inside, _ := strings.Cut(page, "<main>")
	inside, _, _ = strings.Cut(inside, "</main>")
	for _, m := range regexp.MustCompile(`class="([^"]*)"`).FindAllStringSubmatch(inside, -1) {
		for _, class := range strings.Fields(m[1]) {
			used[class] = true
		}
	}
	for class := range used {
		if !regexp.MustCompile(`\.` + regexp.QuoteMeta(class) + `(?:[^\w-]|$)`).MatchString(both) {
			t.Errorf("the page writes class %q and no sheet has a rule for it", class)
		}
	}
	// A verdict's class is built by the script from the four words it knows.
	built := []string{"po-is-strong", "po-is-weak", "po-is-insecure", "po-is-open", "po-is-review"}
	for _, m := range regexp.MustCompile(`\.([a-z][\w-]*)`).FindAllStringSubmatch(regexp.MustCompile(`\{[^{}]*\}`).ReplaceAllString(css, "{}"), -1) {
		if class := m[1]; !used[class] && !slices.Contains(built, class) && !strings.Contains(written, class) {
			t.Errorf("front.css has a rule for %q, which the page never writes", class)
		}
	}

	// Text is set in a colour style.css has, or in white on the accent.
	tokens := schemes(t, stylesheet(t))
	for _, m := range regexp.MustCompile(`(?:^|[;{\s])color:\s*([^;}]+)`).FindAllStringSubmatch(css, -1) {
		colour := strings.TrimSpace(m[1])
		if colour == "#ffffff" || colour == "#16181d" || colour == "var(--po-is)" || colour == "var(--po-is, var(--ink-faint))" {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(colour, "var(--"), ")")
		if _, ok := tokens["light"][name]; !ok || name == "rule" || name == "edge" {
			t.Errorf("text on the front page is set in %s", colour)
		}
		for _, scheme := range []string{"light", "dark"} {
			on := []string{"paper", "paper-sunk", "card"}
			if strings.HasPrefix(name, "term-") {
				on = []string{"term-bg", "term-bar"}
			}
			for _, ground := range on {
				if got := contrast(tokens[scheme][name], tokens[scheme][ground]); got < readableContrast {
					t.Errorf("%s: --%s on --%s is %.2f:1", scheme, name, ground, got)
				}
			}
		}
	}
	for _, m := range regexp.MustCompile(`--po-is:\s*([^;}]+)`).FindAllStringSubmatch(css, -1) {
		if !slices.Contains([]string{"var(--strong)", "var(--weak)", "var(--insecure)", "var(--ink-faint)"}, strings.TrimSpace(m[1])) {
			t.Errorf("something is graded in %s, which is no verdict's colour", m[1])
		}
	}
	// White is legible on the accent under it, in both schemes.
	for _, scheme := range []string{"light", "dark"} {
		for _, ground := range []string{"accent", "accent-hover"} {
			if got := contrast("#ffffff", tokens[scheme][ground]); got < readableContrast {
				t.Errorf("%s: white on --%s is %.2f:1", scheme, ground, got)
			}
		}
	}

	// Both ways to the dark scheme give the page its one colour alike.
	if n := strings.Count(css, "--phone-metal: #70737c;"); n != 2 {
		t.Errorf("the phone's metal is set %d times for the dark, not once for each way there", n)
	}
	// What moves without being asked is behind the reader's leave to move.
	for _, m := range regexp.MustCompile(`(?m)^(\s*)[^\n{}]*\{[^{}]*\banimation: `).FindAllStringSubmatch(css, -1) {
		if strings.Trim(m[1], "\n") == "" {
			t.Errorf("something moves for a reader who asked for less motion: %q", strings.TrimSpace(m[0]))
		}
	}
	// Nothing is styled in the markup, which the policy would refuse, and no
	// drawing is read out.
	if strings.Contains(page, " style=") {
		t.Error("the page carries an inline style")
	}
	if n, hidden := strings.Count(page, "<svg "), len(regexp.MustCompile(`<svg [^>]*aria-hidden="true"`).FindAllString(page, -1)); n != hidden {
		t.Errorf("%d drawings, %d of them hidden from a screen reader", n, hidden)
	}
}

// One page loads that sheet, on the one deployment that has the page.
func TestOnlyTheFrontPageLoadsItsSheet(t *testing.T) {
	sheet := get(t, "/front.css")
	if !demo.Enabled {
		if sheet.Code != http.StatusNotFound {
			t.Errorf("an installation serves the front page's sheet: %d", sheet.Code)
		}
	} else if sheet.Code != http.StatusOK || !strings.HasPrefix(sheet.Header().Get("Content-Type"), "text/css") {
		t.Errorf("the front page's sheet is answered %d, %s", sheet.Code, sheet.Header().Get("Content-Type"))
	}
	for path, body := range rendered {
		if loads := strings.Contains(string(body), `href="/front.css"`); loads != (demo.Enabled && path == "/") {
			t.Errorf("%s loads the front page's sheet: %v", path, loads)
		}
	}
}
