package web

import (
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
)

// The page asks the five questions the rules answer, in the rules' order, and
// asks each of the checks that read it.
//
// Every rule names its question in internal/policy, and the page counts a
// finding toward the card whose concern it carries. A card the rules do not
// know would never change, and a question the page left out would hide the
// findings that answer it from the top of the report. Read from the source,
// as the other script tests are.
func TestThePageAsksTheQuestionsTheRulesAnswer(t *testing.T) {
	src := script(t)
	start := strings.Index(src, "const QUESTIONS = [")
	if start < 0 {
		t.Fatal("app.js has no QUESTIONS")
	}
	block := src[start : start+strings.Index(src[start:], "\n];\n")]
	asked := regexp.MustCompile(`concern: "([a-z-]+)", ask: "([^"]+)", checks: \[([^\]]*)\]`).FindAllStringSubmatch(block, -1)
	if len(asked) != len(policy.Concerns) {
		t.Fatalf("the page asks %d questions and the rules answer %d", len(asked), len(policy.Concerns))
	}
	checks := regexp.MustCompile(`"([a-z]+)"`)
	for i, q := range asked {
		if q[1] != string(policy.Concerns[i]) {
			t.Errorf("question %d is %q on the page and %q in the rules", i+1, q[1], policy.Concerns[i])
		}
		if !strings.HasSuffix(q[2], "?") {
			t.Errorf("%q is not a question", q[2])
		}
		read := checks.FindAllStringSubmatch(q[3], -1)
		if len(read) == 0 {
			t.Errorf("%q is read by no check, so its card would wait for ever", q[2])
		}
		for _, c := range read {
			if !strings.Contains(src, `const CHECK_ORDER = [`) || !regexp.MustCompile(`const CHECK_ORDER = \[[^\]]*"`+c[1]+`"`).MatchString(src) {
				t.Errorf("%q waits for %s, which the report does not run", q[2], c[1])
			}
		}
	}

	// An absence is said as one, never as an answer (R4): a question no
	// chosen check reads, and one its checks could not grade, have their own
	// words, and a card is counted only from findings of its own concern.
	for _, want := range []string{
		`answer.textContent = "Not checked";`,
		`if (!graded.length) return { verdict: "ungraded", answer: "Not established",`,
		`const found = frame.items.filter((i) => i.f.concern === q.concern);`,
		// The cards and the Overview answer with one function, so the two
		// cannot say different things of the same reports.
		`const said = questionAnswer(q, reading, found.map((i) => i.f));`,
		`const said = questionAnswer(q, read, found);`,
		`return { q, verdict: "ungraded", partial: false, answer: "Not checked", why: "No kept report reads this." };`,
		// A check answers what it measured: a graded one, or one that withheld
		// its grade and said which questions it left unanswered. One that
		// withheld and said nothing more answers none.
		`if (unanswered && unanswered.includes(q.concern)) return false;`,
		`return Boolean(data.withheld && unanswered);`,
		`questionsSay(frame, firstOf);`,
		`if (f.fix && f.fix.steps) main.appendChild(reportFix(f.fix, target, open));`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js does not contain %s", want)
		}
	}
}
