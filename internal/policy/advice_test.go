package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ruleIDsInSource is every rule identifier the graders can raise, read from
// their source: rules are raised by name in a dozen functions, and a list kept
// by hand beside them is the list that misses the next one.
func ruleIDsInSource(t *testing.T) map[string]bool {
	t.Helper()
	quoted := regexp.MustCompile(`"((?:version|cipher|cert|chain|reach|hsts|headers|cookie|content|exposure|web|mail|dns|ssh)\.[a-z0-9][a-z0-9-]*)"`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "advice.go" || file == "advice_network.go" || file == "evidence.go" {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range quoted.FindAllStringSubmatch(string(source), -1) {
			ids[m[1]] = true
		}
	}
	for _, rule := range cipherRules {
		ids[rule.id] = true
	}
	if len(ids) < 100 {
		t.Fatalf("only %d rule identifiers were found in the source, which is too few to be right", len(ids))
	}
	return ids
}

// Every rule says which of the five questions it answers and how to put it
// right, and nothing here speaks for a rule that does not exist.
//
// A report opens with the five answers and gives each finding its fix. A rule
// added without either would be a finding the summary cannot count and the
// reader cannot act on: the report would say less than it knows.
func TestEveryRuleSaysWhatItAnswersAndHowToFixIt(t *testing.T) {
	ids := ruleIDsInSource(t)
	valid := map[Concern]bool{}
	for _, c := range Concerns {
		valid[c] = true
	}
	for id := range ids {
		a, ok := advised[id]
		if !ok {
			t.Errorf("%s says neither which question it answers nor how to fix it; add it to advised in advice.go", id)
			continue
		}
		if !valid[a.concern] {
			t.Errorf("%s answers %q, which is not one of the five questions", id, a.concern)
		}
		if a.fix == nil {
			t.Errorf("%s has no fix", id)
		}
	}
	for id := range advised {
		if !ids[id] {
			t.Errorf("advised speaks for %s, and no grader raises it", id)
		}
	}

	// Each question is answered by something, or the summary would show a
	// card no finding can ever change.
	answered := map[Concern]int{}
	for _, a := range advised {
		answered[a.concern]++
	}
	for _, c := range Concerns {
		if answered[c] == 0 {
			t.Errorf("no rule answers %s", c)
		}
	}
}

// A fix is something to do, in sentences, and an example is something to
// copy: for a named server or record, with the report's domain as the only
// thing to fill in.
func TestEveryFixIsAStepAndEveryExampleIsCopyable(t *testing.T) {
	placeholder := regexp.MustCompile(`\{[^}]*\}`)
	seen := map[*Fix]bool{}
	type entry struct {
		id  string
		fix *Fix
	}
	var all []entry
	for id, a := range advised {
		all = append(all, entry{id, a.fix})
	}
	for id, fix := range advisedFromNetwork {
		all = append(all, entry{id + ", from your network", fix})
	}
	for _, e := range all {
		id, f := e.id, e.fix
		if f == nil || seen[f] {
			continue
		}
		seen[f] = true
		if len(f.Steps) < 30 || !strings.HasSuffix(f.Steps, ".") {
			t.Errorf("%s's fix is not a step said in a sentence: %q", id, f.Steps)
		}
		if strings.Contains(f.Steps, "http://") {
			t.Errorf("%s's fix sends a reader to a plaintext address", id)
		}
		for _, e := range f.Examples {
			if strings.TrimSpace(e.For) == "" || strings.TrimSpace(e.Text) == "" {
				t.Errorf("%s has an example without its server or its text", id)
			}
			for _, p := range placeholder.FindAllString(e.Text+f.Steps, -1) {
				// Caddy's and BIND's own braces hold configuration, not a
				// blank: only a brace pair with nothing but a name in it is
				// a placeholder.
				if regexp.MustCompile(`^\{[a-z]+\}$`).MatchString(p) && p != "{domain}" {
					t.Errorf("%s's example asks the reader to fill in %s; only {domain} is filled in for them", id, p)
				}
			}
		}
	}
}

// The question and the fix travel with the finding in its JSON, which is what
// the pages, a saved report and the command line read; a finding of a rule
// with neither says nothing more than it did.
func TestAFindingCarriesItsQuestionAndFix(t *testing.T) {
	body, err := json.Marshal(Finding{RuleID: "hsts.absent", Verdict: Weak, Title: "No policy"})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["concern"] != string(InTransit) {
		t.Errorf("concern = %v, want %s", got["concern"], InTransit)
	}
	fix, _ := got["fix"].(map[string]any)
	if fix == nil || fix["steps"] == "" {
		t.Errorf("the finding carries no fix: %s", body)
	}
	for _, key := range []string{"ruleId", "verdict", "title", "rationale", "references", "policy"} {
		if _, ok := got[key]; !ok {
			t.Errorf("the finding lost %s on the way to JSON: %s", key, body)
		}
	}

	body, err = json.Marshal([]Finding{{RuleID: "made.up", Verdict: Weak}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "concern") || strings.Contains(string(body), "fix") {
		t.Errorf("a finding no rule speaks for gained a question or a fix: %s", body)
	}
}

// A mail check whose exchangers could not be reached still answers whether
// somebody can send mail as the domain, which the records settle; it says it
// left unanswered what the exchangers would have: how mail travels, whether
// one relays for strangers, and whether a sender can deliver. A record that
// could not be read leaves its own question unanswered instead (R4, R25).
func TestAMailCheckSaysWhichQuestionsItCouldNotAnswer(t *testing.T) {
	reached := GradeMail(exchangerFacts(good("mx1.example.net")))
	if len(reached.Unanswered) != 0 {
		t.Errorf("a domain measured in full left %v unanswered", reached.Unanswered)
	}

	// Port 25 blocked where the scan ran: the shape per-01 gives.
	blocked := exchangerFacts(ExchangerTLS{Host: "mx1.example.net"})
	got := GradeMail(blocked)
	if got.Withheld == "" {
		t.Fatal("a domain whose exchanger was not reached was graded; this test reads nothing")
	}
	want := []Concern{Breaks, InTransit, OpenToStrangers}
	if strings.Join(concernNames(got.Unanswered), " ") != strings.Join(concernNames(want), " ") {
		t.Errorf("an unreached exchanger left %v unanswered, want %v", got.Unanswered, want)
	}

	unread := exchangerFacts(good("mx1.example.net"))
	unread.SPFReason = "the lookup timed out"
	got = GradeMail(unread)
	if !containsConcern(got.Unanswered, SendAsYou) {
		t.Errorf("an SPF policy that was not read left %v unanswered, and not whether mail can be sent as the domain", got.Unanswered)
	}

	// The rule lists name rules that exist, or a question would fall out of
	// the answer without a word: concernsOf drops a name nothing speaks for.
	for _, list := range [][]string{spfRules, dmarcRules, mtaSTSRules, exchangerRules, clientRules} {
		for _, id := range list {
			if _, ok := advised[id]; !ok {
				t.Errorf("%s is listed as a mail rule and nothing speaks for it", id)
			}
		}
	}
}

func concernNames(list []Concern) []string {
	var out []string
	for _, c := range list {
		out = append(out, string(c))
	}
	return out
}

func containsConcern(list []Concern, c Concern) bool {
	for _, x := range list {
		if x == c {
			return true
		}
	}
	return false
}
