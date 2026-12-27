package policy

import (
	"regexp"
	"slices"
	"testing"
	"time"
)

// Every rule says what it touches, so that a rule added later is not one an
// auditor's report passes over in silence.
func TestEveryRuleSaysWhichRequirementsItTouches(t *testing.T) {
	ids := ruleIDsInSource(t)
	if len(ids) < 100 {
		t.Fatalf("%d rules were read from the source; the reader no longer finds them", len(ids))
	}
	for id := range ids {
		if len(touches[id]) == 0 {
			t.Errorf("%s says nothing about which requirements it touches; add it to touches in requirements.go", id)
		}
	}
	for id := range touches {
		if !ids[id] {
			t.Errorf("touches speaks for %s, and no grader raises it", id)
		}
	}
	if got := Touches("a.rule-from-another-build"); got != nil {
		t.Errorf("a rule nobody knows touches %v", got)
	}
}

// What a rule touches is printed in one order, by standard and then by number,
// and every requirement is one that exists here under one description.
func TestRequirementsAreNamedOnceAndInOrder(t *testing.T) {
	place := map[Requirement]int{}
	numbers := map[string]bool{}
	standards := map[string]int{}
	for i, s := range Standards {
		standards[s.ID] = i
		if s.Name == "" || s.Scope == "" {
			t.Errorf("%s does not say what it is or whom it binds", s.ID)
		}
	}
	for i, r := range Requirements() {
		place[r] = i
		if numbers[r.Standard+" "+r.Number] {
			t.Errorf("%s %s is described twice", r.Standard, r.Number)
		}
		numbers[r.Standard+" "+r.Number] = true
		if _, ok := standards[r.Standard]; !ok {
			t.Errorf("%s is of %q, which is not one of the standards", r.Number, r.Standard)
		}
		if r.About == "" {
			t.Errorf("%s %s does not say what it is about", r.Standard, r.Number)
		}
	}
	list := Requirements()
	if !slices.IsSortedFunc(list, func(a, b Requirement) int { return standards[a.Standard] - standards[b.Standard] }) {
		t.Error("the requirements are not in the order of the standards")
	}

	used := map[Requirement]bool{}
	for id, touched := range touches {
		at := -1
		for _, r := range touched {
			i, ok := place[r]
			if !ok {
				t.Errorf("%s touches %s %s, which is not in the list a report prints from", id, r.Standard, r.Number)
				continue
			}
			if i <= at {
				t.Errorf("%s names %s %s out of order or twice", id, r.Standard, r.Number)
			}
			at = i
			used[r] = true
		}
	}
	for _, r := range list {
		if !used[r] {
			t.Errorf("no rule touches %s %s", r.Standard, r.Number)
		}
	}
}

// A number is what a reader looks up, so it is written the way its document
// writes it.
func TestARequirementIsNumberedAsItsDocumentNumbersIt(t *testing.T) {
	shape := map[string]*regexp.Regexp{
		"pci-dss":   regexp.MustCompile(`^[1-9][0-9]?(\.[0-9]+){2,3}$`),
		"iso-27001": regexp.MustCompile(`^A\.[5-8]\.[1-9][0-9]?$`),
		"nis2":      regexp.MustCompile(`^[1-9][0-9]?(\.[0-9]+){1,2}(\([a-z]+\)){0,2}$`),
	}
	for _, r := range Requirements() {
		if !shape[r.Standard].MatchString(r.Number) {
			t.Errorf("%s numbers nothing %q", r.Standard, r.Number)
		}
	}
	if _, err := time.Parse(time.DateOnly, RequirementsRead); err != nil {
		t.Errorf("the day the numbers were read is %q", RequirementsRead)
	}
}

// Touches hands out a copy: what a caller does to it does not reach the table.
func TestWhatARuleTouchesCannotBeChangedFromOutside(t *testing.T) {
	got := Touches("cert.expired")
	got[0] = Requirement{}
	if Touches("cert.expired")[0] == (Requirement{}) {
		t.Error("a caller changed the table")
	}
}
