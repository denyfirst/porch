package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Every rule names the rows of the report that settle it, one to three, each
// once, and nothing here names rows for a rule no grader raises.
//
// A finding with no rows is one a reader has to match to the evidence alone,
// which is what the report redesign's second phase ended: "the policy lapses
// in less than six months" sat a screen away from the max-age that said so.
// That each label is one its own check draws is held where the drawing is,
// by TestEveryRowAFindingNamesIsOneItsCheckDraws in internal/web.
func TestEveryRuleSaysWhereItWasSeen(t *testing.T) {
	ids := ruleIDsInSource(t)
	for id := range ids {
		rows, ok := seenIn[id]
		if !ok {
			t.Errorf("%s names no row of the report that settles it; add it to seenIn in evidence.go", id)
			continue
		}
		if len(rows) == 0 || len(rows) > 3 {
			t.Errorf("%s names %d rows; one to three point a reader somewhere", id, len(rows))
		}
		named := map[string]bool{}
		for _, row := range rows {
			if row == "" || strings.TrimSpace(row) != row {
				t.Errorf("%s names a row %q, which no label is drawn as", id, row)
			}
			if named[row] {
				t.Errorf("%s names %q twice", id, row)
			}
			named[row] = true
		}
	}
	for id := range seenIn {
		if !ids[id] {
			t.Errorf("seenIn names rows for %s, and no grader raises it", id)
		}
	}
}

// The rows travel in the finding's JSON beside its question and fix, which
// is what the page, a saved report and the command line's JSON read; a rule
// with none carries no field rather than an empty one.
func TestAFindingCarriesTheRowsThatSettleIt(t *testing.T) {
	var got struct {
		SeenIn []string `json:"seenIn"`
	}
	b, err := json.Marshal(Finding{RuleID: "hsts.short-max-age", Verdict: Weak, Title: "t", Rationale: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.SeenIn, []string{"Strict-Transport-Security"}) {
		t.Errorf("hsts.short-max-age carries seenIn %q, want the Strict-Transport-Security row", got.SeenIn)
	}

	b, err = json.Marshal(Finding{RuleID: "no.such-rule"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "seenIn") {
		t.Errorf("a rule with no rows carries a seenIn field: %s", b)
	}

	// What the command line and the tests are handed is a copy: changing it
	// changes no other finding's rows.
	rows := Finding{RuleID: "hsts.preload-ineffective"}.SeenIn()
	rows[0] = "changed"
	if (Finding{RuleID: "hsts.preload-ineffective"}).SeenIn()[0] != "Strict-Transport-Security" {
		t.Error("SeenIn hands out the table itself")
	}
	all := SeenInRows()
	all["hsts.absent"][0] = "changed"
	if seenIn["hsts.absent"][0] != "Strict-Transport-Security" {
		t.Error("SeenInRows hands out the table itself")
	}
}
