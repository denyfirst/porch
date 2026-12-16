package main

import (
	"strings"
	"testing"
)

// -check exits 1 when the logs changed and 0 when they did not, and says what
// changed.
//
// The weekly workflow opens an issue on 1 and nothing on 0. A check that
// answered 0 for a changed list would leave the carried list going stale with
// nobody told, which is the one thing the job exists to prevent.
func TestCheckExitsOneWhenTheLogsChanged(t *testing.T) {
	if code, lines := checkOutcome("91.4", "91.5", nil, nil); code != 0 || !strings.Contains(strings.Join(lines, "\n"), "match") {
		t.Errorf("an unchanged list gave %d %v", code, lines)
	}

	code, lines := checkOutcome("91.4", "91.5", []string{"aa retired"}, []string{"aa usable"})
	if code != 1 {
		t.Errorf("a changed list exited %d, want 1", code)
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{"91.4", "91.5", "+ aa retired", "- aa usable"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report of a change does not carry %q:\n%s", want, text)
		}
	}
}

// A log moving among qualified, usable and read-only asks for nothing: it
// counts the same in each, so no report could change. Chrome moves a dozen
// logs that way every few weeks, and each was an issue that changed nothing.
func TestAMoveAmongTheStatesThatCountAsksForNothing(t *testing.T) {
	code, lines := checkOutcome("98.14", "101.1",
		[]string{"aa usable", "bb readonly"}, []string{"aa qualified", "bb usable"})
	if code != 0 {
		t.Errorf("logs moving among the states that count exited %d, want 0", code)
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{"101.1", "98.14", "no verdict changes", "~ aa qualified -> usable", "~ bb usable -> readonly"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not carry %q:\n%s", want, text)
		}
	}
}

// Anything that could move a verdict still asks for a refresh: a log added, a
// log gone, and a log moving into or out of the states that count now. A
// quiet move beside one is listed, not lost.
func TestAChangeThatCanMoveAVerdictAsksForARefresh(t *testing.T) {
	cases := []struct {
		name           string
		added, removed []string
		want           []string
	}{
		{"a new log", []string{"cc qualified"}, nil, []string{"+ cc qualified"}},
		{"a log gone", nil, []string{"cc retired"}, []string{"- cc retired"}},
		{"a log qualifying", []string{"cc qualified"}, []string{"cc pending"}, []string{"+ cc qualified", "- cc pending"}},
		{"a log retiring", []string{"cc retired"}, []string{"cc readonly"}, []string{"+ cc retired", "- cc readonly"}},
		{"a log rejected", []string{"cc rejected"}, []string{"cc usable"}, []string{"+ cc rejected", "- cc usable"}},
		{"beside a quiet move", []string{"aa usable", "cc retired"}, []string{"aa qualified", "cc usable"},
			[]string{"+ cc retired", "- cc usable", "~ aa qualified -> usable"}},
	}
	for _, c := range cases {
		code, lines := checkOutcome("98.14", "101.1", c.added, c.removed)
		if code != 1 {
			t.Errorf("%s exited %d, want 1", c.name, code)
		}
		text := strings.Join(lines, "\n")
		for _, want := range c.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the report does not carry %q:\n%s", c.name, want, text)
			}
		}
	}
}

// Every pair of states the list uses: only a move between two of qualified,
// usable and read-only is quiet. Written out here rather than read from
// policy.CountsNow, so a change to what counts has to change this too.
func TestOnlyTheStatesThatCountAreQuiet(t *testing.T) {
	states := []string{"pending", "qualified", "usable", "readonly", "retired", "rejected"}
	counts := map[string]bool{"qualified": true, "usable": true, "readonly": true}
	for _, from := range states {
		for _, to := range states {
			if from == to {
				continue
			}
			code, _ := checkOutcome("1", "2", []string{"aa " + to}, []string{"aa " + from})
			want := 1
			if counts[from] && counts[to] {
				want = 0
			}
			if code != want {
				t.Errorf("%s -> %s exited %d, want %d", from, to, code, want)
			}
		}
	}
}
