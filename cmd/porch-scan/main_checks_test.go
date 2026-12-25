package main

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every check that runs on main by itself is one somebody is told about.
//
// A pull request waits for its own checks. Nobody waits for what runs on main
// after the merge, or at night: FuzzReadPage was red for five nights from
// 2026-12-19, and v0.49.4 was released on the fourth. What a workflow run
// starts is named by hand in main-checks.yml, so a schedule added tomorrow is
// held to that list here.
func TestEveryCheckOnMainIsWatched(t *testing.T) {
	watch := releaseFile(t, ".github/workflows/main-checks.yml")
	from := slices.Index(watch, "    workflows:")
	to := slices.Index(watch, "    types: [completed]")
	if from < 0 || to < from {
		t.Fatal("main-checks.yml does not start when another workflow ends")
	}
	var named []string
	for _, line := range watch[from+1 : to] {
		named = append(named, strings.TrimPrefix(line, "      - "))
	}

	var alone []string
	for _, path := range everyWorkflow(t) {
		lines := releaseFile(t, path)
		if filepath.Base(path) == "ci.yml" || slices.Contains(lines, "  schedule:") {
			alone = append(alone, strings.TrimPrefix(lines[0], "name: "))
		}
	}
	slices.Sort(alone)
	if len(alone) < 2 || !slices.Equal(named, alone) {
		t.Errorf("main-checks.yml watches %q, and what runs on main by itself is %q", named, alone)
	}
	if !slices.Contains(watch, "    branches: [main]") {
		t.Error("main-checks.yml starts for every branch")
	}

	// The token that writes an issue has main's two scripts beside it, and
	// nothing from the run that ended.
	jobs := workflowJobs(t, ".github/workflows/main-checks.yml")
	if len(jobs) != 1 {
		t.Fatalf("main-checks.yml has %d jobs", len(jobs))
	}
	code := jobs[0].code()
	for _, part := range []string{
		`if: github.event_name == 'workflow_dispatch' || github.event.workflow_run.event != 'pull_request'`,
		`git fetch -q --depth 1 origin main`,
		`run: sh scripts/main-checks.sh > "${RUNNER_TEMP}/report"`,
		`run: sh scripts/main-checks-issue.sh "${RUNNER_TEMP}/report"`,
	} {
		if !strings.Contains(code, part) {
			t.Errorf("main-checks.yml no longer has %q", part)
		}
	}
	if strings.Count(code, "run:") != 3 || strings.Count(code, "workflow_run") != 1 || strings.Contains(code, "uses:") {
		t.Error("main-checks.yml runs something besides main's two scripts, or takes something from the run that ended")
	}
}

// A list or a root store this repository carries that is out of date is red.
//
// Until 2026-12-24 the jobs that compare them opened an issue and stayed green.
// What makes a release's tag reads the checks and no issue, so v0.50.0 was tagged
// ten minutes after one said the log list had moved. The comparison is the whole
// step now, so its answer is the job's, and a job that reads what others publish
// holds no token that writes. One workflow opens issues.
func TestACarriedListOutOfDateIsRed(t *testing.T) {
	for path, command := range map[string]string{
		".github/workflows/ct-log-list.yml": "go run ./internal/ctlogs/refresh -check",
		".github/workflows/root-stores.yml": "go run ./internal/rootstores/refresh -check",

		// And so is a tool that is behind, which stops no release.
		".github/workflows/pinned-versions.yml": "sh scripts/pins.sh",
	} {
		if !slices.Contains(releaseFile(t, path), "        run: "+command) {
			t.Errorf("%s has no step that is %q and nothing else", path, command)
		}
		jobs := workflowJobs(t, path)
		if len(jobs) != 1 {
			t.Fatalf("%s has %d jobs", path, len(jobs))
		}
		if code := jobs[0].code(); strings.Contains(code, "continue-on-error") || strings.Contains(code, " if:") {
			t.Errorf("%s can be green without its comparison", path)
		}
	}
	for _, path := range everyWorkflow(t) {
		writes := strings.Contains(strings.Join(releaseFile(t, path), "\n"), "issues: write")
		if writes != (path == ".github/workflows/main-checks.yml") {
			t.Errorf("%s: writes issues = %v", path, writes)
		}
	}
}

// What does not hold a release up is named as the workflows name it. Under an
// old name it would stop the very release that cures it.
func TestWhatAReleaseCuresIsNamedAsItIs(t *testing.T) {
	script := strings.Join(releaseFile(t, "scripts/main-checks.sh"), "\n")
	cured := regexp.MustCompile(`(?m)^cured='([^:']+): ([^']+)'$`).FindStringSubmatch(script)
	if cured == nil {
		t.Fatal("main-checks.sh names no check that a release cures")
	}
	watch := releaseFile(t, ".github/workflows/security-watch.yml")
	if watch[0] != "name: "+cured[1] || !slices.Contains(watch, "    name: "+cured[2]) {
		t.Errorf("security-watch.yml has no job %q in a workflow %q", cured[2], cured[1])
	}
	outside := regexp.MustCompile(`(?m)^outside='([^']*)'$`).FindStringSubmatch(script)
	if outside == nil {
		t.Fatal("main-checks.sh does not say which workflows look outside")
	}
	for _, file := range strings.Fields(outside[1]) {
		if !slices.Contains(everyWorkflow(t), ".github/workflows/"+file) {
			t.Errorf("main-checks.sh leaves out %s, and there is no such workflow", file)
		}
	}
}

// Each merge keeps its own run of CI. Until 2026-12-24 a second merge ended the
// first one's, so what that one would have said was never read.
func TestEachMergeKeepsItsOwnRun(t *testing.T) {
	ci := releaseFile(t, ".github/workflows/ci.yml")
	at := slices.Index(ci, "concurrency:")
	if at < 0 {
		t.Fatal("ci.yml no longer says which runs end which")
	}
	want := "  group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.sha }}"
	if !slices.Contains(ci[at:at+6], want) {
		t.Errorf("ci.yml does not run each commit of main in a group of its own")
	}
}

// A fuzz target that tried nothing has not passed. go test says ok when no
// target has the name it was given, so one listed under another package was
// green every night (found by Keybash, whose list was kept by hand).
func TestAFuzzTargetThatTriedNothingFails(t *testing.T) {
	fuzz := strings.Join(releaseFile(t, ".github/workflows/fuzz.yml"), "\n")
	if !regexp.MustCompile(`(?s)if \[ "\$\{status\}" -eq 0 \]; then\n[^\n]*#[^\n]*\n\s+if ! grep -qE '\^fuzz: elapsed: \.\* execs: \[1-9\]' "\$\{out\}"; then\n[^\n]*\n\s+exit 1\n`).MatchString(fuzz) {
		t.Error("fuzz.yml calls a target green without reading how many inputs it tried")
	}
}
