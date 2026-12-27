package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sarif"
)

func targetsIn(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			AutomationDetails struct{ ID string }
		}
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range log.Runs {
		out = append(out, r.AutomationDetails.ID)
	}
	return out
}

// The findings are written beside the report, for each target that was graded
// and no other, and the status the run ends with is the one it had.
func TestTheFindingsAreWrittenForWhatWasGraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "porch.sarif")
	reports := []sarif.Report{
		{Check: checkWeb, Target: "a.example", Verdict: policy.Weak, Body: map[string]any{}},
		{Check: checkWeb, Target: "b.example"},
		{Check: checkWeb, Target: "c.example", Verdict: policy.Strong, Body: map[string]any{}},
	}
	var said bytes.Buffer
	if code := findingsFile(path).write(&said, reports, exitWeak); code != exitWeak {
		t.Errorf("the run ends with %d", code)
	}
	if got := strings.Join(targetsIn(t, path), " "); got != "porch/web/a.example/ porch/web/c.example/" {
		t.Errorf("the file holds %s", got)
	}
	if !strings.Contains(said.String(), "b.example is left out") || strings.Contains(said.String(), "a.example") {
		t.Errorf("it said %q", said.String())
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the file reads %v, %v: it names what is weak", info.Mode(), err)
	}

	// Nothing graded writes nothing, and what is there stays.
	said.Reset()
	if code := findingsFile(path).write(&said, reports[1:2], exitError); code != exitError {
		t.Errorf("the run ends with %d", code)
	}
	if len(targetsIn(t, path)) != 2 || !strings.Contains(said.String(), "was not written") {
		t.Errorf("a run that graded nothing changed the file, or did not say so: %q", said.String())
	}

	// A file that cannot be written is an error, whatever was found.
	said.Reset()
	if code := findingsFile(filepath.Join(path, "x")).write(&said, reports[2:], exitOK); code != exitError || said.Len() == 0 {
		t.Errorf("a file that could not be written ends with %d, %q", code, said.String())
	}
	// Nor does one whose place is taken by a directory leave a copy behind.
	taken := filepath.Join(filepath.Dir(path), "taken")
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}
	if code := findingsFile(taken).write(&said, reports[2:], exitOK); code != exitError {
		t.Errorf("a file over a directory ends with %d", code)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".porch-*"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	// Not asked for, nothing happens.
	said.Reset()
	if code := findingsFile("").write(&said, reports, exitWeak); code != exitWeak || said.Len() != 0 {
		t.Errorf("without the flag it ends with %d, %q", code, said.String())
	}
}

// Each check that grades hands its reports to the file, and the one that
// grades nothing refuses the flag before anything is asked.
func TestEveryCheckThatGradesWritesItsFindings(t *testing.T) {
	for file, check := range map[string]string{
		"main.go": "checkTLS", "web.go": "checkWeb", "mail.go": "checkMail", "dns.go": "checkDNS", "ssh.go": "checkSSH",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"sarif.Report{Check: " + check + ", ", "return findings.write(os.Stderr, graded, "} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s no longer says %s", file, want)
			}
		}
	}
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	refused := strings.Index(src, `if *sarifTo != "" && (*check == checkNames || *check == checkLookalikes) {`)
	if proof := strings.Index(src, "proveTargets(ctx, s, *check, targets, os.Stderr)"); refused < 0 || proof < refused {
		t.Error("the names check is not refused -sarif before anything is asked")
	}
}
