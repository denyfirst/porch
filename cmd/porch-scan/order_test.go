package main

import (
	"os"
	"strings"
	"testing"
)

// Each check's report on the command line opens on what to fix, as the page
// does: its findings come straight after the verdict and the rule set, before
// anything it measured, and once.
func TestTheCommandLineOpensOnWhatToFix(t *testing.T) {
	for _, c := range []struct{ file, fn, measured string }{
		{"main.go", "func printReport(", "printVersions(w, r.TLS)"},
		{"web.go", "func printWebReport(", "printDeclared(w, r)"},
		{"mail.go", "func printMail(", `"\n  Sender policy\n"`},
		{"dns.go", "func printDNS(", `"\n  What the name publishes\n"`},
		{"ssh.go", "func printSSH(", `"\n  What the server shows\n"`},
	} {
		src, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		body := string(src)
		i := strings.Index(body, c.fn)
		if i < 0 {
			t.Fatalf("%s has no %s", c.file, c.fn)
		}
		body = body[i:]
		if end := strings.Index(body, "\n}\n"); end >= 0 {
			body = body[:end]
		}
		find, measured := strings.Index(body, "printFindings("), strings.Index(body, c.measured)
		if find < 0 || measured < 0 {
			t.Errorf("%s: findings at %d, %s at %d", c.fn, find, c.measured, measured)
			continue
		}
		if find > measured {
			t.Errorf("%s prints what it measured before what to fix", c.fn)
		}
		if strings.Count(body, "printFindings(") != 1 {
			t.Errorf("%s prints its findings more than once", c.fn)
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `"\n  Fix first\n"`) {
		t.Error("the findings are not headed Fix first, as the page heads them")
	}
}
