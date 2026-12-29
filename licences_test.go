package licences

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func file(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(content), "\r\n", "\n")
}

// goroot is the Go this is built with, the one go.mod names.
func goroot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// What is printed, what docs/third-party/README.md lists and the texts that lie
// there are the same.
func TestEveryPartHasItsLicence(t *testing.T) {
	printed, readme := Text("development"), file(t, "docs/third-party/README.md")
	named := map[string]bool{}
	for _, part := range parts {
		name, path := part[0], part[1]
		named[filepath.Base(path)] = true
		ours := file(t, path)
		if len(ours) < 900 || strings.Count(printed, "\n--- "+name+"\n\n"+ours) != 1 {
			t.Errorf("the licence of %s is not printed whole, once", name)
		}
		link := strings.TrimPrefix(path, "docs/third-party/")
		if link == path {
			link = "../../" + path
		}
		if row := regexp.MustCompile(`(?m)^\| ` + regexp.QuoteMeta(name) + ` \| [A-Za-z0-9.-]+ \| \[` + regexp.QuoteMeta(filepath.Base(path)) + `\]\(` + regexp.QuoteMeta(link) + `\) \|$`); len(row.FindAllString(readme, -1)) != 1 {
			t.Errorf("docs/third-party/README.md has no line for %s and its text", name)
		}
	}
	if rows := strings.Count(readme, "\n| ") - 1; rows != len(parts) {
		t.Errorf("docs/third-party/README.md lists %d parts, and %d are printed", rows, len(parts))
	}
	lying, err := filepath.Glob("docs/third-party/*.txt")
	if err != nil || len(lying) == 0 {
		t.Fatalf("docs/third-party holds no texts: %v", err)
	}
	for _, path := range lying {
		if !named[filepath.Base(path)] {
			t.Errorf("%s is the licence of nothing that is named", path)
		}
	}
	if strings.Contains(printed, "missing: ") {
		t.Error("a text that is named is not built in")
	}
	if got := text("nothing"); got != "missing: nothing\n" {
		t.Errorf("a text that is not built in is not said to be missing: %q", got)
	}
}

// Go's text is the one that came with the version in use, and the packages of
// golang.org/x that the standard library carries are under the same one. No
// other module is built in: it would need its own.
func TestGosLicenceIsTheOneItCameWith(t *testing.T) {
	ours, root := file(t, "docs/third-party/go-LICENSE.txt"), goroot(t)
	carried, err := filepath.Glob(filepath.Join(root, "src", "vendor", "golang.org", "x", "*", "LICENSE"))
	if err != nil || len(carried) < 4 {
		t.Fatalf("the standard library's own copies of golang.org/x: %v %v", carried, err)
	}
	for _, path := range append(carried, filepath.Join(root, "LICENSE")) {
		if file(t, path) != ours {
			t.Errorf("%s is not the text we carry: read what changed", path)
		}
	}
	if regexp.MustCompile(`(?m)^\s*require\b`).MatchString(file(t, "go.mod")) {
		t.Error("go.mod names a module: its licence has to be carried")
	}
}

// Everything a program carries that is not Go source is somebody's. One that is
// added fails here until it is said whose it is.
func TestWhatIsBuiltInIsKnown(t *testing.T) {
	const ours = ""
	from := map[string]string{
		"internal/audit report.html.tmpl":             ours,
		"internal/web assets":                         ours,
		"internal/ctlogs log_list.json":               "Chromium, ",
		"internal/ctlogs log_list.sig":                "Chromium, ",
		"internal/rootstores roots.json":              "CCADB, ",
		"internal/web/assets/schibsted-grotesk.woff2": "Schibsted Grotesk, ",
	}
	printed, seen := Text("development"), map[string]bool{}
	look := func(what string) {
		seen[what] = true
		who, known := from[what]
		if !known {
			t.Errorf("%s is built in, and nobody has said whose it is", what)
		}
		if who != ours && !strings.Contains(printed, "\n--- "+who) {
			t.Errorf("%s is from %sand that licence is not printed", what, who)
		}
	}
	directive := regexp.MustCompile(`(?m)^//go:embed (.+)$`)
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			switch slash := filepath.ToSlash(path); {
			case strings.HasSuffix(slash, "_test.go"):
			case strings.HasSuffix(slash, ".go"):
				for _, m := range directive.FindAllStringSubmatch(file(t, path), -1) {
					for _, what := range strings.Fields(m[1]) {
						look(filepath.ToSlash(filepath.Dir(path)) + " " + what)
					}
				}
			case regexp.MustCompile(`\.(woff2?|ttf|otf|json|csv)$`).MatchString(slash) && strings.Contains(slash, "/assets/"):
				look(slash)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for what := range from {
		if !seen[what] {
			t.Errorf("%s is not built in any more", what)
		}
	}
}

func TestPorchsOwnLicenceComesFirst(t *testing.T) {
	own := file(t, "LICENSE")
	if !strings.Contains(own, "GNU AFFERO GENERAL PUBLIC LICENSE") {
		t.Fatal("LICENSE is not the AGPL")
	}
	for release, at := range map[string]string{
		"(unknown: not built by scripts/build.sh)": "https://github.com/denyfirst/porch",
		"v1.2.3": "https://github.com/denyfirst/porch/tree/v1.2.3",
	} {
		if got := Text(release); !strings.HasPrefix(got, "Porch is free software under the GNU Affero General Public License, version 3.\nIts source: "+at+"\n\n"+own+"\n") {
			t.Errorf("%s begins with %.200q", release, got)
		}
	}
}

// Each program prints it, whichever build it is, and does nothing else: no
// file is made, and a flag that would stop a start does not stop it.
func TestEachProgramPrintsTheLicences(t *testing.T) {
	want := Text("v9.9.9")
	for _, build := range []struct{ command, tags string }{{"porchd", ""}, {"porchd", "demo"}, {"porch-scan", ""}} {
		program := filepath.Join(t.TempDir(), build.command)
		if runtime.GOOS == "windows" {
			program += ".exe"
		}
		if out, err := exec.Command("go", "build", "-tags", build.tags, "-ldflags", "-X main.version=v9.9.9", "-o", program, "./cmd/"+build.command).CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", build.command, err, out)
		}
		home := t.TempDir()
		cmd := exec.Command(program, "-licences", "-resolver", "nonsense")
		cmd.Dir, cmd.Env = home, append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+home, "AppData="+home)
		out, err := cmd.Output()
		if err != nil || string(out) != want {
			t.Errorf("%s %s -licences: %v, %d bytes of %d", build.command, build.tags, err, len(out), len(want))
		}
		if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
			t.Errorf("%s -licences left %v behind: %v", build.command, left, err)
		}
	}
}
