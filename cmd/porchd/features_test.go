package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// docs/features.md lists every page, API path and command-line flag, so that
// reorganising the pages cannot lose one without a line in the same change
// saying so. A feature nothing links to any more fails no other test: the
// page that held it renders, the API answers, and the thing is simply gone.

// featureSections reads docs/features.md: for each "## " heading, the first
// backticked token of every bullet under it, and the backticked test names
// anywhere in it.
func featureSections(t *testing.T) (map[string][]string, map[string][]string) {
	t.Helper()
	items := map[string][]string{}
	tests := map[string][]string{}
	section := ""
	bullet := regexp.MustCompile("^- `([^`]+)`")
	named := regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
	for _, line := range strings.Split(repoFile(t, "docs/features.md"), "\n") {
		if strings.HasPrefix(line, "## ") {
			section = strings.TrimPrefix(line, "## ")
			continue
		}
		if section == "" {
			continue
		}
		if m := bullet.FindStringSubmatch(line); m != nil {
			items[section] = append(items[section], m[1])
		}
		for _, m := range named.FindAllStringSubmatch(line, -1) {
			tests[section] = append(tests[section], m[1])
		}
	}
	return items, tests
}

// sourceFiles is every Go file under internal/ and cmd/ that is not a test,
// by path from the repository root.
func sourceFiles(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{"internal", "cmd"} {
		root := filepath.Join("..", "..", dir)
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(filepath.Join("..", ".."), path)
			out[filepath.ToSlash(rel)] = string(body)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func set(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		out[v] = true
	}
	return out
}

func compare(t *testing.T, what string, listed []string, found map[string]bool) {
	t.Helper()
	inList := set(listed)
	if len(inList) != len(listed) {
		t.Errorf("docs/features.md lists a %s twice", what)
	}
	var missing, gone []string
	for v := range found {
		if !inList[v] {
			missing = append(missing, v)
		}
	}
	for v := range inList {
		if !found[v] {
			gone = append(gone, v)
		}
	}
	sort.Strings(missing)
	sort.Strings(gone)
	for _, v := range missing {
		t.Errorf("the code has the %s %s, and docs/features.md does not list it", what, v)
	}
	for _, v := range gone {
		t.Errorf("docs/features.md lists the %s %s, and the code no longer has it", what, v)
	}
}

func TestEveryRouteAndFlagIsListed(t *testing.T) {
	src := sourceFiles(t)
	items, _ := featureSections(t)

	// Pages: the web package's page, file and redirect tables, the pages it
	// renders and the plain files it serves, and the two paths it names as
	// constants.
	pages := map[string]bool{}
	pageForms := []*regexp.Regexp{
		regexp.MustCompile(`(?m)^\s+"(/[a-z0-9/._-]*)":\s`),
		regexp.MustCompile(`(?m)^\s+\{"(/[a-z0-9/._-]*)", "`),
		regexp.MustCompile(`(?:rendered|plain|pages|moved)\["(/[a-z0-9/._-]*)"\]`),
		regexp.MustCompile(`(?m)^const (?:SecurityTxtPath|FontPath)\s*=\s*"([^"]+)"`),
	}
	for path, body := range src {
		if !strings.HasPrefix(path, "internal/web/") {
			continue
		}
		for _, form := range pageForms {
			for _, m := range form.FindAllStringSubmatch(body, -1) {
				pages[m[1]] = true
			}
		}
	}
	if len(pages) < 30 {
		t.Fatalf("found %d pages in internal/web; the patterns no longer match how pages are declared", len(pages))
	}
	compare(t, "page", items["Pages"], pages)

	// The API: every /api/v1/ path named anywhere, and the paths in the API's
	// own route table that sit outside it.
	api := map[string]bool{}
	for _, body := range src {
		for _, m := range regexp.MustCompile(`"(/api/v1/[a-z0-9/_-]*)"`).FindAllStringSubmatch(body, -1) {
			api[m[1]] = true
		}
	}
	for _, m := range regexp.MustCompile(`\{http\.Method[A-Za-z]+, "(/[^"]*)"`).FindAllStringSubmatch(src["internal/httpapi/httpapi.go"], -1) {
		api[m[1]] = true
	}
	if len(api) < 20 {
		t.Fatalf("found %d API paths; the patterns no longer match how routes are declared", len(api))
	}
	compare(t, "API path", items["API"], api)

	// Each command's flags.
	flagForm := regexp.MustCompile(`flag\.(?:Bool|String|Int|Int64|Uint|Duration|Var|Func|Float64|TextVar|BoolFunc)\("([a-z0-9-]+)"`)
	for _, cmd := range []string{"porchd", "porch-scan"} {
		flags := map[string]bool{}
		for path, body := range src {
			if !strings.HasPrefix(path, "cmd/"+cmd+"/") {
				continue
			}
			for _, m := range flagForm.FindAllStringSubmatch(body, -1) {
				flags["-"+m[1]] = true
			}
		}
		if len(flags) < 10 {
			t.Fatalf("found %d flags in cmd/%s; the pattern no longer matches how flags are declared", len(flags), cmd)
		}
		compare(t, cmd+" flag", items[cmd+" flags"], flags)
	}
}

func TestEveryFeatureNamesATestThatExists(t *testing.T) {
	const section = "What the pages and checks do"
	items, tests := featureSections(t)
	if len(tests[section]) < 20 {
		t.Fatalf("docs/features.md names %d tests under %q", len(tests[section]), section)
	}
	// Every bullet there names at least one test.
	body := repoFile(t, "docs/features.md")
	part := body[strings.Index(body, "## "+section):]
	for _, entry := range strings.Split(part, "\n- ")[1:] {
		if !strings.Contains(entry, "`Test") {
			t.Errorf("a feature names no test: %q", strings.SplitN(entry, "\n", 2)[0])
		}
	}
	_ = items

	defined := map[string]bool{}
	form := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range form.FindAllStringSubmatch(string(b), -1) {
			defined[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range tests[section] {
		if !defined[name] {
			t.Errorf("docs/features.md names %s, and no test has that name", name)
		}
	}
}
