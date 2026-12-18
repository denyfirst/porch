package web

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// listedPages is the first backticked path of every bullet under "## Pages"
// in docs/features.md.
func listedPages(t *testing.T) map[string]bool {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "docs", "features.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	start := strings.Index(text, "\n## Pages\n")
	if start < 0 {
		t.Fatal("docs/features.md has no Pages section")
	}
	section := text[start+len("\n## Pages\n"):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	out := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^- `(/[^`]*)`").FindAllStringSubmatch(section, -1) {
		out[m[1]] = true
	}
	return out
}

// Every path this build serves, from the tables serve answers from, is in
// docs/features.md. docs/features.md's own test reads the paths written in
// the source; this reads the ones the running package actually has, so a path
// put together at startup, such as a check's own page, cannot be missing from
// the list either. Run in both builds: CI tests this package with and without
// the demo tag.
func TestEveryServedPathIsListed(t *testing.T) {
	listed := listedPages(t)
	var missing []string
	for _, table := range []map[string]bool{
		keys(rendered), keys(plain), keys(files), keys(moved), keys(standingIn),
	} {
		for path := range table {
			if !listed[path] {
				missing = append(missing, path)
			}
		}
	}
	sort.Strings(missing)
	for _, path := range missing {
		t.Errorf("this build serves %s, and docs/features.md does not list it", path)
	}
	if len(rendered) < 5 {
		t.Fatalf("only %d rendered pages; the tables are not what serve reads", len(rendered))
	}
}

func keys[V any](m map[string]V) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}
