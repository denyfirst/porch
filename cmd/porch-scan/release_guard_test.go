package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// These read the workflows and scripts that make a release, for what running
// them cannot show. The scripts are run by scripts/test-*.sh, which CI calls;
// a workflow runs on GitHub alone, once per release, so what holds one is
// checked in its text.

// job is one job of a workflow, by name, with its lines.
type job struct {
	name  string
	lines []string
}

// code is the job without its comments: what runs.
func (j job) code() string { return withoutComments(j.lines) }

func withoutComments(lines []string) string {
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

func releaseFile(t *testing.T, path string) []string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
}

func workflowJobs(t *testing.T, path string) []job {
	t.Helper()
	lines := releaseFile(t, path)
	start := slices.Index(lines, "jobs:")
	if start < 0 {
		t.Fatalf("%s has no jobs", path)
	}
	top := regexp.MustCompile(`^ {2}([A-Za-z0-9_-]+):\s*$`)
	var jobs []job
	for _, line := range lines[start+1:] {
		if m := top.FindStringSubmatch(line); m != nil {
			jobs = append(jobs, job{name: m[1]})
			continue
		}
		if len(jobs) > 0 {
			jobs[len(jobs)-1].lines = append(jobs[len(jobs)-1].lines, line)
		}
	}
	if len(jobs) == 0 {
		t.Fatalf("%s has no jobs this test can read", path)
	}
	return jobs
}

func everyWorkflow(t *testing.T) []string {
	t.Helper()
	found, err := filepath.Glob("../../.github/workflows/*.y*ml")
	if err != nil || len(found) == 0 {
		t.Fatalf("no workflows were found, so this test checks nothing (%v)", err)
	}
	paths := make([]string, 0, len(found))
	for _, path := range found {
		paths = append(paths, ".github/workflows/"+filepath.Base(path))
	}
	return paths
}

var releaseWorkflows = []string{
	".github/workflows/build-release.yml",
	".github/workflows/reproduce.yml",
}

// The tag is checked before anything is built from it, by main's copy of the
// check, in a job that holds no token.
//
// Until 2026-12-22 nothing asked who had made the tag. The check is main's
// because a tag must not bring the script that decides whether it is trusted,
// and it is alone in its job because main's code run beside the build could
// change what is built, or use the build's token to stage it.
func TestTheTagIsCheckedInAJobWithNothingToTake(t *testing.T) {
	for _, path := range releaseWorkflows {
		jobs := workflowJobs(t, path)
		at := slices.IndexFunc(jobs, func(j job) bool { return j.name == "tag" })
		if at < 0 {
			t.Errorf("%s has no job that checks the tag", path)
			continue
		}
		tag := jobs[at]
		if !slices.Contains(tag.lines, "    permissions: {}") {
			t.Errorf("%s: the job that runs main's code on the tag holds a token", path)
		}
		if strings.Contains(tag.code(), "github.token") || strings.Contains(tag.code(), "secrets.") {
			t.Errorf("%s: the job that runs main's code on the tag is handed a credential", path)
		}
		if regexp.MustCompile(`(?m)^\s*(- )?(if|continue-on-error):`).MatchString(tag.code()) {
			t.Errorf("%s: the tag is checked only on a condition, or a refusal does not stop the job", path)
		}
		for _, line := range []string{
			`          git show refs/remotes/origin/main:scripts/check-release-tag.sh >"${RUNNER_TEMP}/check-release-tag.sh"`,
			`          sh "${RUNNER_TEMP}/check-release-tag.sh" "${TAG}" refs/remotes/origin/main`,
			`          printf 'commit=%s\n' "$(git rev-parse "refs/tags/${TAG}^{commit}")" >>"${GITHUB_OUTPUT}"`,
			`      commit: ${{ steps.check.outputs.commit }}`,
		} {
			if !slices.Contains(tag.lines, line) {
				t.Errorf("%s: the tag job no longer has the line\n%s", path, line)
			}
		}

		// Every other job waits for that answer, works on the commit it was
		// about, and takes nothing from main. The key file is the exception:
		// it is compared with the tag's own, and nothing runs it.
		if len(jobs) < 2 {
			t.Errorf("%s has no job but the one that checks the tag", path)
		}
		for _, j := range jobs {
			if j.name == "tag" {
				continue
			}
			if !slices.Contains(j.lines, "    needs: tag") {
				t.Errorf("%s: job %s does not wait for the tag to be checked", path, j.name)
			}
			code := strings.ReplaceAll(j.code(), "/main/.allowed_signers", "")
			if m := regexp.MustCompile(`origin/main|heads/main|/main/|origin main\b`).FindString(code); m != "" {
				t.Errorf("%s: job %s takes something from main (%q)", path, j.name, m)
			}
			if !slices.Contains(j.lines, "          CHECKED: ${{ needs.tag.outputs.commit }}") ||
				!slices.Contains(j.lines, `          if [ "$(git rev-parse HEAD)" != "${CHECKED}" ]; then`) {
				t.Errorf("%s: job %s does not hold itself to the commit whose tag was checked", path, j.name)
			}
			if regexp.MustCompile(`(?m)^ {4}(if|continue-on-error):`).MatchString(j.code()) {
				t.Errorf("%s: job %s may run when the tag was refused", path, j.name)
			}
		}
	}
}

// A tag's characters are checked before its pattern.
//
// grep matches line by line, so a name holding a line break passes a pattern
// for the whole line on its first line alone, and the rest of it goes into
// the commands that follow.
func TestATagsCharactersAreCheckedBeforeItsPattern(t *testing.T) {
	const guard = `'' | *[!A-Za-z0-9.-]*)`
	const pattern = `grep -Eqx 'v[0-9]+`
	matched := 0
	for _, path := range everyWorkflow(t) {
		for _, j := range workflowJobs(t, path) {
			for i, before := 0, strings.Split(j.code(), pattern); i < len(before)-1; i++ {
				matched++
				if !strings.Contains(before[i], guard) {
					t.Errorf("%s: job %s matches a tag line by line without refusing other characters first", path, j.name)
				}
			}
		}
	}
	if matched < 4 {
		t.Errorf("%d places match a tag's name; both jobs of both release workflows do", matched)
	}
}

// The machine that holds the key runs the tag's files and nothing else.
//
// main is fetched there for its signers and its history. A commit landed
// after the tag is not code anybody read for this release, and running it
// beside the key would hand it the one thing the split between building and
// signing keeps apart.
func TestOnlyTheTagsOwnFilesRunWhereTheKeyIs(t *testing.T) {
	lines := releaseFile(t, "scripts/release.ps1")
	script := withoutComments(lines)

	if strings.Contains(script, "origin/main:") {
		t.Error("release.ps1 reads a file of main")
	}
	order := []string{
		"Assert-TagCheckout 'before anything runs'",
		"& $bash.Source scripts/check-release-tag.sh $Tag refs/remotes/origin/main",
		"gh release download $Tag",
		`& $bash.Source scripts/check-release-list.sh "dist/$Tag" $Tag`,
		"Assert-TagCheckout 'after the checks, before the rebuild'",
		"& $bash.Source $buildScript $Tag 'dist-local'",
		"ssh-keygen -Y sign",
	}
	last := -1
	for _, step := range order {
		if n := strings.Count(script, step); n != 1 {
			t.Errorf("release.ps1 has %q %d times; it is asked for once", step, n)
			continue
		}
		at := strings.Index(script, step)
		if at < last {
			t.Errorf("release.ps1 reaches %q too early", step)
		}
		last = at
	}

	// Files git does not track are built as readily as those it does, and
	// `git diff` does not see them. Nor does `git status` say anything of one
	// .gitignore hides, unless it is asked to.
	if !strings.Contains(script, "git -c core.fsmonitor=false status --porcelain --untracked-files=all --ignored=matching)") {
		t.Error("release.ps1 does not see every file added to the checkout")
	}
	// Nor of a changed file the checkout's index says not to look at. So the
	// question is asked with an index of its own, out of the commit, and the
	// checkout's is back before anything else runs.
	own, read, asked, back := strings.Index(script, "$env:GIT_INDEX_FILE = $index"), strings.Index(script, "git read-tree HEAD"),
		strings.Index(script, "status --porcelain"), strings.Index(script, "Remove-Item Env:GIT_INDEX_FILE")
	if own < 0 || read < own || asked < read || back < asked {
		t.Error("release.ps1 asks git for changes with the checkout's own index, which can hide one")
	}
	if !strings.Contains(script, `-cnotmatch '^!! (dist/|dist-local/|NOTES\.md|\.vscode/|\.idea/)$'`) {
		t.Error("release.ps1 passes over other files than the five it may")
	}

	// Each stop was taken out once to see that a case in the test fails. A new
	// one is tried the same way, and the number in the test's header with it: on
	// 26 December 2026, 23 of the 26 could go and nothing noticed.
	stops := regexp.MustCompile(`\bthrow `).FindAllString(withoutComments(releaseFile(t, "scripts/release.ps1")), -1)
	tried := strings.Join(releaseFile(t, "scripts/test-release-script.sh"), "\n")
	if want := fmt.Sprintf("# Each of the %d stops of release.ps1 was taken out once", len(stops)); !strings.Contains(tried, want) {
		t.Errorf("release.ps1 has %d stops, and scripts/test-release-script.sh does not say that it tried so many", len(stops))
	}

	// The comparison is not an option. The word is accepted because notes
	// written before 2026-12-22 still have it, and read by nothing.
	if n := strings.Count(script, "$Compare"); n != 1 || !strings.Contains(script, "[switch]$Compare") {
		t.Errorf("release.ps1 names $Compare %d times; it is declared and never asked about", n)
	}
}

// A build uses the Go and the modules go.mod names, whatever is installed and
// however the machine is set.
//
// Left to itself a newer Go builds with itself, and a go.work file, which
// .gitignore hides from git status, points the build at other copies of the
// modules. Either changes every byte. scripts/test-build.sh builds with these
// and the machine's other settings in the way.
func TestABuildUsesOnlyWhatGoModNames(t *testing.T) {
	script := withoutComments(releaseFile(t, "scripts/build.sh"))
	const toolchain = `GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod)"`
	const export = "export GOTOOLCHAIN GOENV=off GOWORK=off CGO_ENABLED=0"
	set, exported, first := strings.Index(script, toolchain), strings.Index(script, export), strings.Index(script, "go build")
	if set < 0 || exported < set || first < exported {
		t.Error("build.sh builds before it settles which Go and which modules it builds with")
	}
	// And that what go fetches is checked, whatever the machine is set to.
	const checked = "export GOSUMDB=sum.golang.org GONOSUMDB='' GOPRIVATE='' GONOPROXY='' GOINSECURE=''"
	if at := strings.Index(script, checked); at < 0 || first < at {
		t.Error("build.sh leaves it to the machine whether Go's checksum database is asked")
	}
	for _, path := range releaseWorkflows {
		if !strings.Contains(strings.Join(releaseFile(t, path), "\n"),
			`echo "GOTOOLCHAIN=go$(sed -n 's/^go //p' go.mod)" >> "$GITHUB_ENV"`) {
			t.Errorf("%s does not hold its other Go commands to go.mod's version", path)
		}
	}
}

// Every published file is looked at, not only those the list names.
func TestTheReproductionReadsEveryPublishedFile(t *testing.T) {
	jobs := workflowJobs(t, ".github/workflows/reproduce.yml")
	at := slices.IndexFunc(jobs, func(j job) bool { return j.name == "reproduce" })
	if at < 0 {
		t.Fatal("reproduce.yml has no job called reproduce")
	}
	code := jobs[at].code()
	download := strings.Index(code, `gh release download "${TAG}" --dir published --clobber`)
	list := strings.Index(code, `sh scripts/check-release-list.sh published "${TAG}"`)
	build := strings.Index(code, `./scripts/build.sh "${TAG}" rebuilt`)
	if download < 0 || list < download || build < list {
		t.Error("the reproduction does not hold everything it downloads to the list before it builds")
	}
	if strings.Contains(code, "--pattern") {
		t.Error("the reproduction downloads only the files it already knows, so one added to a release is never seen")
	}
}

// No workflow runs on whatever GitHub calls latest today.
//
// The name is moved without a commit here: v0.49.3 was built on ubuntu-26.04
// while this repository still said what it had said for months.
func TestEveryRunnerIsNamedByItsVersion(t *testing.T) {
	runner := regexp.MustCompile(`(?m)^\s*(?:-\s+)?runs-on:\s*(\S.*)$`)
	for _, path := range everyWorkflow(t) {
		code := withoutComments(releaseFile(t, path))
		if strings.Contains(code, "-latest") {
			t.Errorf("%s names a machine by \"latest\"", path)
		}
		found := runner.FindAllStringSubmatch(code, -1)
		if len(found) != len(workflowJobs(t, path)) {
			t.Errorf("%s has %d jobs and names %d machines", path, len(workflowJobs(t, path)), len(found))
		}
		for _, m := range found {
			if !regexp.MustCompile(`^[a-z]+-\d+(\.\d+)?$`).MatchString(m[1]) {
				t.Errorf("%s runs on %q, which is not a version", path, m[1])
			}
		}
	}
}

// A workflow starts with no permission, and each job asks for its own.
func TestEveryWorkflowStartsWithNoPermission(t *testing.T) {
	for _, path := range everyWorkflow(t) {
		if !slices.Contains(releaseFile(t, path), "permissions: {}") {
			t.Errorf("%s does not begin with no permission", path)
		}
		for _, j := range workflowJobs(t, path) {
			if !regexp.MustCompile(`(?m)^ {4}permissions:`).MatchString(j.code()) {
				t.Errorf("%s: job %s does not say what it may do", path, j.name)
			}
		}
	}
}

// A pull request's commits are checked against the keys main lists.
//
// Read from the pull request, the list passed a commit signed by a key that
// the same pull request had added to it.
func TestAPullRequestCannotBringItsOwnSigner(t *testing.T) {
	jobs := workflowJobs(t, ".github/workflows/ci.yml")
	at := slices.IndexFunc(jobs, func(j job) bool { return j.name == "commit-signatures" })
	if at < 0 {
		t.Fatal("ci.yml has no job that checks a pull request's signatures")
	}
	code := jobs[at].code()
	for _, part := range []string{
		`git update-ref refs/base "${parents[1]}"`,
		`git show refs/base:.github/commit-signers > "${signers}"`,
		`git config gpg.ssh.allowedSignersFile "${signers}"`,
		`git rev-list refs/base..refs/head`,
		`if [ "${checked}" -eq 0 ]; then`,
	} {
		if !strings.Contains(code, part) {
			t.Errorf("the job that checks signatures no longer has %q", part)
		}
	}
	if strings.Contains(code, "git checkout") {
		t.Error("the job that checks signatures checks the pull request out, and could read its list")
	}
}

// Every script that tests a release script is run by CI.
func TestTheReleaseChecksAreRunByCI(t *testing.T) {
	found, err := filepath.Glob("../../scripts/test-*.sh")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) < 7 {
		t.Fatalf("%d scripts test the release; there are seven", len(found))
	}
	code := ciJob(t, "build-command").code()
	for _, path := range found {
		if !runsScript(code, filepath.Base(path)) {
			t.Errorf("CI does not run %s", filepath.Base(path))
		}
	}
}

func ciJob(t *testing.T, name string) job {
	t.Helper()
	jobs := workflowJobs(t, ".github/workflows/ci.yml")
	at := slices.IndexFunc(jobs, func(j job) bool { return j.name == name })
	if at < 0 {
		t.Fatalf("ci.yml has no job %s", name)
	}
	return jobs[at]
}

// runsScript says whether a job runs a script as a command of its own, whose
// failure ends the step.
func runsScript(code, name string) bool {
	return regexp.MustCompile(`(?m)^ {10}sh scripts/` + regexp.QuoteMeta(name) + `( "\$\{RUNNER_TEMP\}/sums")?$`).MatchString(code)
}

// What signs a release is tried on Windows, where it is signed, and Windows
// has to build the files Linux built.
//
// The maintainer signs only if a rebuild on Windows matches the workflow's
// build on Linux, so a change that breaks either is one nobody can release.
func TestAReleaseIsTriedWhereItIsSigned(t *testing.T) {
	windows := ciJob(t, "release-windows")
	code := windows.code()
	if !regexp.MustCompile(`(?m)^ {4}runs-on: windows-\d+$`).MatchString(code) {
		t.Error("the job that tries a release on Windows does not run there")
	}
	for _, script := range []string{"test-release-list.sh", "test-release-script.sh", "test-publish-block.sh", "test-tag-push.sh", "test-main-checks.sh", "test-build.sh"} {
		if !runsScript(code, script) {
			t.Errorf("%s is not run on Windows", script)
		}
	}
	if !slices.Contains(windows.lines, "    needs: build-command") ||
		!strings.Contains(code, "LINUX: ${{ needs.build-command.outputs.sums }}") ||
		!strings.Contains(code, `if [ "${have}" != "${LINUX}" ]; then`) {
		t.Error("what Windows builds is not compared with what Linux built")
	}
	if !strings.Contains(ciJob(t, "build-command").code(), `echo "sums=$(sha256sum < "${RUNNER_TEMP}/sums" | cut -d' ' -f1)" >> "${GITHUB_OUTPUT}"`) {
		t.Error("the Linux build does not hand its list to the Windows one")
	}
	if regexp.MustCompile(`(?m)^\s*(- )?(if|continue-on-error):`).MatchString(code) {
		t.Error("the Windows job runs only on a condition, or may fail without failing")
	}
}
