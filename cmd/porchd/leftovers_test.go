package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/ociimage"
)

// An installation's directory holds the compose file and the data, and
// nothing the install or an update fetched to check them.
//
// Found on a test server on 2026-10-23: after one install and two updates its
// directory still held the key, the signed list and its signature from the
// install, each update's folder of downloads, the compose file each update
// replaced, and on the server the image each update replaced. Nothing read
// any of them again. The guide's own lines are run here, with the network,
// the signature check and Docker stood in for, and the directory read after.

// standIns are the commands the guide's lines reach beyond the directory
// with. Each is a few lines of sh, first on PATH, so a line run here never
// reaches GitHub, the release key or a real Docker.
var standIns = map[string]string{
	// Writes what -o names, or the URL's last part for -O, with a signed
	// list that names the release the URL does: Porch's, or with
	// PORCH_TEST_LIST another one the same key could have signed.
	"curl": `out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
[ -n "$out" ] || out="${url##*/}"
# A connection that drops: half a file, and an error.
echo "$url" >> "$PORCH_TEST_ASKED"
if [ "$(grep -cxF -- "$url" "$PORCH_TEST_ASKED")" -le "$PORCH_TEST_DROPS" ]; then
  printf 'half of ' > "$out"
  echo 'curl: (56) the connection was dropped' >&2
  exit 56
fi
v=$(printf '%s\n' "$url" | sed -n 's#.*/download/\([^/]*\)/.*#\1#p')
case "$url" in
  */SHA256SUMS)
    case "$PORCH_TEST_LIST" in
      other-product) printf '%064d  keybash_%s_linux_amd64\n%064d  docker-compose.yml\n' 1 "$v" 2 ;;
      longer-name) printf '%064d  porchd_%s_linux_amd64.old\n%064d  docker-compose.yml\n' 1 "$v" 2 ;;
      twice) printf '%064d  porchd_%s_linux_amd64\n%064d  docker-compose.yml\n%064d  docker-compose.yml\n' 1 "$v" 2 3 ;;
      *) printf '%064d  porchd_%s_linux_amd64\n%064d  docker-compose.yml\n' 1 "$v" 2 ;;
    esac > "$out" ;;
  *) printf 'served %s %s\n' "$v" "${url##*/}" > "$out" ;;
esac`,
	// Good only in Porch's namespace, with a key line that trusts the key for
	// it: lines that verified in "file", or wrote the key out for any
	// namespace, install nothing here.
	"ssh-keygen": `f=; n=
while [ $# -gt 0 ]; do case "$1" in -f) f=$2; shift ;; -n) n=$2; shift ;; esac; shift; done
[ "$n" = porch-release@denyfirst.dev ] && grep -q '^releases@denyfirst.dev namespaces="porch-release@denyfirst.dev" ssh-ed25519 ' "$f" &&
  [ "$PORCH_TEST_SIGNATURE" = good ] && { echo 'Good "porch-release@denyfirst.dev" signature'; exit 0; }
echo 'Could not verify signature.' >&2
exit 255`,
	"sha256sum": `[ -f docker-compose.yml ] && { echo 'docker-compose.yml: OK'; exit 0; }
exit 1`,
	"sudo":  `exec "$@"`,
	"sleep": `echo "slept $*" >> "$PORCH_TEST_ASKED"`,
	"docker": `echo "docker $*" >> "$PORCH_TEST_DOCKER"
[ "$*" = "compose up -d" ] && [ "$PORCH_TEST_UP" = fails ] && exit 1
exit 0`,
}

type guideRun struct {
	signature string // "good" or anything else
	up        string // "fails", or anything else for a start that works
	list      string // "", Porch's; or other-product, longer-name, twice
	drops     int    // how many times each download fails before it works
	asked     string // where to write what was downloaded, or "" not to
}

// run runs lines in dir as a pasted block runs: one after another, each
// whether or not the one before it worked. It returns what Docker was asked.
func (g guideRun) run(t *testing.T, dir, lines string) []string {
	t.Helper()
	bin := t.TempDir()
	for name, body := range standIns {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dockerLog := filepath.Join(t.TempDir(), "docker")
	asked := g.asked
	if asked == "" {
		asked = filepath.Join(t.TempDir(), "asked")
	}
	cmd := exec.Command("sh", "-c", lines)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"HOME=" + dir,
		"PORCH_TEST_SIGNATURE=" + g.signature,
		"PORCH_TEST_UP=" + g.up,
		"PORCH_TEST_DOCKER=" + dockerLog,
		"PORCH_TEST_LIST=" + g.list,
		"PORCH_TEST_ASKED=" + asked,
		"PORCH_TEST_DROPS=" + strconv.Itoa(g.drops),
	}
	out, _ := cmd.CombinedOutput()
	t.Logf("%s", out)
	docker, err := os.ReadFile(dockerLog)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(docker)), "\n")
}

// guideBlock is the guide's sh block holding marker, each line as pasted.
func guideBlock(t *testing.T, marker string) string {
	t.Helper()
	var block []string
	in := false
	for _, line := range strings.Split(repoFile(t, "docs/self-host.md"), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case !in && trimmed == "```sh":
			in, block = true, nil
		case in && trimmed == "```":
			in = false
			if body := strings.Join(block, "\n"); strings.Contains(body, marker) {
				return body
			}
		case in:
			block = append(block, trimmed)
		}
	}
	t.Fatalf("docs/self-host.md has no sh block holding %q", marker)
	return ""
}

// named sets the release the guide's lines leave as V=vX.Y.Z.
func named(t *testing.T, block, version string) string {
	t.Helper()
	if !strings.HasPrefix(block, "V=vX.Y.Z\n") {
		t.Fatalf("the block does not start by naming the release:\n%s", block)
	}
	return "V=" + version + strings.TrimPrefix(block, "V=vX.Y.Z")
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func needSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the guide's lines are sh, run on the server")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh to run the guide's lines with")
	}
}

// The prune names every Porch image by the label the image is built with:
// the same words, or a prune that matches nothing and says nothing.
func pruneLine() string {
	label := ociimage.Porch("v0.0.0", "amd64", nil, nil).Labels["org.opencontainers.image.source"]
	return "docker image prune -a -f --filter label=org.opencontainers.image.source=" + label
}

func TestTheInstallKeepsOnlyTheComposeFile(t *testing.T) {
	needSh(t)
	install := named(t, guideBlock(t, "mkdir -p porch && cd porch"), "v9.9.9")

	for _, c := range []struct {
		signature string
		want      []string
	}{
		{"good", []string{"docker-compose.yml"}},
		// Nothing for the next step to start, and nothing else either.
		{"bad", nil},
	} {
		root := t.TempDir()
		if asked := (guideRun{signature: c.signature}).run(t, root, install); asked[0] != "" {
			t.Errorf("signature %s: the install asked Docker %q before its own step", c.signature, asked)
		}
		if got := entries(t, filepath.Join(root, "porch")); !slices.Equal(got, c.want) {
			t.Errorf("signature %s: the installation's directory holds %q, want %q", c.signature, got, c.want)
		}
	}
}

// One key signs every denyfirst product's list, so a good signature over a
// list that names a docker-compose.yml says only that denyfirst signed it.
// The lines install from a list only when it names the compose file and this
// release's porchd exactly once each, as whole lines: another product's list
// that names a compose file of its own and a binary of this version, a list
// that names porchd only inside a longer name, and one that names the compose
// file twice each leave nothing to start, and an update leaves the compose
// file in use as it was.
func TestOnlyPorchsOwnListIsInstalled(t *testing.T) {
	needSh(t)
	install := named(t, guideBlock(t, "mkdir -p porch && cd porch"), "v9.9.9")
	update := named(t, guideBlock(t, `mkdir -p "update-${V}"`), "v9.9.9")
	const inUse = "image: ghcr.io/denyfirst/porch@sha256:aaaa\n"
	for _, list := range []string{"other-product", "longer-name", "twice"} {
		root := t.TempDir()
		(guideRun{signature: "good", list: list}).run(t, root, install)
		if got := entries(t, filepath.Join(root, "porch")); len(got) != 0 {
			t.Errorf("%s: the install kept %q from a list that is not this release's", list, got)
		}

		home := t.TempDir()
		dir := filepath.Join(home, "porch")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(inUse), 0o600); err != nil {
			t.Fatal(err)
		}
		asked := (guideRun{signature: "good", list: list}).run(t, home, update)
		if asked[0] != "" {
			t.Errorf("%s: the update asked Docker %q from a list that is not this release's", list, asked)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml")); err != nil || string(b) != inUse {
			t.Errorf("%s: the compose file in use was replaced from a list that is not this release's", list)
		}
	}

	// And Porch's own list still installs.
	root := t.TempDir()
	(guideRun{signature: "good"}).run(t, root, install)
	if got := entries(t, filepath.Join(root, "porch")); !slices.Equal(got, []string{"docker-compose.yml"}) {
		t.Errorf("Porch's own list did not install: the directory holds %q", got)
	}
}

// A dropped download is tried again, twice more at most, and a good one is
// fetched once. Until 2026-12-22 one dropped connection stopped an install or
// an update that had nothing wrong with it. A download that keeps failing
// leaves half a file behind, and that is refused and removed like any other.
func TestADroppedDownloadIsTriedAgain(t *testing.T) {
	needSh(t)
	install := named(t, guideBlock(t, "mkdir -p porch && cd porch"), "v9.9.9")
	update := named(t, guideBlock(t, `mkdir -p "update-${V}"`), "v9.9.9")
	const inUse = "image: ghcr.io/denyfirst/porch@sha256:aaaa\n"
	const fetched = "served v9.9.9 docker-compose.yml\n"

	for _, c := range []struct{ drops, tries int }{{0, 1}, {1, 2}, {2, 3}, {3, 3}, {9, 3}} {
		works := c.drops < 3
		// What was asked for: three files, each as often as it had to be,
		// with a pause after each try that failed.
		check := func(what, asked string) {
			t.Helper()
			b, err := os.ReadFile(asked)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"docker-compose.yml", "SHA256SUMS", "SHA256SUMS.sig"} {
				if n := strings.Count(string(b), "/download/v9.9.9/"+f+"\n"); n != c.tries {
					t.Errorf("%d drops: the %s asked for %s %d times, want %d", c.drops, what, f, n, c.tries)
				}
			}
			if n := strings.Count(string(b), "slept 2\n"); n != 3*min(c.drops, 3) {
				t.Errorf("%d drops: the %s paused %d times, want %d", c.drops, what, n, 3*min(c.drops, 3))
			}
		}

		root, asked := t.TempDir(), filepath.Join(t.TempDir(), "asked")
		(guideRun{signature: "good", drops: c.drops, asked: asked}).run(t, root, install)
		check("install", asked)
		got := entries(t, filepath.Join(root, "porch"))
		if works && !slices.Equal(got, []string{"docker-compose.yml"}) {
			t.Errorf("%d drops: the install left %q, want the compose file", c.drops, got)
		}
		if !works && len(got) != 0 {
			t.Errorf("%d drops: the install left %q from downloads that never finished", c.drops, got)
		}

		home, asked := t.TempDir(), filepath.Join(t.TempDir(), "asked")
		dir := filepath.Join(home, "porch")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(inUse), 0o600); err != nil {
			t.Fatal(err)
		}
		(guideRun{signature: "good", drops: c.drops, asked: asked}).run(t, home, update)
		check("update", asked)
		want := inUse
		if works {
			want = fetched
		}
		if b, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml")); err != nil || string(b) != want {
			t.Errorf("%d drops: the compose file in use is %q, want %q", c.drops, b, want)
		}
		if got := entries(t, dir); !slices.Equal(got, []string{"docker-compose.yml"}) {
			t.Errorf("%d drops: the update left %q", c.drops, got)
		}
	}

	// The command line's own download, beside the service's.
	scan := named(t, guideBlock(t, `"porch-scan_${V}_${OS}_${A}"`), "v9.9.9")
	root, asked := t.TempDir(), filepath.Join(t.TempDir(), "asked")
	(guideRun{drops: 2, asked: asked}).run(t, root, scan)
	if b, err := os.ReadFile(asked); err != nil || strings.Count(string(b), "/porch-scan_v9.9.9_") != 3 {
		t.Errorf("porch-scan was not asked for a third time after two drops: %q %v", b, err)
	}

	// And where no folder was made, nothing is asked for at all.
	asked = filepath.Join(t.TempDir(), "asked")
	(guideRun{signature: "good", asked: asked}).run(t, t.TempDir(), update)
	if b, err := os.ReadFile(asked); err == nil {
		t.Errorf("run where there is no installation, the update still asked for %q", b)
	}
}

func TestAnUpdateLeavesOnlyTheComposeFileAndTheData(t *testing.T) {
	needSh(t)
	update := named(t, guideBlock(t, `mkdir -p "update-${V}"`), "v9.9.9")
	const inUse = "image: ghcr.io/denyfirst/porch@sha256:aaaa\n"
	// installation makes one where the install puts it, ~/porch, and returns
	// the home folder the lines are pasted in, and the installation.
	installation := func(t *testing.T) (string, string) {
		home := t.TempDir()
		dir := filepath.Join(home, "porch")
		if err := os.MkdirAll(filepath.Join(dir, "porch-data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(inUse), 0o600); err != nil {
			t.Fatal(err)
		}
		return home, dir
	}
	compose := func(t *testing.T, dir string) string {
		b, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	t.Run("verified and started", func(t *testing.T) {
		home, dir := installation(t)
		asked := guideRun{signature: "good"}.run(t, home, update)
		if got := compose(t, dir); got != "served v9.9.9 docker-compose.yml\n" {
			t.Errorf("the compose file in use is %q, want v9.9.9's", got)
		}
		if got, want := entries(t, dir), []string{"docker-compose.yml", "porch-data"}; !slices.Equal(got, want) {
			t.Errorf("after the update the directory holds %q, want %q", got, want)
		}
		// The images go only once the new one runs, so the one in use is
		// never among them.
		if want := []string{"docker compose up -d", pruneLine()}; !slices.Equal(asked, want) {
			t.Errorf("Docker was asked %q, want %q", asked, want)
		}
	})

	t.Run("not verified", func(t *testing.T) {
		home, dir := installation(t)
		asked := guideRun{signature: "bad"}.run(t, home, update)
		if got := compose(t, dir); got != inUse {
			t.Errorf("a release that did not verify replaced the compose file in use with %q", got)
		}
		if got, want := entries(t, dir), []string{"docker-compose.yml", "porch-data"}; !slices.Equal(got, want) {
			t.Errorf("a download that did not verify left %q, want %q", got, want)
		}
		if asked[0] != "" {
			t.Errorf("a release that did not verify asked Docker %q", asked)
		}
	})

	// A start that fails removes nothing: the folder stays for the lines to be
	// run again, and no image goes while the new one has not started.
	t.Run("verified and not started", func(t *testing.T) {
		home, dir := installation(t)
		asked := guideRun{signature: "good", up: "fails"}.run(t, home, update)
		if got, want := entries(t, dir), []string{"docker-compose.yml", "porch-data", "update-v9.9.9"}; !slices.Equal(got, want) {
			t.Errorf("after a start that failed the directory holds %q, want %q", got, want)
		}
		if want := []string{"docker compose up -d"}; !slices.Equal(asked, want) {
			t.Errorf("after a start that failed Docker was asked %q, want only %q", asked, want)
		}
	})

	t.Run("run somewhere else", func(t *testing.T) {
		dir := t.TempDir()
		asked := guideRun{signature: "good"}.run(t, dir, update)
		if got := entries(t, dir); len(got) != 0 {
			t.Errorf("run where there is no compose file, the lines wrote %q", got)
		}
		if asked[0] != "" {
			t.Errorf("run where there is no compose file, the lines asked Docker %q", asked)
		}
	})

	// Pasted in another project's folder, with no ~/porch: its compose file
	// is not Porch's, so nothing is fetched, written or started (reported on
	// 2026-11-30, when the lines were run from the wrong folder).
	t.Run("run in another project's folder", func(t *testing.T) {
		dir := t.TempDir()
		const theirs = "image: example.org/somebody-else:1\n"
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		asked := guideRun{signature: "good"}.run(t, dir, update)
		if got := compose(t, dir); got != theirs {
			t.Errorf("another project's compose file became %q", got)
		}
		if got := entries(t, dir); !slices.Equal(got, []string{"docker-compose.yml"}) {
			t.Errorf("in another project's folder the lines left %q", got)
		}
		if asked[0] != "" {
			t.Errorf("in another project's folder the lines asked Docker %q", asked)
		}
	})

	// An installation somewhere other than ~/porch, with the lines pasted in
	// it, is updated there.
	t.Run("run in an installation elsewhere", func(t *testing.T) {
		_, dir := installation(t)
		asked := guideRun{signature: "good"}.run(t, dir, update)
		if got := compose(t, dir); got != "served v9.9.9 docker-compose.yml\n" {
			t.Errorf("the compose file in use is %q, want v9.9.9's", got)
		}
		if want := []string{"docker compose up -d", pruneLine()}; !slices.Equal(asked, want) {
			t.Errorf("Docker was asked %q, want %q", asked, want)
		}
	})
}

// What earlier versions of the lines left is removed by the guide's own
// lines, and nothing beside it.
func TestWhatEarlierLinesLeftIsRemoved(t *testing.T) {
	needSh(t)
	tidy := guideBlock(t, "docker-compose.yml.before-v*")
	home := t.TempDir()
	dir := filepath.Join(home, "porch")
	for _, name := range []string{
		"docker-compose.yml", "docker-compose.yml.before-v0.30.1", "docker-compose.yml.before-v0.31.0",
		"allowed_signers", "SHA256SUMS", "SHA256SUMS.sig", "update-v0.31.0/SHA256SUMS", "porch-data/secret",
		"docker-compose.override.yml",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		body := name
		if name == "docker-compose.yml" {
			body = "image: ghcr.io/denyfirst/porch@sha256:aaaa\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	asked := guideRun{}.run(t, home, tidy)
	if got, want := entries(t, dir), []string{"docker-compose.override.yml", "docker-compose.yml", "porch-data"}; !slices.Equal(got, want) {
		t.Errorf("after the tidy the directory holds %q, want %q", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "porch-data", "secret")); err != nil || string(b) != "porch-data/secret" {
		t.Errorf("the tidy touched the data directory: %q %v", b, err)
	}
	if want := []string{pruneLine()}; !slices.Equal(asked, want) {
		t.Errorf("Docker was asked %q, want %q", asked, want)
	}

	// Pasted in another project's folder, they remove nothing of its.
	other := t.TempDir()
	for _, name := range []string{"docker-compose.yml", "allowed_signers", "SHA256SUMS", "SHA256SUMS.sig"} {
		if err := os.WriteFile(filepath.Join(other, name), []byte("theirs"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	guideRun{}.run(t, other, tidy)
	if got := entries(t, other); len(got) != 4 {
		t.Errorf("in another project's folder the tidy left only %q", got)
	}
}
