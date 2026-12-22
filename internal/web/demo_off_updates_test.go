//go:build !demo

package web

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/ociimage"
	"github.com/denyfirst/porch/internal/updates"
)

// jsConst reads one string constant from app.js.
func jsConst(t *testing.T, src, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^const ` + name + ` = "([^"\\]*)";$`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("app.js has no constant %s", name)
	}
	return m[1]
}

// The commands the banner shows check a release with the key strangers use:
// the line in .allowed_signers, the key porchd verifies the list with, and
// the fingerprint the page prints beside it, all one key. A page that wrote
// a second key into the commands would have the server trust whoever held
// it, and nothing else would notice.
func TestTheUpdateCommandsCarryTheReleaseKey(t *testing.T) {
	body, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)

	signers, err := os.ReadFile(filepath.Join("..", "..", ".allowed_signers"))
	if err != nil {
		t.Fatal(err)
	}
	// The principal, the key's type and the key, without the options: the
	// commands add the namespace for each release themselves
	// (TestTheUpdateCommandsVerifyInTheReleasesNamespace).
	var line []string
	for _, l := range strings.Split(string(signers), "\n") {
		if f := strings.Fields(l); len(f) >= 4 && f[0] == "releases@denyfirst.dev" && f[2] == "ssh-ed25519" {
			line = []string{f[0], f[2], f[3]}
		}
	}
	if line == nil {
		t.Fatal(".allowed_signers names no release key")
	}

	if got, want := jsConst(t, src, "RELEASE_SIGNER"), strings.Join(line, " "); got != want {
		t.Errorf("the commands write %q to allowed_signers; .allowed_signers says %q", got, want)
	}
	if line[2] != updates.ReleaseKey {
		t.Error("porchd verifies with a key that is not the one in .allowed_signers")
	}

	blob, err := base64.StdEncoding.DecodeString(line[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(blob)
	if got, want := jsConst(t, src, "RELEASE_FINGERPRINT"), "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]); got != want {
		t.Errorf("the page prints the release key as %s; it is %s", got, want)
	}
}

// The version is the one thing the page takes from the answer, and it is
// used only once it reads as a release name: the commands are not built for
// anything else, and the banner shows them only for a version so read.
func TestTheBannerUsesOnlyAVersionThatIsAReleaseName(t *testing.T) {
	body, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	for _, want := range []string{
		`const RELEASE_NAME = /^v\d{1,4}\.\d{1,4}\.\d{1,4}$/;`,
		"if (!RELEASE_NAME.test(version)) return null;",
		`const latest = typeof d.latest === "string" && RELEASE_NAME.test(d.latest) ? d.latest : "";`,
		"const lines = state.newer ? updateCommands(state.latest) : null;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer has %s", want)
		}
	}

	// Each line runs whether or not the one before it worked, so the compose
	// file in use is replaced only on the line that verifies first, and the
	// files are fetched into a folder of their own, never beside it.
	cmds := src[strings.Index(src, "function updateCommands("):strings.Index(src, "function drawCommands(")]
	if strings.Count(cmds, `C("cp"), " " + dir + "/docker-compose.yml docker-compose.yml "`) != 1 ||
		!strings.Contains(cmds, `[C("if"), " ", C("ssh-keygen")`) {
		t.Error("the compose file in use can be replaced outside the line that verifies it")
	}
	if !strings.Contains(cmds, `S("\"" + dir + "/${f}\"")`) || strings.Contains(cmds, `"-fsSLO"`) {
		t.Error("the download writes beside the compose file in use rather than into its own folder")
	}
	if !strings.Contains(cmds, `C("awk"), " ", F("-v"), " v=", S("'" + version + "'"), " ", S(RELEASE_LIST_CHECK)`) {
		t.Error("the commands do not check the signed list is this version's and Porch's, so an older release or another product's signed list could be installed")
	}
}

// The commands leave nothing behind, as the guide's do: the folder and every
// Porch image no container uses go once the new version has started, and a
// download that did not verify goes too. The guide's lines are run in
// cmd/porchd (TestAnUpdateLeavesOnlyTheComposeFileAndTheData); these are
// the page's, read in order.
func TestTheUpdateCommandsLeaveNothingBehind(t *testing.T) {
	body, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(body)
	cmds := src[strings.Index(src, "function updateCommands("):strings.Index(src, "function drawCommands(")]

	if label := ociimage.Porch("v0.0.0", "amd64", nil, nil).Labels["org.opencontainers.image.source"]; jsConst(t, src, "RELEASE_LABEL") != "org.opencontainers.image.source="+label {
		t.Errorf("the commands prune by %q; the image carries the source label %q", jsConst(t, src, "RELEASE_LABEL"), label)
	}
	if strings.Contains(cmds, "before-") {
		t.Error("the commands keep the compose file they replace")
	}

	// In this order, each only once the one before it worked, all inside the
	// branch that verified.
	order := []string{
		`C("then")`,
		`C("cp"), " " + dir + "/docker-compose.yml docker-compose.yml ", O("&&")`,
		`C("sudo"), " ", C("docker"), " compose up ", F("-d"), " ", O("&&")`,
		`C("rm"), " ", F("-r"), " " + dir + " ", O("&&")`,
		`C("sudo"), " ", C("docker"), " image prune ", F("-a"), " ", F("-f"), " ", F("--filter"), " label=" + RELEASE_LABEL, O(";")`,
		`C("else"), " ", C("rm"), " ", F("-rf"), " " + dir, O(";")`,
		`C("fi")`,
	}
	at := 0
	for _, piece := range order {
		i := strings.Index(cmds[at:], piece)
		if i < 0 {
			t.Fatalf("the commands do not have, in its place, %s", piece)
		}
		at += i + len(piece)
	}
}

// Each check's page and the Overview carry the banner, hidden until the
// script has a reason to show it, and This installation carries the Updates
// part, with the daily check off until the page has read the choice, and says
// how an update is installed while there is none to install.
func TestTheUpdatePartsAreOnTheirPages(t *testing.T) {
	// The notice and its commands are on each check's page and on the
	// Overview, where an installation opens since New check went in v0.49.0.
	for _, path := range []string{"/check/tls", "/overview"} {
		page := workspaceWith(t, path)
		for _, want := range []string{`id="update-banner" role="status" hidden`, `id="update-commands"`, `data-copy="update-commands"`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s has no %s", path, want)
			}
		}
	}
	if !strings.Contains(script(t), `go.href = "/overview";`) {
		t.Error("This installation does not send a newer release's reader to the Overview for its commands")
	}

	installation := workspaceWith(t, "/installation")
	for _, want := range []string{`id="updates-check"`, `id="updates-daily" disabled`, `<script src="/app.js"></script>`, "Asked of GitHub", "<dt>Installing</dt>", "Never by itself."} {
		if !strings.Contains(installation, want) {
			t.Errorf("This installation has no %s", want)
		}
	}
}

// The update lines go to ~/porch, where the install puts it, and go on only
// where the compose file there is Porch's: pasted in another project's
// folder, they fetch nothing and replace nothing (reported on 2026-11-30).
// The guide's lines are run in cmd/porchd, in another project's folder too
// (TestAnUpdateLeavesOnlyTheComposeFileAndTheData).
func TestTheUpdateLinesStartWhereTheInstallIsAndOnlyThere(t *testing.T) {
	src := script(t)
	cmds := src[strings.Index(src, "function updateCommands("):strings.Index(src, "function drawCommands(")]
	cd := strings.Index(cmds, `[C("cd"), " ~/porch"],`)
	guard := strings.Index(cmds, `[C("grep"), " ", F("-qs"), " ", S("'" + RELEASE_IMAGE + "@sha256:'"), " docker-compose.yml ", O("&&"), " ", C("mkdir"), " ", F("-p"), " " + dir],`)
	fetch := strings.Index(cmds, `[C("test"), " ", F("-d"), " " + dir + " ", O("&&"), " ",
      C("for"), " f "`)
	if cd < 0 || guard < cd || fetch < guard || strings.Count(cmds, `C("curl")`) != 1 {
		t.Error("the update lines do not go to ~/porch and check the compose file is Porch's before fetching anything")
	}
	if jsConst(t, src, "RELEASE_IMAGE") != "ghcr.io/denyfirst/porch" {
		t.Error("the lines look for another image than Porch's")
	}
	if strings.Contains(cmds, `C("test"), " ", F("-f"), " docker-compose.yml "`) {
		t.Error("the lines still go on wherever there is any compose file")
	}
}

// A release the daily check found more than an hour before is asked about
// again before its commands are shown, where the operator let the
// installation ask daily, so the commands name the newest release rather
// than the one the morning found (reported on 2026-11-30, when an update took
// two rounds). Where the daily check is off, the page never asks by itself.
func TestAnOldUpdateIsAskedAgainWhereTheDailyCheckIsOn(t *testing.T) {
	src := script(t)
	for _, want := range []string{
		"const UPDATES_FRESH = 60 * 60 * 1000;",
		`checkedAt: typeof d.checkedAt === "string" ? Date.parse(d.checkedAt) || 0 : 0,`,
		"if (state.daily && state.newer && state.checkedAt && Date.now() - state.checkedAt > UPDATES_FRESH) {",
		`state = await updatesRequest("POST", "/api/v1/updates/check");`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer contains %s", want)
		}
	}
}

// The banner's commands verify each release in the namespace it is signed
// in, by the rule the check that found it uses (updates.Namespace): "file"
// before v0.46.0, Porch's own from it on. For a namespaced release the key
// line names the namespace too, so the key verifies nothing signed in
// another. Lines that kept "file" for every release would refuse v0.46.0 and
// every release after it; lines that took the namespace from anything but the
// version would let the answer choose it.
func TestTheUpdateCommandsVerifyInTheReleasesNamespace(t *testing.T) {
	src := script(t)
	if got := jsConst(t, src, "RELEASE_NAMESPACE"); got != updates.ReleaseNamespace {
		t.Errorf("the commands verify in %q; porchd's check verifies in %q", got, updates.ReleaseNamespace)
	}
	if got := jsConst(t, src, "FIRST_NAMESPACED"); got != updates.FirstNamespaced {
		t.Errorf("the commands change namespace at %q; porchd's check at %q", got, updates.FirstNamespaced)
	}

	rule := src[strings.Index(src, "function releaseNamespace("):strings.Index(src, "const RELEASE_LIST_CHECK =")]
	for _, want := range []string{
		`const v = RELEASE_NAME.test(version) ? version.slice(1).split(".").map(Number) : null;`,
		`const first = FIRST_NAMESPACED.slice(1).split(".").map(Number);`,
		`if (v[i] !== first[i]) return v[i] < first[i] ? "file" : RELEASE_NAMESPACE;`,
		`return RELEASE_NAMESPACE;`,
	} {
		if !strings.Contains(rule, want) {
			t.Errorf("releaseNamespace no longer has %s", want)
		}
	}

	cmds := src[strings.Index(src, "function updateCommands("):strings.Index(src, "function drawCommands(")]
	for _, want := range []string{
		"const namespace = releaseNamespace(version);",
		`const signer = namespace === "file" ? RELEASE_SIGNER : [who, 'namespaces="' + namespace + '"', ...key].join(" ");`,
		`[C("echo"), " ", S("'" + signer + "'"), " ", O(">"), " " + dir + "/allowed_signers"],`,
		`F("-I"), " releases@denyfirst.dev ", F("-n"), " " + namespace + " ", F("-s")`,
	} {
		if !strings.Contains(cmds, want) {
			t.Errorf("updateCommands no longer has %s", want)
		}
	}
	if strings.Contains(cmds, `F("-n"), " file "`) || strings.Contains(cmds, `S("'" + RELEASE_SIGNER + "'")`) {
		t.Error("the commands still verify every release in file, with a key line that names no namespace")
	}
}

// The page's download line says what the guide's does, word for word: each
// file tried up to three times, into the folder the line before it made and
// only where it did. The guide's is run in cmd/porchd
// (TestADroppedDownloadIsTriedAgain); this reads the page's as text.
func TestTheUpdateDownloadIsTheGuides(t *testing.T) {
	src := script(t)
	cmds := src[strings.Index(src, "function updateCommands("):strings.Index(src, "function drawCommands(")]
	at := strings.Index(cmds, `[C("test"), " ", F("-d")`)
	if at < 0 {
		t.Fatal("the update commands have no download line")
	}
	line := cmds[at : at+strings.Index(cmds[at:], "],\n")]

	// The line is strings and three names joined: read in order, they are
	// what the page shows.
	var said strings.Builder
	for _, m := range regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|\b(dir|version|RELEASE_PAGE)\b`).FindAllStringSubmatch(line, -1) {
		switch m[2] {
		case "dir":
			said.WriteString("update-${V}")
		case "version":
			said.WriteString("${V}")
		case "RELEASE_PAGE":
			said.WriteString(jsConst(t, src, "RELEASE_PAGE"))
		default:
			said.WriteString(strings.ReplaceAll(m[1], `\"`, `"`))
		}
	}
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "self-host.md"))
	if err != nil {
		t.Fatal(err)
	}
	// The guide's folder is quoted, because its release is a variable.
	want := strings.ReplaceAll(said.String(), `test -d update-${V} `, `test -d "update-${V}" `)
	if !slices.Contains(strings.Split(string(guide), "\n"), want) {
		t.Errorf("the guide has no such line as the page's download:\n%s", want)
	}
}
