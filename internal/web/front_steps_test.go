package web

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/access"
	"github.com/denyfirst/porch/internal/verify"
)

// step is what the front page shows for one step of running Porch yourself.
func step(t *testing.T, page, name string) string {
	t.Helper()
	_, shown, ok := strings.Cut(page, `<div class="f-knock-one po-step-`+name+`">`)
	if !ok {
		t.Fatalf("the front page has no step %q", name)
	}
	shown, _, _ = strings.Cut(shown, `<div class="f-knock-one `)
	shown, _, _ = strings.Cut(shown, `</fieldset>`)
	return shown
}

// A step says what is done and what comes of it, and not only which lines to
// paste: under its lines, the way they lead is drawn. As many steps are
// numbered as the heading counts.
func TestEachStepShowsWhatItsLinesDo(t *testing.T) {
	page := frontPage(t, "v1.2.3")
	_, start, _ := strings.Cut(page, `id="start"`)
	numbered := regexp.MustCompile(`<label for="po-step-[a-z]+"><b>(\d)</b>`).FindAllStringSubmatch(start, -1)
	words := []string{"No", "One", "Two", "Three", "Four", "Five", "Six", "Seven"}
	if len(numbered) >= len(words) || !strings.Contains(start, `<h2 class="band-title">`+words[len(numbered)]+` steps.</h2>`) || !strings.Contains(start, `<legend>`+words[len(numbered)]+` steps</legend>`) {
		t.Errorf("the heading does not count the %d steps that have a number", len(numbered))
	}
	for i, m := range numbered {
		if m[1] != strconv.Itoa(i+1) {
			t.Errorf("step %d is numbered %s", i+1, m[1])
		}
	}
	for _, name := range []string{"docker", "get", "start", "open", "later"} {
		shown := step(t, page, name)
		// A road leads from one thing to another, or ends in a cross and says
		// what is there instead.
		roads := strings.Count(shown, `<i class="f-way-road">`)
		if ends := strings.Count(shown, `<div class="f-end">`) + strings.Count(shown, `</i> <p>`); roads < 2 || ends != 2*roads {
			t.Errorf("step %q has %d roads and %d ends", name, roads, ends)
		}
		if !strings.Contains(shown, `class="ln"`) {
			t.Errorf("step %q has no lines", name)
		}
	}
}

// What the steps promise is what Porch does.
func TestTheStepsSayWhatPorchDoes(t *testing.T) {
	page := frontPage(t, "v1.2.3")
	says := func(name string) string { return strings.Join(strings.Fields(shownText(step(t, page, name))), " ") }
	main, err := os.ReadFile("../../cmd/porchd/main.go")
	if err != nil {
		t.Fatal(err)
	}
	// The line the third step shows is the one the first start prints, with a
	// code that is none.
	code, err := access.NewSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	line := "porchd: this installation's setup code is"
	hidden := regexp.MustCompile(`[a-z2-7]`).ReplaceAllString(code, "•")
	if shown := says("start"); !strings.Contains(string(main), line+`\n\n    %s\n`) || !strings.Contains(shown, line+" porch-1 | porch-1 | "+hidden) {
		t.Errorf("the third step does not show what the first start prints:\n%s", shown)
	}
	minutes := strconv.Itoa(int(access.SetupLife.Minutes()))
	if !strings.Contains(says("start"), "a code lasts "+minutes+" minutes") {
		t.Errorf("the third step does not say that a code lasts %s minutes", minutes)
	}
	first := says("first")
	for _, want := range []string{"At least " + strconv.Itoa(access.MinPassword) + " characters.", "Setup code " + hidden, "Name of the TXT record " + verify.Label} {
		if !strings.Contains(first, want) {
			t.Errorf("the fifth step does not say %q", want)
		}
	}
	for page, label := range map[string]string{"assets/setup.html": "Setup code", "assets/security.html": "Two-step sign-in", "assets/domains.html": "Add a domain", "assets/installation.html": "Check now"} {
		if !strings.Contains(asset(t, page), label) {
			t.Errorf("%s no longer says %q, which the steps send a reader to", page, label)
		}
	}
	// What the file takes away, it takes away.
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	file := says("file")
	for claim, line := range map[string]string{
		"The image is named by its digest, never by a tag.":        "image: ghcr.io/denyfirst/porch@sha256:",
		"Its port is on 127.0.0.1.":                                `- "127.0.0.1:8080:8080"`,
		"The rest of the container is read-only.":                  "read_only: true",
		"Every capability is dropped, and none can be gained.":     "- no-new-privileges:true",
		"Read it before you run it. Step 2 downloads and checks t": "cap_drop:",
	} {
		if !strings.Contains(file, claim) || !strings.Contains(string(compose), line) {
			t.Errorf("the page says %q and the compose file has %q: one of the two is gone", claim, line)
		}
	}
}

// An older release lacks every fix made since, so the page does not offer one:
// it says that Porch does not either. The guide has the lines for a server the
// newer one does not work on, and says what they cost.
func TestAnOlderReleaseIsNotOffered(t *testing.T) {
	page := frontPage(t, "v1.2.3")
	later := strings.Join(strings.Fields(shownText(step(t, page, "later"))), " ")
	if !strings.Contains(later, "An older one or one that is not signed Porch never offers it.") {
		t.Errorf("the page does not say that an older release is not offered:\n%s", later)
	}
	if regexp.MustCompile(`(?i)go(es|ing)? back`).MatchString(later) {
		t.Error("the page offers the way back to an older release")
	}
	guide, err := os.ReadFile("../../docs/self-host.md")
	if err != nil {
		t.Fatal(err)
	}
	said := strings.Join(strings.Fields(string(guide)), " ")
	for _, want := range []string{"Run the newest release: an older one lacks every security fix made since.", "Do that only until a fix is out."} {
		if !strings.Contains(said, want) {
			t.Errorf("the guide goes back to an older release without saying %q", want)
		}
	}
}
