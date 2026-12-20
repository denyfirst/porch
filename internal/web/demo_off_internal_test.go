//go:build !demo

package web

import (
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/safedial"
)

// This installation says what internal mode may never reach in the words of
// the list compiled into the dialer (N17): every address on it is named on
// the page, written as the dialer holds it, so the page cannot promise a list
// the program does not keep.
func TestThePageNamesTheNeverListTheDialerHolds(t *testing.T) {
	body := served(t, "/installation")
	for _, p := range safedial.InsideNever() {
		want := p.String()
		if p.IsSingleIP() {
			want = p.Addr().String()
		}
		if !strings.Contains(body, "<code>"+want+"</code>") {
			t.Errorf("the page does not name %s from the never list", want)
		}
	}
}

// The settings are drawn from what the installation answers and changed only
// through it: the page asks GET, changes with PUT and the password and a
// code, keeps the saved authority without holding it, turns off with POST,
// and sends a wrong code nowhere. Only a session that ended goes to sign in.
func TestTheSettingsPageAsksTheInstallationAndKeepsNothing(t *testing.T) {
	src := script(t)
	for _, want := range []string{
		`internalRequest("GET", "/api/v1/internal")`,
		`internalRequest("PUT", "/api/v1/internal", {`,
		`internalRequest("POST", "/api/v1/internal/off")`,
		`password: password.value,`,
		`keepCA: keep,`,
		`if (error.code === "sign_in" || error.code === "signed_out") {`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js does not say %s", want)
		}
	}
	part := ""
	for _, span := range [][2]string{
		{"const INTERNAL_RANGE", "const consoleForm"},
		{"const internalPanel", "Watch, on an installation behind a password."},
	} {
		start, end := strings.Index(src, span[0]), strings.Index(src, span[1])
		if start < 0 || end < start {
			t.Fatalf("the settings script is not where it was: %s", span[0])
		}
		part += src[start:end]
	}
	for _, banned := range []string{"localStorage", "sessionStorage", "innerHTML", "document.cookie", "response.status === 401"} {
		if strings.Contains(part, banned) {
			t.Errorf("the settings script uses %s", banned)
		}
	}
	if regexp.MustCompile(`ca\.(pem|text|certificate)`).MatchString(part) {
		t.Error("the settings script reads a certificate it should never be given")
	}
}

// New check offers a check from your network, and marks the checks that can
// be asked from there, as the service answers them (httpapi.FromNetwork):
// Transport, Reach and SSH. The pages of those three offer it too, and the
// pages of Mail and DNS do not.
func TestNewCheckOffersYourNetworkWhereTheServiceAnswersIt(t *testing.T) {
	console := workspaceWith(t, "/")
	if !strings.Contains(console, `id="from-choice" hidden`) || !strings.Contains(console, `id="console-inside"`) {
		t.Error("New check does not offer a check from your network")
	}
	marked := regexp.MustCompile(`<label class="check" data-network> <input type="checkbox" name="check" value="([a-z]+)" checked>`)
	var got []string
	for _, m := range marked.FindAllStringSubmatch(console, -1) {
		got = append(got, m[1])
	}
	if strings.Join(got, " ") != "tls web ssh" {
		t.Errorf("New check marks %v as asked from your network", got)
	}
	for path, offered := range map[string]bool{
		"/check/tls": true, "/check/web": true, "/check/ssh": true,
		"/check/mail": false, "/check/dns": false,
	} {
		if has := strings.Contains(workspaceWith(t, path), `id="from-choice"`); has != offered {
			t.Errorf("%s offers a check from your network: %v, want %v", path, has, offered)
		}
	}
}

// A check from your network says so in what it sends, and in its recheck and
// the last run's recheck alike; no proof of control is asked for it, its
// report is not compared with one from the internet, and the choice is drawn
// only from what the installation says.
func TestACheckFromYourNetworkSaysSoAndAsksNoProof(t *testing.T) {
	src := script(t)
	if !strings.Contains(functionBody(t, src, "askedFor"), `return network ? { from: "network" } : selectorsAsked(name);`) {
		t.Error("a check from your network does not say so")
	}
	for _, want := range []string{
		"      if (!fromNetwork) {\n        if (!(await proven(target))) return;\n      }",
		"if (!run.signal.aborted) await reportSince(entry, target, fromNetwork);",
		`const network = fromOf(run[0].report) === "network";`,
		`entry.again = () => check(target, entry.spec, askedFor(entry.name, network));`,
		`internalRequest("GET", "/api/v1/internal").then((st) => {`,
		`network.disabled = !(st.on && st.ranges.length);`,
		`return consoleFrom.network ? boxes.filter(box => fromNetworkCan(box.value)) : boxes;`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js does not say %q", want)
		}
	}
}

// History keeps what was checked from your network in a list of its own, and
// the Overview answers the proven domains without it; a report is compared,
// remembered for the session and checked again only beside one checked from
// the same place.
func TestHistoryAndTheOverviewKeepYourNetworkApart(t *testing.T) {
	history := workspaceWith(t, "/history")
	for _, want := range []string{`id="history-network" aria-labelledby="history-network-title" hidden`, `id="history-network-rows"`, `<th scope="col">Host</th>`} {
		if !strings.Contains(history, want) {
			t.Errorf("History does not carry %s", want)
		}
	}
	src := script(t)
	for _, want := range []string{
		`{ table: "history-table", rows: "history-rows", kept: historyEntries.filter(e => !sameFrom(e, true)) },`,
		`{ table: "history-network-table", rows: "history-network-rows", kept: historyEntries.filter(e => sameFrom(e, true)) },`,
		`showHistory(historyEntries);`,
		`if (!e || typeof e.id !== "string" || !CHECK_ORDER.includes(e.check) || sameFrom(e, true)) continue;`,
		`" checked from your network "`,
		`frame.network = Boolean(opts.network);`,
		`await reportSince(entry, frame.target, frame.network);`,
		`await sessionReplace(frame.target, entry.name, before, frame.network);`,
		`sameFrom(e, frame.network))`,
		`{ when: record.date, network: entry.from === "network" });`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js does not say %q", want)
		}
	}
	if !strings.Contains(functionBody(t, src, "sessionReplace"), "sameFrom(e, network)") {
		t.Error("checking again remembers a report from the other place")
	}
}
