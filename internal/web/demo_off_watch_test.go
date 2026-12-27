//go:build !demo

package web

import (
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/watch"
)

// watchModule is the part of app.js that draws the Watch page.
func watchModule(t *testing.T) string {
	t.Helper()
	src := script(t)
	start := strings.Index(src, "const watchBox = ")
	end := strings.Index(src, "if (watchBox && !DEMO_SITE) {")
	if start < 0 || end < start {
		t.Fatal("app.js has no Watch module")
	}
	rest := src[end:]
	close := strings.Index(rest, "\n}\n")
	if close < 0 {
		t.Fatal("the Watch module does not end where expected")
	}
	return src[start : end+close]
}

// The guide says, word for word, every message Watch sends, and that none of
// them carries a domain, a name or a finding; the page says that last in one
// sentence and links to the guide, rather than reading as a manual (asked for
// on 2026-12-02). Its channels are files on the server: the page has no
// field to type a token or a password into.
func TestTheGuideSaysWordForWordWhatWatchSends(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "self-host.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(guide), "### What a message says")
	section, _, _ = strings.Cut(section, "\n### ")
	for _, want := range []string{
		"“" + watch.MessageFound(2, 1, 0) + "”",
		"“" + watch.MessageFound(3, 1, 1) + "”",
		"“" + watch.MessageFound(1, 0, 1) + "”",
		"“" + watch.MessageQuiet(3, 0) + "”",
		"“" + watch.MessageQuiet(3, 2) + "”",
		"“" + watch.MessageRestarted + "”",
		"“" + watch.MessageTest + "”",
		"No domain, no name, no address, no finding and no verdict is in any message",
		"A host on your network is counted and never named",
	} {
		if !strings.Contains(strings.Join(strings.Fields(section), " "), want) {
			t.Errorf("the guide's Watch section lacks %s", want)
		}
	}

	page := guardedAs(t, "/watch")
	for _, want := range []string{
		"<h1>Watch</h1>",
		`<a class="rail-item" href="/watch" aria-current="page">`,
		`<script src="/app.js"></script>`,
		"No message carries a domain, a name, an address, a finding or a verdict.",
		`<a href="https://github.com/denyfirst/porch/blob/main/docs/self-host.md#watch">the guide</a>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Watch page lacks %s", want)
		}
	}
	_, main, _ := strings.Cut(page, "<main>")
	for _, never := range []string{`type="password"`, `type="text"`, "<textarea", `name="token"`} {
		if strings.Contains(main, never) {
			t.Errorf("the Watch page has a field to type a secret into: %s", never)
		}
	}
}

// What Watch checks is chosen on the page, name by name, from what the
// installation offers, and the choice goes to the installation and nowhere
// else: one name and on or off, through the gate.
func TestWhatWatchChecksIsChosenOnThePage(t *testing.T) {
	page := guardedAs(t, "/watch")
	for _, want := range []string{
		`<h2 class="work-section">What it checks</h2>`,
		`<ul class="watch-name-list" id="watch-names" hidden></ul>`,
		"A domain proven from now on, and every name under one, starts off.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Watch page lacks %s", want)
		}
	}
	module := watchModule(t)
	for _, want := range []string{
		`const WATCH_NAME = /^[a-z0-9.-]{1,253}$/;`,
		`.filter((n) => n && typeof n.name === "string" && WATCH_NAME.test(n.name))`,
		`names: readWatchNames(d.names),`,
		`showWatch(readWatch(await watchRequest("POST", "/api/v1/watch/" + (what === "ssh" ? "ssh" : "names"), { name: name, on: want })));`,
		`box.addEventListener("change", () => watchChooseName(box, "names", n.name));`,
		// Not kept is shown as not kept.
		`box.checked = !want;`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Watch script no longer contains %s", want)
		}
	}
}

// A name's SSH server has a switch of its own, drawn only where the
// installation offers it, which sends the choice of SSH and no other; the
// name's own switch then says what it runs, so neither is taken for the
// other. The page says that SSH starts off and that a server's log shows it,
// before anybody turns it on.
func TestSSHHasASwitchOfItsOwnOnThePage(t *testing.T) {
	page := strings.Join(strings.Fields(guardedAs(t, "/watch")), " ")
	for _, want := range []string{
		"SSH has a switch of its own there, for each name you checked with it.",
		"SSH is offered beside a name once its SSH server was checked, and starts off: each check of it is a few lines in that server's log.",
		"A host key no earlier report showed is something to look at.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Watch page lacks %s", want)
		}
	}
	module := watchModule(t)
	for _, want := range []string{
		`ssh: n.ssh === true,`,
		`sshOn: n.sshOn === true,`,
		`const ssh = n.ssh ? watchSSHSwitch(n) : null;`,
		`box.checked = n.sshOn;`,
		`box.addEventListener("change", () => watchChooseName(box, "ssh", n.name));`,
		`text.appendChild(el("span", "visually-hidden", " on " + n.name));`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Watch script no longer contains %s", want)
		}
	}
	// What the name's own switch runs is what Watch runs without SSH.
	labels := map[string]string{"tls": "Transport", "web": "Reach", "mail": "Mail", "dns": "DNS"}
	var said []string
	for _, c := range watch.Checks {
		said = append(said, labels[c])
	}
	if want := `if (n.ssh) text.appendChild(el("span", "watch-host-checks", "` + strings.Join(said, ", ") + `"));`; !strings.Contains(module, want) {
		t.Errorf("the name's own switch does not say what it runs: no %s", want)
	}
	// Either switch marks the name on the Overview.
	if !strings.Contains(script(t), `if (n.on || n.sshOn) watched.add(n.name);`) {
		t.Error("the Overview does not mark a name whose SSH server alone is watched")
	}
}

// The Watch script reads what the page shows and nothing more: the channels
// by name and state, from a closed list. It asks only the Watch routes, and
// keeps nothing in the browser.
func TestTheWatchScriptShowsNoSecretAndKeepsNothing(t *testing.T) {
	module := watchModule(t)
	for _, want := range []string{
		`const WATCH_CHANNELS = ["Telegram", "Mail"];`,
		`.filter((c) => c && WATCH_CHANNELS.includes(c.name))`,
		`watchRequest("GET", "/api/v1/watch")`,
		`watchRequest("POST", "/api/v1/watch/settings", { on: wantOn, hour: wantHour })`,
		`watchRequest("POST", "/api/v1/watch/run")`,
		`watchRequest("POST", "/api/v1/watch/test")`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Watch script no longer contains %s", want)
		}
	}
	for _, never := range []string{
		"localStorage", "sessionStorage", "indexedDB", "document.cookie", "clipboard",
		"innerHTML", "insertAdjacentHTML", "sendBeacon", ".token", ".password", ".username", "c.to", "c.from",
	} {
		if strings.Contains(module, never) {
			t.Errorf("the Watch script contains %q", never)
		}
	}
}

// shBlock is the sh block in docs/self-host.md holding marker, as written.
func shBlock(t *testing.T, marker string) string {
	t.Helper()
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "self-host.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split(string(guide), "```sh\n")[1:] {
		body, _, _ := strings.Cut(part, "\n```")
		if strings.Contains(body, marker) {
			return body
		}
	}
	t.Fatalf("docs/self-host.md has no sh block holding %q", marker)
	return ""
}

// Watch walks through setting a channel up, step by step, with the guide's
// own lines to copy: the same lines, word for word, so the page and the
// guide cannot tell somebody two things. The lines ask for the token or the
// password on the server; the page has no field for either and carries none.
func TestWatchWalksThroughSettingAChannelUpWithTheGuidesLines(t *testing.T) {
	page := guardedAs(t, "/watch")
	for id, marker := range map[string]string{
		"watch-telegram-command": watch.TelegramFile,
		"watch-mail-command":     watch.MailFile,
	} {
		start := strings.Index(page, `<code id="`+id+`">`)
		if start < 0 {
			t.Fatalf("Watch shows no %s", id)
		}
		body := page[start+len(`<code id="`+id+`">`):]
		body = html.UnescapeString(body[:strings.Index(body, "</code>")])
		if want := shBlock(t, marker); body != want {
			t.Errorf("Watch's %s is not the guide's:\n%s\nwant\n%s", id, body, want)
		}
		if !strings.Contains(page, `data-copy="`+id+`"`) {
			t.Errorf("%s has no Copy button", id)
		}
		for _, want := range []string{"cd ~/porch\n", "read -rs -p", "sudo install -m 600 -o 65534 -g 65534 /dev/stdin porch-data/" + marker} {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not contain %q", id, want)
			}
		}
	}
	telegram := shBlock(t, watch.TelegramFile)
	for _, want := range []string{"curl -s --max-time 20 --config -", "unset TOKEN CHAT R", `elif [ -z "$CHAT" ]; then echo "STOP:`} {
		if !strings.Contains(telegram, want) {
			t.Errorf("the Telegram lines do not contain %q", want)
		}
	}
	for _, want := range []string{
		"<p class=\"watch-step-title\">Make a bot for porch alone</p>",
		"<p class=\"watch-step-title\">Press Start in it</p>",
		"<p class=\"watch-step-title\">Give it to porch, on the server</p>",
		"<p class=\"watch-step-title\">Send a test message</p>",
		"This page has no field for it.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the steps lack %s", want)
		}
	}
	for _, want := range []string{
		"<p class=\"watch-step-title\">Have an account for porch alone</p>",
		"The password goes in as the token does: unseen, and into no history.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the mail steps lack %s", want)
		}
	}

	// The two channels are drawn alike: a row each, its name and whether it
	// is set up, with its steps folded beneath it, and neither opened for
	// the reader (asked on 2026-11-30 why Telegram's was open and mail's
	// shut).
	for _, c := range []struct{ id, name, state string }{
		{"watch-steps", "Telegram", "watch-telegram-state"},
		{"watch-mail-steps", "Mail", "watch-mail-state"},
	} {
		want := `<details class="watch-way" id="` + c.id + `">
      <summary>
        <span class="watch-way-head">
          <span class="watch-way-name">` + c.name + `</span>
          <span class="watch-way-state" id="` + c.state + `">Not known yet.</span>
          <span class="watch-way-open">Steps</span>`
		if !strings.Contains(page, want) {
			t.Errorf("%s is not drawn as the other channel is", c.name)
		}
	}
	if strings.Count(page, `<details class="watch-way"`) != 2 || strings.Contains(page, "<details open") || strings.Contains(page, `class="watch-way" open`) {
		t.Error("a channel's steps are drawn open, or there are not two")
	}
	module := watchModule(t)
	for _, want := range []string{
		"for (const name of WATCH_CHANNELS) {",
		`const c = state.channels.find((x) => x.name === name);`,
		`row.textContent = c && c.configured ? "Configured." : c && c.problem ? "Not used: " + c.problem : says[name];`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the channels do not say where they have got to: no %s", want)
		}
	}
}

// Watch offers the hosts on your network apart from the domains, host by
// host, each with the checks it would repeat from a closed list that is
// Watch's own; while internal mode is off a host that is off cannot be
// turned on, and one that is on can be turned off. The choice goes to the
// installation alone, one host and on or off, and the page says that no
// message names a host.
func TestWatchOffersHostsOnYourNetworkApart(t *testing.T) {
	page := guardedAs(t, "/watch")
	for _, want := range []string{
		`<section class="watch-network" id="watch-network" aria-labelledby="watch-network-title" hidden>`,
		`<h2 class="work-section" id="watch-network-title">On your network</h2>`,
		`<ul class="watch-name-list" id="watch-hosts" hidden></ul>`,
		"Each host starts off.",
		"A message counts the hosts with something to look at, and never names one.",
		"A host turned on under On your network",
	} {
		if !strings.Contains(strings.Join(strings.Fields(page), " "), want) {
			t.Errorf("the Watch page lacks %s", want)
		}
	}
	if strings.Index(page, `id="watch-names"`) > strings.Index(page, `id="watch-hosts"`) {
		t.Error("the hosts on your network come before the domains")
	}
	module := watchModule(t)
	for _, want := range []string{
		`const WATCH_HOST = /^[a-z0-9.:-]{1,253}$/;`,
		`.filter((h) => h && typeof h.name === "string" && WATCH_HOST.test(h.name))`,
		`.filter((c) => typeof c === "string" && Object.hasOwn(WATCH_HOST_CHECKS, c))`,
		`internal: d.internal === true,`,
		`hosts: readWatchHosts(d.hosts),`,
		`box.disabled = !state.internal && !h.on;`,
		`section.hidden = !state.internal && hosts.length === 0;`,
		`showWatch(readWatch(await watchRequest("POST", "/api/v1/watch/hosts", { host: host, on: want })));`,
		`showWatchHosts(state);`,
	} {
		if !strings.Contains(module, want) {
			t.Errorf("the Watch script no longer contains %s", want)
		}
	}
	_, list, _ := strings.Cut(module, "const WATCH_HOST_CHECKS = {")
	list, _, _ = strings.Cut(list, "};")
	var keys []string
	for _, part := range strings.Split(list, ",") {
		key, _, _ := strings.Cut(strings.TrimSpace(part), ":")
		keys = append(keys, key)
	}
	if strings.Join(keys, ",") != strings.Join(watch.NetworkChecks, ",") {
		t.Errorf("the page names the checks %v, and Watch repeats %v", keys, watch.NetworkChecks)
	}
}

// The question about signing in is a switch on the SSH page and on no other,
// off as the page is served and never remembered; what it leaves in the
// server's log is said beside it, before it is turned on; and it is sent with
// the SSH check alone, from the internet and from your network alike.
func TestTheChoiceAboutSigningInSaysWhatItLeaves(t *testing.T) {
	page := strings.Join(strings.Fields(guardedAs(t, "/check/ssh")), " ")
	for _, want := range []string{
		`<input type="checkbox" role="switch" id="ask-sign-in" aria-describedby="ask-sign-in-help">`,
		"Off unless you turn it on, each time.",
		"with no password and no key",
		"<strong>The server&rsquo;s log shows one refused sign-in, and fail2ban counts it once.</strong>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the SSH page lacks %s", want)
		}
	}
	for _, other := range []string{"/check/tls", "/check/web", "/check/mail", "/check/dns"} {
		if strings.Contains(guardedAs(t, other), "ask-sign-in") {
			t.Errorf("%s offers a question it does not ask", other)
		}
	}
	src := script(t)
	if !strings.Contains(functionBody(t, src, "signInAsked"), `return name === "ssh" && box && box.checked ? { signIn: true } : null;`) {
		t.Error("the choice is not sent, or is sent with another check")
	}
	if n := strings.Count(src, `"ask-sign-in"`); n != 1 {
		t.Errorf("the switch is read in %d places; it is read when a check runs and kept nowhere", n)
	}
}
