//go:build !demo

package web

import (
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

// The Watch page says, word for word, every message Watch sends, and that
// none of them carries a domain, a name or a finding. Its channels are files
// on the server: the page has no field to type a token or a password into.
func TestTheWatchPageSaysWhatItSends(t *testing.T) {
	page := guardedAs(t, "/watch")
	for _, want := range []string{
		"<h1>Watch</h1>",
		`<a class="rail-item" href="/watch" aria-current="page">`,
		`<script src="/app.js"></script>`,
		"<q>" + watch.MessageFound(2, 1) + "</q>",
		"<q>" + watch.MessageQuiet(3) + "</q>",
		"<q>" + watch.MessageRestarted + "</q>",
		"<q>" + watch.MessageTest + "</q>",
		"<code>" + watch.TelegramFile + "</code>",
		"<code>" + watch.MailFile + "</code>",
		"No domain, no name, no finding and no verdict is in any of them.",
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
