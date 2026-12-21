//go:build !demo

package web

import (
	"strings"
	"testing"
)

// sessionScript is session.js as served.
func sessionScript(t *testing.T) string {
	t.Helper()
	src, err := assets.ReadFile("assets/session.js")
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// A code from the app is sent by its sixth digit where a form only confirms
// who is signing in, sign-in and Confirm it's you, as Keybash does (asked for
// on 2026-12-21). Once for one code: the sixth digit calls it, a seventh key
// does not call it again, and emptying the field starts it over. Never for a
// recovery code, which has no fixed length. The change to internal mode is
// drawn in the same six boxes and is not sent by them: Save stays the one
// thing that sends a change to what this server may reach (N18).
func TestACodeFromTheAppIsSentByItsSixthDigit(t *testing.T) {
	src := sessionScript(t)
	for _, want := range []string{
		"function digitBoxes(field, whole) {",
		`const now = holder.dataset.mode === "text" ? 0 : field.value.length;`,
		"if (whole && now === 6 && had < 6) whole();",
		"had = now;",
		`if (!codeRow.hidden && !button.disabled) signinForm.requestSubmit(button);`,
		`if (withCode && !button.disabled) confirmForm.requestSubmit(button);`,
		"const boxes = digitBoxes(internalCode);",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("session.js no longer contains %s", want)
		}
	}
	for _, reset := range []string{"text(on) {", "clear() {"} {
		_, body, _ := strings.Cut(src, reset)
		body, _, _ = strings.Cut(body, "},")
		if !strings.Contains(body, "had = 0;") {
			t.Errorf("%s does not start the sixth digit over", reset)
		}
	}
	if strings.Contains(src, "digitBoxes(internalCode, ") {
		t.Error("a change to internal mode is sent by its sixth digit")
	}

	page := guardedAs(t, "/installation")
	for _, want := range []string{
		`<label class="field-label" for="internal-code" id="internal-code-label">Code from your authenticator app</label>`,
		`<div class="digits">
          <input class="field code-field" type="text" id="internal-code" inputmode="numeric"`,
		`<button class="signin-switch" type="button" id="internal-recovery">Use a recovery code instead</button>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("This installation lacks %s", want)
		}
	}
	if !strings.Contains(script(t), `code.dispatchEvent(new Event("input"));`) {
		t.Error("app.js empties the code without redrawing its boxes")
	}
}

// Checking from your network, the line under the field is one sentence for
// what is in it: what to type while it is empty, the host and the ranges
// once it names one, and, where internal mode has no resolver, that a name
// cannot be checked, said before anything runs rather than once for every
// check after it. It read "Checks no host: …" until 2026-12-21.
func TestTheNetworkLineSaysWhatToTypeAndWhyANameNeedsAResolver(t *testing.T) {
	src := script(t)
	for _, want := range []string{
		`const consoleFrom = { network: false, ranges: [], resolver: false };`,
		`consoleFrom.resolver = Boolean(st.resolver);`,
		`if (host && named && !consoleFrom.resolver) {`,
		` is a name, and no resolver is set: give its address, or `,
		`" from this server, only inside " + consoleFrom.ranges.join(", ") + "."`,
		`"Type one host on your network: an address such as 10.0.10.12, or a name your resolver answers."`,
		`"Type one address on your network, such as 10.0.10.12. A name needs a resolver, set under This installation."`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer contains %s", want)
		}
	}
	page := flatten(guardedAs(t, "/check/tls"))
	if strings.Contains(page, "Checks no host") {
		t.Error(`the page still says "Checks no host"`)
	}
	for _, never := range []string{`"no host: an address`, `"no host: letters`} {
		if strings.Contains(src, never) {
			t.Errorf("app.js still writes %s", never)
		}
	}
}

// Each check asks for the name it reads. Transport, Reach and SSH read a
// host, and a domain has several, each with an example of its own. Mail
// reads a mail domain and finds its servers from MX, so the field says so
// and says a server's name does not go there. DNS reads the zone and takes
// the domain alone: a name inside it has no delegation to read, and a
// delegated zone is a domain of its own (asked on 2026-12-21).
func TestEachCheckAsksForTheNameItReads(t *testing.T) {
	for path, placeholder := range map[string]string{
		"/check/tls": "www, mail",
		"/check/web": "www, shop",
		"/check/ssh": "git, vpn",
	} {
		page := guardedAs(t, path)
		if !strings.Contains(page, `placeholder="`+placeholder+`"`) || !strings.Contains(page, "A host under it, if not the domain itself") {
			t.Errorf("%s does not ask for a host like %s", path, placeholder)
		}
		if strings.Contains(page, "data-domain-only") || strings.Contains(page, `id="zone-says"`) {
			t.Errorf("%s takes the domain alone", path)
		}
	}

	mail := flatten(guardedAs(t, "/check/mail"))
	for _, want := range []string{
		"A mail domain under it, if not the domain itself",
		`placeholder="news"`,
		"Mail sent or received as @news.example.com is news.",
		"do not type a server&rsquo;s name here.",
	} {
		if !strings.Contains(mail, want) {
			t.Errorf("the Mail page lacks %s", want)
		}
	}

	dns := flatten(guardedAs(t, "/check/dns"))
	for _, want := range []string{
		`<div class="host-row" id="host-row" data-domain-only hidden>`,
		"DNS reads the zone of the domain chosen above.",
		`<a href="/domains">Domains</a> as a domain of its own.`,
	} {
		if !strings.Contains(dns, want) {
			t.Errorf("the DNS page lacks %s", want)
		}
	}

	src := script(t)
	for _, want := range []string{
		`const domainOnly = "domainOnly" in row.dataset;`,
		`const name = domainOnly ? domain : hostUnder(consoleHost.value, domain);`,
		"row.hidden = domainOnly;",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer contains %s", want)
		}
	}
}

// Beside the networks This installation offers, a container is said for
// what it is: the network offered there is usually only the container's own
// link to the server, and listing it lets a check reach the server and the
// containers beside it. The guide says how to put the container on the
// operator's network. "This server sits on" read as a riddle (asked on
// 2026-12-21).
func TestTheOfferedNetworksSayWhenPorchRunsInAContainer(t *testing.T) {
	page := flatten(guardedAs(t, "/installation"))
	for _, want := range []string{
		"Networks this server is connected to:",
		`id="internal-container" hidden>This installation runs in a container`,
		"list it only to check this server or the containers beside it.",
		`href="https://github.com/denyfirst/porch/blob/main/docs/self-host.md#put-the-container-on-your-network"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("This installation lacks %s", want)
		}
	}
	if strings.Contains(page, "This server sits on") {
		t.Error("This installation still says the server sits on its networks")
	}
	src := script(t)
	for _, want := range []string{
		"container: d.container === true,",
		`document.getElementById("internal-container").hidden = !shown.container;`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer contains %s", want)
		}
	}
}
