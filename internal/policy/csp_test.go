package policy

import (
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/display/displaytest"
)

// cspFacts is a response that carried the given policy headers, with the
// page read and carrying the given <meta> policies.
func cspFacts(headers []string, meta ...string) HeaderFacts {
	f := HeaderFacts{Answered: true, Present: map[string]bool{}, MarkupRead: true}
	if len(headers) > 0 {
		f.Present["Content-Security-Policy"] = true
		f.CSPPolicies = headers
	}
	if len(meta) > 0 {
		f.MetaCSP = true
		f.MetaCSPPolicies = meta
	}
	return f
}

// What the policy leaves open for scripts is read as a browser reads it:
// every policy applies, directives fall back as CSP Level 3 sets, and
// 'unsafe-inline' beside a nonce, a hash or 'strict-dynamic' is ignored, so
// the policy most guides recommend reads as held.
func TestTheScriptPolicyIsReadAsABrowserReadsIt(t *testing.T) {
	cases := []struct {
		name string
		f    HeaderFacts
		want string
	}{
		{"default-src self", cspFacts([]string{"default-src 'self'"}), "held to the sources it lists"},
		{"inline", cspFacts([]string{"script-src 'self' 'unsafe-inline'"}),
			"any inline script runs: 'unsafe-inline' in script-src, with no nonce or hash"},
		{"inline through default-src", cspFacts([]string{"default-src 'self' 'unsafe-inline'; img-src *"}),
			"any inline script runs: 'unsafe-inline' in default-src, with no nonce or hash"},
		{"the recommended strict policy", cspFacts([]string{
			"script-src 'nonce-r4nd0m' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'; base-uri 'none'"}),
			"held by nonce or hash, with 'strict-dynamic'"},
		{"nonce beside unsafe-inline", cspFacts([]string{"script-src 'self' 'unsafe-inline' 'nonce-abc+/='"}),
			"held to the sources it lists, inline ones by nonce"},
		{"hash beside unsafe-inline", cspFacts([]string{"script-src 'self' 'unsafe-inline' 'sha256-AbC_-0='"}),
			"held to the sources it lists, inline ones by hash"},
		{"a nonce with no value is not one", cspFacts([]string{"script-src 'unsafe-inline' 'nonce-'"}),
			"any inline script runs"},
		{"star", cspFacts([]string{"script-src *"}), "a script from any address runs: script-src allows *"},
		{"https scheme", cspFacts([]string{"default-src 'self'; script-src 'self' https:"}),
			"a script from any address runs: script-src allows https:"},
		{"data scheme", cspFacts([]string{"script-src 'self' data:"}), "a script from any address runs: script-src allows data:"},
		{"wildcard host", cspFacts([]string{"script-src https://*"}), "a script from any address runs: script-src allows a host of *"},
		{"a named wildcard subdomain is not any address", cspFacts([]string{"script-src https://*.example.com"}),
			"held to the sources it lists"},
		{"blob is not any address", cspFacts([]string{"script-src 'self' blob:"}), "held to the sources it lists"},
		{"strict-dynamic ignores star", cspFacts([]string{"script-src 'nonce-abc' 'strict-dynamic' *"}),
			"held by nonce or hash, with 'strict-dynamic'"},
		{"both open", cspFacts([]string{"script-src * 'unsafe-inline'"}),
			"not held: any inline script runs ('unsafe-inline' in script-src, with no nonce or hash), and a script from any address (script-src allows *)"},
		{"no script directive", cspFacts([]string{"img-src 'self'; frame-ancestors 'none'"}),
			"not held: the policy has no script-src or default-src"},
		{"element directive alone leaves handlers", cspFacts([]string{"script-src-elem 'self'"}),
			"any inline event handler runs: only script-src-elem is set, and it does not cover them"},
		{"attribute directive opens handlers", cspFacts([]string{"script-src 'self'; script-src-attr 'unsafe-inline'"}),
			"any inline event handler runs: 'unsafe-inline' in script-src-attr, with no nonce or hash"},
		{"eval", cspFacts([]string{"script-src 'self' 'unsafe-eval'"}),
			"held to the sources it lists; eval allowed ('unsafe-eval')"},
		{"nonce without base-uri", cspFacts([]string{"script-src 'nonce-abc'"}),
			"held to the sources it lists, inline ones by nonce; no base-uri, so an injected <base> can move them"},
		{"names and keywords are case-insensitive", cspFacts([]string{"SCRIPT-SRC 'SELF' 'UNSAFE-INLINE'"}),
			"any inline script runs: 'unsafe-inline' in script-src"},
		{"a tab separates", cspFacts([]string{"script-src\t'self'"}), "held to the sources it lists"},
		{"the first of a repeated directive counts", cspFacts([]string{"script-src 'self'; script-src 'unsafe-inline'"}),
			"held to the sources it lists"},
		{"a directive with a non-ASCII token is skipped", cspFacts([]string{"default-src 'self'; script-src 'unsafe-inline' é"}),
			"held to the sources it lists"},
		{"two headers both apply", cspFacts([]string{"script-src 'unsafe-inline'", "script-src 'self'"}),
			"held to the sources it lists"},
		{"two policies in one header both apply", cspFacts([]string{"script-src 'unsafe-inline', script-src 'self'"}),
			"held to the sources it lists"},
		{"a policy in the page narrows the header", cspFacts([]string{"script-src 'unsafe-inline'"}, "script-src 'self'"),
			"held to the sources it lists"},
		{"a policy in the page alone", cspFacts(nil, "default-src 'self' 'unsafe-inline'"),
			"any inline script runs: 'unsafe-inline' in default-src"},
	}
	for _, c := range cases {
		if got := ScriptPolicyLine(c.f); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// Open is said only where every policy that applies was read. A policy that
// was not read could hold what the others leave open, and a page that was
// not read could carry one; each is said, and none is guessed at.
func TestAPolicyNotReadIsNotGuessedAt(t *testing.T) {
	headerOnly := cspFacts([]string{"script-src 'unsafe-inline'"})
	headerOnly.MarkupRead = false
	presentUnread := HeaderFacts{Answered: true, MarkupRead: true, Present: map[string]bool{"Content-Security-Policy": true}}
	metaUnread := cspFacts([]string{"script-src 'unsafe-inline'"})
	metaUnread.MetaCSP, metaUnread.MetaCSPUnread = true, true
	tooMany := cspFacts([]string{strings.Repeat("script-src 'unsafe-inline',", maxCSPPolicies+1)})
	tooLong := cspFacts([]string{"script-src 'unsafe-inline'", "script-src 'self' " + strings.Repeat("a", maxCSPBytes)})
	heldBesideUnread := cspFacts([]string{"script-src 'self'"})
	heldBesideUnread.MetaCSP, heldBesideUnread.MetaCSPUnread = true, true
	control := "script-src 'self' \x01"
	reportOnly := HeaderFacts{Answered: true, MarkupRead: true, Present: map[string]bool{"Content-Security-Policy-Report-Only": true}}
	noneUnread := HeaderFacts{Answered: true, Present: map[string]bool{}}

	cases := []struct {
		name string
		f    HeaderFacts
		want string
	}{
		{"the page not read", headerOnly, "any inline script runs: 'unsafe-inline' in script-src, with no nonce or hash, by the headers; the page was not read"},
		{"a header whose text did not arrive", presentUnread, "not established: the policy was not read whole"},
		{"a policy in the page past the bounds", metaUnread, "not established: a policy that was not read whole could narrow"},
		{"more policies than the bound", tooMany, "not established: a policy that was not read whole could narrow"},
		{"a policy past the length bound", tooLong, "not established: a policy that was not read whole could narrow"},
		{"held is held whatever else applies", heldBesideUnread, "held to the sources it lists"},
		{"a control character in a header", cspFacts([]string{control}), "not established: the policy was not read whole"},
		{"a control character in the page's policy", cspFacts(nil, control), "not established: the policy was not read whole"},
		{"a NUL", cspFacts(nil, "script-src 'self' \x00"), "not established: the policy was not read whole"},
		{"a DEL", cspFacts([]string{"script-src 'self' \x7f"}), "not established: the policy was not read whole"},
		{"a vertical tab, which is not whitespace here", cspFacts([]string{"script-src\v'self'"}), "not established: the policy was not read whole"},
		{"a control character beside an open policy", cspFacts([]string{"script-src 'unsafe-inline'", control}),
			"not established: a policy that was not read whole could narrow"},
		{"a control character beside a policy that holds", cspFacts([]string{control, "script-src 'self'"}), "held to the sources it lists"},
		{"no policy", cspFacts(nil), "not held: no policy applies"},
		{"report-only", reportOnly, "not held: the policy only reports"},
		{"no policy and the page not read", noneUnread, "not established: no policy in the headers, and the page was not read"},
	}
	for _, c := range cases {
		if got := ScriptPolicyLine(c.f); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// What is open is said with what closes it, observed and never graded: a
// site that sends no policy is not graded, and one that sends a partial
// policy must not be marked worse than it. Nothing the server wrote is
// repeated.
func TestScriptNotesSayWhatIsOpenAndAreNotGraded(t *testing.T) {
	open := cspFacts([]string{"script-src 'self' 'unsafe-inline' https: https://evil.example/<b>x</b>"})
	got := GradeHeaders(open)
	if len(got.Findings) != 0 {
		t.Errorf("a policy that leaves scripts open was graded: %+v", got.Findings)
	}
	text := ""
	for _, n := range got.Notes {
		text += n.Text + "\n"
	}
	for _, want := range []string{
		"lets any inline script run: 'unsafe-inline' in script-src, with no nonce or hash",
		"Give the page's scripts a nonce or a hash",
		"lets a script from any address run: script-src allows https:",
		"Name the hosts scripts come from",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the notes do not say %q:\n%s", want, text)
		}
	}
	if line := ScriptPolicyLine(open); strings.Contains(text+line, "evil.example") || strings.Contains(text+line, "<b>") {
		t.Errorf("text the server wrote reached the report:\n%s\n%s", line, text)
	}

	for name, f := range map[string]HeaderFacts{
		"held":      cspFacts([]string{"default-src 'self'"}),
		"no policy": cspFacts(nil),
		"unread":    {Answered: true, MarkupRead: true, Present: map[string]bool{"Content-Security-Policy": true}},
	} {
		for _, n := range scriptNotes(f) {
			t.Errorf("%s: a note was made: %q", name, n)
		}
	}

	base := scriptNotes(cspFacts([]string{"script-src 'nonce-abc' 'strict-dynamic'"}))
	if len(base) != 1 || !strings.Contains(base[0], "base-uri 'none', or 'self', closes it") {
		t.Errorf("a nonce policy without base-uri: %q", base)
	}
	if n := scriptNotes(cspFacts([]string{"script-src 'nonce-abc'; base-uri 'self'"})); len(n) != 0 {
		t.Errorf("a nonce policy with base-uri: %q", n)
	}
	if n := scriptNotes(cspFacts([]string{"script-src 'nonce-abc'; base-uri *"})); len(n) != 1 {
		t.Errorf("a base-uri of * restricts nothing: %q", n)
	}
}

// The reader takes whatever a server sends and never fails on it, and what
// it says comes from its own words: the policies reach it as the server wrote
// them, control characters and all, and nothing it says may act on a display.
func FuzzScriptPolicyLine(f *testing.F) {
	for _, seed := range []string{
		"default-src 'self'",
		"script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:; base-uri 'none'",
		"script-src * 'unsafe-inline', img-src 'self'",
		";;;, ,\t;script-src\f'sha512-=='",
		"script-src https://*:443/x 'nonce-' 'sha1-abc'",
	} {
		f.Add(seed, "script-src 'self'")
	}
	f.Add("script-src * \x1b[2J", "script-src \u202e'unsafe-inline' \xd8; default-src *")
	f.Fuzz(func(t *testing.T, header, meta string) {
		facts := cspFacts([]string{header}, meta)
		line := ScriptPolicyLine(facts)
		if line == "" {
			t.Fatal("no line")
		}
		displaytest.Clean(t, line)
		displaytest.Clean(t, scriptNotes(facts))
		displaytest.Clean(t, GradeHeaders(facts))
	})
}
