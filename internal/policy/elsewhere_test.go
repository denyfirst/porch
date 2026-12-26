package policy

import (
	"strings"
	"testing"
)

// The list says of each other host what the page gets from it and what that
// lets it do, by the strongest of the things it gives, and puts the ones with
// code in the page first. A host is one row however many things it gives.
func TestWhoElseSaysWhatEachHostCanDo(t *testing.T) {
	got := WhoElse(ContentFacts{Read: true, Others: []OtherHost{
		{Host: "images.example", Kind: "image"},
		{Host: "both.example", Kind: "image"},
		{Host: "both.example", Kind: "script"},
		{Host: "both.example", Kind: "script"},
		{Host: "pinned.example", Kind: "script", Integrity: true},
		{Host: "named.example", Service: "A service", Purpose: "analytics", Kind: NamedInScript},
		{Host: "style.example", Kind: "stylesheet"},
		{Host: "", Kind: "script"},
		{Host: "odd.example", Kind: "something new"},
	}})
	want := []ElsewhereHost{
		{Host: "both.example", Gets: "a script, an image", Code: true},
		{Host: "pinned.example", Gets: "a script, pinned", Code: true},
		{Host: "named.example", Service: "A service", Purpose: "analytics", Gets: "named in the page's own script", Code: true},
		{Host: "style.example", Gets: "a stylesheet"},
		{Host: "images.example", Gets: "an image"},
	}
	if len(got.Hosts) != len(want) {
		t.Fatalf("%d hosts, want %d: %+v", len(got.Hosts), len(want), got.Hosts)
	}
	for i, w := range want {
		g := got.Hosts[i]
		if g.Means == "" {
			t.Errorf("%s: nothing is said of what it can do", g.Host)
		}
		g.Means = ""
		if g != w {
			t.Errorf("row %d is %+v, want %+v", i, g, w)
		}
	}
	if !strings.HasPrefix(got.Hosts[0].Means, "Runs code in this page: it can read what is typed here") {
		t.Errorf("a host with a script and an image is said to: %s", got.Hosts[0].Means)
	}
	if want := "5 other hosts: 2 run code in the page, and the page's own script names one that can."; got.Line != want {
		t.Errorf("%q, want %q", got.Line, want)
	}
}

// Every kind of thing a page gets is known to the list: one that were not
// would drop its host from the report.
func TestEveryKindIsOnTheList(t *testing.T) {
	for _, kind := range []string{"script", "stylesheet", "frame", "object", "image", "media", "form", "font", "file", "connection", NamedInScript} {
		if got := WhoElse(ContentFacts{Read: true, Others: []OtherHost{{Host: "a.example", Kind: kind}}}); len(got.Hosts) != 1 {
			t.Errorf("a host that gives a page a %s is not on the list", kind)
		}
	}
}

// The line says how many and how many of them have code there, and tells a
// page with nobody else on it from one nobody read, and from one read in
// part (R4).
func TestTheLineSaysWhatIsKnown(t *testing.T) {
	script := OtherHost{Host: "a.example", Kind: "script"}
	image := OtherHost{Host: "b.example", Kind: "image"}
	named := OtherHost{Host: "c.example", Kind: NamedInScript}
	named2 := OtherHost{Host: "d.example", Kind: NamedInScript}
	for _, c := range []struct {
		facts   ContentFacts
		want    string
		partial bool
	}{
		{ContentFacts{}, "Not known: the page was not read.", false},
		{ContentFacts{Read: true}, "Nobody: all that the page's markup loads comes from its own host.", false},
		{ContentFacts{Read: true, Others: []OtherHost{image}}, "1 other host: none runs code in the page.", false},
		{ContentFacts{Read: true, Others: []OtherHost{script, image}}, "2 other hosts: one runs code in the page.", false},
		{ContentFacts{Read: true, Others: []OtherHost{named, named2}}, "2 other hosts: the page's own script names 2 that can.", false},
		{ContentFacts{Read: true, Truncated: true}, "Nobody: all that the page's markup loads comes from its own host. Only part of the page was read, or of what it loads listed.", true},
		{ContentFacts{Read: true, Incomplete: true, Others: []OtherHost{script}}, "1 other host: one runs code in the page. Only part of the page was read, or of what it loads listed.", true},
		{ContentFacts{Read: true, MoreThanListed: true, Others: []OtherHost{script}}, "1 other host: one runs code in the page. Only part of the page was read, or of what it loads listed.", true},
	} {
		got := WhoElse(c.facts)
		if got.Line != c.want || got.Partial != c.partial || got.Read != c.facts.Read {
			t.Errorf("%+v\n%q\nwant %q", got, got.Line, c.want)
		}
	}
}

// A script from polyfill.io, or from a name under it, is graded: an advisory
// says what that service serves. A file held to its hash is not, nor is
// anything but a script, a host that only looks like it, or a name in the
// page's own script, which may never load it.
func TestAScriptFromPolyfillIsGraded(t *testing.T) {
	for _, c := range []struct {
		other OtherHost
		want  bool
	}{
		{OtherHost{Host: "polyfill.io", Kind: "script"}, true},
		{OtherHost{Host: "cdn.polyfill.io", Kind: "script"}, true},
		{OtherHost{Host: "cdn.polyfill.io", Kind: "script", Integrity: true}, false},
		{OtherHost{Host: "cdn.polyfill.io", Kind: "image"}, false},
		{OtherHost{Host: "cdn.polyfill.io", Kind: NamedInScript}, false},
		{OtherHost{Host: "mypolyfill.io", Kind: "script"}, false},
		{OtherHost{Host: "polyfill.io.example", Kind: "script"}, false},
	} {
		got := GradeContent(ContentFacts{Read: true, Others: []OtherHost{c.other}})
		if hasFinding(got, "content.script-from-polyfill-io") != c.want {
			t.Errorf("%+v: graded %t, want %t", c.other, !c.want, c.want)
		}
		if c.want && (got.Verdict != Insecure || !strings.Contains(got.Findings[0].Rationale, c.other.Host)) {
			t.Errorf("%+v is %+v", c.other, got.Findings)
		}
	}
	if got := GradeContent(ContentFacts{Others: []OtherHost{{Host: "polyfill.io", Kind: "script"}}}); len(got.Findings) != 0 {
		t.Error("a page nobody read was graded")
	}
}
