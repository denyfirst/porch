package markup

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Most tags are put on a page by a few lines of script that load the rest.
// The host of a known service in an address of an inline script is read,
// however the address is written; anything else a script says is not kept, and
// nor is a script no browser runs.
func TestAServiceAPagesScriptNamesIsRead(t *testing.T) {
	for _, c := range []struct {
		name, page string
		want       []string
	}{
		{"Google's snippet", `<script>(function(w,d,s,l,i){j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;})(window,document,'script','dataLayer','GTM-X');</script>`, []string{"www.googletagmanager.com"}},
		{"with no scheme", `<script>load("//static.hotjar.com/c/hotjar-1.js")</script>`, []string{"static.hotjar.com"}},
		{"as JSON writes it", `<script>var c={"u":"https:\/\/connect.facebook.net\/en_US\/fbevents.js"}</script>`, []string{"connect.facebook.net"}},
		{"in capitals", `<SCRIPT>x="HTTPS://WWW.Clarity.MS/tag/"</SCRIPT>`, []string{"www.clarity.ms"}},
		{"two, one of them twice", `<script>a="https://bat.bing.com/x";b="https://snap.licdn.com/y"</script><script>c="https://bat.bing.com/z"</script>`, []string{"bat.bing.com", "snap.licdn.com"}},
		{"a module", `<script type="module">import "https://esm.sh/x"</script>`, []string{"esm.sh"}},
		{"a host nobody here knows", `<script>api="https://internal-api.example.org/v1?key=s3cr3t"</script>`, nil},
		{"a lookalike", `<script>a="https://googletagmanager.com.evil.example/x"</script>`, nil},
		{"a comment is no address", `<script>// www.googletagmanager.com is not here
		</script>`, nil},
		{"a path is no address", `<script>a="/www.googletagmanager.com/x"</script>`, nil},
		{"waiting for consent", `<script type="text/plain">a="https://www.googletagmanager.com/gtm.js"</script>`, nil},
		{"data", `<script type="application/ld+json">{"a":"https://www.youtube.com/x"}</script>`, nil},
		{"beside a src, which runs instead", `<script src="/app.js">a="https://www.googletagmanager.com/gtm.js"</script>`, nil},
		{"in a style", `<style>a{b:url(https://www.googletagmanager.com/x)}</style>`, nil},
		{"after the script that held it", `<script>1</script><p>https://www.googletagmanager.com/</p>`, nil},
	} {
		if got := read(t, c.page).Named; !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	// Bounded, and says so.
	var page strings.Builder
	page.WriteString("<script>")
	for i := 0; i < maxNamed+1; i++ {
		fmt.Fprintf(&page, "a='https://x%d.google-analytics.com/';", i)
	}
	f := read(t, page.String()+"</script>")
	if len(f.Named) != maxNamed || !f.MoreThanListed {
		t.Errorf("%d services named, more than listed %t; want %d and true", len(f.Named), f.MoreThanListed, maxNamed)
	}
}

// A script waiting for consent has a type no browser runs, and its src is
// fetched by nobody: it is not on the page until a visitor agrees.
func TestAScriptNoBrowserRunsIsNotOnThePage(t *testing.T) {
	f := read(t, `<script type="text/plain" src="https://a.example/x.js"></script>
		<script type="application/json" src="http://b.example/x.json"></script>
		<script type="text/javascript; charset=utf-8" src="https://c.example/x.js"></script>
		<script type="application/x-javascript" src="https://d.example/x.js"></script>
		<script type="" src="https://e.example/x.js"></script>`)
	if got := hosts(f, KindScript); !slices.Equal(got, []string{"c.example", "d.example", "e.example"}) {
		t.Errorf("scripts from %v", got)
	}
}

// A preload is what its as attribute says it is. Every one was called a
// script until 2026-12-27, so a font fetched ahead read as code from
// elsewhere. Over plaintext a browser refuses each of them.
func TestAPreloadIsWhatItFetches(t *testing.T) {
	f := read(t, `<link rel="preload" as="script" href="https://script.example/a">
		<link rel="modulepreload" href="https://module.example/a">
		<link rel="preload" as="STYLE" href="https://style.example/a">
		<link rel="preload" as="font" href="https://font.example/a">
		<link rel="preload" as="image" href="https://image.example/a">
		<link rel="preload" as="video" href="https://video.example/a">
		<link rel="preload" as="fetch" href="https://fetch.example/a">
		<link rel="preload" href="https://nothing.example/a">
		<link rel="preload" as="font" href="http://plain.example/a">`)
	want := map[string]Kind{
		"script.example": KindScript, "module.example": KindScript, "style.example": KindStyle, "font.example": KindFont,
		"image.example": KindImage, "video.example": KindMedia, "fetch.example": KindFile, "nothing.example": KindFile, "plain.example": KindFont,
	}
	if len(f.References) != len(want) {
		t.Fatalf("%d references, want %d: %+v", len(f.References), len(want), f.References)
	}
	for _, r := range f.References {
		if r.Kind != want[r.Host] || r.Blocking != (r.Host == "plain.example") {
			t.Errorf("%s is %s, blocking %t; want %s", r.Host, r.Kind, r.Blocking, want[r.Host])
		}
	}
}

// A preconnect opens a connection to a host that then knows who is visiting.
// It fetches nothing, so over plaintext it is not mixed content and is left
// out, and one to the page's own host is nobody else.
func TestAPreconnectIsAConnectionAndNothingMore(t *testing.T) {
	f := read(t, `<link rel="preconnect" href="https://fonts.example" crossorigin>
		<link rel="dns-prefetch preconnect" href="http://plain.example">
		<link rel="preconnect" href="https://`+pageHost+`">
		<link rel="dns-prefetch" href="https://hint.example">`)
	if len(f.References) != 1 || f.References[0] != (Reference{Kind: KindConnect, Host: "fonts.example", ThirdParty: true}) {
		t.Errorf("read %+v", f.References)
	}
}
