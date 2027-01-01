// Package web serves the pages a person sees.
//
// Everything is embedded in the binary. That is not only a convenience: a
// handler that reads from disk has a path to get wrong, a directory that can
// be listed, and a traversal to defend. An embedded filesystem has fixed
// contents decided at build time, so none of those questions arise.
//
// The routes are an explicit table rather than a file server. The same
// reasoning applies as to hostname characters elsewhere in this project:
// listing what is allowed cannot be surprised by something nobody thought to
// forbid.
//
// Pages share one layout. Four copies of a header would be four places for
// it to drift, and a footer that disagrees with itself is a small thing that
// costs more than it looks on a site whose argument is that it can be
// checked. Each page is a fragment; the shell is applied once at startup and
// the result is served as fixed bytes.
package web

import (
	"bytes"
	"embed"
	"encoding/xml"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/httpapi"
	"github.com/denyfirst/porch/internal/ociimage"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/promises"
)

//go:embed assets
var assets embed.FS

// contentSecurityPolicy is deliberately not the one the API uses.
//
// The API returns JSON and needs nothing at all, so its policy denies
// everything. A page needs a stylesheet, its typeface and, on one route, a
// script, so its policy must be looser. Sharing one policy between them is the usual way a
// strict header quietly becomes a permissive one: the page forces 'self' into
// it, and the API silently inherits permission it never needed.
//
// There is no 'unsafe-inline' anywhere, which is what makes this policy worth
// having. That in turn is why there is no inline style or script in any asset.
// The two trusted-types directives are the same rule as the test in
// internal/web that forbids innerHTML in app.js, moved from build time to run
// time. The test reads the file this repository ships; the header binds the
// script the browser actually ran. They answer different questions and the
// second is the one a user is exposed to, so a page that argues its script
// cannot reach a markup parser should say so where a browser can enforce it.
//
// 'none' rather than a policy name because app.js creates no policy: it builds
// every node with createElement and textContent, so there is no sink to feed
// and nothing to allow. Browsers that do not implement this ignore both
// directives, which costs nothing and is why they are safe to send.
const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'self'; " +
	"style-src 'self'; " +
	"img-src 'self'; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"form-action 'none'; " +
	"frame-ancestors 'none'; " +
	"base-uri 'none'; " +
	"require-trusted-types-for 'script'; " +
	"trusted-types 'none'"

// SiteURL is where the demonstration is served from, and it is written down
// for one job: the address a page gives as its own.
//
// Search engines had the old shape of this project — a TLS checker called
// denyfirst — because that is what the pages said for months, and the pages
// now say something else. A canonical address and the same title in the
// social tags is how a page states which address it is, so that the one being
// read is the one indexed.
//
// Only the demonstration says it. An installation somebody runs is on their
// address, not ours, and pointing it here would tell a search engine their
// pages are copies of ours.
//
// SiteURL is the organisation's address: its front page, its undertakings,
// and the contacts RFC 9116 points at. It is served by denyfirst/site since
// 2026-11-26, and this program links to it. PorchURL is the demonstration's
// own name, where its pages and its API are (hosts.go).
const (
	SiteURL  = "https://denyfirst.dev"
	PorchURL = "https://porch.denyfirst.dev"
)

// SecurityTxtPath is where RFC 9116 requires the file to be served. denyfirst.dev
// serves ours there, and the demonstration sends its own copy of the address
// to it; an installation serves nothing there (contactsMoved).
const SecurityTxtPath = "/.well-known/security.txt"

// PGPKeyPath is where denyfirst.dev serves the key a reporter encrypts to.
const PGPKeyPath = "/pgp-key.txt"

// PGPFingerprint identifies the key at PGPKeyPath, as Porch's page and
// SECURITY.md state it.
//
// A key served from this domain and identified only by this domain proves
// nothing: whoever takes the domain serves their own key beside their own
// fingerprint, and a reporter encrypts an unpublished vulnerability straight
// to them. The fingerprint is therefore also in SECURITY.md, which lives on
// GitHub behind a different account and a different set of credentials. A
// reporter compares the two; taking one is not taking both.
//
// A test fails if the copies in this repository disagree, because two sources
// that always agree because nobody checks are one source written twice. The
// key itself, and security.txt beside it, are denyfirst/site's, whose tests
// hold them to the same fingerprint.
const PGPFingerprint = "75B7A18A89715E3775DBCA2EA8D994D1221AA045"

// page is one rendered document.
type page struct {
	Title       string
	Description string

	// Fragment names the file holding the body.
	Fragment string

	// Script is true only where one is needed. A page that carries no script
	// should not load one, however harmless it is: the fewer routes that
	// execute code, the smaller the question of what that code does.
	Script bool

	// Styles is a stylesheet of this page's own, beside the one every page
	// has. The front page has one: its window and its scenes are drawn
	// nowhere else, and an installation never sends them.
	Styles string

	// Data, when set, means the fragment is a template rather than fixed
	// markup, and is executed with this value before the layout wraps it.
	//
	// One page needs it. The limits of this method are declared once in
	// internal/policy, where the code that emits them lives, and the page
	// that explains them ranges over that declaration. Copying the sentences
	// into the markup would put them in two places, and two places drift —
	// which is the whole argument of R16, applied to a third renderer.
	Data any

	// Section is which part of an installation's workspace the page belongs
	// to: overview, check, domains, history, watch, security or installation, or reference for the
	// documents. The rail marks it current. Empty is reference, set by render;
	// the demonstration has no rail and ignores it.
	Section string

	// SignedIn says the page is behind a password, so it offers a way to sign
	// out. Set by render.
	SignedIn bool

	// Heading is what the workspace's top bar names the page, set by render
	// from Section where a page gives none.
	Heading string

	// RailChecks are the checks the rail lists under Checks, each a link to
	// its own page. Set by render, from consoleChecks, so the rail and the
	// pages cannot name different checks.
	RailChecks []consoleCheck

	// Brand is true on the demonstration, which is denyfirst's and carries
	// its wordmark in the footer; an installation somebody runs is porch, by
	// denyfirst, and says so there. Set by render from the build.
	Brand bool

	// Path is the address this page is served at, set at startup from the
	// table, and Canonical is that address on the demonstration's own host.
	// Empty on an installation somebody runs, where the layout then sends no
	// canonical address and no social tags at all.
	Path      string
	Canonical string

	// SiteBase and PorchBase are what the layout puts in front of a link to
	// the organisation's pages and to Porch's: the two addresses on the
	// demonstration, where they are different names served by different
	// programs, and nothing on an installation, where every page is its own.
	// Set by render.
	SiteBase  string
	PorchBase string

	// Body is filled in at startup. It is template.HTML because the fragment
	// is a file in this repository rather than anything a user supplied.
	Body template.HTML
}

// pages is the whole site.
//
// There were five of these and now there are three. Splitting the
// explanation across separate pages for scanning, privacy and guarantees
// meant a reader had to already know which one answered their question, and
// somebody who arrives because a scan reached their server does not. One page
// with headings and a set of jump links reads better than three that each
// tell a third of the story.
var pages = map[string]*page{
	// The scanner has an address of its own.
	//
	// It was at "/", which is the project's address rather than this check's.
	// One service and one site were the same thing while there was one
	// service; they stop being the same thing the moment there is a second,
	// and by then every report anybody has shared points at "/" — so the
	// front page cannot become a front page without moving the tool out from
	// under those links.
	//
	// Moved now, while nobody is hurt by it. What is at "/" today is a
	// temporary redirect here, and when the project has a front page to put
	// there the redirect goes and this address does not move.
	"/tls": {
		Title:       "Transport check — Porch by denyfirst",
		Description: "Checks a server's TLS versions, ciphers and certificate against cited standards.",
		Fragment:    "assets/index.html",
		Script:      true,

		// The page has to say which deployment it is, because the two answer
		// differently and a visitor who cannot tell them apart will read a
		// refusal as a fault. One template, branching once, rather than two
		// pages that drift.
		Data: scanPage{Demo: demo.Enabled, Hosts: demo.Hosts()},
	},
	"/privacy": {
		Title:       "Privacy — Porch by denyfirst",
		Description: "What this service keeps, what a scan sends, and how to stop one.",
		Fragment:    "assets/privacy.html",
		Data:        porchPrivacy{Porch: promises.Porch},
	},
	// The name inventory, and the page that says what it cannot show.
	//
	// Its own address space rather than a section under a check: it grades
	// nothing, it is about a domain rather than a host, and it carries a
	// paragraph about its own limits that would read as a disclaimer if it sat
	// inside a graded report.
	// The data is here rather than only on the demonstration's branch, and
	// that is not tidiness: render parses a fragment as a template only where
	// there is data for it, so a page whose fragment gained a condition and
	// whose entry did not gain a value serves `{{if .Demo}}` to a reader as
	// text. Every self-hosted copy of v0.23.x did.
	"/names": {
		Title:       "The names under your domain — Porch by denyfirst",
		Description: "Lists the names under a domain from public certificates and its DNS records.",
		Fragment:    "assets/names.html",
		Script:      true,
		Data:        namesPage{},

		// Named, because render defaults a page with no section to the
		// reference one — and the rail then drew the current-page mark on
		// Docs while somebody stood on Names. A workspace page that says
		// which part of the workspace it is cannot be marked as another.
		Section: "names",
	},

	"/terms": {
		Title:       "Terms of use — Porch by denyfirst",
		Description: "What you agree to when you use this, and what a result is not.",
		Fragment:    "assets/terms.html",
		Data:        struct{ Demo bool }{demo.Enabled},
	},

	// The web check, beside the TLS one rather than under it.
	//
	// Neither is a subset of the other. A site can negotiate TLS 1.3 with a
	// clean chain and still serve content on port 80 with no policy declared,
	// and the handshake check grades that host strong — correctly, and while
	// saying nothing about the way it is actually reached. Two checks, two
	// addresses, two rule sets, and a front page at "/" later that runs both
	// against one name.
	"/web": {
		Title:       "Reach check — Porch by denyfirst",
		Description: "Checks HTTPS redirects, HSTS, cookies and headers.",
		Fragment:    "assets/web.html",
		Script:      true,
		Data:        scanPage{Demo: demo.Enabled, Hosts: demo.Hosts()},
	},
}

// scanPage is what assets/index.html branches on.
type scanPage struct {
	// Demo is true in the build that runs on denyfirst.dev.
	Demo bool

	// Hosts is what that build offers, and is empty in the other one.
	Hosts []demo.Host
}

// ToolName is what this tool is called on the pages it serves.
//
// One constant, because the name appears in a heading, in a page title and in a
// description, and three copies of a name is three places for it to be changed
// in two. It is deliberately not the rule-set names: those carry the name too,
// and they are declared in internal/policy where the rules are, so that a
// report and the page that explains it cannot disagree about which tool graded
// it.
const ToolName = "porch"

// consoleCheck is one row of the console's check list.
//
// Built from internal/policy rather than written into the markup, so the rule
// set a box offers is the rule set the report comes back carrying. A page that
// named its own would be a second source for the one string a reader uses to
// decide whether two reports are comparable.
type consoleCheck struct {
	ID     string
	Label  string
	Says   string
	Policy string

	// Page is where this row goes instead of being run beside the others.
	//
	// Empty for a check: a box the console ticks, runs, and reports under the
	// same heading as the rest. Set for the name inventory, which is on this
	// list because that is where somebody looks and is not a check — it asks
	// about a whole domain rather than one host, it grades nothing, and it
	// takes an input the four boxes have no field for: an address range.
	//
	// A box was tried first and was worse than either option it sat between.
	// The console has nowhere to type a range, so a run from here reported the
	// reverse walk as never asked, every time, with nothing on the page to do
	// about it — a control that half-runs the thing it offers. A door to the
	// page that runs all of it costs one click and hides nothing.
	Page string

	// InstallationOnly is a check the demonstration does not offer. The SSH
	// check is one: the demonstration's SSH server is the machine it runs
	// on, and a page anybody can press would have it connect to its own port
	// 22 for anybody (internal/httpapi refuses it there).
	InstallationOnly bool
}

// consolePage is what assets/console.html reads.
type consolePage struct {
	Tool   string
	Checks []consoleCheck

	// Single is the one check a check's own page runs, with what it reaches.
	// Every page drawn from console.html has one since New check, which
	// offered them all, went in v0.49.0.
	Single  *consoleCheck
	Reaches string
}

// checkPages is each check's own page, by path. Written out rather than built
// from the list, so the path is in the source where docs/features.md's test
// reads it; TestEveryCheckHasItsOwnPage holds it to consoleChecks.
var checkPages = map[string]string{
	"/check/tls":  "tls",
	"/check/web":  "web",
	"/check/mail": "mail",
	"/check/dns":  "dns",
	"/check/ssh":  "ssh",
}

// checkReaches says, in a line, what each check reaches, as docs/checks.md
// lists it in full. A check's own page leads with it, so whoever runs one
// knows before pressing the button what it will ask of their servers and of
// anybody else.
var checkReaches = map[string]string{
	"tls":  "The server on its TLS port, one handshake per version and cipher suite, and one over UDP for HTTP/3; twenty-one ports of services that should never face the internet, one connection each with nothing sent; the certificate's authority, for its revocation list and for when it wants the certificate renewed; and Cert Spotter.",
	"web":  "The site on ports 80 and 443: its front page, security.txt, the other form of the name, and eleven files that should never be served; and hstspreload.org.",
	"mail": "DNS, through the resolver; the MTA-STS policy file; and each mail server, up to eight, on port 25 to ask for STARTTLS, and your own on the six ports mail programs use. No mail and no password is sent.",
	"dns":  "The domain's name servers, mostly through the resolver; its registry, over RDAP; and RIPEstat, for whether its routes are signed.",
	"ssh":  "The SSH server on port 22, one connection, closed before anybody signs in; and the resolver, for the host key's fingerprint in DNS.",
}

// consoleChecks is the list the console offers, in the order it runs them.
//
// Named for what each one reads rather than for how hard it pushes. docs/scope.md
// refuses the words full, deep and active, because each quietly authorises
// something this project has already declined to do, and a control labelled
// "Full scan" would undo that argument in the one place a user actually looks.
// FromNetwork reports whether this check can be asked from the operator's
// own network, as the service answers it: the check's own page offers the
// choice there and nowhere else.
func (c consoleCheck) FromNetwork() bool {
	return httpapi.FromNetwork(c.ID)
}

func consoleChecks() []consoleCheck {
	return []consoleCheck{
		{"tls", "Transport", "TLS versions, ciphers and the certificate", policy.TLSVersion, "", false},
		{"web", "Reach", "HTTPS redirects, HSTS, cookies and headers", policy.WebVersion, "", false},
		{"mail", "Mail", "SPF, DKIM, DMARC, MTA-STS and the mail servers", policy.MailVersion, "", false},
		{"dns", "DNS", "name servers, DNSSEC and zone transfers", policy.DNSVersion, "", false},
		{"ssh", "SSH", "key exchange, ciphers and the host key, before any login", policy.SSHVersion, "", true},

		// The inventory, last, and a door rather than a box.
		//
		// It was reachable only from its own page until 2026-09-28, which
		// meant somebody had to know it existed to find it — the worst way to
		// offer the one mode that answers "what have I got". It is on the
		// list now, and it opens the page that runs all of it: the console
		// has no field for an address range, so a box here reported the
		// reverse walk as never asked every time it ran, with nothing on the
		// page to do about it.
		//
		// The column where the others carry a rule-set name carries a word,
		// so nothing on the row claims a verdict is coming.
		{"names", "Names", "names under the domain, from certificates and DNS",
			policy.Informational, "/names", false},
	}
}

// demonstratedChecks is the list the demonstration offers: every check but
// those only an installation runs.
func demonstratedChecks() []consoleCheck {
	var out []consoleCheck
	for _, c := range consoleChecks() {
		if !c.InstallationOnly {
			out = append(out, c)
		}
	}
	return out
}

// moved are paths that used to be pages of their own, or that a reader is
// likely to guess.
//
// A permanent redirect rather than a 404, because the old address is the one
// printed on a scanning notice and may be sitting in somebody's notes.
//
// /security.txt is here for a different reason. RFC 9116 puts the file under
// /.well-known/ and treats the top-level path as legacy, but a person looking
// for a way to report a vulnerability will try the short one, and answering
// that with a 404 costs a report. Redirecting rather than serving two copies
// keeps the canonical URL in the file true.
var moved = map[string]string{
	"/scanning": "/privacy#scans",
	"/about":    "/privacy",

	// How the checks work, and the docs, are on GitHub. These addresses are
	// in user agents, command-line output and reports already shared.
	"/docs":         DocsURL,
	"/undertakings": "/privacy#promises",
	"/method":       ChecksURL + "#tls",
	"/tls/method":   ChecksURL + "#tls",
	"/web/method":   ChecksURL + "#web",
	"/mail/method":  ChecksURL + "#mail",
	"/dns/method":   ChecksURL + "#dns",
	"/names/method": ChecksURL + "#names",
}

// DocsURL is where Porch's documentation is, and ChecksURL the document on
// how each check works, which reports and the command line link to.
const (
	DocsURL   = "https://github.com/denyfirst/porch/tree/main/docs"
	ChecksURL = "https://github.com/denyfirst/porch/blob/main/docs/checks.md"
)

// standingIn are addresses serving something other than what they will serve.
//
// The distinction it holds is worth keeping: a permanent redirect is a promise
// that an address has finished changing, and a temporary one is the opposite
// promise. `moved` above is for the first. This is where an address of the
// second kind goes, so that nobody writing a route has to work out which kind
// they meant from the status code somebody else typed.
//
// It held "/" until both builds had a front page. The demonstration's root
// stood in for /tls while there was one check to explain — a console asking a
// visitor to pick between checks answered a question they had not asked — and
// an installation's root stood in for the tool. From v0.49.0 an installation's
// root stands in again, for the Overview, set by Configure: New check, which
// ran every check at once, is gone, and what an installation opens on is a
// choice that can be made again. The demonstration's root is its front page.
//
// This comment said otherwise until 2026-09-25, in twenty-four lines describing
// a project with one check and a root that redirects. It sat directly above a
// function whose own comment said the opposite, which is the state a comment
// reaches when the code under it is changed and the paragraph above it is not.
// In a project whose method is that the reasoning is written down, that is a
// defect rather than untidiness: a reader who trusts it learns a routing model
// this program does not have.
//
// Every response here carries Cache-Control: no-store, so neither kind is
// cached in practice. The status code is still the honest one, because it is
// read by people and by intermediaries that ignore the header.
var standingIn = map[string]string{}

// servedFile is an asset served as it is.
type servedFile struct {
	name        string
	contentType string
}

// files are the assets served as they are.
var files = map[string]servedFile{
	"/style.css":  {"assets/style.css", "text/css; charset=utf-8"},
	"/app.js":     {"assets/app.js", "text/javascript; charset=utf-8"},
	"/explain.js": {"assets/explain.js", "text/javascript; charset=utf-8"},
	"/theme.js":   {"assets/theme.js", "text/javascript; charset=utf-8"},
	"/session.js": {"assets/session.js", "text/javascript; charset=utf-8"},
	// Porch's own icon: a p, and the stop in its violet.
	"/porch-icon.svg": {"assets/porch-icon.svg", "image/svg+xml"},

	// The same mark at the address the pages link since 2026-10-07. The marks
	// changed under the old addresses on 2026-10-06, and a browser that had
	// kept the earlier icon for an address went on showing it; a new address
	// is fetched. The old one still answers, for whoever kept it.
	//
	// denyfirst's mark was served here too, at /favicon.svg and
	// /icon-denyfirst.svg, with an .ico and a touch icon of it, until the
	// organisation's pages left for denyfirst/site in v0.37.0.
	"/icon-porch.svg": {"assets/porch-icon.svg", "image/svg+xml"},

	// For what reads no SVG: an .ico of the mark at 16, 32 and 48 pixels, and
	// a square of it at 180 for a phone's home screen. Browsers ask for these
	// two addresses whatever a page links.
	"/favicon.ico":          {"assets/porch.ico", "image/x-icon"},
	"/apple-touch-icon.png": {"assets/porch-touch.png", "image/png"},
	// The one typeface every page is set in, served from here so a reader's
	// browser asks nobody else for it. Schibsted Grotesk, under the SIL Open
	// Font License 1.1 (schibsted-grotesk-OFL.txt beside it).
	FontPath: {"assets/schibsted-grotesk.woff2", "font/woff2"},
}

// FontPath is where the typeface is served. It is public on an installation
// behind a password, because the sign-in page is set in it too.
const FontPath = "/schibsted-grotesk.woff2"

// contactsMoved are this project's own contacts: where to report a security
// problem in it, and the key to encrypt the report to. denyfirst.dev serves
// them, from denyfirst/site since 2026-11-26. The demonstration served them
// itself until v0.37.0, and sends the addresses it served them at there,
// because reports and pages already shared name them. Nothing else does.
//
// Every build served them until 2026-09-28, and on an installation each one
// was wrong. Its Canonical named denyfirst.dev, so by RFC 9116 the file was
// not authoritative for the host serving it. It sent somebody who found a
// fault in that host — somebody else's machine — to us, who cannot fix it and
// should not be told about it. Its Expires date was fixed in the binary, so an
// installation left on one release would one day serve a lapsed file, which
// D1 calls worse than none. And it answered anyone who could reach an
// installation with our name, which is a way to find installations of this
// tool that their operators never agreed to. An operator who wants a
// security.txt publishes their own, naming themselves.
var contactsMoved = map[string]string{
	SecurityTxtPath: SiteURL + SecurityTxtPath,
	"/security.txt": SiteURL + SecurityTxtPath,
	PGPKeyPath:      SiteURL + PGPKeyPath,
}

// socialCards is the picture a link preview shows for the demonstration's
// pages, at 1200 by 630 pixels, which is what the previews that show a large
// picture ask for. The layout names it in og:image, with that size beside it
// so a preview need not fetch the picture to lay it out; a test holds the two
// to each other.
//
// The demonstration's only: an installation says nothing to a link preview,
// for the reason it states no canonical address.
//
// It is a few lines the front page already says, set as a picture, and
// nothing else. It carries no metadata, which a test checks: a screenshot tool
// writes its own name, a path or a date into a PNG unless it is told not to,
// and none of those is anybody's business. denyfirst.dev's card is
// denyfirst/site's.
var socialCards = map[string]servedFile{
	"/og-porch.png": {"assets/og-porch.png", "image/png"},
}

// rendered holds every page as finished bytes.
//
// Built once at startup rather than per request. A template executed on every
// request is a small cost and a large surface: nothing here varies per
// visitor, so nothing here should be assembled per visitor.
var rendered = map[string][]byte{}

func init() {
	// Our contacts are denyfirst.dev's, on the one deployment that is ours to
	// answer for, and so is the picture a link preview shows.
	if demo.Enabled {
		for path, to := range contactsMoved {
			moved[path] = to
		}
		for path, file := range socialCards {
			files[path] = file
		}
		for path, file := range frontFiles {
			files[path] = file
		}
	}

	// The Porch page exists on the demonstration only. An installation
	// somebody runs is the tool at "/" and needs no page explaining it:
	// nobody there needs the product explained to them.
	if demo.Enabled {
		// The name inventory is here, and it lists this project's own estate.
		//
		// Both pages were deleted until 2026-09-27, on the ground that this
		// deployment queries no transparency log. That promise was written
		// when the demonstration scanned whatever it was given, and it
		// protected a visitor's domain from being named to a monitor. The
		// hosts this build may touch are compiled in, so there is no visitor's
		// domain to protect any more — and what the deletion cost was the
		// demonstration of the one mode that reads several sources and says
		// which named what. A demonstration that shows less than the product
		// misrepresents it downwards.
		//
		// The form is fixed to the estate this deployment owns rather than
		// left open, because an open field on a page that then refuses is the
		// thing the deletion was right about (N12).
		pages["/names"].Data = namesPage{Target: demoDomain(), Demo: true}

		// At "/" since v0.37.0. It was at /porch while one program served
		// denyfirst.dev's front page at "/" too, and on porch.denyfirst.dev
		// "/" was this page served under the other's address; /porch answers
		// with the move, for whoever linked it.
		moved["/porch"] = "/"
		pages["/"] = &page{
			Title:       "Porch — TLS, web, mail and DNS checks — denyfirst",
			Description: "Porch checks what your servers show the outside world: TLS, website, mail, DNS and SSH. It checks hosts inside your own network too. Self-hosted. See it run on our own domain.",
			Fragment:    "assets/porch.html",
			Script:      true,
			Styles:      "/front.css",
			Data: porchPage{Hosts: demo.Hosts(), Checks: demonstratedChecks(), Own: ownServerChecks(), MadeUp: madeUp(),
				ImageDigest: pageImageDigest(), Release: pageRelease()},
		}
	}

	for path, p := range pages {
		p.Path = path
		body, err := render(p)
		if err != nil {
			// At startup, so a broken page stops the process instead of
			// reaching a visitor with a hole in it.
			panic("web: rendering " + path + ": " + err.Error())
		}
		rendered[path] = body
	}

	buildPlain()

	// The console, with nothing configured yet. Configure replaces it once the
	// program knows what this installation is; until then it describes the
	// stricter reading of its own state, which is the safe way round.
	//
	// Rendered here at all so that every path in the table answers from the
	// moment the package loads, including in a test that never calls Configure.
	if !demo.Enabled {
		renderWorkspace(Installation{})
	}
}

// render turns one page into the bytes served for it.
//
// Split out of init() so that a page whose content depends on how the program
// was started can be built later, through exactly the same steps. Two rendering
// paths would be two chances for the shell, the method link or the escaping to
// differ between pages, and the one that differs is the one nobody is looking
// at.
func render(p *page) ([]byte, error) {
	layout, err := template.ParseFS(assets, "assets/layout.html")
	if err != nil {
		return nil, err
	}

	p.Brand = demo.Enabled
	if p.Brand {
		p.SiteBase, p.PorchBase = siteBase(), porchBase()
		if p.Path != "" {
			p.Canonical = canonicalURL(p.Path)
		}
	}
	p.SignedIn = signedIn && p.Section != "login"
	if p.Section == "" {
		p.Section = "reference"
	}
	if p.Heading == "" {
		p.Heading = sectionHeadings[p.Section]
	}
	// From none: a page that depends on how the installation was started is
	// rendered again once that is known, and the names page listed every check
	// twice from v0.49.0 to v0.50.1.
	p.RailChecks = nil
	for _, c := range consoleChecks() {
		if c.Page == "" {
			p.RailChecks = append(p.RailChecks, c)
		}
	}
	if p.Heading == "" {
		// A document is named by its own title, without the maker, which some
		// titles put first and some last.
		title := strings.TrimPrefix(p.Title, "denyfirst — ")
		p.Heading, _, _ = strings.Cut(title, " — ")
	}

	fragment, err := assets.ReadFile(p.Fragment)
	if err != nil {
		return nil, err
	}
	if p.Data != nil {
		// Parsed as a template, and its values escaped by html/template on the
		// way in. They come from this repository either way; the escaping is
		// not a defence against them but the reason a sentence containing an
		// angle bracket cannot silently become markup.
		body, err := template.New(p.Fragment).Parse(string(fragment))
		if err != nil {
			return nil, err
		}

		var filled bytes.Buffer
		if err := body.Execute(&filled, p.Data); err != nil {
			return nil, err
		}
		fragment = filled.Bytes()
	}
	p.Body = template.HTML(fragment) //nolint:gosec // a file in this repository, not user input

	var out bytes.Buffer
	if err := layout.Execute(&out, p); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Handler serves the site.
// Configure tells the pages what this installation is.
//
// Called once, before Handler, by whatever builds the service. Everything else
// here is rendered at init() from facts that are true at build time; this is
// the one thing that is not, because whether a boundary was configured is
// decided on the command line.
//
// Not calling it leaves the console saying no proof of control is required and
// no page is read, which is the safe direction for it to be wrong in. A page
// claiming a boundary that is not there would tell an operator their service is
// safe to expose when it is not; a page understating one costs them a second
// look at a flag.
//
// guarded says a password is in front of the installation. Every page is then
// rendered again, because each carries a way to sign out, and the sign-in page
// is added.
// Installation is what this copy of the service is, as its pages describe it.
//
// A struct rather than a row of booleans: the privacy page has to say which
// sources this installation asks, and a page telling an operator something
// false about their own installation is the worst thing on this site, because
// it is the page they would quote (N14). It said "no certificate transparency
// log and no revocation responder is asked by this service" unconditionally
// until 2026-09-27, while both were.
//
// A proof of control and a password are not on it: porchd does not start
// without either, so every installation these pages describe has both, and a
// page that could say otherwise would carry a sentence nothing can make true.
type Installation struct {
	// Register names the passive register the inventory asks. Empty means
	// none was configured.
	Register string

	// ReadsCertificates says each name that answers may be asked for the
	// certificate it presents.
	ReadsCertificates bool
}

func Configure(in Installation) {
	// The demonstration's root is its front page and its privacy page is its
	// own; neither depends on how it was started.
	if demo.Enabled {
		return
	}
	signedIn = true
	for path, p := range pages {
		body, err := render(p)
		if err != nil {
			panic("web: rendering " + path + ": " + err.Error())
		}
		rendered[path] = body
	}
	renderWorkspace(in)
	rendered["/login"] = renderSignIn()
	rendered["/setup"] = renderAlone("Set up — "+ToolName, "Choose this installation's password.", "assets/setup.html")
	rendered["/confirm"] = renderAlone("Confirm it's you — "+ToolName, "Confirm a change to how this installation is signed into.", "assets/confirm.html")
}

// signedIn is true once an installation is configured, since every one has a
// password in front of it: every page past the gate is one somebody signed in
// to see, and offers a way out.
var signedIn bool

// PublicPaths are what anybody may reach on an installation behind a
// password: the sign-in page, the setup page an installation with no
// password yet shows instead, and what they draw and run with. The gate
// sends each to the other when it is not the one that applies.
func PublicPaths() []string {
	return []string{"/login", "/setup", "/style.css", "/theme.js", "/session.js", "/icon-porch.svg", "/favicon.ico", "/apple-touch-icon.png", FontPath}
}

// renderSignIn is the one page an installation behind a password shows to
// somebody who has not signed in.
func renderSignIn() []byte {
	return renderAlone("Sign in — "+ToolName, "Sign in to this installation.", "assets/login.html")
}

// renderAlone renders a page drawn as a card on its own, with no rail: the
// sign-in page, the setup page and the page that confirms it's you.
func renderAlone(title, description, fragment string) []byte {
	body, err := render(&page{
		Title:       title,
		Description: description,
		Fragment:    fragment,
		Section:     "login",
	})
	if err != nil {
		panic("rendering " + fragment + ": " + err.Error())
	}
	return body
}

// sectionHeadings names each part of the workspace in its top bar.
var sectionHeadings = map[string]string{
	"overview":     "Overview",
	"check-tls":    "Transport",
	"check-web":    "Reach",
	"check-mail":   "Mail",
	"check-dns":    "DNS",
	"check-ssh":    "SSH",
	"domains":      "Domains",
	"history":      "History",
	"names":        "Names",
	"lookalikes":   "Lookalikes",
	"watch":        "Watch",
	"security":     "Security",
	"installation": "This installation",
}

// renderWorkspace renders every page whose content depends on how this
// installation was started: the four parts of the workspace, and the privacy
// page, which says what this copy keeps.
func renderWorkspace(in Installation) {
	// The root stands in for the Overview. It was New check, which ran every
	// check at once, until v0.49.0: each check has a page of its own, and
	// what they found together is what the Overview shows (asked on
	// 2026-12-21). A stand-in rather than a move, because what an
	// installation opens on is a choice that can be made again.
	delete(rendered, "/")
	standingIn["/"] = "/overview"
	for path, id := range checkPages {
		for _, c := range consoleChecks() {
			if c.ID == id {
				rendered[path] = renderCheck(c)
			}
		}
	}
	rendered["/privacy"] = renderPrivacy(in)
	for _, part := range []struct{ path, section, fragment, description string }{
		{"/overview", "overview", "assets/overview.html",
			"Every proven domain against the five questions, from the newest reports this installation kept."},
		{"/domains", "domains", "assets/domains.html",
			"The domains this installation may check, and the record that shows each one is yours."},
		{"/lookalikes", "lookalikes", "assets/lookalikes.html",
			"Names that pass for a proven domain, and which of them somebody holds."},
		{"/history", "history", "assets/history.html",
			"What this installation has kept of the checks it ran."},
		{"/watch", "watch", "assets/watch.html",
			"Checks the domains you choose once a day, and says when something new needs looking at."},
		{"/security", "security", "assets/security.html",
			"How this installation is signed into: two-step sign-in and the password."},
		{"/installation", "installation", "assets/installation.html",
			"How this installation was started: what it may check, what it reads and what it keeps."},
	} {
		p := &page{
			Title:       sectionHeadings[part.section] + " — " + ToolName,
			Description: part.description,
			Fragment:    part.fragment,
			Section:     part.section,
			Script:      part.section == "domains" || part.section == "installation" || part.section == "lookalikes" || ((part.section == "history" || part.section == "overview" || part.section == "watch") && signedIn),
			Data:        workspaceData(),
		}
		body, err := render(p)
		if err != nil {
			panic("rendering " + part.path + ": " + err.Error())
		}
		rendered[part.path] = body
	}
}

// workspaceData is what every part of the workspace is told about this
// installation.
func workspaceData() consolePage {
	return consolePage{
		Tool:   ToolName,
		Checks: consoleChecks(),
	}
}

// renderCheck renders one check's own page: the form and report, offering
// that check alone, under a heading that names it and a line that says what
// it reaches. Running one check asks nothing of the parts the others would
// have read.
func renderCheck(c consoleCheck) []byte {
	data := workspaceData()
	data.Checks = []consoleCheck{c}
	data.Single = &c
	data.Reaches = checkReaches[c.ID]
	p := &page{
		Title:       c.Label + " check — " + ToolName,
		Description: "Check one domain: " + c.Says + ".",
		Fragment:    "assets/console.html",
		Script:      true,
		Section:     "check-" + c.ID,
		Data:        data,
	}
	body, err := render(p)
	if err != nil {
		panic("rendering the " + c.ID + " check: " + err.Error())
	}
	return body
}

func Handler() http.Handler {
	return http.HandlerFunc(serve)
}

func serve(w http.ResponseWriter, r *http.Request) {
	setHeaders(w, r)

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Only GET and HEAD are served here.", http.StatusMethodNotAllowed)
		return
	}

	if to, found := moved[r.URL.Path]; found {
		http.Redirect(w, r, to, http.StatusMovedPermanently)
		return
	}

	if to, found := standingIn[r.URL.Path]; found {
		http.Redirect(w, r, to, http.StatusFound)
		return
	}

	if body, found := rendered[r.URL.Path]; found {
		write(w, r, "text/html; charset=utf-8", body)
		return
	}

	if text, found := plain[r.URL.Path]; found {
		write(w, r, text.contentType, text.body)
		return
	}

	if file, found := files[r.URL.Path]; found {
		body, err := assets.ReadFile(file.name)
		if err != nil {
			// Unreachable unless the table and the embedded tree disagree,
			// which a test checks.
			http.Error(w, "That page is unavailable.", http.StatusInternalServerError)
			return
		}
		write(w, r, file.contentType, body)
		return
	}

	http.Error(w, "There is nothing at that address.", http.StatusNotFound)
}

func write(w http.ResponseWriter, r *http.Request, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))

	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func setHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")

	// The privacy page promises no fonts from elsewhere, no content delivery
	// network, and no tag of any kind. That promise currently holds because
	// nobody has added one. This makes a browser refuse the resource if
	// somebody does: same-origin subresources need nothing extra, so it costs
	// nothing today and fails loudly the first time it would stop being true.
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")

	h.Set("Permissions-Policy",
		"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")

	// The whole site is a few kilobytes, so revalidating costs almost
	// nothing, and a cache that holds nothing cannot leak anything.
	h.Set("Cache-Control", "no-store")

	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
	}
}

// privacyPage is what assets/privacy-selfhost.html reads.
type privacyPage struct {
	Tool string

	// Porch is what this tool promises, carried on the page.
	Porch promises.Product

	// Register and ReadsCertificates say which further sources this
	// installation asks, beside the monitor and the authority every proven
	// installation asks. The page said nobody was asked, unconditionally,
	// until 2026-09-27.
	Register          string
	ReadsCertificates bool

	Threshold int
}

// renderPrivacy builds the privacy page of an installation somebody runs.
//
// The demonstration's page is written about a machine this project runs, and
// read on a self-hosted copy it promised things that copy does differently.
// This one is filled in from how the installation was started, like the
// console, and the demonstration keeps its own (audit A21).
func renderPrivacy(in Installation) []byte {
	p := &page{
		Title:       "Privacy — " + ToolName,
		Description: "What this installation keeps, what a scan sends, and who else is asked.",
		Fragment:    "assets/privacy-selfhost.html",
		Data: privacyPage{
			Tool:              ToolName,
			Porch:             promises.Porch,
			Register:          in.Register,
			ReadsCertificates: in.ReadsCertificates,
			Threshold:         httpapi.TargetThreshold(),
		},
	}

	body, err := render(p)
	if err != nil {
		panic("rendering the privacy page: " + err.Error())
	}
	return body
}

// namesPage is what assets/names.html and assets/names-method.html read.
//
// Target is the estate a demonstration lists, and Demo says this is one. An
// installation somebody runs has neither: the person typing owns the domain
// they type, and the page says so in its own words.
type namesPage struct {
	Target string

	// Demo draws the demonstration's page: its own estate, and no field for
	// an address range, which is read only for the person running an
	// installation, behind their password.
	Demo bool
}

// demoDomain is the estate a demonstration build lists, which is the first
// domain in its compiled-in boundary.
//
// Read from the boundary rather than written again here: two lists that have
// to agree are two lists that will not, and the one that decides what may be
// reached is the one that must be right.
func demoDomain() string {
	if targets := demo.Targets(); len(targets) > 0 {
		return targets[0]
	}
	return ""
}

// porchPage is what assets/porch.html reads.
type porchPage struct {
	Hosts  []demo.Host
	Checks []consoleCheck

	// Own are the checks only an installation runs, and MadeUp what the rules
	// find on the domain nobody can hold (front.go).
	Own    []consoleCheck
	MadeUp []madeUpFinding

	// ImageDigest is the release's image, as its compose file pins it.
	ImageDigest string

	// Release is the release this build is, when it is one: the install
	// commands fetch it by name and check that the signed list is its own.
	// Empty on any other build, where they fetch GitHub's latest.
	Release string
}

// imageDigest is set by scripts/build.sh on the demonstration build, from the
// image it built for the same release, so the compose file the Porch page
// shows is the one the release ships. Empty on any other build, where the
// page shows the repository's placeholder rather than a digest it does not
// know.
var imageDigest string

func pageImageDigest() string {
	if imageDigest == "" {
		return ociimage.Placeholder
	}
	return imageDigest
}

// releaseTag is set by scripts/build.sh on the demonstration build, to the tag
// it was built from.
//
// The install commands on the Porch page used to fetch whatever GitHub calls
// the latest release. A signature says who made a release, not that it is the
// newest, so whoever could move that redirect could hand a new installation
// an older signed release with its holes in it, and the signature would pass.
// The page is served by the release itself, from denyfirst.dev, which GitHub
// does not run: naming the release here, and having the commands check that
// the signed list is that release's, takes the choice of version away from
// the redirect. Read as a release name or not at all.
var releaseTag string

var releaseName = regexp.MustCompile(`^v\d{1,4}\.\d{1,4}\.\d{1,4}$`)

func pageRelease() string {
	if releaseName.MatchString(releaseTag) {
		return releaseTag
	}
	return ""
}

// plainFile is a file a crawler reads.
type plainFile struct {
	contentType string
	body        []byte
}

// plain holds the files a crawler reads, built at startup beside the pages.
var plain = map[string]plainFile{}

// buildPlain writes robots.txt and, on the demonstration, a sitemap and an
// llms.txt (llms.go).
//
// The demonstration wants to be found, and the pages it wants found are the
// ones in the table, so the sitemap is that table rather than a list somebody
// keeps in step by hand.
//
// An installation somebody runs wants the opposite. It is one company's
// instrument on one company's address, often behind a password, and the
// addresses it serves are not for a search index: robots.txt there refuses
// everything. That is a request a crawler honours rather than a guard — the
// password is the guard — but the crawlers anybody is likely to meet honour
// it, and asking costs nothing.
func buildPlain() {
	robots := "User-agent: *\nDisallow: /\n"
	plain["/robots.txt"] = plainFile{"text/plain; charset=utf-8", []byte(robots)}
	if !demo.Enabled {
		return
	}

	// The pages at the address each states as its own, so nothing in the
	// sitemap is a redirect.
	var urls []string
	for path := range rendered {
		urls = append(urls, canonicalURL(path))
	}
	sort.Strings(urls)
	var sitemap strings.Builder
	sitemap.WriteString(xml.Header)
	sitemap.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, u := range urls {
		sitemap.WriteString("  <url><loc>" + u + "</loc></url>\n")
	}
	sitemap.WriteString("</urlset>\n")
	plain["/sitemap.xml"] = plainFile{"application/xml; charset=utf-8", []byte(sitemap.String())}
	plain["/robots.txt"] = plainFile{"text/plain; charset=utf-8",
		[]byte("User-agent: *\nAllow: /\n\nSitemap: " + PorchURL + "/sitemap.xml\n")}
	buildLLMs()
}

// porchPrivacy is what the demonstration's privacy page reads: Porch's
// promises, which it carries.
type porchPrivacy struct {
	Porch promises.Product
}

// siteBase and porchBase are what render sets SiteBase and PorchBase to, for
// the pages whose own text links across names.
func siteBase() string {
	if demo.Enabled {
		return SiteURL
	}
	return ""
}

func porchBase() string {
	if demo.Enabled {
		return PorchURL
	}
	return ""
}
