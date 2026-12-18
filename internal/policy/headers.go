package policy

import (
	"fmt"
	"strings"
)

// The response header rules.
//
// The probe has collected thirteen headers since the check shipped and two of
// them were read. What follows reads the rest, and the line it draws is the
// same one the cookie rules draw: grade where the scan settles the
// consequence and no correct configuration produces it, report everything
// else.
//
// That line puts almost all of the well-known "security headers" on the
// reported side, and it is worth being plain about why, because a reader
// comparing this report against a commercial scanner will notice. Those tools
// award points and letter grades against thresholds they wrote themselves. A
// threshold nobody published is one nobody can argue with, which means nobody
// can correct it either, and it survives into a report telling somebody their
// correct decision is a fault. This project would rather report less and be
// worth reading.
//
// Reported is not hidden. The headers a site does not send are listed in one
// sentence, once, with what each one does — which is the list somebody closing
// gaps actually works from. What they are not given is a verdict that pretends
// a missing Permissions-Policy is a defect.
var (
	fetchSpec = Reference{
		"WHATWG Fetch — X-Content-Type-Options and CORS protocol",
		"https://fetch.spec.whatwg.org/",
	}
	owaspHeaders = Reference{
		"OWASP — HTTP Security Response Headers Cheat Sheet",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
	}
	owaspCORS = Reference{
		"OWASP WSTG — Testing Cross Origin Resource Sharing",
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing",
	}
)

// CORSAnswer is how the page answered a second request saying it came from a
// site that cannot exist.
//
// The half of the CORS question one response cannot settle. A server that
// copies the origin it is sent says nothing about it until it is sent one,
// so the response a visitor lands on carries no Access-Control-Allow-Origin
// at all, and the headers above read as a site that shares with nobody.
type CORSAnswer struct {
	// Asked reports that the second request was made.
	Asked bool

	// Origin is the site the request said it came from.
	Origin string

	// Answered reports that it came back.
	Answered bool

	// Reflected and Credentials are the two answers, each as a browser reads
	// it: the origin named back exactly, and credentials allowed exactly.
	Reflected   bool
	Credentials bool

	// Reason says why there is no answer, where there is none.
	Reason string
}

// HeaderFacts is one response, reduced to what the rules read.
//
// The response is the last one a browser would land on over TLS. These headers
// apply to the response that carries them rather than persisting like a
// transport policy, so the one that matters is the one whose content a visitor
// actually receives — not the last that happened to carry a header, which is
// what Strict-Transport-Security needs and why the two are chosen differently.
type HeaderFacts struct {
	// Answered records that a response was reached over TLS at all. Without
	// one there is nothing to say: an empty list of headers from a host that
	// never answered is not a host that sends no headers (R4).
	Answered bool

	// Present names every header of interest that the response carried.
	Present map[string]bool

	// Protocol is the version of HTTP that carried this response, as the client
	// negotiated it. It costs no request — the transport settled it over ALPN
	// during the handshake — and nothing was reading it.
	Protocol string

	// Values is what each of them said, keyed by the same names, holding the
	// first of a repeated header because that is the one a browser acts on.
	//
	// Beside Present rather than instead of it: a rule asks whether a header is
	// there, and a report says what it was. Thirteen headers were being recorded
	// by the probe, two of them graded and none of them shown — so an operator
	// reading a clean report could not tell a site that declares a content
	// policy from one that declares nothing, which is most of what they came to
	// find out.
	Values map[string]string

	// ACAO and ACAC are the two CORS values whose combination a browser
	// refuses. Kept as values rather than as presence, because it is what
	// they say that decides it.
	ACAO string
	ACAC string

	// CORS is how the same page answered when asked from an unrelated site.
	CORS CORSAnswer

	// Software is what the same response named about the software that
	// served it, without versions.
	Software []Software

	// MetaCSP and MetaCSPReportOnly record a Content-Security-Policy declared
	// in the page's markup rather than in a header.
	//
	// A browser applies both, and reading only the header was a defect that
	// shipped: a site using <meta http-equiv> was told it had no policy, and
	// then told a second time that it was missing framing protection, because
	// the rule that lets a policy supersede X-Frame-Options could not see the
	// policy either. One omission, two sentences, both wrong, and both about
	// something the operator had already done.
	//
	// Separate from Present because they are not the same fact. A deployment
	// that reads no body leaves these false, and false here means "not seen"
	// rather than "not there" — so the absence of a header is reported as it
	// always was, and nothing claims the markup was checked when it was not.
	MetaCSP           bool
	MetaCSPReportOnly bool

	// FrameAncestors is true when an enforcing Content-Security-Policy header —
	// not a report-only one, and not one declared in markup — carries the
	// frame-ancestors directive. That directive, and only that, is what
	// supersedes X-Frame-Options; CSP Level 3 says a browser ignores it in a
	// meta element. Until the 2026-09-16 audit (A16) any policy at all was
	// taken as framing protection.
	FrameAncestors bool

	// CSPPolicies is each enforcing Content-Security-Policy header as the
	// server sent it, and MetaCSPPolicies each policy a <meta> in the head
	// declared, for the rules that read what a policy allows (csp.go).
	// Unmarked, because a browser parses what was sent, and never printed:
	// what is shown is this program's own sentence about them.
	// MetaCSPUnread is a policy in the markup that was seen and not kept.
	CSPPolicies     []string
	MetaCSPPolicies []string
	MetaCSPUnread   bool

	// MarkupRead records that the page was read at all.
	//
	// The field that keeps the two above honest. Without it, a deployment that
	// reads no bodies is indistinguishable from one that read the page and
	// found no policy in it, and the rules would be reporting a silence as a
	// measurement (R4).
	MarkupRead bool
}

// recommended are the headers listed when a response does not carry them, and
// what each one does.
//
// Ordered deliberately, most consequential first, and iterated in that order
// rather than sorted afterwards. A list that reorders itself between two scans
// of an unchanged server is a diff a reader has to work out is not a change,
// and alphabetising it would put the two that decide most in the middle.
var recommended = []struct {
	Name string
	Does string
}{
	{"Content-Security-Policy", "limits where a page may load scripts and other resources from, which is what contains an injection once one exists"},
	{"X-Frame-Options", "decides whether another site may frame this one, which is what a clickjacking attack needs"},
	{"Referrer-Policy", "decides how much of this page's address is sent to sites it links to"},
	{"Permissions-Policy", "declines browser capabilities this site does not use, such as the camera or geolocation"},
	{"Cross-Origin-Opener-Policy", "separates this page from other windows that opened it"},
	{"Cross-Origin-Resource-Policy", "decides which sites may load this response as a resource"},
}

// GradeHeaders reads the response a visitor lands on.
func GradeHeaders(f HeaderFacts) WebResult {
	var out WebResult

	if !f.Answered {
		out.unsettled("No response arrived over TLS, so what this host sends on a response was not " +
			"established here. That is different from sending nothing.")
		return out
	}

	// ── graded ──

	// A wildcard origin together with credentials. The Fetch specification
	// forbids the combination and a browser refuses the response outright, so
	// the site has neither the sharing it configured nor the restriction it
	// would have had by saying nothing.
	if strings.TrimSpace(f.ACAO) == "*" && strings.EqualFold(strings.TrimSpace(f.ACAC), "true") {
		out.add(Finding{
			RuleID:  "headers.cors-wildcard-with-credentials",
			Verdict: Weak,
			Title:   "The CORS headers contradict each other and are refused",
			Rationale: "Access-Control-Allow-Origin is * with Access-Control-Allow-Credentials true, a " +
				"combination browsers refuse, so no credentialed cross-origin request works. " +
				"Name the origins to share with credentials, or drop the credentials header to " +
				"share publicly.",
			References: []Reference{fetchSpec, owaspHeaders},
		})
	}

	// Any site at all trusted with the visitor's credentials. Asked from a
	// name that cannot exist, the page named it back and allowed credentials,
	// so a browser lets whatever site a visitor has open read this page as
	// that visitor. Nothing a site intends produces it: an origin worth
	// trusting is one somebody named, and this one nobody could have.
	//
	// Graded on the two answers together and on nothing else. The origin
	// named back without credentials shares what any stranger can already
	// fetch, which is what * says, and the row reports it.
	if f.CORS.Answered && f.CORS.Reflected && f.CORS.Credentials {
		out.add(Finding{
			RuleID:  "headers.cors-trusts-any-origin",
			Verdict: Insecure,
			Title:   "Any site can read this page as its visitor",
			Rationale: fmt.Sprintf("Asked from %s, a name that cannot exist, the page named it back in "+
				"Access-Control-Allow-Origin and allowed credentials. A browser therefore lets any site a "+
				"visitor has open read this page with that visitor's cookies. Name the origins to trust "+
				"rather than copying the one in the request.", f.CORS.Origin),
			References: []Reference{fetchSpec, owaspCORS},
		})
	}

	// ── reported ──
	//
	// One sentence rather than six. A report that lists six absences
	// separately, on every scan, is a report a reader learns to skip — and
	// each of these is a header a correctly configured site can legitimately
	// not send.

	// What the markup declared, believed only where the markup was read.
	//
	// MetaCSP without MarkupRead is a caller that has wired these fields
	// inconsistently, and the safe reading of an inconsistent state is the one
	// that claims less. The unsafe reading credits a policy to a page nobody
	// opened — a measurement the report never made, in the reassuring
	// direction, which is the shape of every silent failure this project has
	// had. A sabotage that wired MetaCSP on by default escaped here on
	// 2026-09-11 and this is what closed it.
	metaCSP := f.MarkupRead && f.MetaCSP
	metaReportOnly := f.MarkupRead && f.MetaCSPReportOnly

	// A policy a browser applies, wherever the site declared it.
	//
	// hasCSP rather than f.Present, everywhere below, because a browser makes
	// no distinction between a header and a meta http-equiv and neither may a
	// report about what a browser does.
	hasCSP := f.Present["Content-Security-Policy"] || metaCSP

	var missing []string
	for _, h := range recommended {
		if h.Name == "Content-Security-Policy" && hasCSP {
			continue
		}
		if !f.Present[h.Name] {
			// Content-Security-Policy: frame-ancestors supersedes
			// X-Frame-Options, so a site sending that directive is not missing
			// framing protection and must not be told it is (R6). A policy
			// without it, or declared only in markup, protects nothing here.
			if h.Name == "X-Frame-Options" && f.FrameAncestors {
				continue
			}
			missing = append(missing, h.Name+" — "+h.Does)
		}
	}

	if len(missing) > 0 {
		out.observe(fmt.Sprintf("%d headers a site can send and this response did not. None is required, and "+
			"what each buys depends on the site, so they are listed rather than graded. %s.",
			len(missing), strings.Join(missing, "; ")))
	}

	// Content sniffing, reported rather than graded, and this one was written
	// as a finding first.
	//
	// The argument for grading it is good: nosniff has no effect on a response
	// whose Content-Type is already correct and is the whole difference on one
	// that is not, so unlike a missing frame-ancestors or a missing HttpOnly
	// there is no configuration that wants it absent. That is not the same as
	// a consequence this scan establishes. Whether the absence matters depends
	// on content types nothing here looked at, and a finding whose rationale
	// has to end with "and we did not establish that this matters" is a
	// finding grading an implication rather than a measurement (R17).
	//
	// The contrast that settles it is hsts.absent, which is graded: there the
	// consequence follows from the scan alone, because the scan established
	// that the plaintext address is reachable.
	if n, ok := versionNote("The response names", f.Software, func(s Software) string {
		return s.Name + " (" + s.Where + ")"
	}); ok {
		out.Notes = append(out.Notes, n)
	}

	if !f.Present["X-Content-Type-Options"] {
		out.observe("X-Content-Type-Options: nosniff was not sent, so a browser may ignore the " +
			"declared Content-Type and treat a mistyped file as script or markup. It changes " +
			"nothing for correct responses; it is not graded, because that depends on " +
			"content not read.")
	}

	// What an enforced policy leaves open for scripts, where it leaves
	// anything: reported, for the reason csp.go gives.
	for _, text := range scriptNotes(f) {
		out.observe(text)
	}

	// A policy that is present but reported-only tells a browser nothing.
	// Stated rather than graded: a site midway through writing a policy
	// legitimately runs it in report-only mode, which is what the mode is for.
	if (f.Present["Content-Security-Policy-Report-Only"] || metaReportOnly) && !hasCSP {
		out.observe("A Content-Security-Policy is sent in report-only mode, so browsers report " +
			"violations and block nothing. That suits a rollout but is not protection yet.")
	}

	// What a check that read no body could not see.
	//
	// Only where it could have changed what was said. A response carrying a
	// policy header has been measured and a meta tag could add nothing to the
	// reading; telling that site about a limit on a question already answered
	// is the paragraph R6 is about, and a reader who gets one after doing
	// everything right learns to skip the section that matters.
	//
	// Where there is no policy header the limit is the whole difference
	// between "this site has no policy" and "no policy was seen", and only the
	// second was established (R4).
	if !f.MarkupRead && !hasCSP {
		out.unsettled("The page itself was not read, so a Content-Security-Policy in a <meta " +
			"http-equiv> tag was not seen; anything above is about the headers alone.")
	}

	return out
}
