package policy

import (
	"fmt"
	"strconv"
	"strings"
)

// WebVersion identifies the rule set behind every verdict about how a website
// is reached. It is separate from TLSVersion, and separate on purpose.
//
// The two grade different evidence. A TLS verdict comes from a handshake; a
// web verdict comes from an HTTP response, which half the ports this project
// scans do not have. Folding them into one version would mean a rule about a
// header changing the number printed on a mail server's report, and two
// reports of the same host becoming incomparable for a reason that has
// nothing to do with what changed.
//
// v2, 2026-09-05. Two verdicts change, in the same direction and for the
// same reason: this rule set said nothing where it had measured something.
//
// A correctly reached site was graded ungraded, which means "nothing was
// established" and is what an unreachable host gets. The check had in fact
// established a great deal — that the policy is sound, that nothing answers
// in the clear — and reporting that as an absence made a correct site
// indistinguishable from one that never answered, on a command line where
// the exit status is the whole product.
//
// And a host that answered nothing over TLS was graded weak for declaring no
// policy, which is a claim about a server this program never spoke to.
//
// v1, 2026-09-04. The first rule set for this check: how a name answers on
// each scheme, and what it says about coming back over TLS.
//
// v6, 2026-10-23. hsts.short-max-age: a policy lasting less than six months
// is weak, after Mozilla's published minimum. A verdict change on an
// unchanged site, so a version change. docs/policy-changes.md has v3 to v5.
//
// v7, 2026-12-27. content.script-from-polyfill-io: a page that runs a script
// from a service published as serving malicious code is insecure.
const WebVersion = "porch-web-v7"

// WebReviewBy is when these rules are read against their references again.
//
// Sooner than the TLS set's date, and for a reason written into the rules
// below: the cookie and same-site specification is approved and waiting for a
// number, and RFC 6797 predates every HTTPS-first default browsers now ship.
// A rule set resting on a document that is about to change its own identity
// needs a date, not an intention.
//
// Reviewed 2026-12-02: RFC 6797 and RFC 9110 read against the RFC Editor
// registry and the cookie draft against the IETF datatracker, where it is
// still a draft in the RFC Editor queue; the other web references could not be
// fetched from the review environment, and that commit names them.
const WebReviewBy = "2027-03-01"

var (
	rfc6797 = Reference{"RFC 6797 — HTTP Strict Transport Security", "https://www.rfc-editor.org/rfc/rfc6797"}
	rfc9110 = Reference{"RFC 9110 — HTTP Semantics", "https://www.rfc-editor.org/rfc/rfc9110"}

	// Not a standards body. The preload list is a browser programme with
	// published entry requirements, which is a different kind of claim from
	// an RFC and is labelled as one: a site can be perfectly configured and
	// deliberately outside it.
	hstsPreload = Reference{"HSTS preload list — submission requirements", "https://hstspreload.org/"}

	owaspHSTS = Reference{"OWASP — HTTP Strict Transport Security Cheat Sheet",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"}

	mozillaWebSecurity = Reference{"Mozilla Web Security Guidelines — HTTP Strict Transport Security",
		"https://infosec.mozilla.org/guidelines/web_security#http-strict-transport-security"}
)

// preloadMinAge is the max-age the preload list requires: one year.
//
// It is used to describe a header, never to grade one. The preload list is
// one browser programme's entry bar, and a site can be correctly configured
// and deliberately outside it. The number appears in a note that says what it
// is.
const preloadMinAge = 31536000

// hstsMinAge is the shortest max-age graded as a working policy: six months,
// 15768000 seconds.
//
// Until porch-web-v6 nothing was graded here, on the reading that no
// document sets a floor (R21). One does: Mozilla's web security guidelines
// say max-age must be at least six months, and recommend two years. Not a
// standards body, and labelled as what it is — but a published threshold
// from a browser maker, which is what R21 asks for and not a number this
// project chose.
//
// A short max-age is the right way to begin a rollout, as OWASP says, and the
// finding says so. It is still graded: until it is raised, a visitor away for
// longer than it lasts arrives unprotected, and that is true of the host
// whatever the intention.
const hstsMinAge = 15768000

// WebHop is one request in a chain, reduced to what these rules read.
//
// The web probe records more than this. Grading takes a copy of the little it
// needs rather than the whole structure, so that this package keeps its one
// unusual property: it imports nothing of this project's own, and a rule can
// be read without reading a probe.
type WebHop struct {
	// TLS is whether this hop was made over TLS.
	TLS bool

	// Answered is whether a response arrived at all. A hop that did not
	// answer carries no status and is not evidence about configuration.
	Answered bool

	// Silent is whether a request went to an address and nothing answered:
	// refused, or no reply in time. A hop that did not answer and is not
	// silent asked nothing, or asked and was cut off, and says nothing about
	// whether anything listens there.
	Silent bool

	// Reason is why the hop did not answer, as the probe words it.
	Reason string

	// Status is the HTTP status code, when one arrived.
	Status int

	// Unfollowed is true on the last hop of a chain that went further than
	// this scan followed: a Location this deployment may not reach, or the
	// redirect limit. Where the chain went from there was not measured, so
	// nothing is concluded from where it stops.
	Unfollowed bool
}

// WebResult is a graded set of observations about one subject.
type WebResult struct {
	// Verdict is the worst of the findings below. Ungraded means nothing was
	// measured, which is not the same as nothing being wrong.
	Verdict Verdict `json:"verdict,omitempty"`

	Findings []Finding `json:"findings,omitempty"`
	Notes    []Note    `json:"notes,omitempty"`
}

func (r *WebResult) add(f Finding) {
	f.Policy = WebVersion
	r.Findings = append(r.Findings, f)
	r.Verdict = Worst(r.Verdict, f.Verdict)
}

func (r *WebResult) observe(text string) {
	r.Notes = append(r.Notes, Note{Kind: KindObserved, Text: text})
}

func (r *WebResult) unsettled(text string) {
	r.Notes = append(r.Notes, Note{Kind: KindUnsettled, Text: text})
}

// GradeReach grades how a name answers on each scheme.
//
// This is the question a TLS report cannot answer and does not claim to. A
// host can negotiate TLS 1.3 with an immaculate certificate and still hand
// every visitor's first request to whoever is on the path, because the
// address a person types has no scheme in it and the browser tries plaintext.
//
// secure is the chain that began at https://host/, plain the chain that began
// at http://host/. Either may be empty, which is itself an observation.
func GradeReach(secure, plain []WebHop) WebResult {
	var out WebResult

	secureLanded := landed(secure)
	plainLanded := landed(plain)

	// The secure side first, because everything else is read against it. A
	// name that does not answer over TLS is not a website being graded for
	// how it redirects; it is a different report.
	switch {
	case secureLanded == nil:
		out.unsettled("No response arrived over TLS, so what a visitor reaches on the secure address was " +
			"not established. Whether the handshake succeeds is the TLS check's question.")
	case !secureLanded.TLS:
		out.add(Finding{
			RuleID:  "reach.downgrades-to-plaintext",
			Verdict: Insecure,
			Title:   "The secure address sends visitors to a plaintext one",
			Rationale: "A request to the https address ends on an http address, so everything after " +
				"that travels in the clear. The redirect undoes the protection the visitor asked " +
				"for.",
			References: []Reference{rfc6797, rfc9110},
		})
	}

	// Whether anything was measured at all. Everything below can add a
	// finding; only this decides whether silence means "sound" or "unknown".
	//
	// The second half is a lock on a door that is already shut: a chain that
	// landed on a plaintext hop always raises reach.downgrades-to-plaintext
	// above, so the verdict is never silent there and the Strong below cannot
	// be reached anyway. A sabotage removing it changed no test, and it is
	// kept rather than simplified because the thing it guards - a site that
	// ends on plaintext being called sound - is the worst answer this rule
	// set could give, and it should not depend on a finding elsewhere staying
	// where it is.
	measured := secureLanded != nil && secureLanded.TLS

	// A chain this scan did not follow to its end is not a chain that ended.
	//
	// Where a redirect points somewhere this deployment may not reach, or the
	// redirect limit ran out, the last hop measured is a redirect — and read as
	// a destination it said the site never reaches TLS. The 2026-09-16 audit
	// (A15) found exactly that: a scope refusal graded insecure. What happens
	// past that point was not measured, so nothing is concluded from it and
	// nothing is called sound either.
	unfollowed := false
	if measured && secureLanded.Unfollowed && redirectStatus(secureLanded.Status) {
		unfollowed = true
		out.unsettled("The secure address redirects somewhere this scan did not follow, so where a " +
			"visitor finally arrives was not established.")
	}

	// The plaintext side.
	switch {
	case plainLanded != nil && !plainLanded.TLS && plainLanded.Unfollowed && redirectStatus(plainLanded.Status):
		unfollowed = true
		out.unsettled("The plaintext address redirects somewhere this scan did not follow, so whether " +
			"a visitor ends up on TLS was not established.")

	case plainLanded == nil && len(plain) > 0 && plain[0].Silent:
		out.observe("Nothing answered on port 80, so there is no plaintext request to intercept. A " +
			"visitor who types the name without https:// reaches this site only if their " +
			"browser tries TLS first.")

	case plainLanded == nil:
		// Not an observation: a name that did not resolve, a destination
		// refused here or a connection cut off says nothing about whether
		// anything listens on port 80. Said as an observation until
		// 2026-10-25, of names where no request had been made.
		out.unsettled("Whether anything answers on port 80 was not established: " + whyUnanswered(plain) + ".")

	case plainLanded.TLS:
		// The chain started on http and finished on https: correct. What
		// remains worth saying is how it got there.
		if viaPlaintext(plain) {
			out.add(Finding{
				RuleID:  "reach.redirect-via-plaintext",
				Verdict: Weak,
				Title:   "The move to TLS takes more than one step",
				Rationale: "A visitor arriving on the plaintext address makes another cleartext request " +
					"before reaching the secure one, and an attacker on the path can answer it " +
					"instead.",
				References: []Reference{rfc6797},
			})
		}
		if first := firstAnswer(plain); first != nil && temporary(first.Status) {
			out.observe(fmt.Sprintf("The redirect from the plaintext address is temporary (%d), not permanent, so a "+
				"browser may repeat the cleartext request on every visit.",
				first.Status))
		}

	case plainLanded.Status >= 200 && plainLanded.Status < 300:
		out.add(Finding{
			RuleID:  "reach.plaintext-served",
			Verdict: Insecure,
			Title:   "The site answers on the plaintext address",
			Rationale: "Port 80 returns a page instead of redirecting to the secure address. Everything " +
				"on it travels in the clear, and anyone on the path can read it, change it or " +
				"replace it unseen.",
			References: []Reference{rfc6797, owaspHSTS},
		})

	case redirectStatus(plainLanded.Status):
		out.add(Finding{
			RuleID:  "reach.never-reaches-tls",
			Verdict: Insecure,
			Title:   "The plaintext address redirects, but never arrives at TLS",
			Rationale: "The redirects from port 80 end on plaintext, so a visitor following them never " +
				"reaches the secure address.",
			References: []Reference{rfc6797},
		})

	default:
		out.add(Finding{
			RuleID:  "reach.plaintext-not-redirected",
			Verdict: Weak,
			Title:   "The plaintext address answers, and does not send visitors to TLS",
			Rationale: fmt.Sprintf("Port 80 answered %d rather than redirecting. Nothing is served in the clear, "+
				"but nothing moves a visitor to the secure address either, and their first "+
				"request was already sent in the clear.", plainLanded.Status),
			References: []Reference{rfc6797},
		})
	}

	// Silence is not a verdict on its own. Where the secure address answered
	// over TLS and nothing above was wrong, this rule set has established
	// that a visitor reaches the site the way they should - which is a
	// finding of soundness and has to be said as one.
	//
	// Until 2026-09-05 it was not. A correctly configured site came back
	// ungraded, which is what a host that never answered comes back as, and
	// on a command line whose exit status is the whole product the two were
	// the same number.
	if measured && !unfollowed && out.Verdict == Ungraded {
		out.Verdict = Strong
	}

	return out
}

// HSTS is a parsed Strict-Transport-Security header.
type HSTS struct {
	// Parsed is whether a max-age was found. A header without one is ignored
	// in full by a browser, so nothing else in here means anything when this
	// is false.
	Parsed bool

	MaxAge            int64
	IncludeSubDomains bool
	Preload           bool
}

// ParseHSTS reads the first Strict-Transport-Security header.
//
// The first, and not a merge of all of them: RFC 6797 section 8.1 says a user
// agent that receives more than one processes only the first. Grading the
// most generous of several would describe a policy no browser applies.
func ParseHSTS(value string) HSTS {
	var out HSTS
	seen := map[string]bool{}

	for _, directive := range strings.Split(value, ";") {
		name, arg, _ := strings.Cut(strings.TrimSpace(directive), "=")
		name = strings.ToLower(strings.TrimSpace(name))

		// RFC 6797 §6.1: every directive appears at most once, and §8.1 has a
		// browser ignore a header that breaks the grammar. So a repeat makes
		// the whole header nothing, whichever value came first. Before the
		// 2026-09-16 audit (A13) "max-age=31536000; max-age=0" was read as a
		// year and graded strong.
		if name != "" {
			if seen[name] {
				return HSTS{}
			}
			seen[name] = true
		}

		// Directive names are case-insensitive; the argument may be a quoted
		// string. Both are in the grammar, and a parser that misses either
		// reports a correct header as broken.
		switch name {
		case "max-age":
			arg = strings.Trim(strings.TrimSpace(arg), `"`)
			n, err := strconv.ParseInt(arg, 10, 64)
			if err != nil || n < 0 {
				continue
			}
			// The first max-age wins, as it does in the grammar.
			if !out.Parsed {
				out.MaxAge = n
				out.Parsed = true
			}
		case "includesubdomains":
			out.IncludeSubDomains = true
		case "preload":
			out.Preload = true
		}
	}
	return out
}

// GradeHSTS grades the policy a site declares for coming back over TLS.
//
// secure holds the Strict-Transport-Security headers of the response a
// visitor lands on over TLS, and plain those of the response on port 80. Both
// are needed because sending the header only where a browser ignores it is a
// distinct and common mistake, and one nothing else in a report would show.
//
// secureAnswered says whether any response arrived over TLS at all, and it is
// a separate argument because no list of headers can carry the difference. A
// host that answered nothing and a host that answered without the header both
// produce an empty slice, and until 2026-09-05 both were graded weak for
// declaring no policy - a claim about a server this program had never spoken
// to.
func GradeHSTS(secure, plain []string, secureAnswered bool) WebResult {
	var out WebResult

	if !secureAnswered {
		out.unsettled("No response arrived over TLS, so what this host declares about coming back " +
			"over TLS was not established here. That is different from declaring nothing.")
		return out
	}

	if len(secure) == 0 {
		if len(plain) > 0 {
			out.add(Finding{
				RuleID:  "hsts.plaintext-only",
				Verdict: Weak,
				Title:   "The policy is sent only where no browser will act on it",
				Rationale: "Strict-Transport-Security appears on the plaintext response and not on the " +
					"secure one. RFC 6797 tells browsers to ignore it over plaintext, so the policy " +
					"has no effect anywhere.",
				References: []Reference{rfc6797},
			})
			return out
		}
		out.add(Finding{
			RuleID:  "hsts.absent",
			Verdict: Weak,
			Title:   "No policy tells a browser to come back over TLS",
			Rationale: "Without Strict-Transport-Security, a visitor sent to the plaintext address by a " +
				"typed name, an old link or an attacker can be kept there. Some browsers try TLS " +
				"first, but that is the browser, not this server.",
			References: []Reference{rfc6797, owaspHSTS},
		})
		return out
	}

	if len(secure) > 1 {
		out.observe(fmt.Sprintf("%d Strict-Transport-Security headers were sent. Browsers use only the first, so "+
			"only the first is graded.", len(secure)))
	}

	p := ParseHSTS(secure[0])

	switch {
	case !p.Parsed:
		out.add(Finding{
			RuleID:  "hsts.unparseable",
			Verdict: Weak,
			Title:   "The policy is not one a browser can read, so it is ignored",
			Rationale: "Strict-Transport-Security is present but has no readable max-age, or repeats a " +
				"directive RFC 6797 allows once, so browsers discard it. The site looks " +
				"protected and is not.",
			References: []Reference{rfc6797},
		})
		return out

	case p.MaxAge == 0:
		out.add(Finding{
			RuleID:  "hsts.disabled",
			Verdict: Weak,
			Title:   "The policy is set to expire immediately",
			Rationale: "max-age=0 tells browsers to forget any policy for this host. That is the " +
				"correct way to withdraw one, and it leaves no policy: a first request can be " +
				"sent in the clear.",
			References: []Reference{rfc6797},
		})
		return out
	}

	if p.MaxAge < hstsMinAge {
		out.add(Finding{
			RuleID:  "hsts.short-max-age",
			Verdict: Weak,
			Title:   "The policy lapses in less than six months",
			Rationale: "A browser forgets the policy once max-age has passed, and its next first request can " +
				"be kept in the clear. Mozilla's guidelines set six months as the minimum and recommend two " +
				"years. A short max-age is the right way to begin a rollout; raise it once the site works over TLS.",
			References: []Reference{mozillaWebSecurity, rfc6797, owaspHSTS},
		})
	}

	// Everything below describes the policy rather than grading it.
	out.observe(fmt.Sprintf("The policy lasts %s. A browser that has not visited within that time "+
		"has forgotten it, and its next first request is unprotected again.", humanAge(p.MaxAge)))

	if p.IncludeSubDomains {
		out.observe("The policy covers subdomains.")
	} else {
		out.observe("The policy does not cover subdomains. Whether that matters depends on what " +
			"exists beneath this name: an attacker who can answer for a subdomain can serve " +
			"plaintext and set cookies this host will receive.")
	}

	// A policy was read and it works. Said rather than left as silence, for
	// the reason given in GradeReach.
	out.Verdict = Worst(out.Verdict, Strong)

	if p.Preload && (p.MaxAge < preloadMinAge || !p.IncludeSubDomains) {
		out.add(Finding{
			RuleID:  "hsts.preload-ineffective",
			Verdict: Weak,
			Title:   "Preloading is requested but the requirements are not met",
			Rationale: "The preload directive asks browsers to ship this host in their built-in list, " +
				"but the list requires a max-age of at least one year and includeSubDomains, and " +
				"this policy does not meet them, so it cannot be accepted.",
			References: []Reference{hstsPreload, rfc6797},
		})
	} else if p.MaxAge < preloadMinAge {
		out.observe(fmt.Sprintf("The policy is shorter than the one year the preload list requires, so this host "+
			"cannot be submitted as configured. That is one browser programme's bar, not a "+
			"standard; %s may be intended.", humanAge(p.MaxAge)))
	}

	return out
}

// WebStandingLimits are true of every web check this program runs.
//
// They say nothing about the host in front of them, which is why they are
// separate from the TLS set rather than added to it: what a TLS scan cannot
// establish and what a header check cannot establish are different lists, and
// one list read under both headings is a list nobody reads.
func WebStandingLimits() []StandingLimit {
	return []StandingLimit{
		{
			ID:    "web-root-only",
			Title: "Only the root was asked",
			Text: "Only the root of the site was requested. Another page may send different headers and " +
				"load different things.",

			// This said "and only its headers were read" until 2026-09-11, and
			// that half had to go rather than be reworded.
			//
			// A standing limit is the same sentence on every report and on the
			// method page, and whether the body is read now differs by
			// deployment: the demonstration reads none, the command line reads
			// the page. One sentence covering both would have been false for
			// one of them, and the false one would have been the reassuring
			// one. So the claim that is always true stays here, and what this
			// particular scan read is said by the report that read it —
			// GradeHeaders names the consequence where there is one.
		},
		{
			ID:    "web-no-browser",
			Title: "No browser ran here",
			Text: "Nothing was executed: what a page loads was read from its markup, so anything a " +
				"script fetches later was not seen, and whether a declared policy is enforced " +
				"only a browser can tell.",

			// "What a page actually loads ... is visible only to a browser"
			// until 2026-09-11, which stopped being true the day the markup
			// was read: what a page *declares* it loads is now read, and what
			// a script fetches at run time still is not. A limit that claims
			// to see less than the check does is not the safe direction for
			// it to be wrong in — it is a report disowning a finding it just
			// made, and a reader who notices stops trusting the section.
		},
		{
			ID:    "web-one-moment",
			Title: "One answer, from one machine, at one moment",
			Text: "A name served by several machines can answer the next visitor differently. This is what " +
				"one address said once.",
		},
	}
}

// landed returns the last hop that answered, or nil if none did.
func landed(chain []WebHop) *WebHop {
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].Answered {
			return &chain[i]
		}
	}
	return nil
}

// whyUnanswered is the reason the first request of a chain got no response,
// as the probe worded it.
func whyUnanswered(chain []WebHop) string {
	if len(chain) == 0 || chain[0].Reason == "" {
		return "no request was made"
	}
	return chain[0].Reason
}

// firstAnswer returns the first hop that answered, or nil.
func firstAnswer(chain []WebHop) *WebHop {
	for i := range chain {
		if chain[i].Answered {
			return &chain[i]
		}
	}
	return nil
}

// viaPlaintext reports whether a chain made more than one cleartext request
// before reaching TLS.
//
// The first hop is the one the visitor made; every cleartext hop after it is
// one this site sent them to, and each is another request an attacker on the
// path can answer instead.
func viaPlaintext(chain []WebHop) bool {
	seen := 0
	for _, h := range chain {
		if h.TLS {
			break
		}
		if h.Answered {
			seen++
		}
	}
	return seen > 1
}

func redirectStatus(status int) bool { return status >= 300 && status < 400 }

// temporary reports whether a redirect status tells a browser not to remember
// it. 301 and 308 are permanent; 302, 303 and 307 are not.
func temporary(status int) bool {
	switch status {
	case 302, 303, 307:
		return true
	}
	return false
}

// humanAge renders a max-age as something a reader can weigh.
//
// A report saying "31536000" asks its reader to divide. The rules never read
// this string, so its only job is to be understood.
func humanAge(seconds int64) string {
	switch {
	case seconds >= 63072000:
		return fmt.Sprintf("%d years", seconds/31536000)
	case seconds >= 31536000:
		return "a year"
	case seconds >= 172800:
		return fmt.Sprintf("%d days", seconds/86400)
	case seconds >= 86400:
		return "a day"
	case seconds >= 7200:
		return fmt.Sprintf("%d hours", seconds/3600)
	case seconds >= 60:
		return fmt.Sprintf("%d minutes", seconds/60)
	}
	return fmt.Sprintf("%d seconds", seconds)
}
