package policy

import (
	"strings"
)

// What a Content-Security-Policy leaves open for scripts.
//
// Read, never graded, and the reason is the line every header rule here
// draws. A site that sends no policy at all is not graded (R21), so a site
// that sends one with 'unsafe-inline' in it must not be graded either: the
// grade would mark a site worse for having added a policy than for having
// none, and the operator who started the work would be the one told off.
// What a reader is owed instead is what a browser does with the policy as
// sent, which a list of header names cannot say: a policy can be present and
// stop no injected script at all.
//
// Everything below follows CSP Level 3 as a browser runs it, because a
// reading that differs from a browser's is a report about a policy nobody
// enforces:
//
//   - every enforced policy applies, from every header and every <meta> in
//     the head, and a script runs only where all of them allow it;
//   - a directive falls back as the specification says, script-src-elem to
//     script-src to default-src, and a policy with none of them restricts no
//     scripts;
//   - 'unsafe-inline' is ignored where a nonce, a hash or 'strict-dynamic'
//     sits beside it, so the policy most guides recommend, which carries all
//     three for older browsers, reads as held and not as open;
//   - 'strict-dynamic' makes a browser ignore host and scheme sources for
//     scripts, so '*' beside it opens nothing.
//
// Only what the policy says is read. Whether a page's own scripts carry
// nonces, or whether a listed host serves something an attacker can steer,
// is not established by a header, and nothing here guesses at it.
const (
	// maxCSPPolicies bounds how many policies are read from one response, and
	// maxCSPBytes how long one may be. A policy past either is counted as
	// unread, and an unread policy is one that could narrow what the others
	// allow, so nothing is said to be open while one exists.
	maxCSPPolicies = 16
	maxCSPBytes    = 16 << 10
)

// cspPolicy is one parsed policy: each directive's name, lowercased, and the
// source expressions it lists, as written.
type cspPolicy map[string][]string

// isASCIIWhitespace is the set CSP Level 3 splits on, which is narrower than
// Go's: a vertical tab is not in it.
func isASCIIWhitespace(r rune) bool {
	return r == '\t' || r == '\n' || r == '\f' || r == '\r' || r == ' '
}

// hasControl reports an ASCII control character that is not whitespace.
//
// CSP Level 3 keeps a directive that carries one and Chromium drops it whole,
// so "script-src 'self' \x01" holds scripts by the text of the specification
// and an inline script runs under it (measured 2026-12-23). No sentence about
// such a policy is true in every browser.
func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return (r < 0x20 || r == 0x7f) && !isASCIIWhitespace(r)
	})
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// parseCSP reads one serialized policy as CSP Level 3 §2.2.1 does: split on
// semicolons, a token that is empty or not ASCII skipped, the first
// directive of a name kept and any repeat of it ignored.
func parseCSP(serialized string) cspPolicy {
	p := cspPolicy{}
	for _, token := range strings.Split(serialized, ";") {
		token = strings.TrimFunc(token, isASCIIWhitespace)
		if token == "" || !isASCII(token) {
			continue
		}
		fields := strings.FieldsFunc(token, isASCIIWhitespace)
		name := strings.ToLower(fields[0])
		if _, seen := p[name]; seen {
			continue
		}
		p[name] = fields[1:]
	}
	return p
}

// splitCSPList reads a header value as a list of policies, split on commas
// as CSP Level 3 §2.2.2 does. A policy with no directives is not one.
func splitCSPList(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if strings.TrimFunc(part, isASCIIWhitespace) != "" {
			out = append(out, part)
		}
	}
	return out
}

// list returns the first of the named directives the policy carries, in the
// order given, which is the fallback order the specification sets.
func (p cspPolicy) list(names ...string) (sources []string, name string, ok bool) {
	for _, n := range names {
		if s, ok := p[n]; ok {
			return s, n, true
		}
	}
	return nil, "", false
}

// isBase64Value is CSP Level 3's base64-value: one or more of the base64 and
// base64url characters, then at most two '='.
func isBase64Value(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" || len(s)-len(body) > 2 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '+' || c == '/' || c == '-' || c == '_':
		default:
			return false
		}
	}
	return true
}

// quoted returns what is between the quotes of a quoted source expression.
func quoted(source string) (string, bool) {
	if len(source) < 2 || source[0] != '\'' || source[len(source)-1] != '\'' {
		return "", false
	}
	return source[1 : len(source)-1], true
}

func isNonceSource(source string) bool {
	inner, ok := quoted(source)
	if !ok || len(inner) < len("nonce-") || !strings.EqualFold(inner[:len("nonce-")], "nonce-") {
		return false
	}
	return isBase64Value(inner[len("nonce-"):])
}

func isHashSource(source string) bool {
	inner, ok := quoted(source)
	if !ok {
		return false
	}
	for _, alg := range []string{"sha256-", "sha384-", "sha512-"} {
		if len(inner) > len(alg) && strings.EqualFold(inner[:len(alg)], alg) {
			return isBase64Value(inner[len(alg):])
		}
	}
	return false
}

func hasKeyword(sources []string, keyword string) bool {
	for _, s := range sources {
		if strings.EqualFold(s, keyword) {
			return true
		}
	}
	return false
}

// allowsAllInline is CSP Level 3 §6.7.3.3 for scripts: 'unsafe-inline'
// counts only where no nonce, no hash and no 'strict-dynamic' sits beside it.
func allowsAllInline(sources []string) bool {
	all := false
	for _, s := range sources {
		switch {
		case isNonceSource(s), isHashSource(s), strings.EqualFold(s, "'strict-dynamic'"):
			return false
		case strings.EqualFold(s, "'unsafe-inline'"):
			all = true
		}
	}
	return all
}

// anyAddress names the first source in a list that lets a script load from
// an address anybody can choose: '*', a bare https:, http: or data:, or a
// host-source whose host is '*'. blob: is not one: making a blob takes a
// script already running.
func anyAddress(sources []string) (string, bool) {
	for _, s := range sources {
		lower := strings.ToLower(s)
		switch lower {
		case "*", "https:", "http:", "data:":
			return lower, true
		}
		if wildHost(lower) {
			return "a host of *", true
		}
	}
	return "", false
}

// wildHost reports a host-source whose host part is '*', with or without a
// scheme of http or https, a port or a path: "https://*", "*:443",
// "http://*/js/". A path does not narrow it, since whoever picks the host
// picks the path on it.
func wildHost(source string) bool {
	rest := source
	if scheme, after, ok := strings.Cut(rest, "://"); ok {
		if scheme != "http" && scheme != "https" {
			return false
		}
		rest = after
	}
	host := rest
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	return host == "*"
}

// scriptReading is what the enforced policies of one response, together,
// leave open for scripts.
type scriptReading struct {
	// Policies is how many enforced policies were read; Unread is true where
	// one more exists that was not, which could narrow anything said open.
	Policies int
	Unread   bool

	// HeadersOnly is true where the page was not read, so a policy in a
	// <meta> element could narrow anything said open.
	HeadersOnly bool

	// Unrestricted: no policy names script-src-elem, script-src or
	// default-src, so none holds scripts at all.
	Unrestricted bool

	// InlineWhy says why every policy lets any inline script, or any inline
	// event handler, run, and InlineHandlers that it is the handlers alone.
	// Empty where one holds them.
	InlineWhy      string
	InlineHandlers bool

	// AnyVia and AnyToken name the directive and the source through which
	// every policy lets a script load from any address.
	AnyVia, AnyToken string

	// Eval is every policy allowing eval and its kin.
	Eval bool

	// Nonce, Hash and StrictDynamic are what holds scripts, in any policy.
	Nonce, Hash, StrictDynamic bool

	// BaseOpen is scripts held by nonce or 'strict-dynamic', with no policy
	// restricting base-uri: an injected <base> then moves where the page's
	// own nonce-carrying scripts load from.
	BaseOpen bool
}

// open reports whether anything is said open.
func (r scriptReading) open() bool {
	return r.Unrestricted || r.InlineWhy != "" || r.AnyVia != ""
}

// enforcedPolicies gathers every enforced policy the response carries: each
// header, split into its policies, and each <meta> in the head, read only
// where the page was. More than the bounds allow, one carrying a control
// character, or a header known to be present whose text did not arrive, is
// counted as unread.
func enforcedPolicies(f HeaderFacts) (policies []cspPolicy, unread bool) {
	var texts []string
	for _, h := range f.CSPPolicies {
		texts = append(texts, splitCSPList(h)...)
	}
	if f.Present["Content-Security-Policy"] && len(f.CSPPolicies) == 0 {
		unread = true
	}
	if f.MarkupRead {
		texts = append(texts, f.MetaCSPPolicies...)
		if f.MetaCSPUnread || (f.MetaCSP && len(f.MetaCSPPolicies) == 0) {
			unread = true
		}
	}
	for _, t := range texts {
		if len(policies) >= maxCSPPolicies || len(t) > maxCSPBytes || hasControl(t) {
			unread = true
			continue
		}
		policies = append(policies, parseCSP(t))
	}
	return policies, unread
}

// readScripts is what the enforced policies leave open for scripts, as a
// browser applying all of them would find it.
func readScripts(f HeaderFacts) scriptReading {
	policies, unread := enforcedPolicies(f)
	r := scriptReading{Policies: len(policies), Unread: unread, HeadersOnly: !f.MarkupRead}
	if len(policies) == 0 {
		return r
	}

	elemOpen, attrOpen, anyOpen, eval, unrestricted := true, true, true, true, true
	var elemVia, attrVia, anyVia, anyToken string
	baseHeld := false
	for _, p := range policies {
		elem, elemName, hasElem := p.list("script-src-elem", "script-src", "default-src")
		attr, attrName, hasAttr := p.list("script-src-attr", "script-src", "default-src")
		ev, _, hasEval := p.list("script-src", "default-src")

		if hasElem {
			unrestricted = false
			if !allowsAllInline(elem) {
				elemOpen = false
			} else if elemVia == "" {
				elemVia = elemName
			}
			if hasKeyword(elem, "'strict-dynamic'") {
				anyOpen = false
				r.StrictDynamic = true
			} else if token, ok := anyAddress(elem); !ok {
				anyOpen = false
			} else if anyVia == "" {
				anyVia, anyToken = elemName, token
			}
			for _, s := range elem {
				r.Nonce = r.Nonce || isNonceSource(s)
				r.Hash = r.Hash || isHashSource(s)
			}
		}
		if hasAttr {
			if !allowsAllInline(attr) {
				attrOpen = false
			} else if attrVia == "" {
				attrVia = attrName
			}
		}
		if hasEval && !hasKeyword(ev, "'unsafe-eval'") {
			eval = false
		}
		if base, ok := p["base-uri"]; ok {
			if _, wild := anyAddress(base); !wild {
				baseHeld = true
			}
		}
	}

	r.Unrestricted = unrestricted
	r.Eval = eval
	if !unrestricted {
		switch {
		case elemOpen:
			r.InlineWhy = "'unsafe-inline' in " + elemVia + ", with no nonce or hash"
		case attrOpen && attrVia != "":
			r.InlineWhy, r.InlineHandlers = "'unsafe-inline' in "+attrVia+", with no nonce or hash", true
		case attrOpen:
			// script-src-elem alone: it holds script elements, and event
			// handlers fall back to script-src and default-src, which are
			// not there.
			r.InlineWhy, r.InlineHandlers = "only script-src-elem is set, and it does not cover them", true
		}
		if anyOpen {
			r.AnyVia, r.AnyToken = anyVia, anyToken
		}
	}
	r.BaseOpen = !r.open() && (r.Nonce || r.StrictDynamic) && !baseHeld
	return r
}

// ScriptPolicyLine says what the policy leaves open for scripts, in the row
// both faces show (R16). It says open only where every enforced policy was
// read, and says where it read the headers alone.
func ScriptPolicyLine(f HeaderFacts) string {
	r := readScripts(f)
	metaCSP := f.MarkupRead && f.MetaCSP
	hasCSP := f.Present["Content-Security-Policy"] || metaCSP

	switch {
	case !hasCSP && !f.MarkupRead:
		return "not established: no policy in the headers, and the page was not read"
	case !hasCSP && (f.Present["Content-Security-Policy-Report-Only"] || (f.MarkupRead && f.MetaCSPReportOnly)):
		return "not held: the policy only reports"
	case !hasCSP:
		return "not held: no policy applies"
	case r.Policies == 0:
		return "not established: the policy was not read whole"
	case r.open() && r.Unread:
		return "not established: a policy that was not read whole could narrow what the others allow"
	case r.open():
		line := scriptOpenLine(r)
		if r.HeadersOnly {
			line += ", by the headers; the page was not read"
		}
		return line
	}

	line := scriptHeldLine(r)
	if r.Eval {
		line += "; eval allowed ('unsafe-eval')"
	}
	if r.BaseOpen {
		line += "; no base-uri, so an injected <base> can move them"
	}
	return line
}

func scriptOpenLine(r scriptReading) string {
	what := "any inline script runs"
	if r.InlineHandlers {
		what = "any inline event handler runs"
	}
	fromAnywhere := r.AnyVia + " allows " + r.AnyToken
	switch {
	case r.Unrestricted:
		return "not held: the policy has no script-src or default-src"
	case r.InlineWhy != "" && r.AnyVia != "":
		return "not held: " + what + " (" + r.InlineWhy + "), and a script from any address (" + fromAnywhere + ")"
	case r.InlineWhy != "":
		return what + ": " + r.InlineWhy
	default:
		return "a script from any address runs: " + fromAnywhere
	}
}

func scriptHeldLine(r scriptReading) string {
	if r.StrictDynamic {
		return "held by nonce or hash, with 'strict-dynamic'"
	}
	line := "held to the sources it lists"
	switch {
	case r.Nonce && r.Hash:
		line += ", inline ones by nonce or hash"
	case r.Nonce:
		line += ", inline ones by nonce"
	case r.Hash:
		line += ", inline ones by hash"
	}
	return line
}

// scriptNotes are the observations a reader acts on: what is open, why a
// browser lets it through, and what closes it. None where nothing is open,
// none where no policy applies (the missing-header list says that), and none
// where an unread policy could close what the read ones leave open.
func scriptNotes(f HeaderFacts) []string {
	r := readScripts(f)
	if r.Policies == 0 || (r.open() && r.Unread) {
		return nil
	}

	alone := ""
	if r.HeadersOnly {
		alone = " This reads the headers alone; the page was not read, and a policy in it could narrow this."
	}

	var out []string
	switch {
	case r.Unrestricted:
		out = append(out, "The Content-Security-Policy restricts no scripts: it has neither script-src "+
			"nor default-src, so a script injected into the page runs as the page's own. A script-src "+
			"or a default-src is what holds them."+alone)
	default:
		if r.InlineWhy != "" {
			what := "any inline script"
			if r.InlineHandlers {
				what = "any inline event handler, such as onerror,"
			}
			out = append(out, "The Content-Security-Policy lets "+what+" run: "+r.InlineWhy+
				", so a script injected into the page runs as the page's own. Give the page's scripts a "+
				"nonce or a hash; browsers that understand them then ignore 'unsafe-inline', which can "+
				"stay for older ones."+alone)
		}
		if r.AnyVia != "" {
			out = append(out, "The Content-Security-Policy lets a script from any address run: "+r.AnyVia+
				" allows "+r.AnyToken+", so an injected <script src> pointing anywhere is loaded. "+
				"Name the hosts scripts come from, or hold scripts by nonce with 'strict-dynamic'."+alone)
		}
	}
	if r.BaseOpen {
		out = append(out, "Scripts are held by nonce, and no policy sets base-uri, so an injected <base> "+
			"element can send the page's own nonce-carrying scripts to another site. base-uri 'none', "+
			"or 'self', closes it.")
	}
	return out
}
