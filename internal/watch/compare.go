package watch

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/denyfirst/porch/internal/ctsearch"
	"github.com/denyfirst/porch/internal/policy"
)

// reading is what a report says that Watch compares: whether it was graded,
// its verdict and rule set, and its findings by rule.
//
// Findings are matched by rule identifier and title, as History matches them
// (app.js, reportFindings): the identifier is stable across releases, so a
// finding that appears is named by the rule that produced it, and nothing is
// inferred from prose.
type reading struct {
	graded  bool
	verdict string
	policy  string
	keys    map[string]bool

	// pq is how far the key exchange the report measured resists a quantum
	// computer: pqUnmeasured, or none, some or all of what was measured.
	pq int

	// logsRead is the public certificate logs having answered for the name;
	// logged is every serial they listed, and unseen each one valid when the
	// report was made that is not the certificate the server presented. All
	// as ctsearch.SerialKey writes them.
	logsRead bool
	logged   map[string]bool
	unseen   []string

	// hostKey is the key an SSH server presented, its type and fingerprint;
	// empty where none was read, which is no key and not another one (R4).
	hostKey string

	// pageRead is a Reach report having listed who else is on the page, whole
	// (policy.WhoElse), and code every host of them whose code runs there or
	// that a script of the page names.
	pageRead bool
	code     []string

	// overdue is a certificate its authority asked to have renewed by a time
	// that has gone by: which certificate, and where the authority says why.
	overdue string
}

// shown is what a report shows that Watch asks every kept report about, and
// whether it was in a position to show it: an SSH server's key, the hosts with
// code in the page, and a certificate overdue for renewal. A thing not looked
// for has not been absent (R4).
func (r reading) shown(check string) ([]string, bool) {
	switch check {
	case "tls":
		return []string{r.overdue}, r.overdue != ""
	case SSH:
		return []string{r.hostKey}, r.hostKey != ""
	case "web":
		return r.code, r.pageRead
	}
	return nil, false
}

// How far a report's key exchange is post-quantum, in order. Unmeasured is
// below every answer and compared with none of them: a key exchange nobody
// measured has not been lost (R4).
const (
	pqUnmeasured = iota - 1
	pqNone
	pqSome
	pqAll
)

var severity = map[string]int{"strong": 1, "weak": 2, "insecure": 3}

// read takes a report as it was answered or kept. A body that is not a
// report reads as nothing measured.
func read(report []byte) reading {
	var doc any
	if json.Unmarshal(report, &doc) != nil {
		return reading{keys: map[string]bool{}}
	}
	r := reading{keys: map[string]bool{}, pq: pqUnmeasured}
	if top, ok := doc.(map[string]any); ok {
		r.verdict, _ = top["verdict"].(string)
		r.policy, _ = top["policy"].(string)
		r.graded = severity[r.verdict] > 0
		r.pq = postQuantum(top)
		if ssh := sshObserved(top); ssh != nil {
			r.hostKey = hostKey(ssh)
			r.graded = r.graded || serverRead(ssh)
		}
		r.logsRead, r.logged, r.unseen = logs(top)
		r.pageRead, r.code = codeInPage(top)
		r.overdue = overdue(top)
	}
	walk(doc, 0, r.keys)
	return r
}

// sshObserved is what an SSH report read, and nil for any other report.
func sshObserved(top map[string]any) map[string]any {
	if set, _ := top["policy"].(string); !strings.HasPrefix(set, "porch-ssh-") {
		return nil
	}
	observed, _ := top["observed"].(map[string]any)
	return observed
}

// codeInPage is every host a Reach report lists whose code is in the page or
// can be, and whether the list is whole: a page read in part, and a report
// from before the list existed, say nothing about a host they do not name.
func codeInPage(top map[string]any) (bool, []string) {
	elsewhere, _ := top["elsewhere"].(map[string]any)
	if read, _ := elsewhere["read"].(bool); !read {
		return false, nil
	}
	if partial, _ := elsewhere["partial"].(bool); partial {
		return false, nil
	}
	var out []string
	hosts, _ := elsewhere["hosts"].([]any)
	for _, h := range hosts {
		m, _ := h.(map[string]any)
		host, _ := m["host"].(string)
		if code, _ := m["code"].(bool); code && host != "" {
			out = append(out, host)
		}
	}
	return true, out
}

// overdue is the certificate of a Transport report whose authority asked for
// it to be renewed by a time that has gone by, and empty for any other.
//
// The certificate and the authority's reason, and not the date: an authority
// about to revoke moves the date to an hour before each question, so the date
// is another one every day and the matter is not. A reason given where there
// was none is news about the same certificate.
func overdue(top map[string]any) string {
	renewal, _ := top["renewal"].(map[string]any)
	if late, _ := renewal["overdue"].(bool); !late {
		return ""
	}
	why, _ := renewal["explanation"].(string)
	certificate, _ := top["certificate"].(map[string]any)
	chain, _ := certificate["chain"].([]any)
	if len(chain) == 0 {
		return ""
	}
	leaf, _ := chain[0].(map[string]any)
	fingerprint, _ := leaf["fingerprintSha256"].(string)
	return fingerprint + " " + why
}

// hostKey is the key an SSH report read, as "type fingerprint".
func hostKey(ssh map[string]any) string {
	key, _ := ssh["hostKey"].(map[string]any)
	kind, _ := key["type"].(string)
	fingerprint, _ := key["fingerprint"].(string)
	if kind == "" || fingerprint == "" {
		return ""
	}
	return kind + " " + fingerprint
}

// serverRead is an SSH report with everything the server itself was asked:
// what it offers, and its key with a signature that holds. Such a report can
// still carry no verdict, where the resolver did not answer for the
// fingerprint in DNS. That is a question DNS left open and not a server that
// stopped answering, which is what Watch would otherwise say.
func serverRead(ssh map[string]any) bool {
	lists, _ := ssh["algorithmsRead"].(bool)
	key, _ := ssh["hostKey"].(map[string]any)
	verified, _ := key["verified"].(bool)
	return lists && verified
}

// postQuantum reads what a Transport, Mail or SSH report measured of the key
// exchange: the one extra handshake at the website, how many exchangers
// chose a post-quantum group of how many measured, or whether the SSH server
// lists one. Anything else, and a report kept before it was recorded, is
// unmeasured.
func postQuantum(top map[string]any) int {
	if ssh := sshObserved(top); ssh != nil {
		if line, _ := ssh["postQuantumLine"].(string); line == "" {
			return pqUnmeasured
		}
		if offered, _ := ssh["postQuantum"].([]any); len(offered) > 0 {
			return pqAll
		}
		return pqNone
	}
	if tls, ok := top["tls"].(map[string]any); ok {
		pq, _ := tls["postQuantum"].(map[string]any)
		if measured, _ := pq["measured"].(bool); !measured {
			return pqUnmeasured
		}
		if offered, _ := pq["offered"].(bool); offered {
			return pqAll
		}
		return pqNone
	}
	if observed, ok := top["observed"].(map[string]any); ok {
		measured, _ := observed["postQuantumMeasured"].(float64)
		chosen, _ := observed["postQuantumChosen"].(float64)
		switch {
		case measured <= 0:
			return pqUnmeasured
		case chosen >= measured:
			return pqAll
		case chosen > 0:
			return pqSome
		}
		return pqNone
	}
	return pqUnmeasured
}

// logs reads what a Transport report found in the public certificate logs.
// Read only where the search answered: a report whose search failed, and one
// kept before the serials were recorded, read as nothing looked for (R4).
func logs(top map[string]any) (bool, map[string]bool, []string) {
	logged, ok := top["logged"].(map[string]any)
	if !ok {
		return false, nil, nil
	}
	if reason, _ := logged["reason"].(string); reason != "" {
		return false, nil, nil
	}
	seen := map[string]bool{}
	entries, _ := logged["entries"].([]any)
	for _, e := range entries {
		if m, ok := e.(map[string]any); ok {
			if serial, ok := m["serial"].(string); ok {
				seen[ctsearch.SerialKey(serial)] = true
			}
		}
	}
	var unseen []string
	list, _ := top["loggedUnseen"].([]any)
	for _, s := range list {
		if serial, ok := s.(string); ok {
			unseen = append(unseen, ctsearch.SerialKey(serial))
		}
	}
	return true, seen, unseen
}

func walk(node any, depth int, keys map[string]bool) {
	if depth > 16 {
		return
	}
	switch v := node.(type) {
	case []any:
		for _, item := range v {
			walk(item, depth+1, keys)
		}
	case map[string]any:
		rule, okRule := v["ruleId"].(string)
		title, okTitle := v["title"].(string)
		if okRule && okTitle {
			// The one finding that names both retired versions is left out:
			// the version table beside it carries a finding for each, in the
			// words reports kept before it had, and those are compared.
			// Counted, it would have Watch say something new was found on
			// every server that accepts both, the day Porch was updated.
			if title != policy.BothDeprecatedTitle {
				keys[rule+"\x00"+title] = true
			}
			return
		}
		for _, item := range v {
			walk(item, depth+1, keys)
		}
	}
}

// newThings counts what a report gives its reader to look at that the one
// before it did not.
//
//   - With no report before it, every finding: nothing about them was known.
//   - A report that measured nothing, after one that did, is one thing: the
//     domain stopped answering what it answered.
//   - Between two measured reports, every finding that appeared; and where
//     none appeared and the rule set is the same, a verdict that got worse is
//     one thing.
//   - After a report that measured nothing, nothing was looked for, so every
//     finding is new (R4: a finding missing from it was not looked for).
//   - Between two measured reports, a key exchange that resists a quantum
//     computer less than it did is one thing more, whatever else changed. It
//     is graded by no rule, so no finding says it; a server or a provider
//     that stops offering it says nothing either, and the recordings made
//     from then on are the ones a quantum computer can open.
//
// An SSH server's host key, the hosts with code in a page and a certificate
// overdue for renewal are compared apart, with every report kept about the
// name and not the last one alone
// (Service.newToHistory).
//
// A finding that went away is not something to look at, and nor is a key
// exchange that became post-quantum. Both are in History, and on the Overview.
func newThings(before *reading, now reading) int {
	if before == nil || !before.graded {
		if !now.graded {
			return 0
		}
		return len(now.keys)
	}
	if !now.graded {
		return 1
	}
	n := 0
	for k := range now.keys {
		if !before.keys[k] {
			n++
		}
	}
	if n == 0 && before.policy == now.policy && severity[before.verdict] > 0 && severity[now.verdict] > severity[before.verdict] {
		n = 1
	}
	if before.pq != pqUnmeasured && now.pq != pqUnmeasured && now.pq < before.pq {
		n++
	}
	// A certificate issued for the name since the report before, valid, and
	// not the one the server presents: a key somebody can show for this name
	// today, graded by no rule, so no finding says it. One the logs listed
	// before is not new, whatever it is now: the certificate a renewal
	// replaced is valid for weeks after and listed already. Counted only
	// where the logs answered both times, since a list that was not read
	// left nothing out.
	if before.logsRead && now.logsRead {
		for _, serial := range now.unseen {
			if !before.logged[serial] {
				n++
			}
		}
	}
	return n
}

// ── What a message says ─────────────────────────────────────────────────

// Every message Watch sends is one of these, and none carries a domain, a
// name, an address, a finding or a verdict: only that something needs
// looking at, how many things, and on how many domains or hosts on the
// operator's network. Whoever carries it learns that something changed; what
// changed is behind the password. A host on the network is never named,
// since the message leaves the network to say it.
const (
	// MessageRestarted is sent when porchd starts with Watch on: nothing is
	// checked until somebody signs in, because the key is in memory only.
	MessageRestarted = "porch restarted, and checks nothing until somebody signs in."

	// MessageTest is what the page's test button sends.
	MessageTest = "porch: a test message. Watch can reach you here."
)

// MessageFound says how many things there are to look at, on how many
// domains and on how many hosts on the operator's network.
func MessageFound(things, domains, hosts int) string {
	return "porch: " + count(things, "thing", "things") + " to look at on " +
		where(domains, hosts) + ". Sign in to read " + pick(things, "it", "them") + "."
}

// MessageQuiet is the weekly word that Watch is watching and found nothing
// new: a silence that is a result, said, so that it is never mistaken for a
// silence that is a failure.
func MessageQuiet(domains, hosts int) string {
	return "porch: a week of watching " + where(domains, hosts) + ", and nothing new to look at."
}

// where counts the domains and the hosts on the operator's network, each
// only where there is one, and the domains where there is neither.
func where(domains, hosts int) string {
	network := count(hosts, "host", "hosts") + " on your network"
	switch {
	case hosts == 0:
		return count(domains, "domain", "domains")
	case domains == 0:
		return network
	default:
		return count(domains, "domain", "domains") + " and " + network
	}
}

func count(n int, one, many string) string {
	return strconv.Itoa(n) + " " + pick(n, one, many)
}

func pick(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
