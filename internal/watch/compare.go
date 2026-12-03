package watch

import (
	"encoding/json"
	"strconv"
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
	}
	walk(doc, 0, r.keys)
	return r
}

// postQuantum reads what a Transport or Mail report measured of the key
// exchange: the one extra handshake at the website, or how many exchangers
// chose a post-quantum group of how many measured. Anything else, and a
// report kept before either was recorded, is unmeasured.
func postQuantum(top map[string]any) int {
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
			keys[rule+"\x00"+title] = true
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
	if n == 0 && before.policy == now.policy && severity[now.verdict] > severity[before.verdict] {
		n = 1
	}
	if before.pq != pqUnmeasured && now.pq != pqUnmeasured && now.pq < before.pq {
		n++
	}
	return n
}

// ── What a message says ─────────────────────────────────────────────────

// Every message Watch sends is one of these, and none carries a domain, a
// name, a finding or a verdict: only that something needs looking at, how
// many things, and on how many domains. Whoever carries it learns that
// something changed; what changed is behind the password.
const (
	// MessageRestarted is sent when porchd starts with Watch on: nothing is
	// checked until somebody signs in, because the key is in memory only.
	MessageRestarted = "porch restarted, and checks nothing until somebody signs in."

	// MessageTest is what the page's test button sends.
	MessageTest = "porch: a test message. Watch can reach you here."
)

// MessageFound says how many things there are to look at, on how many
// domains.
func MessageFound(things, domains int) string {
	return "porch: " + count(things, "thing", "things") + " to look at on " +
		count(domains, "domain", "domains") + ". Sign in to read " + pick(things, "it", "them") + "."
}

// MessageQuiet is the weekly word that Watch is watching and found nothing
// new: a silence that is a result, said, so that it is never mistaken for a
// silence that is a failure.
func MessageQuiet(domains int) string {
	return "porch: a week of watching " + count(domains, "domain", "domains") + ", and nothing new to look at."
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
