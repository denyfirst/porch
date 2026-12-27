package announce

import "regexp"

// VersionQuestion is the Where of a name server's answer about itself.
const VersionQuestion = "version.bind"

// nameServers are the name servers an answer is read for, and the names a
// report gives them. An operator can put any text there, so a name is kept
// only from this list. BIND answers with its version alone, "9.18.39-Ubuntu",
// and its three major versions are what that is known by.
var nameServers = []struct {
	pattern *regexp.Regexp
	name    string
}{
	{regexp.MustCompile(`(?i)^[489]\.\d|\bbind\b`), "BIND"},
	{regexp.MustCompile(`(?i)\bnsd\b`), "NSD"},
	{regexp.MustCompile(`(?i)\bunbound\b`), "Unbound"},
	{regexp.MustCompile(`(?i)\bknot dns\b`), "Knot DNS"},
	{regexp.MustCompile(`(?i)\bpowerdns\b`), "PowerDNS"},
	{regexp.MustCompile(`(?i)\bmicrosoft dns\b`), "Microsoft DNS"},
	{regexp.MustCompile(`(?i)\bdnsmasq\b`), "dnsmasq"},
	{regexp.MustCompile(`(?i)\bcoredns\b`), "CoreDNS"},
}

// dotted is a version: numbers with a dot between them.
var dotted = regexp.MustCompile(`\d+\.\d+`)

// FromVersionAnswer reads what a name server answered when it was asked which
// software it runs. Nothing is found in an operator's own words, such as
// "none" or "go away".
func FromVersionAnswer(text string) []Software {
	for _, s := range nameServers {
		if s.pattern.MatchString(text) {
			return []Software{{Name: s.name, Where: VersionQuestion, Versioned: dotted.MatchString(text)}}
		}
	}
	return nil
}
