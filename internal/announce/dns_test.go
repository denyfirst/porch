package announce

import (
	"encoding/json"
	"strings"
	"testing"
)

// A name server's answer about itself names its software from the list, says
// whether a version came with it, and keeps no part of the version. The first
// six are what the servers themselves answered on 2026-12-27.
func TestANameServersAnswerKeepsTheNameAndNotTheVersion(t *testing.T) {
	cases := []struct {
		said, name string
		versioned  bool
	}{
		{"9.18.39-0ubuntu0.24.04.9-Ubuntu", "BIND", true},
		{"NSD 4.8.0", "NSD", true},
		{"unbound 1.19.2", "Unbound", true},
		{"Knot DNS 3.3.4", "Knot DNS", true},
		{"PowerDNS Authoritative Server 4.8.3", "PowerDNS", true},
		{"Served by PowerDNS - https://www.powerdns.com/", "PowerDNS", false},
		{"dnsmasq-2.90", "dnsmasq", true},
		{"CoreDNS-1.11.1", "CoreDNS", true},
		{"Microsoft DNS 10.0.17763 (45630001)", "Microsoft DNS", true},
		{"BIND", "BIND", false},
		{"none of your business", "", false},
		{"none", "", false},
		{"1.2.3", "", false},
		{"19.18.39", "", false},
		{"we are binding", "", false},
		{"\x1b[2J", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got := FromVersionAnswer(c.said)
		if c.name == "" {
			if len(got) != 0 {
				t.Errorf("%q named %+v, which is not on the list", c.said, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Name != c.name || got[0].Where != VersionQuestion || got[0].Versioned != c.versioned {
			t.Errorf("%q: got %+v, want %s, versioned %v", c.said, got, c.name, c.versioned)
			continue
		}
		kept, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(string(kept), "0123456789") {
			t.Errorf("%q: a version is kept: %s", c.said, kept)
		}
	}
}
