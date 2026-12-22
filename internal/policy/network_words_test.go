package policy

import (
	"strings"
	"testing"
)

// The coverage line names the store the chain was checked against: the
// operator's own authority where that decided, and the trust store elsewhere.
func TestCoverageNamesTheAuthorityThatDecided(t *testing.T) {
	f := full()
	if got := Coverage(f); !strings.Contains(got, "checked against the trust store") {
		t.Errorf("a chain read against a public store says: %s", got)
	}
	f.YourAuthority = true
	got := Coverage(f)
	if !strings.Contains(got, "checked against your certificate authority") || strings.Contains(got, "the trust store") {
		t.Errorf("a chain read against your authority says: %s", got)
	}
	f.ChainRead = false
	if got := Coverage(f); strings.Contains(got, "certificate authority") {
		t.Errorf("a chain nobody read is said to have been checked: %s", got)
	}
}

// What the verdict rests on is said the same way by every note on the report.
func TestTheStoresNoteNamesWhatTheVerdictRestsOn(t *testing.T) {
	refused := StoreFacts{Retrieved: "2026-12-01", Stores: []StoreTrust{{Store: "Mozilla", Verdict: storeNotTrusted}}}
	accepted := StoreFacts{Retrieved: "2026-12-01", Stores: []StoreTrust{{Store: "Mozilla", Verdict: storeTrusted}}}
	for _, f := range []StoreFacts{refused, accepted} {
		public := strings.Join(Texts(DescribeStores(f)), " ")
		if strings.Contains(public, "your certificate authority") {
			t.Errorf("a chain read against a public store says: %s", public)
		}
		f.YourAuthority = true
		yours := strings.Join(Texts(DescribeStores(f)), " ")
		if !strings.Contains(yours, "your certificate authority") || strings.Contains(yours, "the limits below") ||
			strings.Contains(yours, "the store the verdict rests on") {
			t.Errorf("a chain read against your authority says: %s", yours)
		}
	}
	if got := strings.Join(Texts(DescribeStores(refused)), " "); !strings.Contains(got, "the one store the limits below name") {
		t.Errorf("a public report no longer says what its verdict rests on: %s", got)
	}
}

// Two retired versions, one finding, and it names both.
func TestTheFindingForBothRetiredVersionsNamesBoth(t *testing.T) {
	f := BothDeprecated()
	if !strings.Contains(f.Title, "TLS 1.0") || !strings.Contains(f.Title, "TLS 1.1") {
		t.Errorf("the title names one of them: %q", f.Title)
	}
	for version, want := range map[uint16]string{VersionTLS10: "TLS 1.0 is deprecated", VersionTLS11: "TLS 1.1 is deprecated"} {
		one := GradeVersion(version).Findings[0]
		if one.Title != want {
			t.Errorf("a version by itself reads %q, and reports kept before say %q", one.Title, want)
		}
		if one.RuleID != f.RuleID || one.Verdict != f.Verdict || one.Policy != f.Policy {
			t.Errorf("both together are another rule or verdict than one: %+v, %+v", f, one)
		}
	}
}
