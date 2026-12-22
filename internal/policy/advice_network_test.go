package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// A finding from the operator's own network never sends them to a public
// authority, by any name it goes by.
//
// It cannot sign for a name that exists only there, and for one it can, the
// certificate is published in the transparency logs: the advice would put the
// name of an internal host on a public list, from a report whose promise is
// that no name on the network leaves it. Asked of every rule there is but
// Mail's and DNS's, which do not check from a network, so a rule added with a
// public fix has to say what to do on a network as well.
func TestNoFixFromYourNetworkNamesAPublicAuthority(t *testing.T) {
	public := []string{"certbot", "letsencrypt", "let's encrypt", "from a public authority", "every authority browsers trust", "; preload"}
	fixOf := func(f Finding) string {
		t.Helper()
		body, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Fix *Fix `json:"fix"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if _, printed := f.Advice(); !reflect.DeepEqual(printed, got.Fix) {
			t.Errorf("%s: the command line and the page are given different fixes", f.RuleID)
		}
		if got.Fix == nil {
			t.Fatalf("%s carries no fix", f.RuleID)
		}
		text := got.Fix.Steps
		for _, e := range got.Fix.Examples {
			text += "\n" + e.For + "\n" + e.Text
		}
		return strings.ToLower(text)
	}

	var named int
	for id := range advised {
		if strings.HasPrefix(id, "mail.") || strings.HasPrefix(id, "dns.") {
			continue
		}
		fromNetwork := []Finding{{RuleID: id}}
		FromYourNetwork(fromNetwork)
		text := fixOf(fromNetwork[0])
		for _, p := range public {
			if strings.Contains(text, p) {
				t.Errorf("%s, found on your network, says %q:\n%s", id, p, text)
			}
			if strings.Contains(fixOf(Finding{RuleID: id}), p) {
				named++
			}
		}
	}
	// From the internet the public answer is the right one, and is still given.
	if named < 20 {
		t.Errorf("only %d public fixes name a public authority, so this test proves nothing, or they were lost", named)
	}
	if !strings.Contains(fixOf(Finding{RuleID: "cert.chain-untrusted"}), "certbot") {
		t.Error("a site on the internet is no longer told how to get a certificate")
	}
}

// The fix is all that changes: a rule means the same wherever a check is made
// from, so its question, its verdict and its words do not move.
func TestFromYourNetworkOnlyTheFixDiffers(t *testing.T) {
	fields := func(f Finding) map[string]any {
		t.Helper()
		body, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	plain := Finding{RuleID: "cert.self-signed", Verdict: Insecure, Title: "A title", Rationale: "A reason.", Policy: TLSVersion}
	marked := []Finding{plain}
	FromYourNetwork(marked)
	a, b := fields(plain), fields(marked[0])
	if reflect.DeepEqual(a["fix"], b["fix"]) {
		t.Fatal("the mark changes nothing, so this test proves nothing")
	}
	delete(a, "fix")
	delete(b, "fix")
	if !reflect.DeepEqual(a, b) {
		t.Errorf("a finding from the network differs in more than its fix:\n%v\n%v", a, b)
	}
}

// The table for the network speaks for rules that exist, each with something
// else to say, and for the checks that mark their findings: Transport's
// certificate rules and Reach's. A rule of another check would sit here
// unread. And the certificates an authority signs with are the operator's own
// to put right, so every rule about one is in it.
func TestTheNetworkTableIsReadWhereItSpeaks(t *testing.T) {
	for id, fix := range advisedFromNetwork {
		a, ok := advised[id]
		if !ok {
			t.Errorf("%s is no rule", id)
			continue
		}
		if fix == nil || reflect.DeepEqual(fix, a.fix) {
			t.Errorf("%s has nothing of its own to say on a network", id)
		}
		if !strings.HasPrefix(id, "cert.") && !strings.HasPrefix(id, "chain.") && !strings.HasPrefix(id, "hsts.") {
			t.Errorf("%s belongs to a check that does not mark its findings (FromYourNetwork)", id)
		}
	}
	for id := range advised {
		if _, ok := advisedFromNetwork[id]; !ok && strings.HasPrefix(id, "chain.") {
			t.Errorf("%s tells the operator to ask an authority that may be their own", id)
		}
	}
}
