//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sshscan"
	"github.com/denyfirst/porch/internal/vault"
)

// sshFacts is a server that offers nothing a rule grades, with the key
// given: what a check of a well-kept server reads.
func sshFacts(key string) policy.SSHFacts {
	f := policy.SSHFacts{
		Host: "git.example.org", Port: 22, Reached: true, ProtocolVersion: "2.0", AlgorithmsRead: true,
		KeyExchange:  []string{"mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"},
		HostKeyTypes: []string{"ssh-ed25519"},
		SSHFPRead:    true, Policy: policy.SSHVersion,
	}
	if key != "" {
		f.HostKey = &policy.SSHHostKey{Type: "ssh-ed25519", Signature: "ssh-ed25519", Bits: 256, Fingerprint: "SHA256:" + key, Verified: true}
	}
	return f
}

// sshReport is a report as the SSH check writes it: its own types and its own
// rules, so that a field Watch reads by name is the field a report has.
func sshReport(t *testing.T, f policy.SSHFacts) string {
	t.Helper()
	f.PostQuantum, f.PostQuantumLine = policy.SSHPostQuantumOffer(f)
	graded := policy.GradeSSH(f)
	body, err := json.Marshal(sshscan.Result{Host: f.Host, Policy: policy.SSHVersion, Verdict: graded.Verdict,
		Findings: graded.Findings, Notes: graded.Notes, Withheld: graded.Withheld, Observed: &f})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func paths(asked []asked) string {
	var out []string
	for _, q := range asked {
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(q.path, "/api/v1/"), "/scan")+" "+q.target)
	}
	return strings.Join(out, ",")
}

// A check of an SSH server is lines in that server's log, so it is chosen
// apart: offered only for a name a report of its SSH server is kept about,
// from the internet, and off until somebody turns it on. It is made with the
// other checks of the name or without them, and a name counts once however
// many of its checks were chosen.
func TestSSHIsWatchedOnlyWhereItWasChosenApart(t *testing.T) {
	key := make([]byte, 32)
	list := &vault.Domains{Path: filepath.Join(t.TempDir(), "domains.sealed"), Key: func() []byte { return key }}
	for _, name := range []string{"example.org", "unproven.example"} {
		if _, err := list.Add(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := list.Mark("example.org", true); err != nil {
		t.Fatal(err)
	}
	h := &history{entries: []vault.Entry{
		{ID: "1", Check: "ssh", Target: "GIT.example.org", Date: "2026-12-01", Seq: 1},
		{ID: "2", Check: "web", Target: "www.example.org", Date: "2026-12-01", Seq: 2},
		{ID: "3", Check: "ssh", Target: "inside.example.org", From: "network", Date: "2026-12-01", Seq: 3},
		{ID: "4", Check: "ssh", Target: "unproven.example", Date: "2026-12-01", Seq: 4},
	}}
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	s := newService(t, a, nil, h, nil)
	s.Domains, s.Chooser = list, list

	want := []Name{
		{Name: "example.org"},
		{Name: "git.example.org", Under: "example.org", SSH: true},
		{Name: "www.example.org", Under: "example.org"},
	}
	if got := s.names(); !slices.Equal(got, want) {
		t.Fatalf("the page is offered\n%+v, want\n%+v", got, want)
	}
	if res := s.run(context.Background()); res.Checks != 0 || len(a.asked) != 0 {
		t.Fatalf("nothing was chosen, and a run asked %s", paths(a.asked))
	}
	for _, refused := range []string{"example.org", "www.example.org", "inside.example.org", "unproven.example", "never.example.org"} {
		if err := s.WatchSSH(refused, true); !errors.Is(err, ErrSSHNotOffered) {
			t.Errorf("SSH on %s: %v, want ErrSSHNotOffered", refused, err)
		}
	}

	// Alone: nothing else about the name is checked.
	if err := s.WatchSSH("Git.Example.Org.", true); err != nil {
		t.Fatal(err)
	}
	res := s.run(context.Background())
	if got := paths(a.asked); got != "ssh git.example.org" || res.Domains != 1 || res.Checks != 1 {
		t.Errorf("with SSH alone chosen a run asked %s and counted %+v", got, res)
	}
	if got := s.names()[1]; got.On || !got.SSHOn {
		t.Errorf("the page is told %+v", got)
	}

	// With the name's other checks: once, and after them.
	if err := s.Watch("git.example.org", true); err != nil {
		t.Fatal(err)
	}
	a.asked = nil
	res = s.run(context.Background())
	if got := paths(a.asked); got != "tls git.example.org,web git.example.org,mail git.example.org,dns git.example.org,ssh git.example.org" || res.Domains != 1 {
		t.Errorf("with both chosen a run asked %s and counted %+v", got, res)
	}

	// Off is off, and the other checks stay as they were chosen.
	if err := s.WatchSSH("git.example.org", false); err != nil {
		t.Fatal(err)
	}
	a.asked = nil
	s.run(context.Background())
	if got := paths(a.asked); strings.Contains(got, "ssh") || strings.Count(got, "git.example.org") != 4 {
		t.Errorf("with SSH turned off a run asked %s", got)
	}

	// A name chosen stays on the page once no report of it is kept, so that
	// it can be turned off.
	if err := s.WatchSSH("git.example.org", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Watch("git.example.org", false); err != nil {
		t.Fatal(err)
	}
	h.entries = append(h.entries, vault.Entry{ID: "5", Check: "ssh", Target: "example.org", Date: "2026-12-02", Seq: 5})
	if err := s.WatchSSH("example.org", true); err != nil {
		t.Fatal(err)
	}
	h.entries = nil
	want = []Name{
		{Name: "example.org", SSH: true, SSHOn: true},
		{Name: "git.example.org", Under: "example.org", SSH: true, SSHOn: true},
	}
	if got := s.names(); !slices.Equal(got, want) {
		t.Errorf("with no report left the page is offered\n%+v, want\n%+v", got, want)
	}

	// A domain from before Watch was chosen domain by domain is checked with
	// what it was checked with, and SSH is not among that.
	a.asked = nil
	old := newService(t, a, domains{{Name: "old.example"}}, &history{entries: []vault.Entry{
		{ID: "1", Check: "ssh", Target: "old.example", Date: "2026-12-01", Seq: 1}}}, nil)
	old.run(context.Background())
	if got := paths(a.asked); strings.Contains(got, "ssh") || len(a.asked) != 4 {
		t.Errorf("a domain from before the choice was asked %s", got)
	}
	// Its proof gone, it is not checked, by SSH either.
	gone := newService(t, a, domains{{Name: "old.example", Proven: proven(false), WatchSSH: []string{"old.example"}}}, &history{}, nil)
	if got := gone.watchedNames(); len(got) != 0 {
		t.Errorf("a domain known to be unproven is checked: %+v", got)
	}
}

// A host key no kept report about the name has shown is something to look
// at, though no rule grades it. It is asked of every report kept and not of
// the last one: a server that was away yesterday and is back with another key
// is what matters most, and a name with two servers behind it shows each
// one's key in turn. A key that was not read is not another key, one seen
// from the network says nothing about the internet, and the message says
// nothing of a key.
func TestAHostKeyNoReportHasShownIsSomethingToLookAt(t *testing.T) {
	key := func(k string) string { return sshReport(t, sshFacts(k)) }
	silent := sshReport(t, policy.SSHFacts{Host: "git.example.org", Port: 22, Reason: "the connection timed out", Policy: policy.SSHVersion})
	for _, c := range []struct {
		name string
		kept []string // oldest first
		now  string
		want int
	}{
		{"the first report ever", nil, key("AAA"), 0},
		{"the same key", []string{key("AAA")}, key("AAA"), 0},
		{"another key", []string{key("AAA")}, key("BBB"), 1},
		{"back after a day away, with another key", []string{key("AAA"), silent}, key("BBB"), 1},
		{"back after a day away, the same", []string{key("AAA"), silent}, key("AAA"), 0},
		{"the second of two servers, seen before", []string{key("BBB"), key("AAA")}, key("BBB"), 0},
		{"no key read before", []string{silent}, key("AAA"), 0},
		{"no key read now", []string{key("AAA")}, sshReport(t, sshFacts("")), 1}, // One thing: it stopped answering in full.
	} {
		h := &history{reports: map[string][]byte{}}
		for i, r := range c.kept {
			id := fmt.Sprint(i)
			h.entries = append(h.entries, vault.Entry{ID: id, Check: "ssh", Target: "Git.example.org", Date: "2026-12-0" + fmt.Sprint(i+1), Seq: int64(i)})
			h.reports[id] = []byte(r)
		}
		// Seen from the operator's network, which is not what this reads.
		h.entries = append(h.entries, vault.Entry{ID: "inside", Check: "ssh", Target: "git.example.org", From: "network", Date: "2026-12-09", Seq: 9})
		h.reports["inside"] = []byte(key("CCC"))

		ch := &said{}
		a := &api{reply: func(string, string) (int, string) { return 200, c.now }}
		off := false
		s := newService(t, a, domains{{Name: "example.org", Watch: &off, WatchSSH: []string{"git.example.org"}}}, h, ch)
		res := s.run(context.Background())
		if res.Checks != 1 || res.Things != c.want {
			t.Errorf("%s: %+v, want %d to look at", c.name, res, c.want)
		}
		if texts := ch.all(); c.want == 1 && (len(texts) != 1 || texts[0] != MessageFound(1, 1, 0)) {
			t.Errorf("%s: sent %q", c.name, texts)
		}
	}

	// The same for a host on the operator's network, against what the
	// network saw of it.
	h := &history{
		entries: []vault.Entry{
			{ID: "inside", Check: "ssh", Target: "10.0.10.20", From: "network", Date: "2026-12-01", Seq: 1},
			{ID: "outside", Check: "ssh", Target: "10.0.10.20", Date: "2026-12-02", Seq: 2},
		},
		reports: map[string][]byte{"inside": []byte(key("AAA")), "outside": []byte(key("BBB"))},
	}
	s := newService(t, &api{reply: func(string, string) (int, string) { return 200, key("BBB") }}, nil, h, nil)
	s.Network = &network{on: true, hosts: []string{"10.0.10.20"}}
	if res := s.run(context.Background()); res.HostsWithThings != 1 || res.Things != 1 {
		t.Errorf("a host on the network with another key made %+v", res)
	}
}

// Only so many kept reports of one server are read, the newest first: the
// bound is on what one check may open, and a key inside it is still found.
func TestTheReportsReadForAHostKeyAreBounded(t *testing.T) {
	h := &history{reports: map[string][]byte{}}
	for i := 0; i <= maxAsked; i++ {
		id := fmt.Sprint(i)
		h.entries = append(h.entries, vault.Entry{ID: id, Check: "ssh", Target: "example.org", Date: "2026-12-01", Seq: int64(i)})
		h.reports[id] = []byte(sshReport(t, sshFacts("KEY"+id)))
	}
	s := newService(t, nil, nil, h, nil)
	if s.newToHistory(h.entries, pass{target: "example.org"}, SSH, reading{hostKey: "ssh-ed25519 SHA256:KEY1"}) != 0 {
		t.Error("a key inside the bound was not found")
	}
	if s.newToHistory(h.entries, pass{target: "example.org"}, SSH, reading{hostKey: "ssh-ed25519 SHA256:KEY0"}) != 1 {
		t.Error("the oldest report of one more than the bound was read")
	}
}

// An SSH report whose server was read in full carries no verdict where the
// resolver did not answer for the fingerprint in DNS. That is DNS's silence
// and not the server's, so it is not a server that stopped answering; and the
// day after, a verdict where there was none is not one that got worse.
func TestASilentResolverIsNotAnSSHServerThatStopped(t *testing.T) {
	read1 := func(r string) *reading { x := read([]byte(r)); return &x }
	full := sshReport(t, sshFacts("AAA"))
	noDNS := sshFacts("AAA")
	noDNS.SSHFPRead, noDNS.SSHFPReason = false, "the resolver did not answer"
	unasked := sshReport(t, noDNS)
	if strings.Contains(unasked, `"verdict":"strong"`) {
		t.Fatal("this report is not the one without a verdict this test is about")
	}
	weak := sshFacts("AAA")
	weak.CiphersToServer = []string{"aes128-cbc"}
	unsigned := sshFacts("AAA")
	unsigned.HostKey.Verified = false
	for _, c := range []struct {
		name   string
		before string
		now    string
		want   int
	}{
		{"the resolver was silent today", full, unasked, 0},
		{"and answered the day after", unasked, full, 0},
		{"a cipher was added meanwhile", unasked, sshReport(t, weak), 1},
		{"the key's signature does not hold", full, sshReport(t, unsigned), 1},
		{"the server stopped answering", full, sshReport(t, policy.SSHFacts{Port: 22, Policy: policy.SSHVersion}), 1},
	} {
		if got := newThings(read1(c.before), read([]byte(c.now))); got != c.want {
			t.Errorf("%s: %d new, want %d", c.name, got, c.want)
		}
	}
}

// An SSH server that stops offering a post-quantum key exchange is something
// to look at, as a website or an exchanger is, and one that was not read is
// not.
func TestAnSSHServerThatStoppedOfferingPostQuantumIsSomethingToLookAt(t *testing.T) {
	read1 := func(r string) *reading { x := read([]byte(r)); return &x }
	with := sshFacts("AAA")
	without := sshFacts("AAA")
	without.KeyExchange = []string{"curve25519-sha256", "kex-strict-s-v00@openssh.com"}
	old := strings.Replace(sshReport(t, with), "postQuantumLine", "unknownThen", 1)
	for _, c := range []struct {
		name, before, now string
		want              int
	}{
		{"it stopped", sshReport(t, with), sshReport(t, without), 1},
		{"it started", sshReport(t, without), sshReport(t, with), 0},
		{"kept before it was recorded", old, sshReport(t, without), 0},
	} {
		if got := newThings(read1(c.before), read([]byte(c.now))); got != c.want {
			t.Errorf("%s: %d new, want %d", c.name, got, c.want)
		}
	}
	// Another check's report is not read as an SSH one, whatever it holds.
	other := strings.Replace(sshReport(t, with), policy.SSHVersion, "porch-mail-v1", 1)
	if r := read([]byte(other)); r.hostKey != "" || r.pq != pqUnmeasured {
		t.Errorf("a report of another check read as SSH: %+v", r)
	}
}

// The choice of SSH is taken on a path of its own, with the same two fields
// and from this installation's own page alone, and one not offered says how
// it comes to be.
func TestSSHIsChosenOnAPathOfItsOwn(t *testing.T) {
	key := make([]byte, 32)
	list := &vault.Domains{Path: filepath.Join(t.TempDir(), "domains.sealed"), Key: func() []byte { return key }}
	if _, err := list.Add("example.org"); err != nil {
		t.Fatal(err)
	}
	if err := list.Mark("example.org", true); err != nil {
		t.Fatal(err)
	}
	s := newService(t, &api{}, nil, &history{entries: []vault.Entry{
		{ID: "1", Check: "ssh", Target: "example.org", Date: "2026-12-01", Seq: 1}}}, nil)
	s.Domains, s.Chooser = list, list
	ask := func(site, body string) (int, string) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/watch/ssh", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct {
		site, body string
		status     int
		says       string
	}{
		{"cross-site", `{"name":"example.org","on":true}`, http.StatusForbidden, "cross_site"},
		{"same-origin", `{"name":"example.org"}`, http.StatusBadRequest, "invalid_body"},
		{"same-origin", `{"name":"example.org","on":true,"port":2222}`, http.StatusBadRequest, "invalid_body"},
		{"same-origin", `{"name":"www.example.org","on":true}`, http.StatusNotFound, "check it once on the SSH page"},
	} {
		if status, body := ask(c.site, c.body); status != c.status || !strings.Contains(body, c.says) {
			t.Errorf("%s from %s answered %d %s", c.body, c.site, status, body)
		}
	}
	if got := s.watchedNames(); len(got) != 0 {
		t.Fatalf("a refused choice was kept: %+v", got)
	}
	status, body := ask("same-origin", `{"name":"example.org","on":true}`)
	if status != http.StatusOK || !strings.Contains(body, `{"name":"example.org","on":false,"ssh":true,"sshOn":true}`) {
		t.Errorf("the page's own choice answered %d %s", status, body)
	}
}
