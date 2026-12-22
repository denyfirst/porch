//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/vault"
)

func proven(b bool) *bool { return &b }

func report(verdict string, findings ...string) string {
	var fs []map[string]string
	for _, f := range findings {
		rule, title, _ := strings.Cut(f, "|")
		fs = append(fs, map[string]string{"ruleId": rule, "title": title, "verdict": "weak"})
	}
	body, _ := json.Marshal(map[string]any{"verdict": verdict, "policy": "porch-tls-v9", "findings": fs, "host": "secret.example.org"})
	return string(body)
}

// ── What runs ───────────────────────────────────────────────────────────

// A run asks the API what the page would ask: each of the four checks, by
// POST, with a JSON body naming the domain and nothing else, under a key of
// its own in the per-address budget. A domain known to be unproven is not
// asked about at all.
func TestARunAsksTheAPIAsThePageWould(t *testing.T) {
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	d := domains{
		{Name: "example.org", Proven: proven(true)},
		{Name: "example.net"},
		{Name: "never.example", Proven: proven(false)},
	}
	s := newService(t, a, d, &history{}, nil)
	res := s.run(context.Background())

	if res.Domains != 2 || res.Checks != 8 || res.NotRun != 0 {
		t.Errorf("a run of two domains made %+v", res)
	}
	var paths []string
	for _, q := range a.asked {
		if q.method != http.MethodPost || q.contentType != "application/json" || q.remote != "watch" {
			t.Errorf("asked %+v, not as the page asks", q)
		}
		if q.target == "never.example" {
			t.Error("a domain known to be unproven was checked")
		}
		paths = append(paths, q.path+" "+q.target)
	}
	want := []string{
		"/api/v1/tls/scan example.org", "/api/v1/web/scan example.org", "/api/v1/mail/scan example.org", "/api/v1/dns/scan example.org",
		"/api/v1/tls/scan example.net", "/api/v1/web/scan example.net", "/api/v1/mail/scan example.net", "/api/v1/dns/scan example.net",
	}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Errorf("asked\n%s\nwant\n%s", strings.Join(paths, "\n"), strings.Join(want, "\n"))
	}
}

// Watch checks what was chosen, domain by domain and name by name: a domain
// from before the choice existed until it is turned off, a domain added since
// only once it is turned on, and a name under a domain only where it was
// chosen. The page is offered each proven domain, and under it each name a
// report is kept about; a name nothing here has checked cannot be chosen.
func TestWatchChecksOnlyWhatWasChosen(t *testing.T) {
	key := make([]byte, 32)
	list := &vault.Domains{Path: filepath.Join(t.TempDir(), "domains.sealed"), Key: func() []byte { return key }}
	for _, name := range []string{"new.example", "unproven.example"} {
		if _, err := list.Add(name); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"new.example"} {
		if err := list.Mark(name, true); err != nil {
			t.Fatal(err)
		}
	}
	h := &history{entries: []vault.Entry{
		{ID: "1", Check: "tls", Target: "www.new.example", Date: "2026-12-01", Seq: 1},
		{ID: "2", Check: "web", Target: "WWW.new.example", Date: "2026-12-01", Seq: 2},
		{ID: "3", Check: "names", Target: "inventory.new.example", Date: "2026-12-01", Seq: 3},
		{ID: "4", Check: "tls", Target: "elsewhere.example", Date: "2026-12-01", Seq: 4},
	}}
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	s := newService(t, a, nil, h, nil)
	s.Domains, s.Chooser = list, list

	want := []Name{
		{Name: "new.example", On: false},
		{Name: "www.new.example", On: false, Under: "new.example"},
	}
	if got := s.names(); !slices.Equal(got, want) {
		t.Fatalf("the page is offered %+v, want %+v", got, want)
	}
	if res := s.run(context.Background()); res.Checks != 0 || len(a.asked) != 0 {
		t.Fatalf("nothing chosen, and a run asked %+v", a.asked)
	}

	for _, refused := range []string{"elsewhere.example", "never-checked.new.example", "inventory.new.example", "unproven.example"} {
		if err := s.Watch(refused, true); !errors.Is(err, ErrNotOffered) {
			t.Errorf("choosing %s: %v, want ErrNotOffered", refused, err)
		}
	}
	if err := s.Watch("WWW.New.Example.", true); err != nil {
		t.Fatal(err)
	}
	s.run(context.Background())
	var targets []string
	for _, q := range a.asked {
		targets = append(targets, q.target)
	}
	if strings.Join(targets, ",") != "www.new.example,www.new.example,www.new.example,www.new.example" {
		t.Errorf("with one name chosen a run asked about %v", targets)
	}

	if err := s.Watch("new.example", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Watch("www.new.example", false); err != nil {
		t.Fatal(err)
	}
	if got := s.watched(); strings.Join(got, ",") != "new.example" {
		t.Errorf("Watch checks %v, want new.example alone", got)
	}
	if got := s.page().Names; len(got) != 2 || !got[0].On || got[1].On {
		t.Errorf("the page is told %+v", got)
	}

	// A domain from before the choice existed is checked until turned off.
	old := newService(t, a, domains{{Name: "old.example"}}, &history{}, nil)
	if got := old.watched(); strings.Join(got, ",") != "old.example" {
		t.Errorf("a domain from before the choice is not checked: %v", got)
	}
}

// transportPQ is a strong Transport report whose post-quantum handshake was
// measured or not, and accepted or declined.
func transportPQ(measured, offered bool) string {
	return fmt.Sprintf(`{"verdict":"strong","policy":"p","findings":[],"tls":{"postQuantum":{"measured":%t,"offered":%t}}}`,
		measured, offered)
}

// transportLogs is a strong Transport report whose search of the public
// logs answered with the serials listed, or failed where reason is set, and
// found unseen valid and not presented.
func transportLogs(reason string, listed, unseen []string) string {
	entries := make([]map[string]string, 0, len(listed))
	for _, s := range listed {
		entries = append(entries, map[string]string{"serial": s})
	}
	logged := map[string]any{"entries": entries, "distinct": len(listed)}
	if reason != "" {
		logged = map[string]any{"reason": reason, "distinct": 0}
	}
	b, _ := json.Marshal(map[string]any{"verdict": "strong", "policy": "p", "findings": []any{},
		"logged": logged, "loggedUnseen": unseen})
	return string(b)
}

// A certificate issued for the name since the report before, valid, and not
// the one the server presents is something to look at: no rule grades it, so
// no finding would say so. A renewal that was put in place is not, nor is the
// certificate it replaced, which the logs listed already; and a search that
// did not answer, either time, compares nothing.
func TestANewCertificateInTheLogsIsSomethingToLookAt(t *testing.T) {
	before := func(r string) *reading { x := read([]byte(r)); return &x }
	for _, c := range []struct {
		name   string
		before *reading
		now    string
		want   int
	}{
		{"issued and not in use", before(transportLogs("", []string{"aa"}, nil)), transportLogs("", []string{"bb", "aa"}, []string{"bb"}), 1},
		{"two issued", before(transportLogs("", []string{"aa"}, nil)), transportLogs("", []string{"cc", "bb", "aa"}, []string{"cc", "bb"}), 2},
		{"renewed and put in place", before(transportLogs("", []string{"aa"}, nil)), transportLogs("", []string{"bb", "aa"}, []string{"aa"}), 0},
		{"the same as before", before(transportLogs("", []string{"bb", "aa"}, []string{"bb"})), transportLogs("", []string{"bb", "aa"}, []string{"bb"}), 0},
		{"a leading zero is the same serial", before(transportLogs("", []string{"0BB"}, nil)), transportLogs("", []string{"bb"}, []string{"bb"}), 0},
		{"the search failed before", before(transportLogs("the monitor did not answer", nil, nil)), transportLogs("", []string{"bb"}, []string{"bb"}), 0},
		{"the search failed now", before(transportLogs("", []string{"aa"}, nil)), transportLogs("the monitor did not answer", nil, nil), 0},
		{"kept before the serials were recorded", before(report("strong")), transportLogs("", []string{"bb"}, []string{"bb"}), 0},
	} {
		if got := newThings(c.before, read([]byte(c.now))); got != c.want {
			t.Errorf("%s: %d new, want %d", c.name, got, c.want)
		}
	}
}

// mailPQ is a strong Mail report whose exchangers chose a post-quantum group,
// chosen of measured.
func mailPQ(measured, chosen int) string {
	return fmt.Sprintf(`{"verdict":"strong","policy":"p","findings":[],"observed":{"postQuantumMeasured":%d,"postQuantumChosen":%d}}`,
		measured, chosen)
}

// What a run counts as new: every finding where nothing was known, every
// finding that appeared, a verdict that got worse under the same rule set, a
// domain that stopped answering, and a domain whose proof has gone. A finding
// that went away is not something to look at.
func TestWhatARunCountsAsNew(t *testing.T) {
	before := func(r string) *reading { x := read([]byte(r)); return &x }
	for _, c := range []struct {
		name   string
		before *reading
		now    string
		want   int
	}{
		{"nothing known before", nil, report("weak", "a|A", "b|B"), 2},
		{"nothing measured before", before(`{"findings":[]}`), report("weak", "a|A"), 1},
		{"the same", before(report("weak", "a|A")), report("weak", "a|A"), 0},
		{"one appeared", before(report("weak", "a|A")), report("insecure", "a|A", "b|B"), 1},
		{"one went away", before(report("weak", "a|A", "b|B")), report("weak", "a|A"), 0},
		{"worse, nothing new", before(report("strong")), report("weak"), 1},
		{"stopped answering", before(report("weak", "a|A")), `{"findings":[]}`, 1},
		{"measured nothing twice", before(`{}`), `{}`, 0},

		// The key exchange: graded by no rule, so no finding says it went.
		{"the website stopped taking a post-quantum group", before(transportPQ(true, true)), transportPQ(true, false), 1},
		{"the website started taking one", before(transportPQ(true, false)), transportPQ(true, true), 0},
		{"the website's answer was not measured now", before(transportPQ(true, true)), transportPQ(false, false), 0},
		{"one exchanger of two stopped", before(mailPQ(2, 2)), mailPQ(2, 1), 1},
		{"the last one stopped", before(mailPQ(2, 1)), mailPQ(2, 0), 1},
		{"the exchangers were not reached now", before(mailPQ(2, 2)), mailPQ(0, 0), 0},
		{"kept before it was recorded", before(report("strong")), mailPQ(2, 0), 0},
	} {
		if got := newThings(c.before, read([]byte(c.now))); got != c.want {
			t.Errorf("%s: %d new, want %d", c.name, got, c.want)
		}
	}

	// A proof that has gone is refused by the API, and counted.
	a := &api{reply: func(check, _ string) (int, string) {
		if check == "tls" {
			return 403, `{"error":{"code":"not_verified","message":"…"}}`
		}
		if check == "web" {
			return 429, `{"error":{"code":"target_busy","message":"…"}}`
		}
		return 200, clean
	}}
	ch := &said{}
	s := newService(t, a, domains{{Name: "example.org"}}, &history{}, ch)
	res := s.run(context.Background())
	if res.Things != 1 || res.NotRun != 2 || !res.Sent {
		t.Errorf("a gone proof and a busy host made %+v, want one thing to look at and two not run", res)
	}
}

// A server that accepts both retired versions has not changed because a newer
// Porch says both in one finding. The version table of either report carries
// one for each version, in the same words, and those are compared; the one
// that names both is not, so the update sends no message, and a version that
// was turned on since still does.
func TestSayingBothRetiredVersionsTogetherIsNotNew(t *testing.T) {
	kept := func(title string, versions ...string) string {
		var rows []map[string]any
		for _, v := range versions {
			rows = append(rows, map[string]any{"name": v, "grade": map[string]any{"findings": []map[string]string{
				{"ruleId": "version.deprecated", "title": v + " is deprecated"}}}})
		}
		body, err := json.Marshal(map[string]any{"verdict": "insecure", "policy": policy.TLSVersion, "tls": map[string]any{
			"findings": []map[string]string{{"ruleId": "version.deprecated", "title": title}}, "versions": rows}})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	both := kept(policy.BothDeprecatedTitle, "TLS 1.1", "TLS 1.0")
	for _, c := range []struct {
		name        string
		before, now string
		want        int
	}{
		{"the same server, checked before and after the update", kept("TLS 1.1 is deprecated", "TLS 1.1", "TLS 1.0"), both, 0},
		{"checked twice after it", both, both, 0},
		{"TLS 1.0 turned on beside 1.1", kept("TLS 1.1 is deprecated", "TLS 1.1"), both, 1},
		{"TLS 1.0 turned off", both, kept("TLS 1.1 is deprecated", "TLS 1.1"), 0},
	} {
		before := read([]byte(c.before))
		if got := newThings(&before, read([]byte(c.now))); got != c.want {
			t.Errorf("%s: %d new, want %d", c.name, got, c.want)
		}
	}
	if got := newThings(nil, read([]byte(both))); got != 2 {
		t.Errorf("with nothing known before, both versions count as %d things, want 2", got)
	}
}

// A message says how many things there are to look at and on how many
// domains, and nothing else: no domain, no name, no finding, no verdict.
func TestAMessageSaysNothingAboutWhatItFound(t *testing.T) {
	h := &history{
		entries: []vault.Entry{{ID: "1", Check: "tls", Target: "example.org", Date: "2026-11-29", Seq: 1}},
		reports: map[string][]byte{"1": []byte(report("weak", "cert.expiring-soon|Certificate expires soon"))},
	}
	a := &api{reply: func(check, target string) (int, string) {
		if check == "tls" && target == "example.org" {
			return 200, report("insecure", "cert.expiring-soon|Certificate expires soon", "version.deprecated|TLS 1.0 is accepted")
		}
		return 200, clean
	}}
	ch := &said{}
	s := newService(t, a, domains{{Name: "example.org"}, {Name: "example.net"}}, h, ch)
	res := s.run(context.Background())

	texts := ch.all()
	if len(texts) != 1 || texts[0] != MessageFound(1, 1, 0) || texts[0] != "porch: 1 thing to look at on 1 domain. Sign in to read it." {
		t.Fatalf("sent %q for %+v", texts, res)
	}
	for _, never := range []string{"example", "secret", "version.", "TLS", "Certificate", "insecure", "weak", ".org", ".net"} {
		if strings.Contains(texts[0], never) {
			t.Errorf("the message carries %q", never)
		}
	}
	if got := MessageFound(3, 2, 0); got != "porch: 3 things to look at on 2 domains. Sign in to read them." {
		t.Errorf("MessageFound(3, 2, 0) = %q", got)
	}
}

// Nothing is checked while the installation is locked, because nothing could
// be kept; after a restart the channels are told so at once, and only where
// Watch is on.
func TestNothingRunsWhileLockedAndARestartSaysSo(t *testing.T) {
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	ch := &said{}
	s := newService(t, a, domains{{Name: "example.org"}}, &history{}, ch)
	s.Unlocked = func() bool { return false }

	if err := s.Start(); !errors.Is(err, ErrLocked) {
		t.Errorf("a run started while locked: %v", err)
	}

	// Off: started and stopped, it says nothing and checks nothing.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if len(ch.all()) != 0 || len(a.asked) != 0 {
		t.Errorf("Watch, off, sent %q and asked %d things", ch.all(), len(a.asked))
	}

	// On, and locked: it says it restarted, and checks nothing.
	if err := s.Settings.Choose(true, 6); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if got := ch.all(); len(got) != 1 || got[0] != MessageRestarted {
		t.Errorf("a restart with Watch on sent %q", got)
	}
	if len(a.asked) != 0 {
		t.Errorf("a locked installation checked %d things", len(a.asked))
	}
}

// When the schedule next looks: today's hour while it is ahead, tomorrow's
// once today's ran, and where the hour came and nothing ran, now if somebody
// has signed in and in a few minutes if nobody has.
func TestWhenTheScheduleLooks(t *testing.T) {
	s := newService(t, &api{}, nil, &history{}, nil)
	_ = s.Settings.Choose(true, 6)
	s.jitter = 7 * time.Minute
	at := func(h, m int) time.Time { return time.Date(2026, 11, 30, h, m, 0, 0, time.UTC) }

	if got := s.nextRun(at(5, 0)); !got.Equal(at(6, 7)) {
		t.Errorf("before the hour: %v", got)
	}
	if got := s.nextRun(at(9, 0)); !got.Equal(at(9, 0)) {
		t.Errorf("after the hour, unlocked, nothing run: %v", got)
	}
	s.Unlocked = func() bool { return false }
	if got := s.nextRun(at(9, 0)); !got.Equal(at(9, 5)) {
		t.Errorf("after the hour, locked: %v", got)
	}
	_ = s.Settings.ran("2026-11-30", Ran{})
	if got := s.nextRun(at(9, 0)); !got.Equal(at(6, 7).Add(24 * time.Hour)) {
		t.Errorf("after today's run: %v", got)
	}
	s.running = true
	if got := s.nextRun(at(9, 0)); !got.Equal(at(9, 5)) {
		t.Errorf("during a run from the page: %v", got)
	}
}

// A quiet week is said once a week, and never in the first one.
func TestAQuietWeekIsSaidOnceAWeek(t *testing.T) {
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	ch := &said{}
	s := newService(t, a, domains{{Name: "example.org"}}, &history{
		entries: []vault.Entry{
			{ID: "t", Check: "tls", Target: "example.org", Date: "2026-11-01"},
			{ID: "w", Check: "web", Target: "example.org", Date: "2026-11-01"},
			{ID: "m", Check: "mail", Target: "example.org", Date: "2026-11-01"},
			{ID: "d", Check: "dns", Target: "example.org", Date: "2026-11-01"},
		},
		reports: map[string][]byte{"t": []byte(clean), "w": []byte(clean), "m": []byte(clean), "d": []byte(clean)},
	}, ch)
	day := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return day }

	for i := 0; i < 15; i++ {
		s.run(context.Background())
		day = day.Add(24 * time.Hour)
	}
	got := ch.all()
	if len(got) != 2 || got[0] != MessageQuiet(1, 0) || got[1] != MessageQuiet(1, 0) {
		t.Errorf("two quiet weeks sent %q", got)
	}
}

// The test message goes to every channel, and is spaced apart.
func TestTheTestMessageGoesEverywhereAndIsSpaced(t *testing.T) {
	ch := &said{}
	s := newService(t, &api{}, nil, &history{}, ch)
	results, err := s.Test(context.Background())
	if err != nil || len(results) != 1 || results[0].Problem != "" || ch.all()[0] != MessageTest {
		t.Fatalf("test: %v %+v %q", err, results, ch.all())
	}
	if _, err := s.Test(context.Background()); !errors.Is(err, ErrTestSoon) {
		t.Errorf("a second test at once: %v", err)
	}
	none := newService(t, &api{}, nil, &history{}, nil)
	if _, err := none.Test(context.Background()); !errors.Is(err, ErrNoWay) {
		t.Errorf("a test with no channel: %v", err)
	}
}

// ── What is kept ────────────────────────────────────────────────────────

// The choice is kept in a file readable by porchd alone, off by default, and
// holds dates and numbers only. A file this version did not write is
// refused, and the schedule stays off.
func TestTheChoiceIsKeptAndOffByDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch.json")
	s := &Settings{Path: path}
	if err := s.Load(); err != nil || s.On() || s.Hour() != DefaultHour {
		t.Fatalf("a missing file loaded as on=%v hour=%d: %v", s.On(), s.Hour(), err)
	}
	if err := s.Choose(true, 7); err != nil {
		t.Fatal(err)
	}
	_ = s.ran("2026-11-30", Ran{Domains: 2, Checks: 8})
	again := &Settings{Path: path}
	if err := again.Load(); err != nil || !again.On() || again.Hour() != 7 {
		t.Errorf("the choice did not survive: on=%v hour=%d %v", again.On(), again.Hour(), err)
	}
	info, _ := os.Stat(path)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("the file is %v", info.Mode().Perm())
	}
	if err := s.Choose(true, 24); err == nil {
		t.Error("hour 24 was kept")
	}
	for _, bad := range []string{
		`{"on":true,"hour":6,"domains":["example.org"]}`, `{"on":true,"hour":99}`, `{"on":true,"hour":6,"lastRun":"yesterday"}`, `not json`,
		`{"on":true,"hour":6,"ran":{"date":"2026-11-30","domains":2,"checks":8,"notRun":0,"things":3}}`,
		`{"on":true,"hour":6,"ran":{"date":"2026-11-30","domains":-1,"checks":8,"notRun":0}}`,
		`{"on":true,"hour":6,"ran":{"date":"2026-11-30","domains":2,"checks":1,"notRun":2}}`,
	} {
		_ = os.WriteFile(path, []byte(bad), 0o600)
		s := &Settings{Path: path}
		if err := s.Load(); err == nil || s.On() {
			t.Errorf("%s loaded, on=%v", bad, s.On())
		}
	}
}

// After a restart the page still says how much the last run checked, from
// the settings file; what it found is not in the file, and the page is told
// that the run was read back rather than seen.
func TestARestartRemembersHowMuchARunCheckedAndNotWhatItFound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch.json")
	a := &api{reply: func(check, _ string) (int, string) {
		if check == "tls" {
			return 200, report("weak", "cert.expiring-soon|Certificate expires soon")
		}
		if check == "web" {
			return 429, `{"error":{"code":"target_busy","message":"…"}}`
		}
		return 200, clean
	}}
	s := newService(t, a, domains{{Name: "example.org"}}, &history{}, &said{})
	s.Settings = &Settings{Path: path}
	if err := s.Settings.Load(); err != nil {
		t.Fatal(err)
	}
	res := s.run(context.Background())
	if res.Things == 0 || res.Checks != 4 || res.NotRun != 1 {
		t.Fatalf("the run made %+v", res)
	}

	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{"example.org", "things", "domainsWithThings", "sent", "cert.", "weak"} {
		if strings.Contains(string(file), never) {
			t.Errorf("the settings file holds %q: %s", never, file)
		}
	}

	again := newService(t, a, domains{{Name: "example.org"}}, &history{}, &said{})
	again.Settings = &Settings{Path: path}
	if err := again.Settings.Load(); err != nil {
		t.Fatal(err)
	}
	got := again.State().Last
	want := Result{Date: res.Date, Domains: 1, Checks: 4, NotRun: 1, Remembered: true}
	if got == nil || *got != want {
		t.Errorf("after a restart the page is told %+v, want %+v", got, want)
	}
	if got := s.State().Last; got == nil || got.Remembered || got.Things != res.Things {
		t.Errorf("before the restart the page is told %+v, want the run as it was seen", got)
	}
}

// ── The answers the page reads ──────────────────────────────────────────

// The handler changes nothing for another site, takes only the two fields it
// names, and never says what a channel is configured with.
func TestTheHandlerAnswersOnlyItsOwnPagesAndSaysNoSecret(t *testing.T) {
	dir := t.TempDir()
	token := "123456789:AAH-secret-token-abcdefghijklmnopqrstu"
	writeFile(t, filepath.Join(dir, TelegramFile), `{"token":"`+token+`","chat":"424242"}`, 0o600)
	writeFile(t, filepath.Join(dir, MailFile), `{"server":"smtp.example.net:465","from":"porch@example.net","to":"me@example.net","username":"me","password":"hunter2-long-password"}`, 0o600)
	channels, states := LoadChannels(dir, nil)
	if len(channels) != 2 || !states[0].Configured || !states[1].Configured {
		t.Fatalf("channels %d, states %+v", len(channels), states)
	}
	s := newService(t, &api{}, nil, &history{}, nil)
	s.Channels, s.ChannelStates = channels, states
	h := s.Handler()

	ask := func(method, path, site, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	got := ask(http.MethodGet, "/api/v1/watch", "same-origin", "")
	for _, never := range []string{token, "424242", "hunter2", "me@example.net", "porch@example.net", "smtp.example.net"} {
		if strings.Contains(got.Body.String(), never) {
			t.Errorf("the page is told %q", never)
		}
	}
	for _, path := range []string{"/api/v1/watch/settings", "/api/v1/watch/test", "/api/v1/watch/run", "/api/v1/watch/names"} {
		if w := ask(http.MethodPost, path, "cross-site", `{"on":true,"hour":6}`); w.Code != http.StatusForbidden {
			t.Errorf("another site's POST %s answered %d", path, w.Code)
		}
	}
	for _, bad := range []string{`{"on":true}`, `{"on":true,"hour":24}`, `{"on":true,"hour":6,"chat":"1"}`} {
		if w := ask(http.MethodPost, "/api/v1/watch/settings", "same-origin", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s answered %d", bad, w.Code)
		}
	}
	for _, bad := range []string{`{"on":true}`, `{"name":"example.org"}`, `{"name":"example.org","on":true,"under":"x"}`} {
		if w := ask(http.MethodPost, "/api/v1/watch/names", "same-origin", bad); w.Code != http.StatusBadRequest {
			t.Errorf("names %s answered %d", bad, w.Code)
		}
	}
	if w := ask(http.MethodPost, "/api/v1/watch/names", "same-origin", `{"name":"nothing.example","on":true}`); w.Code != http.StatusNotFound {
		t.Errorf("a name the page does not offer answered %d", w.Code)
	}
	if w := ask(http.MethodPost, "/api/v1/watch/settings", "same-origin", `{"on":true,"hour":5}`); w.Code != http.StatusOK || !s.Settings.On() || s.Settings.Hour() != 5 {
		t.Errorf("the page's own choice answered %d", w.Code)
	}
	if w := ask(http.MethodGet, "/api/v1/watch", "", ""); w.Header().Get("Cache-Control") != "no-store" {
		t.Error("an answer may be cached")
	}
}

// Watch checks from the internet, so a report kept from the operator's own
// network is neither what a run compares against nor where a name to watch
// is offered from: a host read from inside and a name read from outside are
// not one thing seen twice.
func TestAReportFromYourNetworkIsNotWhatWatchReadsFromTheInternet(t *testing.T) {
	h := &history{
		entries: []vault.Entry{
			{ID: "outside", Check: "tls", Target: "new.example", Date: "2026-12-01", Seq: 1},
			{ID: "inside", Check: "tls", Target: "new.example", From: "network", Date: "2026-12-02", Seq: 2},
			{ID: "inside-name", Check: "tls", Target: "intranet.new.example", From: "network", Date: "2026-12-02", Seq: 3},
		},
		reports: map[string][]byte{
			"outside": []byte(report("strong")),
			"inside":  []byte(report("weak", "tls.old|An old version")),
		},
	}
	a := &api{reply: func(check, _ string) (int, string) {
		if check == "tls" {
			return 200, report("weak", "tls.old|An old version")
		}
		return 200, clean
	}}
	s := newService(t, a, domains{{Name: "new.example"}}, h, nil)

	for _, n := range s.names() {
		if n.Name == "intranet.new.example" {
			t.Error("a name kept only from your network is offered to watch from the internet")
		}
	}
	if res := s.run(context.Background()); res.Things != 1 {
		t.Errorf("a run counted %d new things; against the report from the internet the old version is one", res.Things)
	}
}
