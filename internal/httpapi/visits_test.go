package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/policy"
)

// aPage serves "/" as a page, "/style.css" as a stylesheet, "/moved" as a
// redirect and anything else as missing, as the pages handler does.
var aPage = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>Porch</title>"))
	case "/style.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte("body{}"))
	case "/moved":
		http.Redirect(w, r, "/", http.StatusMovedPermanently)
	default:
		http.Error(w, "There is nothing at that address.", http.StatusNotFound)
	}
})

const aBrowser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"

// opened is the request a browser sends when somebody opens a page.
func opened(path, site, referer string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("User-Agent", aBrowser)
	r.Header.Set("Sec-Fetch-Dest", "document")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Site", site)
	if referer != "" {
		r.Header.Set("Referer", referer)
	}
	return r
}

// dailyServer keeps days, on a clock the test moves.
func dailyServer(now *time.Time) *Server {
	s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
	s.counts.now = func() time.Time { return *now }
	s.KeepDays()
	return s
}

func visit(s *Server, r *http.Request) {
	s.CountVisits(aPage).ServeHTTP(httptest.NewRecorder(), r)
}

func todayOf(t *testing.T, s *Server) Day {
	t.Helper()
	days := s.Stats().Days
	if len(days) == 0 {
		return Day{}
	}
	return days[len(days)-1]
}

// Days are kept only where KeepDays was called, which porchd does on the
// demonstration and nowhere else. An installation's figures are its own
// business, and the project has no reason to count its pages.
func TestADayIsKeptOnlyWhereDaysAreKept(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	installation := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
	installation.counts.now = func() time.Time { return now }
	installation.counts.record(checkTLS, policy.Strong)
	visit(installation, opened("/", "none", ""))
	if days := installation.Stats().Days; days != nil {
		t.Errorf("an installation kept days: %+v", days)
	}

	demonstration := dailyServer(&now)
	demonstration.counts.record(checkTLS, policy.Strong)
	visit(demonstration, opened("/", "none", ""))
	visit(demonstration, opened("/", "same-origin", ""))

	day := todayOf(t, demonstration)
	if day.Date != "2026-12-08" || day.Scans != 1 || day.Pages != 2 {
		t.Errorf("today is %+v, want 2026-12-08 with one scan and two pages", day)
	}
	if day.From["direct"] != 1 || day.From["internal"] != 1 {
		t.Errorf("where the visits came from is %v, want one direct and one internal", day.From)
	}
}

// The days stay on the server, in the stats file, and are never served. They
// tell a visitor nothing, and the maintainer decided on 2026-12-08 that a count
// of visits by day is the operator's alone.
func TestDaysAreNeverPublished(t *testing.T) {
	now := time.Date(2026, 12, 8, 23, 50, 0, 0, time.UTC)
	s := dailyServer(&now)

	s.counts.record(checkTLS, policy.Strong)
	visit(s, opened("/", "none", ""))

	now = now.Add(20 * time.Minute)
	visit(s, opened("/", "none", ""))

	if days := s.counts.publicSnapshot().Days; days != nil {
		t.Errorf("the endpoint's figures carry days: %+v", days)
	}
	body := statsBody(t, s)
	if _, found := body["days"]; found {
		t.Errorf("/api/v1/stats serves the days: %v", body["days"])
	}

	days := s.Stats().Days
	if len(days) != 2 || days[0].Date != "2026-12-08" || days[0].Pages != 1 || days[0].Scans != 1 ||
		days[1].Date != "2026-12-09" || days[1].Pages != 1 {
		t.Errorf("the figures the stats file is written from hold %+v, want both days; "+
			"a restart would lose them", days)
	}
}

// Only a page a browser opened for somebody to read counts: not a HEAD, a
// prefetch, a stylesheet, a redirect or a missing page, and not a crawler, a
// chat app's link preview, a monitor or a script.
func TestAVisitIsCountedOnlyForAPageABrowserOpened(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	notCounted := map[string]func() *http.Request{
		"a HEAD": func() *http.Request {
			r := opened("/", "none", "")
			r.Method = http.MethodHead
			return r
		},
		"a POST": func() *http.Request {
			r := opened("/", "none", "")
			r.Method = http.MethodPost
			return r
		},
		"no Sec-Fetch-Dest": func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Del("Sec-Fetch-Dest")
			return r
		},
		"an image request": func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Set("Sec-Fetch-Dest", "image")
			return r
		},
		"a fetch from a script": func() *http.Request {
			r := opened("/", "same-origin", "")
			r.Header.Set("Sec-Fetch-Mode", "cors")
			return r
		},
		"a prefetch": func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Set("Sec-Purpose", "prefetch;prerender")
			return r
		},
		"an older prefetch": func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Set("Purpose", "prefetch")
			return r
		},
		"no Sec-Fetch-Site": func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Del("Sec-Fetch-Site")
			return r
		},
		"an unknown Sec-Fetch-Site": func() *http.Request { return opened("/", "elsewhere", "") },
		"no User-Agent": func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Del("User-Agent")
			return r
		},
		"a stylesheet":   func() *http.Request { return opened("/style.css", "none", "") },
		"a redirect":     func() *http.Request { return opened("/moved", "none", "") },
		"a missing page": func() *http.Request { return opened("/nothing-here", "none", "") },
	}
	for _, agent := range []string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"TelegramBot (like TwitterBot)",
		"WhatsApp/2.23.20.0",
		"facebookexternalhit/1.1",
		"Mozilla/5.0 (compatible; UptimeMonitor/1.0)",
		"Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/141.0",
		"curl/8.11.1",
		"python-requests/2.32",
		"Go-http-client/2.0",
	} {
		notCounted["the agent "+agent] = func() *http.Request {
			r := opened("/", "none", "")
			r.Header.Set("User-Agent", agent)
			return r
		}
	}

	for name, request := range notCounted {
		s := dailyServer(&now)
		visit(s, request())
		if day := todayOf(t, s); day.Pages != 0 || len(day.From) != 0 {
			t.Errorf("%s was counted as a visit: %+v", name, day)
		}
	}

	s := dailyServer(&now)
	visit(s, opened("/", "none", ""))
	if day := todayOf(t, s); day.Pages != 1 {
		t.Errorf("a browser opening a page was not counted: %+v", day)
	}
}

// Where a visit came from is one word, chosen from how the browser says the
// visit began and, for a link on another site, from that site's host.
func TestAVisitIsCountedUnderOneWordForWhereItCameFrom(t *testing.T) {
	cases := []struct {
		site, referer, want string
	}{
		{"none", "", "direct"},
		{"same-origin", "", "internal"},
		{"same-site", "", "denyfirst"},
		{"cross-site", "https://denyfirst.dev/", "denyfirst"},
		{"cross-site", "https://www.google.com/", "google"},
		{"cross-site", "https://google.az/", "google"},
		{"cross-site", "https://www.google.co.uk/search", "google"},
		{"cross-site", "https://www.google.com.tr/", "google"},
		{"cross-site", "https://www.bing.com/", "bing"},
		{"cross-site", "https://duckduckgo.com/", "duckduckgo"},
		{"cross-site", "https://yandex.ru/", "yandex"},
		{"cross-site", "https://yandex.az/", "yandex"},
		{"cross-site", "https://ya.ru/", "yandex"},
		{"cross-site", "https://news.ycombinator.com/item?id=1", "hacker_news"},
		{"cross-site", "https://old.reddit.com/r/selfhosted/", "reddit"},
		{"cross-site", "https://lobste.rs/s/abc", "lobsters"},
		{"cross-site", "https://github.com/denyfirst/porch", "github"},
		{"cross-site", "https://www.linkedin.com/", "linkedin"},
		{"cross-site", "https://lnkd.in/abc", "linkedin"},
		{"cross-site", "https://x.com/", "x"},
		{"cross-site", "https://t.co/abc", "x"},
		{"cross-site", "https://twitter.com/", "x"},
		{"cross-site", "https://intranet.bank.example/wiki/servers", "other"},
		{"cross-site", "https://google.evil.example/", "other"},
		{"cross-site", "https://notreddit.com/", "other"},
		{"cross-site", "android-app://com.google.android.gm/", "other"},
		{"cross-site", "", "other"},
		{"cross-site", "%%not an address", "other"},
	}

	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for _, c := range cases {
		s := dailyServer(&now)
		visit(s, opened("/", c.site, c.referer))
		day := todayOf(t, s)
		if len(day.From) != 1 || day.From[c.want] != 1 {
			t.Errorf("Sec-Fetch-Site %q from %q was counted as %v, want %s", c.site, c.referer, day.From, c.want)
		}
	}
}

// Nothing that describes a visitor reaches the figures, in memory, on disk or
// on the endpoint: not the address, not the browser, not the page they came
// from. Only a word does.
func TestNothingAboutAVisitorIsKept(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	s := dailyServer(&now)

	r := opened("/", "cross-site", "https://intranet.secret-company.example/servers?user=alice")
	r.Header.Set("User-Agent", aBrowser+" UniqueAgent123")
	r.RemoteAddr = "203.0.113.77:4444"
	visit(s, r)

	now = now.Add(24 * time.Hour)
	live, err := json.Marshal(s.Stats())
	if err != nil {
		t.Fatal(err)
	}
	published, err := json.Marshal(s.counts.publicSnapshot())
	if err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{string(live), string(published)} {
		for _, leak := range []string{"secret-company", "intranet", "alice", "servers", "UniqueAgent123", "Chrome", "203.0.113"} {
			if strings.Contains(body, leak) {
				t.Errorf("the figures hold %q: %s", leak, body)
			}
		}
	}
	if !strings.Contains(string(live), `"other":1`) {
		t.Errorf("the visit was not counted under other: %s", live)
	}
	if strings.Contains(string(published), `"days"`) {
		t.Errorf("the published figures carry the days: %s", published)
	}
}

// A file is read back as this build would have written it: real dates no
// later than today and within a year, each once, in order, with known words
// only. A file edited by hand must not put a host name into the published
// figures.
func TestRestoreKeepsOnlyDaysThisBuildWouldWrite(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	file := Snapshot{Days: []Day{
		{Date: "2026-12-07", Scans: 3, Pages: 5, From: map[string]uint64{"google": 2, "intranet.bank.example": 3}},
		{Date: "2026-12-05", Pages: 1, From: map[string]uint64{"direct": 1}},
		{Date: "2026-12-05", Pages: 4, From: map[string]uint64{"direct": 4}},
		{Date: "2026-13-01", Pages: 9},
		{Date: "yesterday", Pages: 9},
		{Date: "2026-12-09", Pages: 9},
		{Date: "2025-12-07", Pages: 9},
		{Date: "2025-12-08", Pages: 2},
	}}

	installation := New(offlineScanner(), Limits{}, nil)
	installation.counts.now = func() time.Time { return now }
	installation.RestoreStats(file)
	if days := installation.Stats().Days; days != nil {
		t.Errorf("an installation read days back from a file: %+v", days)
	}

	s := dailyServer(&now)
	s.RestoreStats(file)
	days := s.Stats().Days

	var dates []string
	for _, day := range days {
		dates = append(dates, day.Date)
	}
	if want := []string{"2025-12-08", "2026-12-05", "2026-12-07"}; !slices.Equal(dates, want) {
		t.Fatalf("restored the dates %v, want %v", dates, want)
	}
	if days[1].Pages != 4 {
		t.Errorf("a date that appeared twice restored %d pages, want the later entry's 4", days[1].Pages)
	}
	if _, found := days[2].From["intranet.bank.example"]; found || days[2].From["google"] != 2 {
		t.Errorf("the restored sources are %v, want google alone", days[2].From)
	}
}

// A year of days is kept, and no more: the figures are bounded however long
// the service runs.
func TestAYearOfDaysIsKept(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := dailyServer(&now)

	for i := range 400 {
		if i > 0 {
			now = now.AddDate(0, 0, 1)
		}
		visit(s, opened("/", "none", ""))
	}

	days := s.Stats().Days
	if len(days) != keptDays+1 {
		t.Errorf("%d days are kept, want %d: a year of finished days and today", len(days), keptDays+1)
	}
	cutoff := now.AddDate(0, 0, -keptDays).Format(time.DateOnly)
	if days[0].Date < cutoff {
		t.Errorf("the oldest day kept is %s, before %s", days[0].Date, cutoff)
	}
}

// A clock put back does not write a day twice or out of order, so a finished
// day is published once.
func TestAClockPutBackKeepsTheDaysInOrder(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	s := dailyServer(&now)

	visit(s, opened("/", "none", ""))
	now = now.AddDate(0, 0, -1)
	visit(s, opened("/", "none", ""))
	now = now.AddDate(0, 0, 1)
	visit(s, opened("/", "none", ""))

	var dates []string
	for _, day := range s.Stats().Days {
		dates = append(dates, day.Date)
	}
	if want := []string{"2026-12-07", "2026-12-08"}; !slices.Equal(dates, want) {
		t.Errorf("the days are %v, want %v", dates, want)
	}
	if day := todayOf(t, s); day.Pages != 2 {
		t.Errorf("today holds %d pages, want 2", day.Pages)
	}
}

// A change to a day is a change to the figures. The writer compares before
// writing, and a page count it could not see would be lost at the next
// restart.
func TestSnapshotsThatDifferInADayAreNotEqual(t *testing.T) {
	a := Snapshot{Days: []Day{{Date: "2026-12-08", Pages: 1, From: map[string]uint64{"direct": 1}}}}

	for name, b := range map[string]Snapshot{
		"a page":   {Days: []Day{{Date: "2026-12-08", Pages: 2, From: map[string]uint64{"direct": 1}}}},
		"a scan":   {Days: []Day{{Date: "2026-12-08", Scans: 1, Pages: 1, From: map[string]uint64{"direct": 1}}}},
		"a source": {Days: []Day{{Date: "2026-12-08", Pages: 1, From: map[string]uint64{"google": 1}}}},
		"a date":   {Days: []Day{{Date: "2026-12-07", Pages: 1, From: map[string]uint64{"direct": 1}}}},
		"no day":   {},
	} {
		if a.Equal(b) {
			t.Errorf("snapshots that differ in %s compare equal", name)
		}
	}

	copied := Snapshot{Days: cloneDays(a.Days)}
	if !a.Equal(copied) {
		t.Error("a snapshot is not equal to its own copy")
	}
}

// A visit counts only through a word on the list, however it arrives.
func TestOnlyKnownSourcesAreCounted(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	c := newCounters(func() time.Time { return now })
	c.daily = true

	c.page("intranet.bank.example")
	c.page("")
	c.page("google")

	day := c.snapshot().Days[0]
	if day.Pages != 1 || len(day.From) != 1 || day.From["google"] != 1 {
		t.Errorf("today is %+v, want one page from google alone", day)
	}

	c.record(checkTLS, policy.Strong)
	if got := c.snapshot().Days[0].Scans; got != 1 {
		t.Errorf("today holds %d scans, want 1", got)
	}
}
