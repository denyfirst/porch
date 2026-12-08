package httpapi

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// keptDays is how many days back the demonstration keeps its figures by day:
// a year of finished days, and today.
const keptDays = 365

// sourceNames are the words a visit's origin is counted under, and the
// complete set of keys that may appear in Day.From.
//
// A fixed list for the reason refusalCodes is one. A referring address is
// whatever page sent the visitor, and some of those name a person, a company
// or its intranet; counting by the host itself would publish them. Here a host
// either is one of a few public places, named by a word, or it is "other".
//
// The first three are read from Sec-Fetch-Site, which every current browser
// sends with a page and which says how the visit began without naming
// anybody: "direct" is an address typed, a bookmark or a link opened from an
// app or a mail; "internal" is a link on one of this deployment's own pages;
// "denyfirst" is a link on the organisation's site, the same site to a
// browser. The rest are read from the referring address of a visit that
// began on another site, which is then forgotten.
var sourceNames = []string{
	"direct",
	"internal",
	"denyfirst",
	"google",
	"bing",
	"duckduckgo",
	"yandex",
	"hacker_news",
	"reddit",
	"lobsters",
	"github",
	"linkedin",
	"x",
	"other",
}

// Sources returns the words a visit can be counted under, so the privacy page
// can be checked against them.
func Sources() []string {
	return slices.Clone(sourceNames)
}

// referrers name the public places counted by a word, each by its domain and
// every name under it. Google's and Yandex's country domains are matched by
// searchEngine instead, because there are too many to list.
var referrers = []struct{ domain, source string }{
	{"denyfirst.dev", "denyfirst"},
	{"bing.com", "bing"},
	{"duckduckgo.com", "duckduckgo"},
	{"ya.ru", "yandex"},
	{"news.ycombinator.com", "hacker_news"},
	{"reddit.com", "reddit"},
	{"lobste.rs", "lobsters"},
	{"github.com", "github"},
	{"linkedin.com", "linkedin"},
	{"lnkd.in", "linkedin"},
	{"x.com", "x"},
	{"twitter.com", "x"},
	{"t.co", "x"},
}

// notAPerson are words in a User-Agent that say a program asked rather than
// somebody reading: crawlers, link previews in chat apps, monitors, command
// line tools and headless browsers. The header is read here and nowhere else,
// and is not kept.
//
// The list errs towards not counting. A figure that misses a few people is a
// floor and still reads as one; a figure inflated by every preview a chat app
// fetched reads as interest nobody showed.
var notAPerson = []string{
	"bot", "crawl", "spider", "slurp", "preview", "facebookexternalhit",
	"whatsapp", "monitor", "lighthouse", "headless", "curl", "wget",
	"python", "go-http-client",
}

// KeepDays has the counters keep figures by day as well: every check that
// runs, and the pages CountVisits counts. The demonstration calls it before
// RestoreStats. An installation does not, and keeps no days.
func (s *Server) KeepDays() {
	s.counts.mu.Lock()
	defer s.counts.mu.Unlock()
	s.counts.daily = true
}

// CountVisits counts each page a browser opens through next, by day and by
// where the visit came from. Nothing about the visitor is kept: the headers
// that say where a visit came from and whether a person asked are read, turned
// into one word or into nothing, and dropped.
//
// Only a page that was served counts. A redirect, a refusal, a missing page,
// a stylesheet or an image does not, so reloading a page counts once and the
// files it needs count never.
func (s *Server) CountVisits(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source, counted := visitSource(r)
		if !counted {
			next.ServeHTTP(w, r)
			return
		}

		recorder := &pageRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)

		if recorder.status() == http.StatusOK &&
			strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			s.counts.page(source)
		}
	})
}

// visitSource says where a page visit came from, and whether it counts.
//
// A visit counts when a browser asked for a page to show, which is what
// Sec-Fetch-Dest "document" with Sec-Fetch-Mode "navigate" says, when it was
// not a prefetch, and when the User-Agent does not say a program asked. A
// browser too old to send Sec-Fetch headers is not counted, which keeps the
// figure a floor rather than a guess.
func visitSource(r *http.Request) (string, bool) {
	if r.Method != http.MethodGet {
		return "", false
	}
	if r.Header.Get("Sec-Fetch-Dest") != "document" || r.Header.Get("Sec-Fetch-Mode") != "navigate" {
		return "", false
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")), "prefetch") ||
		strings.EqualFold(r.Header.Get("Purpose"), "prefetch") {
		return "", false
	}

	agent := strings.ToLower(r.UserAgent())
	if agent == "" {
		return "", false
	}
	for _, marker := range notAPerson {
		if strings.Contains(agent, marker) {
			return "", false
		}
	}

	switch r.Header.Get("Sec-Fetch-Site") {
	case "none":
		return "direct", true
	case "same-origin":
		return "internal", true
	case "same-site":
		return "denyfirst", true
	case "cross-site":
		return refererSource(r.Referer()), true
	}
	return "", false
}

// refererSource turns the address a visit came from into one word of
// sourceNames. The address itself goes no further than this function.
func refererSource(referer string) string {
	if referer == "" {
		// A site that sends no referrer: the visit is counted, but where it
		// came from is not known.
		return "other"
	}
	u, err := url.Parse(referer)
	if err != nil {
		return "other"
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "other"
	}

	for _, known := range referrers {
		if host == known.domain || strings.HasSuffix(host, "."+known.domain) {
			return known.source
		}
	}

	labels := strings.Split(host, ".")
	for _, engine := range []string{"google", "yandex"} {
		if searchEngine(labels, engine) {
			return engine
		}
	}
	return "other"
}

// searchEngine says whether a host is one of a search engine's own domains:
// google.az, www.google.com, google.co.uk, google.com.tr.
func searchEngine(labels []string, name string) bool {
	n := len(labels)
	if n >= 2 && labels[n-2] == name {
		return true
	}
	return n >= 3 && labels[n-3] == name && (labels[n-2] == "co" || labels[n-2] == "com")
}

// page adds one page visit from one source to today's figures.
//
// An unknown source is dropped rather than counted, for the reason refuse()
// drops an unknown code: a map keyed by whatever string arrives is how a
// counter of words becomes a list of addresses.
func (c *counters) page(source string) {
	if !slices.Contains(sourceNames, source) {
		return
	}
	today := c.now().UTC().Format(time.DateOnly)

	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.daily {
		return
	}
	day := c.dayLocked(today)
	day.Pages++
	if day.From == nil {
		day.From = map[string]uint64{}
	}
	day.From[source]++
}

// dayLocked returns today's entry, making it if this is the day's first
// figure, and drops what is older than a year. Days stay in date order even
// if the clock was put back, so a finished day is never published twice.
func (c *counters) dayLocked(today string) *Day {
	at, found := slices.BinarySearchFunc(c.data.Days, today, func(d Day, date string) int {
		return strings.Compare(d.Date, date)
	})
	if !found {
		c.data.Days = slices.Insert(c.data.Days, at, Day{Date: today})
		c.data.Days = withinAYear(c.data.Days, today)
		at, _ = slices.BinarySearchFunc(c.data.Days, today, func(d Day, date string) int {
			return strings.Compare(d.Date, date)
		})
	}
	return &c.data.Days[at]
}

// withinAYear drops the days, in date order, that are more than keptDays
// before today.
func withinAYear(days []Day, today string) []Day {
	t, err := time.Parse(time.DateOnly, today)
	if err != nil {
		return days
	}
	cutoff := t.AddDate(0, 0, -keptDays).Format(time.DateOnly)

	old := 0
	for old < len(days) && days[old].Date < cutoff {
		old++
	}
	return slices.Delete(days, 0, old)
}

// finishedDays returns the days before today. Today's entry is the one
// figure that still moves, so it is left out of what is published.
func finishedDays(days []Day, today string) []Day {
	var out []Day
	for _, day := range days {
		if day.Date < today {
			out = append(out, day)
		}
	}
	return out
}

// restoreDays takes the days from a file as this build would have written
// them: real dates no later than today and within a year, each date once,
// sources from sourceNames only, in date order. A file edited by hand, or
// written by a version that counted something this one does not, must not
// introduce a figure this build would never produce.
func restoreDays(in []Day, today string) []Day {
	byDate := map[string]Day{}
	for _, day := range in {
		if _, err := time.Parse(time.DateOnly, day.Date); err != nil || day.Date > today {
			continue
		}
		kept := Day{Date: day.Date, Scans: day.Scans, Pages: day.Pages}
		for source, count := range day.From {
			if slices.Contains(sourceNames, source) {
				if kept.From == nil {
					kept.From = map[string]uint64{}
				}
				kept.From[source] = count
			}
		}
		// A date that appears twice is not added up: the later entry
		// stands, as it would have after the next write.
		byDate[day.Date] = kept
	}

	days := slices.SortedFunc(maps.Values(byDate), func(a, b Day) int {
		return strings.Compare(a.Date, b.Date)
	})
	return withinAYear(days, today)
}

func cloneDays(days []Day) []Day {
	if days == nil {
		return nil
	}
	out := make([]Day, len(days))
	for i, day := range days {
		day.From = maps.Clone(day.From)
		out[i] = day
	}
	return out
}

func daysEqual(a, b []Day) bool {
	return slices.EqualFunc(a, b, func(x, y Day) bool {
		return x.Date == y.Date && x.Scans == y.Scans && x.Pages == y.Pages && maps.Equal(x.From, y.From)
	})
}

// pageRecorder notes the status a handler answered with, so CountVisits
// counts only a page that was served.
type pageRecorder struct {
	http.ResponseWriter
	code int
}

func (p *pageRecorder) WriteHeader(code int) {
	if p.code == 0 {
		p.code = code
	}
	p.ResponseWriter.WriteHeader(code)
}

func (p *pageRecorder) Write(body []byte) (int, error) {
	if p.code == 0 {
		p.code = http.StatusOK
	}
	return p.ResponseWriter.Write(body)
}

func (p *pageRecorder) Unwrap() http.ResponseWriter {
	return p.ResponseWriter
}

func (p *pageRecorder) status() int {
	if p.code == 0 {
		return http.StatusOK
	}
	return p.code
}
