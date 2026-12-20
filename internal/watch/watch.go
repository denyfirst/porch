// Package watch checks every proven domain once a day, while the installation
// is unlocked, and tells its operator when something new needs looking at,
// through channels the operator configured, saying nothing about what it
// found.
//
// # What it runs
//
// Each check runs through the API the pages use, in this process, as a
// request this installation's own page would send: the same proof of control,
// exclusion list, budgets, scan slots and keeper (N6, N9). A guard on the
// page's path and not on this one would be a guard the schedule walks around.
// The reports go to History, as every check's does.
//
// # When
//
// Once a day, a few minutes past the hour the operator chose, in UTC; at
// once when it is turned on, and as soon as somebody signs in where the hour
// came while nobody had. Only while the installation is unlocked: the key that
// seals what is kept exists in memory once somebody has signed in, and never
// on disk. After a restart nothing is checked until somebody signs in, and the
// channels are told so straight away.
//
// # What it says
//
// That something needs looking at, how many things and on how many domains,
// and nothing else: no domain, no name, no finding, no verdict. Whoever
// carries the message learns that something changed. What changed is behind
// the password (P6).
//
// Not on the demonstration, which connects only to hosts this project owns
// and keeps nothing (N6): Run and every send refuse there, and porchd builds
// no Service for it.
package watch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/vault"
)

// Checks are the checks a scheduled run makes on each domain, in the order a
// report draws them.
var Checks = []string{"tls", "web", "mail", "dns"}

// DomainLister is the domain list (internal/vault.Domains).
type DomainLister interface {
	List() ([]vault.Domain, error)
}

// DomainChooser changes which names Watch checks (internal/vault.Domains),
// inside the sealed list: which domains and names are watched is as private
// as the domains themselves.
type DomainChooser interface {
	SetWatch(name string, on bool) error
}

// HistoryReader is the history (internal/vault.Vault).
type HistoryReader interface {
	List() ([]vault.Entry, vault.Status, error)
	Get(id string) (vault.Record, error)
}

// ErrNotOffered is a name the Watch page does not offer.
var ErrNotOffered = errors.New("that name is not one Watch offers: a proven domain, or a name under one that a report is kept about")

// What starting a run can be refused with.
var (
	ErrRunning  = errors.New("a run is in progress")
	ErrTooSoon  = errors.New("a run started less than ten minutes ago")
	ErrLocked   = errors.New("nothing can be checked until somebody signs in")
	ErrOff      = errors.New("the demonstration does not watch")
	ErrNoWay    = errors.New("no channel is configured: docs/self-host.md says how")
	ErrTestSoon = errors.New("a test message was sent less than half a minute ago")
)

const (
	// runSpacing is the least time between two runs started from the page.
	runSpacing = 10 * time.Minute
	// testSpacing is the least time between two test messages.
	testSpacing = 30 * time.Second
	// catchUp is how often a day whose hour came while the installation was
	// locked looks again for somebody having signed in.
	catchUp = 5 * time.Minute
	// maxBody bounds a report read back from the API.
	maxBody = 8 << 20
	date    = "2006-01-02"
)

// Result is what one run found, as numbers.
type Result struct {
	Date       string `json:"date"`
	Domains    int    `json:"domains"`
	Checks     int    `json:"checks"`
	NotRun     int    `json:"notRun"`
	Things     int    `json:"things"`
	WithThings int    `json:"domainsWithThings"`
	Sent       bool   `json:"sent"`

	// Remembered is a run read back after a restart: how much it checked,
	// and not what it found, which was never written down outside History.
	Remembered bool `json:"remembered,omitempty"`
}

// State is what the pages are told.
type State struct {
	On          bool           `json:"on"`
	Hour        int            `json:"hour"`
	Since       string         `json:"since,omitempty"`
	LastRun     string         `json:"lastRun,omitempty"`
	LastMessage string         `json:"lastMessage,omitempty"`
	Running     bool           `json:"running"`
	Last        *Result        `json:"last,omitempty"`
	Next        time.Time      `json:"next,omitzero"`
	Channels    []ChannelState `json:"channels"`
	SendProblem string         `json:"sendProblem,omitempty"`

	// Names are what the page offers to check every day: each proven
	// domain, and under it each name a report is kept about or that is
	// chosen already. Behind the password, like the domain list itself.
	Names []Name `json:"names"`
}

// Name is one name the Watch page offers, and whether Watch checks it.
type Name struct {
	Name string `json:"name"`
	On   bool   `json:"on"`

	// Under is the domain on the list it is under; empty for a domain.
	Under string `json:"under,omitempty"`
}

// Service runs the schedule.
type Service struct {
	// API answers the scan endpoints; porchd's httpapi.Server.
	API      http.Handler
	Domains  DomainLister
	Chooser  DomainChooser
	History  HistoryReader
	Unlocked func() bool
	Settings *Settings

	Channels      []Channel
	ChannelStates []ChannelState

	// Spacing is the pause between two checks. Zero means a random 20 to 40
	// seconds, which keeps a run inside the per-address and per-host budgets
	// every check spends from.
	Spacing time.Duration

	now func() time.Time

	mu          sync.Mutex
	base        context.Context
	running     bool
	last        *Result
	started     time.Time
	tested      time.Time
	next        time.Time
	jitter      time.Duration
	sendProblem string
	wake        chan struct{}
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Service) today() string { return s.clock().UTC().Format(date) }

func (s *Service) wakeChan() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	return s.wake
}

func (s *Service) poke() {
	select {
	case s.wakeChan() <- struct{}{}:
	default:
	}
}

// State returns what the pages show.
func (s *Service) State() State {
	f := s.Settings.read()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := State{
		On:          f.On,
		Hour:        f.Hour,
		Since:       f.Since,
		LastRun:     f.LastRun,
		LastMessage: f.LastMessage,
		Running:     s.running,
		Channels:    append([]ChannelState(nil), s.ChannelStates...),
		SendProblem: s.sendProblem,
	}
	if out.Channels == nil {
		out.Channels = []ChannelState{}
	}
	if s.last != nil {
		last := *s.last
		out.Last = &last
	} else if r := f.Ran; r != nil {
		out.Last = &Result{Date: r.Date, Domains: r.Domains, Checks: r.Checks, NotRun: r.NotRun, Remembered: true}
	}
	if f.On {
		out.Next = s.next
	}
	return out
}

// page is what the Watch page is told: the state, and the names it offers.
func (s *Service) page() State {
	st := s.State()
	st.Names = s.names()
	return st
}

// Choose turns the schedule on or off and sets its hour. Turned on with the
// day's hour already past, it runs at once.
func (s *Service) Choose(on bool, hour int) error {
	if err := s.Settings.Choose(on, hour); err != nil {
		return err
	}
	s.poke()
	return nil
}

// Run keeps the schedule until ctx ends.
func (s *Service) Run(ctx context.Context) {
	if demo.Enabled {
		return
	}
	s.mu.Lock()
	s.base = ctx
	s.jitter = between(time.Minute, 20*time.Minute)
	s.mu.Unlock()

	// The key is in memory only, so a restart locks the installation: say
	// so at once, rather than let a silence stand for a quiet day.
	if s.Settings.On() && len(s.Channels) > 0 {
		s.send(ctx, MessageRestarted)
	}

	wake := s.wakeChan()
	for {
		next := s.nextRun(s.clock())
		s.mu.Lock()
		s.next = next.Truncate(time.Second)
		s.mu.Unlock()

		var t *time.Timer
		var due <-chan time.Time
		if s.Settings.On() {
			t = time.NewTimer(time.Until(next))
			due = t.C
		}
		select {
		case <-ctx.Done():
			if t != nil {
				t.Stop()
			}
			return
		case <-wake:
			if t != nil {
				t.Stop()
			}
		case <-due:
			if s.Settings.On() && s.Unlocked() && s.Settings.read().LastRun != s.today() {
				s.run(ctx)
			}
		}
	}
}

// nextRun is when the schedule next looks: the chosen hour today, a few
// minutes past it; tomorrow's where today's ran; and where the hour has come
// and nothing ran, now if somebody has signed in and in a few minutes if not.
func (s *Service) nextRun(now time.Time) time.Time {
	f := s.Settings.read()
	now = now.UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	s.mu.Lock()
	jitter, running := s.jitter, s.running
	s.mu.Unlock()
	due := midnight.Add(time.Duration(f.Hour)*time.Hour + jitter)
	switch {
	case running:
		// A run from the page is under way; look again once it has had
		// time to finish, rather than spin until it does.
		return now.Add(catchUp)
	case f.LastRun == now.Format(date):
		return due.Add(24 * time.Hour)
	case now.Before(due):
		return due
	case s.Unlocked():
		return now
	default:
		return now.Add(catchUp)
	}
}

// Start begins a run now, from the page, in the background: a run takes
// minutes, because its checks are spaced apart.
func (s *Service) Start() error {
	if demo.Enabled {
		return ErrOff
	}
	if !s.Unlocked() {
		return ErrLocked
	}
	s.mu.Lock()
	switch {
	case s.running:
		s.mu.Unlock()
		return ErrRunning
	case !s.started.IsZero() && s.clock().Sub(s.started) < runSpacing:
		s.mu.Unlock()
		return ErrTooSoon
	}
	ctx := s.base
	s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	go s.run(ctx)
	return nil
}

// Test sends the test message on every channel, and says what each did.
func (s *Service) Test(ctx context.Context) ([]ChannelState, error) {
	if demo.Enabled {
		return nil, ErrOff
	}
	if len(s.Channels) == 0 {
		return nil, ErrNoWay
	}
	s.mu.Lock()
	if !s.tested.IsZero() && s.clock().Sub(s.tested) < testSpacing {
		s.mu.Unlock()
		return nil, ErrTestSoon
	}
	s.tested = s.clock()
	s.mu.Unlock()
	var out []ChannelState
	for _, c := range s.Channels {
		st := ChannelState{Name: c.Name(), Configured: true}
		if err := c.Send(ctx, MessageTest); err != nil {
			st.Problem = err.Error()
		}
		out = append(out, st)
	}
	return out, nil
}

// run checks every watched domain once and says what it found, if anything.
func (s *Service) run(ctx context.Context) Result {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return Result{}
	}
	s.running = true
	s.started = s.clock()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	today := s.today()
	res := Result{Date: today}
	domains := s.watched()
	res.Domains = len(domains)

	// The newest report kept before this run, for each check on each domain.
	// Watch checks from the internet, so a report from the operator's own
	// network is not what it compares against: a host read from inside and
	// a name read from outside are not one thing seen twice.
	before := map[string]vault.Entry{}
	if entries, _, err := s.History.List(); err == nil {
		for _, e := range entries {
			if e.From != "" {
				continue
			}
			k := e.Check + "\x00" + strings.ToLower(e.Target)
			if old, ok := before[k]; !ok || e.Date > old.Date || (e.Date == old.Date && e.Seq > old.Seq) {
				before[k] = e
			}
		}
	}

	first := true
	for _, domain := range domains {
		things := 0
		for _, check := range Checks {
			if !first && !s.pause(ctx) {
				return res
			}
			first = false
			var prior *reading
			if e, ok := before[check+"\x00"+domain]; ok {
				if rec, err := s.History.Get(e.ID); err == nil {
					r := read(rec.Report)
					prior = &r
				}
			}
			status, body := s.check(ctx, check, domain)
			if ctx.Err() != nil {
				return res
			}
			res.Checks++
			switch {
			case status == http.StatusOK:
				things += newThings(prior, read(body))
			case refusedForGood(body):
				// The domain is no longer one this installation may check:
				// its proof is gone. That is something to look at.
				res.NotRun++
				things++
			default:
				// Busy, timed out, or this machine's network: nothing about
				// the domain, and counted on the page as not run.
				res.NotRun++
			}
		}
		if things > 0 {
			res.Things += things
			res.WithThings++
		}
	}
	_ = s.Settings.ran(today, Ran{Domains: res.Domains, Checks: res.Checks, NotRun: res.NotRun})

	switch {
	case res.Things > 0:
		res.Sent = s.send(ctx, MessageFound(res.Things, res.WithThings))
	case res.Domains > 0 && s.quietDue(today):
		res.Sent = s.send(ctx, MessageQuiet(res.Domains))
	}
	s.mu.Lock()
	s.last = &res
	s.mu.Unlock()
	return res
}

// watched are the names Watch checks: each domain on the list that is not
// known to be unproven and is chosen, and each name chosen under one. A check
// of one whose proof has gone is refused by the API, and that refusal is
// something to look at.
func (s *Service) watched() []string {
	list, err := s.Domains.List()
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range list {
		if d.Proven != nil && !*d.Proven {
			continue
		}
		if d.Watched() {
			out = append(out, strings.ToLower(d.Name))
		}
		for _, n := range d.WatchNames {
			out = append(out, strings.ToLower(n))
		}
	}
	return out
}

// names are what the page offers to check every day, a domain followed by
// the names under it: those a report of one of Watch's checks is kept about,
// and those chosen already, so that one can always be turned off. A domain
// known to be unproven is not offered; nothing could check it.
func (s *Service) names() []Name {
	list, err := s.Domains.List()
	if err != nil {
		return []Name{}
	}
	var proven []vault.Domain
	for _, d := range list {
		if d.Proven == nil || *d.Proven {
			proven = append(proven, d)
		}
	}
	// A kept report goes to the longest domain on the list its name ends
	// with, as the Overview puts it.
	under := map[string]map[string]bool{}
	owner := func(name string) string {
		best := ""
		for _, d := range list {
			if strings.HasSuffix(name, "."+d.Name) && len(d.Name) > len(best) {
				best = d.Name
			}
		}
		return best
	}
	if entries, _, err := s.History.List(); err == nil {
		for _, e := range entries {
			// A name is offered from what was kept about it from the
			// internet, which is where Watch checks it from.
			if !slices.Contains(Checks, e.Check) || e.From != "" {
				continue
			}
			name := strings.ToLower(e.Target)
			if o := owner(name); o != "" {
				if under[o] == nil {
					under[o] = map[string]bool{}
				}
				under[o][name] = true
			}
		}
	}
	out := []Name{}
	for _, d := range proven {
		out = append(out, Name{Name: d.Name, On: d.Watched()})
		chosen := map[string]bool{}
		for _, n := range d.WatchNames {
			chosen[n] = true
		}
		names := map[string]bool{}
		for n := range under[d.Name] {
			names[n] = true
		}
		for n := range chosen {
			names[n] = true
		}
		sorted := make([]string, 0, len(names))
		for n := range names {
			sorted = append(sorted, n)
		}
		slices.Sort(sorted)
		for _, n := range sorted {
			out = append(out, Name{Name: n, On: chosen[n], Under: d.Name})
		}
	}
	return out
}

// Watch turns the daily check of one offered name on or off. A name the page
// does not offer is ErrNotOffered: a session somebody took over cannot point
// Watch at a name nothing here has ever checked.
func (s *Service) Watch(name string, on bool) error {
	if s.Chooser == nil {
		return ErrNotOffered
	}
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for _, n := range s.names() {
		if n.Name == name {
			return s.Chooser.SetWatch(name, on)
		}
	}
	return ErrNotOffered
}

// check runs one check through the API, as the page would ask it.
func (s *Service) check(ctx context.Context, check, domain string) (int, []byte) {
	body, err := json.Marshal(struct {
		Target string `json:"target"`
	}{domain})
	if err != nil {
		return 0, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/"+check+"/scan", bytes.NewReader(body))
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Content-Type", "application/json")
	// Its own key in the per-address budget, so the schedule neither spends
	// a person's allowance nor is spent by one.
	req.RemoteAddr = "watch"
	w := &capture{header: http.Header{}}
	s.API.ServeHTTP(w, req)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.status, w.body.Bytes()
}

// refusedForGood is a refusal that says the domain may not be checked from
// here any more, as opposed to one that says not now.
func refusedForGood(body []byte) bool {
	var r struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &r) != nil {
		return false
	}
	switch r.Error.Code {
	case "not_verified", "blocked_destination", "excluded", "not_demonstrated":
		return true
	}
	return false
}

// quietDue is whether the weekly word is owed: Watch has run for a week and
// has sent nothing for one.
func (s *Service) quietDue(today string) bool {
	f := s.Settings.read()
	return f.Since != "" && daysBetween(f.Since, today) >= 7 &&
		(f.LastMessage == "" || daysBetween(f.LastMessage, today) >= 7)
}

func daysBetween(a, b string) int {
	ta, errA := time.Parse(date, a)
	tb, errB := time.Parse(date, b)
	if errA != nil || errB != nil {
		return 0
	}
	return int(tb.Sub(ta) / (24 * time.Hour))
}

// send delivers text on every channel, and reports whether any took it.
// What failed is kept for the page, in this package's own words.
func (s *Service) send(ctx context.Context, text string) bool {
	if demo.Enabled || len(s.Channels) == 0 {
		return false
	}
	delivered := false
	var problems []string
	for _, c := range s.Channels {
		if err := c.Send(ctx, text); err != nil {
			problems = append(problems, c.Name()+": "+err.Error())
			continue
		}
		delivered = true
	}
	if delivered {
		_ = s.Settings.sent(s.today())
	}
	s.mu.Lock()
	s.sendProblem = strings.Join(problems, " ")
	s.mu.Unlock()
	return delivered
}

func (s *Service) pause(ctx context.Context) bool {
	d := s.Spacing
	if d == 0 {
		d = between(20*time.Second, 40*time.Second)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// capture holds an answer from the API.
type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *capture) Header() http.Header { return c.header }

func (c *capture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	if c.body.Len()+len(p) > maxBody {
		return 0, errors.New("watch: the report is larger than one is")
	}
	return c.body.Write(p)
}

// between is a random duration in [lo, hi), from crypto/rand, so the minute
// an installation checks at is not something another can predict.
func between(lo, hi time.Duration) time.Duration {
	span := hi - lo
	if span <= 0 {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return lo + span/2
	}
	return lo + time.Duration(n.Int64())
}
