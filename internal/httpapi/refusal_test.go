package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/ctsearch"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dkim"
	"github.com/denyfirst/porch/internal/inside"
	"github.com/denyfirst/porch/internal/knownnames"
	"github.com/denyfirst/porch/internal/safedial"
	"github.com/denyfirst/porch/internal/scan"
	"github.com/denyfirst/porch/internal/tlsprobe"
	"github.com/denyfirst/porch/internal/verify"
)

// blockedScanner stands in for a name that resolves only to an address
// safedial refuses: private, loopback, link-local or reserved.
func blockedScanner() *scan.Scanner {
	return &scan.Scanner{
		Prober: &tlsprobe.Prober{
			Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, fmt.Errorf("%w: 127.0.0.1 is loopback", safedial.ErrBlocked)
			},
		},
	}
}

// holdingScanner keeps a scan slot until it is released, whatever the request
// deadline says. blockingScanner gives the slot back when the context ends,
// which is right for measuring a timeout and wrong for measuring what happens
// when every slot is taken.
func holdingScanner(release <-chan struct{}) *scan.Scanner {
	return &scan.Scanner{
		Prober: &tlsprobe.Prober{
			Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
				<-release
				return nil, errors.New("released")
			},
		},
	}
}

// The whole point of counting refusals is that a change in the shape of them
// means something. A code that no request can produce is a figure that reads
// as "this never happens" when what happened is that nobody wired it up.
//
// blocked_destination was exactly that: declared, documented as the signal
// for somebody using this service as a way into the network it runs in, and
// permanently zero, because safedial's refusal became a note inside a
// successful report instead of a refusal.
func TestEveryRefusalCodeCanBeProduced(t *testing.T) {
	produced := map[string]bool{}

	note := func(w *httptest.ResponseRecorder, want string) {
		t.Helper()
		got := errorCode(t, w)
		if got != want {
			t.Errorf("got code %q, want %q (status %d)", got, want, w.Code)
			return
		}
		produced[got] = true
	}

	// ── the cheap refusals, one server each so the limits stay separate ──
	{
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
		note(postFrom(t, s, `not json`, "203.0.113.2:5000"), "bad_request")
		note(postFrom(t, s, `{"target":"exam ple.test"}`, "203.0.113.3:5000"), "invalid_target")
		note(postFrom(t, s, `{"target":"example.test:22"}`, "203.0.113.4:5000"), "port_not_allowed")
		note(postFrom(t, s, `{"target":"93.184.216.34"}`, "203.0.113.5:5000"), "hostname_required")
		note(postFrom(t, s, `{"target":"army.mil"}`, "203.0.113.6:5000"), "excluded")
		note(postFrom(t, s, `{"target":"`+strings.Repeat("a", 9000)+`.test"}`, "203.0.113.8:5000"), "payload_too_large")

		// Only the web check can produce this one: it takes a bare hostname,
		// so a port is something to be told about rather than something to
		// drop. The TLS endpoint answers port_not_allowed instead, which is a
		// rule about a different check and a different sentence.
		s.UseWebScanner(offlineWebScanner())
		note(postWebFrom(t, s, `{"target":"example.test:443"}`, "203.0.113.12:5000"), "port_not_accepted")
	}

	// ── the header checks ──
	{
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)

		r := httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader(`{"target":"example.test"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.RemoteAddr = "203.0.113.9:5000"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		note(w, "cross_site")

		r = httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader(`{"target":"example.test"}`))
		r.Header.Set("Content-Type", "text/plain")
		r.RemoteAddr = "203.0.113.10:5000"
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		note(w, "unsupported_media")
	}

	// ── one client spending its own allowance ──
	{
		s := New(offlineScanner(), Limits{Burst: 1, Refill: time.Hour}, nil)
		postFrom(t, s, `{"target":"first.test"}`, "203.0.113.11:5000")
		note(postFrom(t, s, `{"target":"second.test"}`, "203.0.113.11:5000"), "rate_limited")
	}

	// ── many clients spending one host's allowance ──
	//
	// On a stopped clock, and it has to be. A host's allowance is eight to ten
	// scans and one slot returns every thirty seconds, against wall time — so
	// this block spends nine to eleven of them and needs all of them inside
	// half a minute. Alone that is easy. In a full run of this package, where
	// each of those scans waits on a real resolver, it is not: the budget
	// refills as fast as the test spends it and the allowance never runs out.
	//
	// That failed on 2026-09-11 in a full-suite run, after passing alone and
	// on main, and it is a defect in the test rather than in the limiter. A
	// test whose subject is a budget must not be racing the clock that refills
	// it, or the thing it fails to prove is the one A7 exists for: every
	// refusal this service counts can actually be produced.
	{
		frozen := time.Now()
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond},
			func() time.Time { return frozen })
		exhaustTarget(t, s, `{"target":"busy.test"}`, "203.0.113.")
		note(postFrom(t, s, `{"target":"busy.test"}`, "203.0.113.150:5000"), "target_busy")
	}

	// ── every scan slot in use ──
	//
	// The holder ignores the request deadline, so it keeps the only slot for
	// as long as this block needs it. blockingScanner respects the deadline
	// and would hand the slot back before the second request gave up, which
	// measures the timeout rather than the semaphore.
	{
		release := make(chan struct{})
		var holding sync.WaitGroup

		s := New(holdingScanner(release), Limits{
			Burst: 1000, Refill: time.Nanosecond,
			MaxConcurrent:  1,
			RequestTimeout: 200 * time.Millisecond,
		}, nil)

		holding.Add(1)
		go func() {
			defer holding.Done()
			postFrom(t, s, `{"target":"holding.test"}`, "203.0.113.60:5000")
		}()
		waitForScanSlot(t, s)

		note(postFrom(t, s, `{"target":"waiting.test"}`, "203.0.113.61:5000"), "too_busy")

		close(release)
		holding.Wait()
	}

	// ── the scan outlasting its budget ──
	{
		release := make(chan struct{})
		defer close(release)

		s := New(blockingScanner(release), Limits{
			Burst: 1000, Refill: time.Nanosecond,
			RequestTimeout: 30 * time.Millisecond,
		}, nil)
		note(postFrom(t, s, `{"target":"slow.test"}`, "203.0.113.70:5000"), "timeout")
	}

	// ── a name that resolves only where this service will not go ──
	{
		s := New(blockedScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
		w := postFrom(t, s, `{"target":"internal.test"}`, "203.0.113.80:5000")
		if w.Code != http.StatusForbidden {
			t.Errorf("status = %d, want 403 for a destination the service refuses", w.Code)
		}
		note(w, "blocked_destination")

		if got := s.Stats().Refused["blocked_destination"]; got != 1 {
			t.Errorf("blocked_destination counted %d times, want 1: this figure is the only sign an "+
				"operator gets that somebody is aiming this service at the network it runs in", got)
		}
		if body := w.Body.String(); strings.Contains(body, "127.0.0.1") {
			t.Errorf("the refusal repeats an address back to the caller: %s", body)
		}
	}

	// ── a domain this deployment has not been shown control of ──
	//
	// Driven here rather than left defensive, because unlike not_demonstrated
	// this one needs no build tag: any deployment that configures a scope can
	// produce it, and a figure nobody drives is a figure nobody notices has
	// stopped moving.
	{
		scope, _ := scopeProving()
		s := New(&scan.Scanner{
			Prober: &tlsprobe.Prober{Dial: recordingDial(new(atomic.Bool))},
			Verify: scope,
		}, Limits{Burst: 1000, Refill: time.Nanosecond}, nil)

		w := postFrom(t, s, `{"target":"unproven.test"}`, "203.0.113.90:5000")
		if w.Code != http.StatusForbidden {
			t.Errorf("status = %d, want 403 for a domain this deployment has not been shown "+
				"control of", w.Code)
		}
		note(w, "not_verified")

		if got := s.Stats().Refused["not_verified"]; got != 1 {
			t.Errorf("not_verified counted %d times, want 1: this figure is how an operator "+
				"sees that people are asking about domains they have not published a record "+
				"for, which no scan count can show", got)
		}
	}

	// ── a proof that could not be looked up because no root could be reached ──
	{
		s := verifyingService(&verify.Scope{Secret: verificationSecret, Resolver: unreachableRoots{}},
			new(atomic.Bool), new(atomic.Bool))
		note(postFrom(t, s, `{"target":"cut.test"}`, "203.0.113.91:5000"), "no_network")
	}

	// ── the inventory's refusals ──
	//
	// All of these were answered and none was counted until 2026-09-28: the
	// codes were not in refusalCodes, so refuse dropped them on the way to the
	// counter, and this test could not see it because it drove only the codes
	// the list already held.
	{
		scope, _ := scopeProving("proven.example")
		var a, b atomic.Bool
		s := verifyingService(scope, &a, &b)

		// Proven, and no monitor configured.
		note(postTo(t, s, "/api/v1/names/scan", `{"target":"proven.example"}`, "203.0.113.100:5000"), "not_offered")

		s.SearchNames(&stubMonitor{estate: ctsearch.Estate{Asked: true}})
		note(postTo(t, s, "/api/v1/names/scan", `{"target":"unproven.example"}`, "203.0.113.101:5000"), "proof_required")

		// No password: a range is not the caller's to name.
		s.BehindPassword(false)
		note(postTo(t, s, "/api/v1/names/scan",
			`{"target":"proven.example","ranges":["203.0.113.0/28"]}`, "203.0.113.102:5000"), "not_your_range")

		names := make([]string, knownnames.MaxNames+1)
		for i := range names {
			names[i] = fmt.Sprintf("host%d.proven.example", i)
		}
		long, err := json.Marshal(map[string]any{"target": "proven.example", "names": names})
		if err != nil {
			t.Fatalf("marshalling: %v", err)
		}
		note(postTo(t, s, "/api/v1/names/scan", string(long), "203.0.113.103:5000"), "list_too_long")

		// The operator's own copy, behind their password, so the range is
		// read, and it is too wide.
		s.BehindPassword(true)
		s.reverse = &stubReverse{}
		note(postTo(t, s, "/api/v1/names/scan",
			`{"target":"proven.example","ranges":["203.0.0.0/16"]}`, "203.0.113.104:5000"), "invalid_range")
	}

	// ── the mail check's selectors ──
	{
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
		many := make([]string, dkim.MaxSelectors+1)
		for i := range many {
			many[i] = fmt.Sprintf("s%d", i)
		}
		body, err := json.Marshal(map[string]any{"target": "example.test", "selectors": many})
		if err != nil {
			t.Fatalf("marshalling: %v", err)
		}
		note(postTo(t, s, "/api/v1/mail/scan", string(body), "203.0.113.105:5000"), "too_many_selectors")
		note(postTo(t, s, "/api/v1/mail/scan",
			`{"target":"example.test","selectors":["a,b"]}`, "203.0.113.106:5000"), "invalid_selector")
	}

	// ── a name this machine was never told is its own ──
	{
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
		r := httptest.NewRequest(http.MethodPost, "http://rebound.example:8080/api/v1/scan",
			strings.NewReader(`{"target":"example.test"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:5000"
		w := httptest.NewRecorder()
		s.GuardHost(s).ServeHTTP(w, r)
		note(w, "host_not_served")

		// ── its own name, from elsewhere and over plain HTTP ──
		own, err := NewOwnName("porch.home.lan", "172.18.0.2")
		if err != nil {
			t.Fatal(err)
		}
		s.AnswerTo(own)
		for peer, code := range map[string]string{"172.18.0.3:5000": "not_through_proxy", "172.18.0.2:5000": "not_over_https"} {
			r := httptest.NewRequest(http.MethodGet, "http://porch.home.lan/", nil)
			r.RemoteAddr = peer
			w := httptest.NewRecorder()
			s.GuardHost(s).ServeHTTP(w, r)
			note(w, code)
		}
	}

	// ── from the operator's own network (internal mode) ──
	//
	// Not in the demonstration build, which refuses every such request as
	// not demonstrated before any of these can be reached (N6).
	if !demo.Enabled {
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
		at := func(path, body, addr string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.RemoteAddr = addr
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			return w
		}
		ssh := func(body, addr string) *httptest.ResponseRecorder { return at("/api/v1/ssh/scan", body, addr) }
		note(ssh(`{"target":"10.0.0.0/24","from":"network"}`, "203.0.113.60:5000"), "one_host")
		note(at("/api/v1/mail/scan", `{"target":"10.0.0.9","from":"network"}`, "203.0.113.61:5000"), "not_from_network")
		note(ssh(`{"target":"10.0.0.9","from":"network"}`, "203.0.113.62:5000"), "no_internal_mode")
		s.UseInternalMode(&located{err: inside.ErrOff})
		note(ssh(`{"target":"10.0.0.9","from":"network"}`, "203.0.113.63:5000"), "internal_off")
		s.UseInternalMode(&located{err: inside.ErrLocked})
		note(ssh(`{"target":"10.0.0.9","from":"network"}`, "203.0.113.64:5000"), "locked")
		s.UseInternalMode(&located{err: errors.New("10.1.0.9 is outside the ranges internal mode was given")})
		note(ssh(`{"target":"10.1.0.9","from":"network"}`, "203.0.113.65:5000"), "outside_your_network")
	}

	// Named so that silence is not mistaken for an oversight, which is the
	// same reason the threat model has a section for what it does not cover.
	//
	// scan.Scan reports an error only if it could not begin, and by the time
	// the handler calls it every reason it could refuse has already been
	// checked. So the branch is unreachable from outside — and it is written
	// as a counted refusal anyway, because the signature permits an error and
	// an uncounted one would be exactly the hole this test exists to find.
	//
	// If this list ever grows, the entry needs a sentence here saying why. If
	// scan_failed becomes reachable, drive it above and take it out.
	defensive := map[string]string{
		"scan_failed": "scan.Scan cannot fail once the handler has validated the target",

		// Not unreachable — reached only in the other build. The ordinary
		// build has no list for a host to be outside of, so this test cannot
		// drive it; TestTheDemonstrationRefusalIsAnsweredAndCounted does,
		// under the tag, and CI runs it.
		"not_demonstrated": "only a demonstration build has a list for a host to be outside of",
	}

	for _, code := range refusalCodes {
		if produced[code] {
			if why, ok := defensive[code]; ok {
				t.Errorf("%q is listed as unreachable (%s) but this test produced it; drive it "+
					"deliberately and remove it from the list", code, why)
			}
			continue
		}
		if _, ok := defensive[code]; ok {
			continue
		}
		t.Errorf("no request in this test produces %q. Either a handler stopped emitting it, or it "+
			"was never wired up and the published figure for it is permanently zero.", code)
	}
	for code := range produced {
		if !slices.Contains(refusalCodes, code) {
			t.Errorf("a request produced code %q, which is not in refusalCodes and is therefore not counted", code)
		}
	}
}

// waitForScanSlot blocks until the semaphore is occupied, so a test measuring
// what happens when it is full is not racing the goroutine that fills it.
func waitForScanSlot(t *testing.T, s *Server) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(s.sem) > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no scan ever took a slot")
}

// A refusal is cheap, not free: it takes the counter lock and it moves a
// figure this service publishes.
//
// The two header checks used to sit in front of the rate limiter so that a
// cross-site request could not spend the victim's scan allowance on their
// behalf. That reasoning is kept — the allowance spent is the read one — but
// the conclusion that an early refusal needs no limit at all was wrong: it
// left an unauthenticated client able to drive any of these counters to any
// value, and the counters are the only thing an operator has to watch.
func TestRefusalsBeforeTheScanAreLimited(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header [2]string
		want   int
	}{
		{"cross-site", [2]string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"wrong content type", [2]string{"Content-Type", "text/plain"}, http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(offlineScanner(), Limits{Burst: 1, Refill: time.Hour}, nil)

			limited := 0
			for i := 0; i < readBurst*10; i++ {
				r := httptest.NewRequest(http.MethodPost, "/api/v1/scan",
					strings.NewReader(`{"target":"example.test"}`))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set(tc.header[0], tc.header[1])
				r.RemoteAddr = "203.0.113.90:5000"

				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)

				switch w.Code {
				case tc.want:
				case http.StatusTooManyRequests:
					limited++
				default:
					t.Fatalf("request %d: status %d", i, w.Code)
				}
			}

			if limited == 0 {
				t.Errorf("%d refusals from one address and none was rate limited; an unlimited refusal "+
					"path is a way to spend this machine's processor and a way to write into the "+
					"published counters", readBurst*10)
			}
		})
	}
}

// TestReadAndScanBudgetsAreSeparate covers one direction: a client that has
// spent its scan allowance can still poll. This is the other direction, and
// it is the one the read gate at the top of handleScan could break — the
// scan path now spends a read token, so a busy monitor must not be able to
// starve the scan it is monitoring.
func TestPollingReadsDoesNotSpendTheScanAllowance(t *testing.T) {
	s := New(offlineScanner(), Limits{Burst: 1, Refill: time.Hour}, nil)

	for i := 0; i < readBurst-2; i++ {
		r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		r.RemoteAddr = "203.0.113.95:5000"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("health check %d: status %d", i, w.Code)
		}
	}

	if w := postFrom(t, s, `{"target":"example.test"}`, "203.0.113.95:5000"); w.Code == http.StatusTooManyRequests {
		t.Error("polling the health check spent this client's scan allowance")
	}
}
