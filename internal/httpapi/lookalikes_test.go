package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/lookalike"
)

// looking records what it was asked to look for, and how long it was given.
type looking struct {
	asked atomic.Value
	left  atomic.Int64
}

func (l *looking) Look(ctx context.Context, name string) lookalike.Found {
	l.asked.Store(name)
	if deadline, ok := ctx.Deadline(); ok {
		l.left.Store(int64(time.Until(deadline)))
	}
	return lookalike.Found{Domain: name, Asked: 3, Line: "said"}
}

// Names that pass for a domain are looked for only where this installation has
// been shown control of the domain: they are other people's names, and a
// stranger would have somebody else's looked into from here.
func TestLookalikesAreOnlyLookedForForAProvenDomain(t *testing.T) {
	const path = "/api/v1/lookalikes/scan"
	if demo.Enabled {
		s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
		l := &looking{}
		s.lookalikes = l
		if w := postTo(t, s, path, `{"target":"denyfirst.dev"}`, "203.0.113.10:5000"); w.Code != http.StatusNotFound || errorCode(t, w) != "not_offered" {
			t.Errorf("the demonstration answered %d %s", w.Code, w.Body.String())
		}
		if l.asked.Load() != nil {
			t.Error("the demonstration looked")
		}
		return
	}

	scope, _ := scopeProving("proven.example")
	var a, b atomic.Bool
	s := verifyingService(scope, &a, &b)
	l := &looking{}
	s.lookalikes = l
	s.limits.RequestTimeout = 30 * time.Second

	if got := errorCode(t, postTo(t, s, path, `{"target":"unproven.example"}`, "203.0.113.10:5000")); got != "proof_required" {
		t.Errorf("an unproven domain was answered %q", got)
	}
	if got := errorCode(t, postTo(t, s, path, `{"target":"not a name"}`, "203.0.113.11:5000")); got != "invalid_target" {
		t.Errorf("what is no name was answered %q", got)
	}
	if l.asked.Load() != nil {
		t.Fatalf("it looked for %v", l.asked.Load())
	}

	w := postTo(t, s, path, `{"target":"proven.example"}`, "203.0.113.12:5000")
	var found lookalike.Found
	if err := json.Unmarshal(w.Body.Bytes(), &found); err != nil || w.Code != http.StatusOK || found.Line != "said" || l.asked.Load() != "proven.example" {
		t.Errorf("a proven domain was answered %d %s, after looking for %v", w.Code, w.Body.String(), l.asked.Load())
	}
	// It stops looking before the request does, so what it found is sent.
	if left := time.Duration(l.left.Load()); left <= 0 || left > 28*time.Second {
		t.Errorf("it was given %s of a request of 30s", left)
	}

	s.lookalikes = nil
	if got := errorCode(t, postTo(t, s, path, `{"target":"proven.example"}`, "203.0.113.13:5000")); got != "not_offered" {
		t.Errorf("without a resolver it answered %q", got)
	}
}

// An installation looks with its own resolver, and offers nothing without one:
// a nil resolver in an interface field is not nil, and the first question would
// have ended the program.
func TestTheInstallationsResolverIsTheOneAsked(t *testing.T) {
	scanner := offlineScanner()
	r, ok := New(scanner, Limits{}, nil).lookalikes.(*lookalike.Reader)
	if !ok || r.Resolver != scanner.Resolver {
		t.Error("the names are not asked of the installation's resolver")
	}
	scanner.Resolver = nil
	if New(scanner, Limits{}, nil).lookalikes != nil {
		t.Error("a service with no resolver offers to look")
	}
}
