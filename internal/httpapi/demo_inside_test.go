//go:build demo

package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The demonstration has no internal mode at all (N6): a check asked from
// the operator's network is refused as not demonstrated, in words that say
// so, before anything is located, whatever internal mode it was handed.
func TestTheDemonstrationRefusesACheckFromYourNetwork(t *testing.T) {
	s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
	l := &located{}
	s.UseInternalMode(l)
	for _, path := range []string{"/api/v1/ssh/scan", "/api/v1/scan", "/api/v1/web/scan"} {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"target":"10.0.0.9","from":"network"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "203.0.113.80:5000"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || errorCode(t, w) != "not_demonstrated" {
			t.Errorf("%s from the network: %d %s", path, w.Code, w.Body)
		}
		// In its own words: the demonstration's list of hosts would refuse
		// it too, with a sentence about hosts that is not the answer here.
		if !strings.Contains(w.Body.String(), "your own network") {
			t.Errorf("%s from the network was refused in the wrong words: %s", path, w.Body)
		}
	}
	if len(l.asked) != 0 {
		t.Errorf("the demonstration located %v", l.asked)
	}
}
