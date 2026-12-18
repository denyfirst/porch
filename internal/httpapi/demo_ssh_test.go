//go:build demo

package httpapi

import (
	"net/http"
	"testing"
	"time"
)

// The demonstration reads no SSH server, its own domain included: its SSH
// server is the machine it runs on, and a page anybody can press would have
// it connect to its own port 22 for anybody. Refused in words, as any host it
// does not demonstrate is.
func TestTheDemonstrationDoesNotReadSSHServers(t *testing.T) {
	s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
	for _, target := range []string{"denyfirst.dev", "example.test"} {
		w := postSSH(t, s, `{"target":"`+target+`"}`)
		if w.Code != http.StatusForbidden || errorCode(t, w) != "not_demonstrated" {
			t.Errorf("%q: %d %s", target, w.Code, w.Body.String())
		}
	}
}
