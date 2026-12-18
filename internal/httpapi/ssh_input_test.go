package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/policy"
)

func postSSH(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/ssh/scan", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.42:5000"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// The SSH endpoint takes a host name, folded, and nothing else: no port, since
// the check asks port 22 alone, no path, no scheme, and no address. What it
// refuses it refuses without repeating what was typed (I3).
func TestTheSSHEndpointTakesAHostName(t *testing.T) {
	s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)

	for _, target := range []string{"example.test", "SSH.Example.test."} {
		w := postSSH(t, s, `{"target":"`+target+`"}`)
		if w.Code != http.StatusOK {
			t.Errorf("%q: %d %s", target, w.Code, w.Body.String())
			continue
		}
		var got struct {
			Host   string `json:"host"`
			Policy string `json:"policy"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%q: %v", target, err)
		}
		if got.Host != strings.TrimSuffix(strings.ToLower(target), ".") {
			t.Errorf("%q was read as %q", target, got.Host)
		}
		if got.Policy != policy.SSHVersion {
			t.Errorf("%q: the report names %q", target, got.Policy)
		}
	}

	if w := postSSH(t, s, `{"target":"192.0.2.1"}`); errorCode(t, w) != "hostname_required" {
		t.Errorf("an address: %d %s", w.Code, w.Body.String())
	}
	for _, target := range []string{"", "localhost", "example.test:2222", "example.test/path", "ssh://example.test", "root@example.test", "bad name.test"} {
		w := postSSH(t, s, `{"target":"`+target+`"}`)
		if w.Code != http.StatusBadRequest || errorCode(t, w) != "invalid_target" {
			t.Errorf("%q: %d %s", target, w.Code, w.Body.String())
		}
		if target != "" && strings.Contains(w.Body.String(), target) {
			t.Errorf("%q: the refusal repeats what was typed: %s", target, w.Body.String())
		}
	}
}

// The SSH check spends a budget of its own, on port 22, so reading a host's
// SSH server does not use up the allowance its web server is measured under,
// and the reverse.
func TestTheSSHCheckIsBudgetedOnPort22(t *testing.T) {
	tg, refused := parseSSHTarget("example.test")
	if refused != nil {
		t.Fatalf("refused: %+v", refused)
	}
	if tg.scope != "22" || tg.port != "" {
		t.Errorf("scope %q, port %q; want the budget of port 22 and no port taken from the caller", tg.scope, tg.port)
	}
}
