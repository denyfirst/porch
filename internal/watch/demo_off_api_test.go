//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/denyfirst/porch/internal/httpapi"
	"github.com/denyfirst/porch/internal/inside"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/scan"
)

// A request Watch makes is one the real service admits as it admits the
// page's: past the read allowance, the cross-site check, the content type,
// the scan budget, the body's decoding and the target's parsing, to the
// exclusion list, which turns it away as it turns away anybody's. Asked of a
// name on that list, nothing is dialled.
func TestTheServiceAdmitsWhatWatchAsksAsThePagesOwn(t *testing.T) {
	api := httpapi.New(&scan.Scanner{}, httpapi.Limits{}, nil)
	s := &Service{API: api}
	for _, check := range append(slices.Clone(Checks), SSH) {
		status, body := s.check(context.Background(), check, "nsa.gov", "")
		var r struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(body, &r)
		if status != 403 || r.Error.Code != "excluded" {
			t.Errorf("%s: the service answered %d %q, not the exclusion every caller meets", check, status, r.Error.Code)
		}
		if !refusedForGood(body) {
			t.Errorf("%s: an excluded name is not counted as one Watch may not check", check)
		}
	}
}

// off is internal mode turned off, as the service reads it.
type off struct{}

func (off) Locate(context.Context, string, ...string) (inside.Located, error) {
	return inside.Located{}, inside.ErrOff
}

// The checks Watch repeats on a host on the network are those the service
// answers from the network, and a request Watch makes of one reaches the
// service's own branch for a check from the network, as the page's does:
// located by internal mode before anything is sent, so nothing is dialled
// where there is no internal mode or it is off, and a range is refused
// before anything is asked (N19). None of those refusals is counted as a
// host that may no longer be checked.
func TestWatchAsksAHostOnYourNetworkAsThePageAsksIt(t *testing.T) {
	for _, c := range []string{"tls", "web", "mail", "dns", "ssh"} {
		if httpapi.FromNetwork(c) != slices.Contains(NetworkChecks, c) {
			t.Errorf("%s: the service answers it from the network: %t; Watch repeats it there: %t",
				c, httpapi.FromNetwork(c), slices.Contains(NetworkChecks, c))
		}
	}
	// A burst wide enough for every refusal below: each is asked at once,
	// where a run asks half a minute apart.
	api := httpapi.New(&scan.Scanner{}, httpapi.Limits{Burst: 64}, nil)
	s := &Service{API: api}
	refused := func(check, host, want string, status int) {
		t.Helper()
		got, body := s.check(context.Background(), check, host, policy.FromNetwork)
		var r struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(body, &r)
		if got != status || r.Error.Code != want {
			t.Errorf("%s of %s from the network: %d %q, want %d %q", check, host, got, r.Error.Code, status, want)
		}
		if refusedForGood(body) {
			t.Errorf("%s of %s: %q is counted as a host that may no longer be checked", check, host, want)
		}
	}
	for _, check := range NetworkChecks {
		refused(check, "intranet.corp", "no_internal_mode", 404)
	}
	api.UseInternalMode(off{})
	for _, check := range NetworkChecks {
		refused(check, "intranet.corp", "internal_off", 409)
		refused(check, "10.0.10.0/24", "one_host", 400)
	}
}
