//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/denyfirst/porch/internal/httpapi"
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
	for _, check := range Checks {
		status, body := s.check(context.Background(), check, "nsa.gov")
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
