//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/vault"
)

// transport is a Transport report of one certificate, as the service writes
// it, with what its authority said about renewing it.
func transport(t *testing.T, fingerprint string, facts *policy.RenewalFacts) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"policy": policy.TLSVersion, "verdict": "strong",
		"certificate": map[string]any{"chain": []any{map[string]any{"fingerprintSha256": fingerprint}}},
		"renewal":     facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A certificate whose authority asked for it to be renewed by a time that has
// gone by is something to look at, once for each certificate and reason,
// though no rule grades it.
func TestACertificateOverdueForRenewalIsSomethingToLookAt(t *testing.T) {
	late, why := &policy.RenewalFacts{Overdue: true}, &policy.RenewalFacts{Overdue: true, Explanation: "https://example.org/incident"}
	ahead := &policy.RenewalFacts{}
	for _, c := range []struct {
		name string
		kept []string // oldest first
		now  string
		want int
	}{
		{"ahead", []string{transport(t, "aa", ahead)}, transport(t, "aa", ahead), 0},
		{"nobody was asked", []string{transport(t, "aa", nil)}, transport(t, "aa", nil), 0},
		{"gone by", []string{transport(t, "aa", ahead)}, transport(t, "aa", late), 1},
		{"gone by, in the first report ever", nil, transport(t, "aa", late), 1},
		{"gone by, and said yesterday", []string{transport(t, "aa", late)}, transport(t, "aa", late), 0},
		{"gone by, said the day before, and the authority silent since", []string{transport(t, "aa", late), transport(t, "aa", nil)}, transport(t, "aa", late), 0},
		{"another certificate, late too", []string{transport(t, "aa", late)}, transport(t, "bb", late), 1},
		{"the same, now with a reason", []string{transport(t, "aa", late)}, transport(t, "aa", why), 1},
		{"renewed", []string{transport(t, "aa", late)}, transport(t, "bb", ahead), 0},
	} {
		h := &history{reports: map[string][]byte{}}
		for i, r := range c.kept {
			id := fmt.Sprint(i)
			h.entries = append(h.entries, vault.Entry{ID: id, Check: "tls", Target: "example.org", Date: "2026-12-0" + fmt.Sprint(i+1), Seq: int64(i)})
			h.reports[id] = []byte(r)
		}
		a := &api{reply: func(check, _ string) (int, string) {
			if check == "tls" {
				return 200, c.now
			}
			return 200, clean
		}}
		s := newService(t, a, domains{{Name: "example.org"}}, h, nil)
		if res := s.run(context.Background()); res.Things != c.want {
			t.Errorf("%s: %d to look at, want %d", c.name, res.Things, c.want)
		}
	}
}
