package mailscan

import (
	"context"
	"errors"
	"testing"

	"github.com/denyfirst/porch/internal/dnsclient"
)

// The lock is offered from what the zone answered: with nothing about mail in
// it, closed where all three records are, and not at all where the zone names
// a server or did not answer.
func TestTheLockIsReadFromTheZone(t *testing.T) {
	skipUnderDemo(t)
	null := map[string][]dnsclient.MX{"example.com": {{Preference: 0, Host: "."}}}
	for _, c := range []struct {
		name            string
		zone            *zone
		offered, locked bool
	}{
		{"nothing about mail", &zone{records: map[string][]string{"example.com": {"unrelated"}}}, true, false},
		{"all three", &zone{exchangers: null, records: map[string][]string{
			"example.com": {"v=spf1 -all"}, "_dmarc.example.com": {"v=DMARC1; p=reject"}}}, true, true},
		{"a server that sends", &zone{records: map[string][]string{"example.com": {"v=spf1 ip4:192.0.2.1 -all"}}}, false, false},
		{"a server that takes mail", &zone{records: map[string][]string{"example.com": {"unrelated"}},
			exchangers: map[string][]dnsclient.MX{"example.com": {{Preference: 10, Host: "mx.example.net"}}}}, false, false},
		{"DMARC did not answer", &zone{records: map[string][]string{"example.com": {"unrelated"}},
			fail: map[string]error{"_dmarc.example.com": errors.New("timeout")}}, false, false},
	} {
		got, err := (&Scanner{Resolver: c.zone}).Scan(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if (got.Lock != nil) != c.offered || (got.Lock != nil && got.Lock.Locked != c.locked) {
			t.Errorf("%s: %+v", c.name, got.Lock)
		}
	}
}
