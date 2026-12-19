//go:build demo

package safedial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// The demonstration has no internal mode at all (N6): an Inside given every
// range, every port and a network holding the address still refuses, says
// why, and neither reads this machine's networks nor dials.
func TestTheDemonstrationHasNoInternalMode(t *testing.T) {
	read, dialled := 0, 0
	d := &Inside{
		Ranges: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Ports:  []string{"443"},
		interfaces: func() ([]netip.Prefix, error) {
			read++
			return []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}, nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			dialled++
			return nil, errors.New("dialled")
		},
	}
	_, err := d.DialContext(context.Background(), "tcp", "10.0.0.9:443")
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "demonstration") {
		t.Errorf("the demonstration build did not refuse as one: %v", err)
	}
	if read != 0 || dialled != 0 {
		t.Errorf("the demonstration build read the networks %d times and dialled %d times", read, dialled)
	}
}
