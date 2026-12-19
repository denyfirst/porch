//go:build demo

package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// The demonstration has no internal mode (N6): a scan from the network is
// refused by the scanner itself, whoever calls it, and nothing is dialled.
func TestTheDemonstrationScansNothingFromYourNetwork(t *testing.T) {
	dialled := false
	_, err := (&Scanner{}).ScanInside(context.Background(), "denyfirst.dev", DefaultPort, Inside{
		Address: netip.MustParseAddr("10.0.0.9"),
		Range:   netip.MustParsePrefix("10.0.0.0/24"),
		Dial: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			dialled = true
			return nil, errors.New("no network in tests")
		}),
	})
	if err == nil || dialled {
		t.Errorf("the demonstration scanned from your network: err %v, dialled %v", err, dialled)
	}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}
