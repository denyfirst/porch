package scan

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/exclusion"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/tlsprobe"
)

// notAskedInside is why a source is not asked from the operator's network.
const notAskedInside = "not asked from your network, where nothing is asked of anybody but the host"

// Inside is how a scan from the operator's own network is made: the address
// it connects to, already admitted by internal mode's rules, the range that
// admitted it, the dialer that holds every connection to those rules again
// (safedial.Inside), and the operator's certificate authority, if any.
type Inside struct {
	Address netip.Addr
	Range   netip.Prefix
	Dial    interface {
		DialContext(ctx context.Context, network, address string) (net.Conn, error)
	}
	CA *x509.Certificate
}

// ScanInside measures host on port from the operator's own network
// (internal mode).
//
// host is the name or address the operator gave: it is the name the
// handshakes send and the certificate is held to. Every connection goes to
// in.Address on the port the prober asks, through in.Dial, and the prober
// learns no other address for the name: nothing is asked of the machine's
// resolver. Nothing is asked of anybody else either. The certificate
// transparency logs, the revocation lists and responders, and public DNS
// (which authorities may issue, the HTTPS record) would each learn a name on
// the operator's network, so none is asked; nor are the services that should
// not face the internet, which would be other ports on the host. The sources
// of authority Scan asks are not asked: the operator's ranges are the
// authority here (N2).
func (s *Scanner) ScanInside(ctx context.Context, host, port string, in Inside) (*Result, error) {
	// Checked here as Scan checks its own, so that they hold for any caller:
	// the demonstration has no internal mode (N6), and an excluded name is
	// excluded from every network.
	if demo.Enabled {
		return nil, errors.New("the demonstration has no internal mode")
	}
	if exclusion.Covers(host) {
		return nil, exclusion.ErrRefused
	}
	if !in.Address.IsValid() || in.Dial == nil {
		return nil, errors.New("a scan from your network needs an address and its dialer")
	}
	if err := CheckPort(port); err != nil {
		return nil, err
	}

	var prober tlsprobe.Prober
	if s.Prober != nil {
		prober = *s.Prober
	}
	address := in.Address.Unmap()
	prober.Dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		_, p, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		return in.Dial.DialContext(ctx, network, net.JoinHostPort(address.String(), p))
	}
	prober.LookupAddrs = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{address}, nil
	}
	prober.AllowedPorts = []string{port}

	inner := *s
	inner.Prober = &prober
	inner.Logs = nil
	inner.Responder = nil
	inner.Exposure = nil
	inner.inside = &insideScan{}
	if in.CA != nil {
		// A pool of its own, holding the operator's authority alone: never
		// the public roots with it, so that which of them vouched can be said.
		inner.inside.ca = x509.NewCertPool()
		inner.inside.ca.AddCert(in.CA)
	}

	out, err := inner.scan(ctx, host, port)
	if err != nil {
		return nil, err
	}
	out.From = policy.FromNetwork
	out.Range = in.Range.String()
	if out.TLS != nil {
		out.TLS.Notes = append(out.TLS.Notes,
			policy.Observed(fmt.Sprintf("Checked from your network, at %s, inside %s.", address, in.Range)),
			policy.Unsettled("From your network nothing is asked of anybody but the host: not the certificate "+
				"transparency logs, the revocation lists or responders, nor public DNS for which authorities "+
				"may issue or for the HTTPS record, so no name on your network leaves it."))
	}
	return out, nil
}
