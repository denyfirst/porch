package webscan

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/exclusion"
	"github.com/denyfirst/porch/internal/leaks"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/truststore"
	"github.com/denyfirst/porch/internal/webprobe"
)

// oneHostOnly is why a redirect is not followed from the operator's network.
// Fixed, and naming no host (I3).
const oneHostOnly = "the Location header named another host, and a check from your network connects only to the one it was asked about"

// Inside is how a check from the operator's own network is made: the address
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

// ScanInside reads the site at host from the operator's own network
// (internal mode), on 443 and 80, as a browser on that network would.
//
// host is the name the operator gave: it is the name every request carries
// and the certificate is held to. Every connection goes to in.Address, on
// the port the request asks, through in.Dial, so this machine's resolver is
// never asked for the name. The probe is kept to the one host (N19): a
// redirect to any other name is not followed, and neither the other form of
// the name nor its IPv6 addresses are asked. Nothing is asked of anybody but
// the host: not the HSTS preload list, which would learn a name on the
// operator's network. The files a site should never serve are asked of the
// host itself, through the same dialer. The sources of authority Scan asks
// are not asked: the operator's ranges are the authority here (N2).
//
// Certificates are verified against the public roots and the operator's
// authority together, as a browser in their organisation that has been given
// it does: this check reads what the site says, and Transport says which of
// them vouched.
func (s *Scanner) ScanInside(ctx context.Context, host string, in Inside) (*Result, error) {
	started := s.now()

	// Checked here as Scan checks its own, so that they hold for any caller:
	// the demonstration has no internal mode (N6), and an excluded name is
	// excluded from every network. That a site is read by its name the probe
	// itself holds, before it dials.
	if demo.Enabled {
		return nil, errors.New("the demonstration has no internal mode")
	}
	if exclusion.Covers(host) {
		return nil, exclusion.ErrRefused
	}
	if !in.Address.IsValid() || in.Dial == nil {
		return nil, errors.New("a check from your network needs an address and its dialer")
	}

	address := in.Address.Unmap()
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		return in.Dial.DialContext(ctx, network, net.JoinHostPort(address.String(), port))
	}

	roots := s.Roots
	if in.CA != nil {
		if base, err := truststore.Resolve(s.Roots); err == nil {
			roots = base.Clone()
			roots.AddCert(in.CA)
		}
	}

	var prober webprobe.Prober
	if s.Prober != nil {
		prober = *s.Prober
	}
	prober.Dial = dial
	prober.Roots = roots
	prober.OneHost = true

	inner := *s
	inner.Prober = &prober
	inner.Preload = nil
	inner.Leaks = nil
	if lp, ok := s.Leaks.(*leaks.Prober); ok && lp != nil {
		l := *lp
		l.Dial = dial
		l.Roots = roots
		inner.Leaks = &l
	}

	// The host asked about is seeded as reachable by the probe itself, so
	// this is asked only of another name, and every other name is refused.
	out, err := inner.scan(ctx, host, started, func(context.Context, string) string {
		return oneHostOnly
	})
	if err != nil {
		return nil, err
	}
	out.From = policy.FromNetwork
	out.Range = in.Range.String()
	policy.FromYourNetwork(out.Findings)
	out.Notes = append(out.Notes,
		policy.Observed(fmt.Sprintf("Checked from your network, at %s, inside %s.", address, in.Range)),
		policy.Unsettled("From your network only the host asked about is read: a redirect to another "+
			"name is not followed, and neither the other form of the name, its IPv6 addresses nor the "+
			"HSTS preload list is asked, so no name on your network leaves it."))
	if in.CA != nil {
		out.Notes = append(out.Notes, policy.Observed("Certificates were verified against the public "+
			"roots and your certificate authority together, as a browser in your organisation that has "+
			"been given it would. Transport says which of them vouched."))
	}
	return out, nil
}
