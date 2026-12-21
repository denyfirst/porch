package inside

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/safedial"
)

// ErrOff is internal mode turned off, or never turned on.
var ErrOff = errors.New("internal mode is off")

var errUnreadable = errors.New("internal mode's settings could not be read")

// Dialer opens one connection; safedial.Inside is one.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Located is where a check from the operator's network connects for one
// host: the address, the operator's range that admits it, and a dialer held
// to internal mode's rules and to the check's ports, which admits that
// address again when it is dialled.
type Located struct {
	Address netip.Addr
	Range   netip.Prefix
	Dial    Dialer

	// CA is the operator's certificate authority, trusted for this check
	// and for nothing else; nil where none was given.
	CA *x509.Certificate

	// Names is the operator's resolver, reached as lookup reaches it: over
	// TCP, through internal mode's own dialer, to port 53 of its address and
	// nowhere else. Set only where host was a name, which that resolver has
	// already been asked about, so a check asking it something more about
	// the same name, such as the SSH check's fingerprints, tells nobody
	// anything new. Nil where host was an address: there is no name to ask
	// about, and nothing else may be asked.
	Names *dnsclient.Client
}

// Locate is where a check from the operator's network connects for host,
// on ports: the host itself when it is an address, or the first address the
// operator's resolver gives for it that internal mode may reach. One host,
// never a range (N19): a range is not a host and is refused before anything
// is asked.
//
// The address is fixed here, before the check sends anything, so the range
// a report names is the one that admitted the connection, and the check
// dials that address rather than asking for the name again.
func (s *Settings) Locate(ctx context.Context, host string, ports ...string) (Located, error) {
	if demo.Enabled {
		return Located{}, ErrDemonstration
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if strings.Contains(host, "/") {
		return Located{}, errors.New("a check from your network asks one host, never a range")
	}
	st, err := s.Load()
	switch {
	case errors.Is(err, ErrLocked), errors.Is(err, ErrDemonstration):
		return Located{}, err
	case err != nil:
		// Said without the error itself, which can name a path on this
		// machine: a reply describes the request, not the machine (I6).
		return Located{}, errUnreadable
	}
	if !st.On {
		return Located{}, ErrOff
	}
	var ranges []netip.Prefix
	for _, r := range st.Ranges {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return Located{}, errUnreadable
		}
		ranges = append(ranges, p)
	}
	networks, err := s.networks()
	if err != nil {
		return Located{}, errors.New("this machine's networks could not be read")
	}

	var candidates []netip.Addr
	var names *dnsclient.Client
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return Located{}, fmt.Errorf("%s names an interface; give the address alone", host)
		}
		candidates = []netip.Addr{addr.Unmap()}
	} else {
		if st.Resolver == "" {
			return Located{}, fmt.Errorf("%s is a name, and internal mode has no resolver for internal names: give its address, or set the resolver", host)
		}
		resolver, err := netip.ParseAddr(st.Resolver)
		if err != nil {
			return Located{}, errUnreadable
		}
		candidates, err = s.lookup(ctx, resolver, ranges, host)
		if err != nil {
			return Located{}, fmt.Errorf("your resolver did not give an address for %s", host)
		}
		names = s.names(resolver, ranges)
	}

	var ca *x509.Certificate
	if st.CA != "" {
		block, _ := pem.Decode([]byte(st.CA))
		if block == nil {
			return Located{}, errUnreadable
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return Located{}, errUnreadable
		}
		ca = cert
	}

	var first error
	for _, addr := range candidates {
		addr = addr.Unmap()
		if err := safedial.CheckInside(addr, ranges, networks); err != nil {
			if first == nil {
				first = reason(err)
			}
			continue
		}
		for _, r := range ranges {
			if r.Contains(addr) {
				return Located{
					Address: addr,
					Range:   r,
					Dial:    &safedial.Inside{Ranges: ranges, Ports: ports},
					CA:      ca,
					Names:   names,
				}, nil
			}
		}
	}
	if first == nil {
		first = fmt.Errorf("%s has no address internal mode may reach", host)
	}
	return Located{}, first
}

// names is the operator's resolver as a DNS client for a check's own
// questions: over TCP alone, since internal mode's dialer refuses UDP, and
// through that dialer, held to the ranges and to port 53, so the resolver's
// address is admitted by the same rules as any host, at the moment it is
// dialled.
func (s *Settings) names(resolver netip.Addr, ranges []netip.Prefix) *dnsclient.Client {
	dns := &safedial.Inside{Ranges: ranges, Ports: []string{"53"}}
	return &dnsclient.Client{
		Server: net.JoinHostPort(resolver.String(), "53"),
		TCP:    true,
		Dial:   dns.DialContext,
	}
}

// lookup asks the operator's resolver, and nothing else, for host's
// addresses: over TCP, through internal mode's own dialer, to port 53 of the
// resolver's address. The machine's own resolver is never asked, since it can
// pass an internal name on to a public one.
func (s *Settings) lookup(ctx context.Context, resolver netip.Addr, ranges []netip.Prefix, host string) ([]netip.Addr, error) {
	if s.Lookup != nil {
		return s.Lookup(ctx, resolver, host)
	}
	dns := &safedial.Inside{Ranges: ranges, Ports: []string{"53"}}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dns.DialContext(ctx, "tcp", net.JoinHostPort(resolver.String(), "53"))
		},
	}
	return r.LookupNetIP(ctx, "ip", host)
}
