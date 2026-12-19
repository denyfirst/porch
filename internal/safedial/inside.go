package safedial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/denyfirst/porch/internal/demo"
)

// Inside is the dialer for internal mode: checks run from the operator's own
// network, at hosts on it.
//
// Dialer refuses every non-public address, and nothing here changes it (N1).
// Inside is a second dialer beside it, stricter in every respect but one: it
// opens connections to private addresses, and to nothing else. Its own rules,
// each checked for every address a name resolves to, before that address and
// only that address is dialled:
//
//   - The never list wins over everything (N17). It is compiled in, and no
//     field of this type, no range and no setting can reach it: the server
//     itself, link-local addresses where clouds hand out keys, the metadata
//     services' other addresses, and what is not a host.
//   - Private addresses only: RFC 1918, RFC 6598 and RFC 4193 ULA. A public
//     address is the public Dialer's, and an internal page that redirects to
//     one is refused rather than followed.
//   - Inside a range the operator listed.
//   - On a network one of this machine's interfaces sits on, read when the
//     dial is made: the operator's ranges reach no further than this machine
//     does without a router's help.
//   - Never one of this machine's own addresses, and never the network or
//     broadcast address of the network it sits on.
//   - Only the ports the check names. An Inside with none refuses every dial,
//     where Dialer with none allows every port.
//   - Names are answered by the operator's resolver or not at all. The
//     machine's own resolver is never asked: it can pass internal names on to
//     a public one.
//
// The demonstration has no internal mode at all (N6): built with the demo
// tag, every dial is refused before anything else is read, and since
// demo.Enabled is a constant the rest is compiled out. The tag itself gates
// only internal/demo's two files (TestTheBuildTagTouchesNothingElse), so
// this is the same program in both builds and the same suite runs on both.
type Inside struct {
	// Ranges are the networks the operator listed. Empty refuses every
	// dial.
	Ranges []netip.Prefix

	// Ports are the destination ports a check may dial, as decimal strings.
	// Empty refuses every dial.
	Ports []string

	// Resolver is the operator's resolver for internal names. Nil means a
	// name is refused and only an address is dialled.
	Resolver *net.Resolver

	// Timeout bounds one attempt; zero means ten seconds. TotalTimeout
	// bounds the whole dial, resolution included; zero means thirty.
	// MaxAddrs caps the addresses tried; zero means eight.
	Timeout      time.Duration
	TotalTimeout time.Duration
	MaxAddrs     int

	// For the tests: this machine's networks, how a name is looked up and
	// how a checked address is dialled. Nil reads the interfaces, asks
	// Resolver and dials over TCP.
	interfaces func() ([]netip.Prefix, error)
	lookup     func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dial       func(ctx context.Context, network, address string) (net.Conn, error)
}

// insideNever is the never list (N17): refused by Inside whatever the
// ranges say. It overlaps the private ranges on purpose, where a cloud keeps
// a metadata service inside one: fd00:ec2::254 is a ULA address and
// 100.100.100.200 is in RFC 6598 space.
var insideNever = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "this network"
	netip.MustParsePrefix("127.0.0.0/8"),        // this server itself
	netip.MustParsePrefix("::/128"),             // unspecified
	netip.MustParsePrefix("::1/128"),            // this server itself
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local: 169.254.169.254 hands out cloud keys
	netip.MustParsePrefix("fe80::/10"),          // link-local
	netip.MustParsePrefix("fd00:ec2::254/128"),  // the same metadata service over IPv6
	netip.MustParsePrefix("100.100.100.200/32"), // a metadata service inside RFC 6598 space
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved, and broadcast
	netip.MustParsePrefix("ff00::/8"),           // multicast
}

// insideKinds are the only addresses Inside reaches.
var insideKinds = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598, where VPNs such as Tailscale number hosts
	netip.MustParsePrefix("fc00::/7"),       // RFC 4193 unique local
}

// InsideNever is a copy of the never list, for the pages and the tests that
// name it.
func InsideNever() []netip.Prefix {
	return append([]netip.Prefix(nil), insideNever...)
}

// MachineNetworks is each address this machine's interfaces hold, with the
// length of the network it sits on, as Inside reads them at each dial.
func MachineNetworks() ([]netip.Prefix, error) {
	return machineNetworks()
}

// CheckInside reports whether Inside, given ranges, would reach addr from a
// machine on networks: the rules DialContext holds every address to, for a
// setting that names one address, such as the operator's resolver.
func CheckInside(addr netip.Addr, ranges, networks []netip.Prefix) error {
	return admitInside(addr, ranges, networks)
}

// CheckInsideRange reports whether p may be one of internal mode's ranges:
// written as the network itself (10.0.0.0/24, not 10.0.0.5/24), private,
// inside a network this machine sits on, and not wholly on the never list.
// A range that holds a never-list address is allowed; Inside refuses that
// address when it is dialled.
func CheckInsideRange(p netip.Prefix, networks []netip.Prefix) error {
	if !p.IsValid() {
		return fmt.Errorf("%w: not a range", ErrBlocked)
	}
	if p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return fmt.Errorf("%w: %s is not written as a plain IPv4 or IPv6 range", ErrBlocked, p)
	}
	if p != p.Masked() {
		return fmt.Errorf("%w: write the network itself, %s, rather than %s", ErrBlocked, p.Masked(), p)
	}
	if !holds(insideKinds, p) {
		return fmt.Errorf("%w: %s is not a private range, and internal mode reaches only private ones", ErrBlocked, p)
	}
	if holds(insideNever, p) {
		return fmt.Errorf("%w: %s is on the never list", ErrBlocked, p)
	}
	for _, n := range networks {
		network := netip.PrefixFrom(n.Addr().Unmap(), n.Bits()).Masked()
		if network.IsValid() && network.Bits() <= p.Bits() && network.Contains(p.Addr()) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is not on a network this machine is directly connected to", ErrBlocked, p)
}

// holds reports whether one of prefixes contains all of p.
func holds(prefixes []netip.Prefix, p netip.Prefix) bool {
	for _, outer := range prefixes {
		if outer.Bits() <= p.Bits() && outer.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// DialContext opens a connection to address, a host and port, if every rule
// above admits it. The host is resolved once, each address is checked, and
// the checked address is what is dialled, never the name: a resolver that
// answers differently the second time is never asked a second time.
func (d *Inside) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if demo.Enabled {
		return nil, fmt.Errorf("%w: the demonstration has no internal mode", ErrBlocked)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: network %q is not tcp", ErrBlocked, network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("safedial: bad address %q: %w", address, err)
	}
	if err := checkHost(host); err != nil {
		return nil, err
	}
	if len(d.Ranges) == 0 {
		return nil, fmt.Errorf("%w: internal mode has no ranges", ErrBlocked)
	}
	if !d.portAllowed(port) {
		return nil, fmt.Errorf("%w: port %q is not one this check dials", ErrBlocked, port)
	}

	ctx, cancel := context.WithTimeout(ctx, durationOr(d.TotalTimeout, defaultTotalTimeout))
	defer cancel()

	// This machine's networks, read now: an interface added or taken down
	// since the ranges were saved counts as it is, not as it was.
	networks, err := d.readInterfaces()
	if err != nil {
		return nil, fmt.Errorf("%w: this machine's networks could not be read: %v", ErrBlocked, err)
	}

	addrs, err := d.resolve(ctx, network, host)
	if err != nil {
		return nil, err
	}
	limit := d.MaxAddrs
	if limit <= 0 {
		limit = defaultMaxAddrs
	}
	addrs, truncated := interleaveFamilies(addrs, limit)

	dial := d.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: durationOr(d.Timeout, defaultTimeout)}).DialContext
	}

	var blocked, dialErr error
	for _, addr := range addrs {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("safedial: %q: %w%s", address, err, truncNote(truncated, limit))
		}
		addr = addr.Unmap()
		if err := admitInside(addr, d.Ranges, networks); err != nil {
			if blocked == nil {
				blocked = err
			}
			continue
		}
		conn, err := dial(ctx, network, net.JoinHostPort(addr.String(), port))
		if err != nil {
			if dialErr == nil {
				dialErr = err
			}
			continue
		}
		return conn, nil
	}
	if dialErr != nil {
		return nil, fmt.Errorf("safedial: connect %q: %w%s", address, dialErr, truncNote(truncated, limit))
	}
	if blocked != nil {
		return nil, fmt.Errorf("%w%s", blocked, truncNote(truncated, limit))
	}
	return nil, fmt.Errorf("%w: %q has no address internal mode may reach", ErrBlocked, host)
}

// resolve is the host's addresses: the host itself when it is one, or what
// the operator's resolver answers for it.
func (d *Inside) resolve(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%w: %q names an interface", ErrBlocked, host)
		}
		return []netip.Addr{addr}, nil
	}
	lookup := d.lookup
	if lookup == nil {
		if d.Resolver == nil {
			return nil, fmt.Errorf("%w: %q is a name, and no resolver for internal names is set", ErrBlocked, host)
		}
		lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return d.Resolver.LookupNetIP(ctx, network, host)
		}
	}
	addrs, err := lookup(ctx, lookupNetwork(network), host)
	if err != nil {
		return nil, fmt.Errorf("safedial: resolve %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("safedial: %q resolved to no addresses", host)
	}
	return addrs, nil
}

func (d *Inside) portAllowed(port string) bool {
	for _, allowed := range d.Ports {
		if port == allowed {
			return true
		}
	}
	return false
}

func (d *Inside) readInterfaces() ([]netip.Prefix, error) {
	if d.interfaces != nil {
		return d.interfaces()
	}
	return machineNetworks()
}

// machineNetworks is each address this machine's interfaces hold, with the
// length of the network it sits on: 10.0.0.5/24 is this machine at 10.0.0.5,
// on 10.0.0.0/24.
func machineNetworks() ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			bits, size := ipnet.Mask.Size()
			addr = addr.Unmap()
			// An IPv4 address can come with a sixteen-byte mask, whose
			// length counts the ninety-six bits in front of it.
			if addr.Is4() && size == 128 {
				bits -= 96
			}
			out = append(out, netip.PrefixFrom(addr, bits))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no interface holds an address")
	}
	return out, nil
}

// admitInside is the rules Inside holds an address to, in the order that
// makes the reason given the strongest one: the never list first, so a
// metadata address is refused as that and not as "outside your ranges".
//
// networks is this machine's own addresses with their prefix lengths, as
// machineNetworks reads them.
func admitInside(addr netip.Addr, ranges, networks []netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlocked)
	}
	addr = addr.Unmap()
	for _, never := range insideNever {
		if never.Contains(addr) {
			return fmt.Errorf("%w: %s is on the never list (%s)", ErrBlocked, addr, never)
		}
	}
	if !within(addr, insideKinds) {
		return fmt.Errorf("%w: %s is not a private address, and internal mode reaches only private ones", ErrBlocked, addr)
	}
	if !within(addr, ranges) {
		return fmt.Errorf("%w: %s is outside the ranges internal mode was given", ErrBlocked, addr)
	}

	onLink := false
	for _, n := range networks {
		own := n.Addr().Unmap()
		if own == addr {
			return fmt.Errorf("%w: %s is this machine's own address", ErrBlocked, addr)
		}
		network := netip.PrefixFrom(own, n.Bits()).Masked()
		if !network.IsValid() || !network.Contains(addr) {
			continue
		}
		// A network's own address and its broadcast address name no host.
		if addr.Is4() && network.Bits() <= 30 && (addr == network.Addr() || addr == lastAddr(network)) {
			return fmt.Errorf("%w: %s is the address of a whole network, not a host", ErrBlocked, addr)
		}
		onLink = true
	}
	if !onLink {
		return fmt.Errorf("%w: %s is not on a network this machine is directly connected to", ErrBlocked, addr)
	}
	return nil
}

func within(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.IsValid() && p.Contains(addr) {
			return true
		}
	}
	return false
}

// lastAddr is the highest address in an IPv4 prefix: its broadcast address.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := range b {
		// How many of this byte's bits belong to the host part.
		switch host := (i+1)*8 - p.Bits(); {
		case host >= 8:
			b[i] = 0xff
		case host > 0:
			b[i] |= byte(0xff) >> (8 - host)
		}
	}
	return netip.AddrFrom4(b)
}

func durationOr(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}
