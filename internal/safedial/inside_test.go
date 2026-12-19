package safedial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/demo"
)

// dialling skips a test that dials in the demonstration build, where every
// dial is refused before its rules are read (demo_inside_test.go).
func dialling(t *testing.T) {
	t.Helper()
	if demo.Enabled {
		t.Skip("the demonstration has no internal mode; demo_inside_test.go holds it to that")
	}
}

func prefixes(t testing.TB, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// recorder is a dial that records what it was asked and opens nothing
// unless told to answer.
type recorder struct {
	asked  []string
	answer map[string]bool
}

func (r *recorder) dial(_ context.Context, _, address string) (net.Conn, error) {
	r.asked = append(r.asked, address)
	if r.answer[address] {
		a, b := net.Pipe()
		go func() { _ = b.Close() }()
		return a, nil
	}
	return nil, errors.New("connection refused")
}

// The never list wins over every range and every network (N17): the
// metadata services, this server itself and what is not a host are refused
// even by an Inside told that the whole address space is its own, and
// nothing is dialled. The list is compiled in: Inside has no field that
// reaches it, and the copy handed out is a copy.
func TestTheNeverListIsRefusedWhateverTheRangesSay(t *testing.T) {
	dialling(t)
	everything := prefixes(t, "0.0.0.0/0", "::/0")
	networks := prefixes(t, "10.255.255.254/0", "fd00::fffe/0")
	for _, s := range []string{
		"169.254.169.254", "169.254.0.1", "fd00:ec2::254", "100.100.100.200",
		"127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "0.1.2.3", "::",
		"224.0.0.1", "239.255.255.250", "255.255.255.255", "ff02::1", "fe80::1",
		"::ffff:169.254.169.254", "::ffff:127.0.0.1",
	} {
		err := admitInside(netip.MustParseAddr(s), everything, networks)
		if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "never list") {
			t.Errorf("%s was not refused as on the never list: %v", s, err)
		}
	}

	r := &recorder{answer: map[string]bool{}}
	d := &Inside{Ranges: everything, Ports: []string{"443"}, dial: r.dial,
		interfaces: func() ([]netip.Prefix, error) { return networks, nil }}
	for _, target := range []string{"169.254.169.254:443", "[fd00:ec2::254]:443", "127.0.0.1:443", "100.100.100.200:443"} {
		if _, err := d.DialContext(context.Background(), "tcp", target); !errors.Is(err, ErrBlocked) {
			t.Errorf("dialling %s was not refused: %v", target, err)
		}
	}
	if len(r.asked) != 0 {
		t.Errorf("an address on the never list was dialled: %v", r.asked)
	}

	// Nothing a caller sets reaches the list. A field added to Inside is a
	// change to what may widen it, and fails here until this line is read
	// and changed with it.
	var fields []string
	typ := reflect.TypeOf(Inside{})
	for i := range typ.NumField() {
		if typ.Field(i).IsExported() {
			fields = append(fields, typ.Field(i).Name)
		}
	}
	if want := []string{"Ranges", "Ports", "Resolver", "Timeout", "TotalTimeout", "MaxAddrs"}; !slices.Equal(fields, want) {
		t.Errorf("Inside's settable fields are %v, want %v", fields, want)
	}
	copied := InsideNever()
	copied[0] = netip.MustParsePrefix("192.0.2.0/24")
	if insideNever[0] == copied[0] {
		t.Error("InsideNever hands out the list itself")
	}
}

// Inside reaches a private address inside a listed range, on a network this
// machine sits on, and nothing else: not a public address, not one embedded
// in a translation prefix, not this machine, not a network's own address or
// its broadcast address.
func TestInsideReachesOnlyItsRanges(t *testing.T) {
	ranges := prefixes(t, "10.0.0.0/24", "fd12:3456:789a:1::/64")
	networks := prefixes(t, "10.0.0.5/24", "192.168.1.10/24", "fd12:3456:789a:1::5/64")
	for _, c := range []struct {
		addr, refusal string
	}{
		{"10.0.0.9", ""},
		{"::ffff:10.0.0.9", ""},
		{"fd12:3456:789a:1::9", ""},
		{"192.168.1.20", "outside the ranges"},
		{"10.0.1.9", "outside the ranges"},
		{"8.8.8.8", "not a private address"},
		{"2001:4860:4860::8888", "not a private address"},
		{"64:ff9b::a00:9", "not a private address"},
		{"10.0.0.5", "own address"},
		{"fd12:3456:789a:1::5", "own address"},
		{"10.0.0.0", "whole network"},
		{"10.0.0.255", "whole network"},
	} {
		err := admitInside(netip.MustParseAddr(c.addr), ranges, networks)
		switch {
		case c.refusal == "" && err != nil:
			t.Errorf("%s was refused: %v", c.addr, err)
		case c.refusal != "" && (!errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), c.refusal)):
			t.Errorf("%s: got %v, want a refusal saying %q", c.addr, err, c.refusal)
		}
	}
}

// A range reaches no further than this machine does without a router: an
// address inside the operator's ranges and off every network an interface
// sits on is refused, and so is every address when the interfaces cannot be
// read.
func TestInsideReachesOnlyDirectlyConnectedNetworks(t *testing.T) {
	dialling(t)
	ranges := prefixes(t, "10.0.0.0/8")
	networks := prefixes(t, "10.0.0.5/24")
	if err := admitInside(netip.MustParseAddr("10.0.0.7"), ranges, networks); err != nil {
		t.Errorf("an address on this machine's network was refused: %v", err)
	}
	err := admitInside(netip.MustParseAddr("10.1.2.3"), ranges, networks)
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "directly connected") {
		t.Errorf("an address off this machine's networks was not refused as such: %v", err)
	}

	r := &recorder{}
	d := &Inside{Ranges: ranges, Ports: []string{"443"}, dial: r.dial,
		interfaces: func() ([]netip.Prefix, error) { return nil, errors.New("no interfaces") }}
	if _, err := d.DialContext(context.Background(), "tcp", "10.0.0.7:443"); !errors.Is(err, ErrBlocked) {
		t.Errorf("a dial went ahead without this machine's networks: %v", err)
	}
	if len(r.asked) != 0 {
		t.Errorf("dialled without this machine's networks: %v", r.asked)
	}
}

// What Inside was not given, it does not do: no ranges, no ports, a port
// not named, a network that is not TCP, a name with no resolver for it, an
// address with an interface named. Each is refused before anything is
// looked up or dialled.
func TestInsideRefusesWhatItWasNotGiven(t *testing.T) {
	dialling(t)
	networks := func() ([]netip.Prefix, error) { return prefixes(t, "10.0.0.5/24"), nil }
	looked := 0
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		looked++
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	}
	ranges := prefixes(t, "10.0.0.0/24")
	for _, c := range []struct {
		name, network, address string
		d                      Inside
	}{
		{"no ranges", "tcp", "10.0.0.9:443", Inside{Ports: []string{"443"}}},
		{"no ports", "tcp", "10.0.0.9:443", Inside{Ranges: ranges}},
		{"a port not named", "tcp", "10.0.0.9:8080", Inside{Ranges: ranges, Ports: []string{"443"}}},
		{"not TCP", "udp", "10.0.0.9:443", Inside{Ranges: ranges, Ports: []string{"443"}}},
		{"a name and no resolver", "tcp", "intranet.corp:443", Inside{Ranges: ranges, Ports: []string{"443"}}},
		{"a range as a host", "tcp", "10.0.0.0/24:443", Inside{Ranges: ranges, Ports: []string{"443"}}},
		{"an interface named", "tcp", "[fe80::1%eth0]:443", Inside{Ranges: ranges, Ports: []string{"443"}}},
	} {
		r := &recorder{}
		d := c.d
		d.dial, d.interfaces = r.dial, networks
		if c.name != "a name and no resolver" && c.name != "a range as a host" {
			d.lookup = lookup
		}
		_, err := d.DialContext(context.Background(), c.network, c.address)
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: not refused: %v", c.name, err)
		}
		if len(r.asked) != 0 {
			t.Errorf("%s: dialled %v", c.name, r.asked)
		}
	}
	if looked != 0 {
		t.Errorf("a refused dial looked a name up %d times", looked)
	}
}

// A name is looked up once, and only the addresses the rules admit are
// dialled, each by the address itself and never by the name: an answer
// mixing a metadata address, a public one and two of the operator's is
// tried on the operator's two alone.
func TestInsideDialsTheAddressItChecked(t *testing.T) {
	dialling(t)
	looked := 0
	r := &recorder{answer: map[string]bool{"10.0.0.10:443": true}}
	d := &Inside{
		Ranges:     prefixes(t, "10.0.0.0/24"),
		Ports:      []string{"443"},
		dial:       r.dial,
		interfaces: func() ([]netip.Prefix, error) { return prefixes(t, "10.0.0.5/24"), nil },
		lookup: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			looked++
			if host != "intranet.corp" {
				t.Errorf("looked up %q", host)
			}
			return []netip.Addr{
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("8.8.8.8"),
				netip.MustParseAddr("10.0.0.9"),
				netip.MustParseAddr("10.0.0.10"),
			}, nil
		},
	}
	conn, err := d.DialContext(context.Background(), "tcp", "intranet.corp:443")
	if err != nil {
		t.Fatalf("the operator's address was not reached: %v", err)
	}
	_ = conn.Close()
	if looked != 1 {
		t.Errorf("the name was looked up %d times, want once", looked)
	}
	if want := []string{"10.0.0.9:443", "10.0.0.10:443"}; !slices.Equal(r.asked, want) {
		t.Errorf("dialled %v, want %v", r.asked, want)
	}
}

// Against a real listener: a server on this machine's loopback is not
// reached by an Inside told 127.0.0.0/8 is its range and its network, and
// the listener is never asked to accept.
func TestInsideNeverReachesThisServerOverTheNetwork(t *testing.T) {
	dialling(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener here: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := &Inside{
		Ranges:     prefixes(t, "127.0.0.0/8"),
		Ports:      []string{port},
		interfaces: func() ([]netip.Prefix, error) { return prefixes(t, "127.0.0.2/8"), nil },
	}
	if _, err := d.DialContext(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, ErrBlocked) {
		t.Fatalf("loopback was not refused: %v", err)
	}
	select {
	case <-accepted:
		t.Error("the listener on loopback was reached")
	case <-time.After(200 * time.Millisecond):
	}
}

// The broadcast address is worked out for every length a network may have.
func TestLastAddrIsTheBroadcastAddress(t *testing.T) {
	for p, want := range map[string]string{
		"10.0.0.0/24":    "10.0.0.255",
		"10.0.0.0/8":     "10.255.255.255",
		"192.168.4.0/22": "192.168.7.255",
		"10.0.0.4/30":    "10.0.0.7",
		"0.0.0.0/0":      "255.255.255.255",
	} {
		if got := lastAddr(netip.MustParsePrefix(p)).String(); got != want {
			t.Errorf("lastAddr(%s) = %s, want %s", p, got, want)
		}
	}
}

// Whatever address, range and network it is given, Inside admits an
// address only off the never list, of a private kind, inside a range, on
// this machine's network and not this machine's own.
func FuzzAdmitInside(f *testing.F) {
	f.Add([]byte{10, 0, 0, 9}, []byte{10, 0, 0, 0}, uint8(24), []byte{10, 0, 0, 5}, uint8(24))
	f.Add([]byte{169, 254, 169, 254}, []byte{0, 0, 0, 0}, uint8(0), []byte{169, 254, 0, 1}, uint8(16))
	f.Add([]byte{0xfd, 0, 0, 0xec, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x54}, []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(8), []byte{0xfd, 0, 0, 0xec, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, uint8(64))
	f.Add([]byte{100, 100, 100, 200}, []byte{100, 64, 0, 0}, uint8(10), []byte{100, 100, 100, 1}, uint8(16))
	f.Fuzz(func(t *testing.T, a, r []byte, rbits uint8, n []byte, nbits uint8) {
		addr, ok1 := netip.AddrFromSlice(a)
		raddr, ok2 := netip.AddrFromSlice(r)
		naddr, ok3 := netip.AddrFromSlice(n)
		if !ok1 || !ok2 || !ok3 {
			return
		}
		rng := netip.PrefixFrom(raddr.Unmap(), int(rbits))
		network := netip.PrefixFrom(naddr.Unmap(), int(nbits))
		if admitInside(addr, []netip.Prefix{rng}, []netip.Prefix{network}) != nil {
			return
		}
		addr = addr.Unmap()
		switch {
		case within(addr, insideNever):
			t.Fatalf("admitted %s, on the never list", addr)
		case !within(addr, insideKinds):
			t.Fatalf("admitted %s, which is not private", addr)
		case !rng.Contains(addr):
			t.Fatalf("admitted %s, outside %s", addr, rng)
		case !network.Masked().Contains(addr):
			t.Fatalf("admitted %s, off %s", addr, network)
		case addr == network.Addr():
			t.Fatalf("admitted %s, this machine's own address", addr)
		}
	})
}

// A range internal mode may be given is written as the network itself, is
// private, lies inside a network this machine sits on, and is not wholly on
// the never list. One that holds a never-list address is allowed: Inside
// refuses that address when it is dialled.
func TestARangeIsAPrivateNetworkThisMachineSitsOn(t *testing.T) {
	networks := prefixes(t, "10.0.0.5/24", "100.100.100.1/16", "fd00:ec2::1/64")
	for _, c := range []struct {
		rng, refusal string
	}{
		{"10.0.0.0/24", ""},
		{"10.0.0.128/25", ""},
		{"100.100.0.0/16", ""},
		{"fd00:ec2::/64", ""},
		{"10.0.0.5/24", "write the network itself"},
		{"10.0.0.0/8", "directly connected"},
		{"10.1.0.0/24", "directly connected"},
		{"8.8.8.0/24", "not a private range"},
		{"0.0.0.0/0", "not a private range"},
		{"169.254.0.0/16", "not a private range"},
		{"fd00:ec2::254/128", "never list"},
		{"100.100.100.200/32", "never list"},
		{"::ffff:10.0.0.0/120", "plain IPv4 or IPv6"},
	} {
		err := CheckInsideRange(netip.MustParsePrefix(c.rng), networks)
		switch {
		case c.refusal == "" && err != nil:
			t.Errorf("%s was refused: %v", c.rng, err)
		case c.refusal != "" && (!errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), c.refusal)):
			t.Errorf("%s: got %v, want a refusal saying %q", c.rng, err, c.refusal)
		}
	}
}
