package inside

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

// turnedOn is the fixture with internal mode on for 10.0.0.0/24 and the ULA
// network, the resolver at 10.0.0.2, and a resolver that answers from want.
func turnedOn(t *testing.T, answers map[string][]string) (*fixture, *[]string) {
	t.Helper()
	f := newFixture(t)
	var asked []string
	f.s.Lookup = func(_ context.Context, resolver netip.Addr, host string) ([]netip.Addr, error) {
		asked = append(asked, resolver.String()+" "+host)
		list, ok := answers[host]
		if !ok {
			return nil, errors.New("no such name")
		}
		var out []netip.Addr
		for _, a := range list {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	st, err := f.s.Check(State{On: true, Ranges: []string{"10.0.0.0/24", "fd12:3456:789a:1::/64"}, Resolver: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Save(st); err != nil {
		t.Fatal(err)
	}
	return f, &asked
}

// Off is off: nothing is located while internal mode is not on, however
// the host is written.
func TestNothingIsLocatedWhileInternalModeIsOff(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.Locate(context.Background(), "10.0.0.9", "22"); !errors.Is(err, ErrOff) {
		t.Errorf("located with internal mode never turned on: %v", err)
	}
	f, _ = turnedOn(t, nil)
	if _, err := f.s.Off(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Locate(context.Background(), "10.0.0.9", "22"); !errors.Is(err, ErrOff) {
		t.Errorf("located with internal mode turned off: %v", err)
	}
}

// An address is located where internal mode may reach it, in the range
// that admits it, with a dialer held to the same rules and to the check's
// ports alone; a range, the never list, this machine and an address outside
// the ranges are refused, each saying why (N19, N17).
func TestAnAddressIsLocatedOnlyWhereInternalModeMayReach(t *testing.T) {
	f, asked := turnedOn(t, nil)
	at, err := f.s.Locate(context.Background(), "10.0.0.9", "22")
	if err != nil {
		t.Fatalf("10.0.0.9 was not located: %v", err)
	}
	if at.Address.String() != "10.0.0.9" || at.Range.String() != "10.0.0.0/24" {
		t.Errorf("located at %s in %s", at.Address, at.Range)
	}
	d, ok := at.Dial.(*safedial.Inside)
	if !ok || !slices.Equal(d.Ports, []string{"22"}) || len(d.Ranges) != 2 || d.Resolver != nil {
		t.Errorf("the dialer handed back is %#v", at.Dial)
	}

	for _, c := range []struct{ host, says string }{
		{"10.0.0.0/24", "never a range"},
		{"10.0.1.9", "outside the ranges"},
		{"169.254.169.254", "never list"},
		{"10.0.0.5", "own address"},
		{"8.8.8.8", "not a private address"},
		{"fe80::1%eth0", "names an interface"},
	} {
		if _, err := f.s.Locate(context.Background(), c.host, "22"); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want a refusal saying %q", c.host, err, c.says)
		}
	}
	if len(*asked) != 0 {
		t.Errorf("an address was looked up as a name: %v", *asked)
	}
}

// A name is asked of the operator's resolver and nothing else, and located
// at the first address it gives that internal mode may reach; a name with
// no such address, or none at all, is refused. Without a resolver a name is
// refused before anything is asked.
func TestANameIsAskedOfTheOperatorsResolverAlone(t *testing.T) {
	f, asked := turnedOn(t, map[string][]string{
		"intranet.corp": {"169.254.169.254", "8.8.8.8", "10.0.1.4", "10.0.0.9", "10.0.0.10"},
		"outside.corp":  {"10.0.1.4"},
	})
	at, err := f.s.Locate(context.Background(), "intranet.corp.", "22")
	if err != nil || at.Address.String() != "10.0.0.9" {
		t.Errorf("intranet.corp located at %v, %v; want the first address internal mode may reach", at.Address, err)
	}
	if _, err := f.s.Locate(context.Background(), "outside.corp", "22"); err == nil || !strings.Contains(err.Error(), "outside the ranges") {
		t.Errorf("a name with no address inside: %v", err)
	}
	if _, err := f.s.Locate(context.Background(), "unknown.corp", "22"); err == nil || !strings.Contains(err.Error(), "did not give an address") {
		t.Errorf("a name the resolver does not know: %v", err)
	}
	if want := []string{"10.0.0.2 intranet.corp", "10.0.0.2 outside.corp", "10.0.0.2 unknown.corp"}; !slices.Equal(*asked, want) {
		t.Errorf("the resolver was asked %v, want %v", *asked, want)
	}

	st, _ := f.s.Load()
	st.Resolver = ""
	if err := f.s.Save(st); err != nil {
		t.Fatal(err)
	}
	*asked = nil
	if _, err := f.s.Locate(context.Background(), "intranet.corp", "22"); err == nil || !strings.Contains(err.Error(), "no resolver") {
		t.Errorf("a name without a resolver: %v", err)
	}
	if len(*asked) != 0 {
		t.Errorf("a name was looked up with no resolver set: %v", *asked)
	}
}

// The operator's certificate authority, where one was given, is handed to
// the check with the place it connects, and to nothing else; where none was
// given, none is handed.
func TestTheOperatorsAuthorityComesWithWhereTheCheckConnects(t *testing.T) {
	f, _ := turnedOn(t, nil)
	at, err := f.s.Locate(context.Background(), "10.0.0.9", "443")
	if err != nil {
		t.Fatal(err)
	}
	if at.CA != nil {
		t.Error("an authority was handed over where none was given")
	}

	now := time.Now()
	ca := certificate(t, true, now.Add(-time.Hour), now.Add(time.Hour))
	st, err := f.s.Check(State{On: true, Ranges: []string{"10.0.0.0/24"}, CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Save(st); err != nil {
		t.Fatal(err)
	}
	at, err = f.s.Locate(context.Background(), "10.0.0.9", "443")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(ca))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if at.CA == nil || !at.CA.Equal(cert) {
		t.Error("the authority given is not the one handed to the check")
	}
}

// A host named is located with the resolver that named it, for a check's own
// questions about the same name: the SSH check's fingerprints (porch-ssh-v2).
// Reached as the lookup reached it, over TCP alone, through internal mode's
// dialer held to the ranges and to port 53, so it can be asked nothing a
// check could not ask. A host given by its address is located with none.
func TestANameIsLocatedWithTheResolverThatNamedIt(t *testing.T) {
	f, _ := turnedOn(t, map[string][]string{"intranet.corp": {"10.0.0.9"}})
	at, err := f.s.Locate(context.Background(), "intranet.corp", "22")
	if err != nil {
		t.Fatalf("intranet.corp was not located: %v", err)
	}
	n := at.Names
	if n == nil || n.Server != "10.0.0.2:53" || !n.TCP || n.Dial == nil {
		t.Fatalf("the resolver handed back is %#v", n)
	}
	for _, c := range []struct{ network, address, says string }{
		{"udp", "10.0.0.2:53", "is not tcp"},
		{"tcp", "10.0.0.2:22", "not one this check dials"},
		{"tcp", "8.8.8.8:53", "not a private address"},
	} {
		if _, err := n.Dial(context.Background(), c.network, c.address); !errors.Is(err, safedial.ErrBlocked) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s %s through the resolver's dialer: %v", c.network, c.address, err)
		}
	}

	byAddress, err := f.s.Locate(context.Background(), "10.0.0.9", "22")
	if err != nil {
		t.Fatalf("10.0.0.9 was not located: %v", err)
	}
	if byAddress.Names != nil {
		t.Errorf("a host given by its address came with a resolver: %#v", byAddress.Names)
	}
}
