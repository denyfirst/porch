//go:build !demo

package webscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/hstspreload"
	"github.com/denyfirst/porch/internal/leaks"
	"github.com/denyfirst/porch/internal/verify"
	"github.com/denyfirst/porch/internal/webprobe"
)

// authority is a certificate authority for these tests, and the leaves it
// signs.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(t *testing.T, name string) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return authority{cert: cert, key: key}
}

func (a authority) leaf(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key}
}

// site is a host on the operator's network: intranet.corp over HTTPS with a
// certificate from the authority given, and over HTTP sending visitors to
// HTTPS on the same name. Where elsewhere is set, the HTTPS root sends them
// on to another host. It records every path asked of it over HTTPS.
type site struct {
	secure, plain string

	mu    sync.Mutex
	paths []string
}

func newSite(t *testing.T, a authority, elsewhere string) *site {
	t.Helper()
	s := &site{}
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.Path)
		s.mu.Unlock()
		switch {
		case r.URL.Path == "/" && elsewhere != "":
			w.Header().Set("Location", elsewhere)
			w.WriteHeader(http.StatusFound)
		case r.URL.Path == "/":
			w.Header().Set("Strict-Transport-Security", "max-age=63072000")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{a.leaf(t, "intranet.corp")}}
	secure.StartTLS()
	t.Cleanup(secure.Close)

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://intranet.corp/")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	t.Cleanup(plain.Close)

	s.secure, s.plain = secure.Listener.Addr().String(), plain.Listener.Addr().String()
	return s
}

func (s *site) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.paths)
}

// insideDialer is internal mode's dialer as a test sees it: it records every
// address asked for, and connects 443 and 80 to the site's two servers.
type insideDialer struct {
	site *site

	mu    sync.Mutex
	asked []string
}

func (d *insideDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	to := d.site.plain
	if strings.HasSuffix(address, ":443") {
		to = d.site.secure
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, to)
}

func (d *insideDialer) dialled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.asked)
}

type askedPreload struct{ asked *atomic.Bool }

func (p askedPreload) Status(context.Context, string) hstspreload.Status {
	p.asked.Store(true)
	return hstspreload.Status{Asked: true, State: "unknown"}
}

type askedLeaks struct{ asked *atomic.Bool }

func (l askedLeaks) Probe(context.Context, string) leaks.Result {
	l.asked.Store(true)
	return leaks.Result{Asked: true}
}

// outside is a scanner with every way past the host configured, each
// recording whether it was asked: the prober's own dialer, the lookup of
// the name's IPv6 addresses, which stands where this machine's resolver
// would be asked, the leak prober's own dialer, the HSTS preload list, and a
// proof of control that proves nothing. Recorders on the scanner rather than
// a resolver swapped into net.DefaultResolver, which races a connection
// still being dialled (2026-12-20).
func outside(asked map[string]*atomic.Bool) *Scanner {
	for _, name := range []string{"prober's own dialer", "IPv6 lookup", "leak prober's own dialer", "preload list"} {
		asked[name] = &atomic.Bool{}
	}
	refuse := func(name string) func(context.Context, string, string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) {
			asked[name].Store(true)
			return nil, errors.New("no network in tests")
		}
	}
	return &Scanner{
		Prober: &webprobe.Prober{
			Dial: refuse("prober's own dialer"),
			LookupIPv6: func(context.Context, string) ([]netip.Addr, error) {
				asked["IPv6 lookup"].Store(true)
				return nil, errors.New("no network in tests")
			},
			RequestTimeout: 5 * time.Second,
			TotalTimeout:   20 * time.Second,
		},
		Leaks:   &leaks.Prober{Dial: refuse("leak prober's own dialer"), Timeout: 10 * time.Second},
		Preload: askedPreload{asked["preload list"]},
		Verify:  &verify.Scope{},
	}
}

func notes(r *Result) []string {
	var out []string
	for _, n := range r.Notes {
		out = append(out, n.Text)
	}
	return out
}

// A Reach check from the operator's network connects to the address internal
// mode located, on 443 and 80, through internal mode's dialer, and to
// nothing else. A redirect on the same name is followed and one to another
// name is not; neither the other form of the name, its IPv6 addresses, this
// machine's resolver nor the HSTS preload list is asked. The files a site
// should never serve are asked of the host, through the same dialer. The
// proof of control a check from the internet needs is not asked: the
// operator's ranges are the authority here (N2, N19).
func TestAReachCheckFromYourNetworkConnectsOnlyToTheAddressGiven(t *testing.T) {
	a := newAuthority(t, "Corp Internal CA")
	st := newSite(t, a, "https://elsewhere.corp/")
	asked := map[string]*atomic.Bool{}
	s := outside(asked)
	d := &insideDialer{site: st}

	out, err := s.ScanInside(context.Background(), "intranet.corp", Inside{
		Address: netip.MustParseAddr("10.0.0.9"),
		Range:   netip.MustParsePrefix("10.0.0.0/24"),
		Dial:    d,
		CA:      a.cert,
	})
	if err != nil {
		t.Fatalf("ScanInside: %v", err)
	}

	dialled := d.dialled()
	if !slices.Contains(dialled, "10.0.0.9:443") || !slices.Contains(dialled, "10.0.0.9:80") {
		t.Errorf("dialled %v, want the located address on 443 and 80", dialled)
	}
	for _, at := range dialled {
		if at != "10.0.0.9:443" && at != "10.0.0.9:80" {
			t.Errorf("dialled %s", at)
		}
	}
	for name, b := range asked {
		if b.Load() {
			t.Errorf("%s: asked from your network", name)
		}
	}

	o := out.Observed
	if len(o.Plain.Hops) != 2 || o.Plain.Hops[1].URL != "https://intranet.corp/" {
		t.Errorf("the redirect to HTTPS on the same name was not followed: %+v", o.Plain.Hops)
	}
	if o.Secure.Stopped != oneHostOnly || !o.Secure.Unfollowed || o.Plain.Stopped != oneHostOnly {
		t.Errorf("the redirect to another name: secure %q, plain %q", o.Secure.Stopped, o.Plain.Stopped)
	}
	if o.IPv6.Asked || o.Counterpart.Asked {
		t.Errorf("asked past the host: IPv6 %+v, the other form %+v", o.IPv6, o.Counterpart)
	}
	if !slices.Contains(st.asked(), leaks.Files[0].Path) {
		t.Errorf("the files that should never be served were not asked of the host: %v", st.asked())
	}

	if out.From != "network" || out.Range != "10.0.0.0/24" {
		t.Errorf("from %q, range %q", out.From, out.Range)
	}
	if !slices.Contains(notes(out), "Checked from your network, at 10.0.0.9, inside 10.0.0.0/24.") {
		t.Errorf("the notes do not say where it was checked from: %q", notes(out))
	}
}

// A leak prober that cannot be held to internal mode's dialer is not asked
// from the network at all.
func TestALeakProberThatCannotBeHeldToTheDialerIsNotAsked(t *testing.T) {
	a := newAuthority(t, "Corp Internal CA")
	st := newSite(t, a, "")
	s := outside(map[string]*atomic.Bool{})
	var asked atomic.Bool
	s.Leaks = askedLeaks{&asked}

	if _, err := s.ScanInside(context.Background(), "intranet.corp", Inside{
		Address: netip.MustParseAddr("10.0.0.9"),
		Range:   netip.MustParsePrefix("10.0.0.0/24"),
		Dial:    &insideDialer{site: st},
		CA:      a.cert,
	}); err != nil {
		t.Fatal(err)
	}
	if asked.Load() {
		t.Error("a leak prober with a dialer of its own was asked from your network")
	}
}

// The operator's certificate authority is added to the roots a check from
// their network trusts, as a browser in their organisation has it, and the
// roots stay: a site under the authority given is read over HTTPS, and so is
// one under a root the scanner already trusted. Without it, a site under
// the authority is not.
func TestYourAuthorityIsAddedToTheRootsAReachCheckTrusts(t *testing.T) {
	theirs := newAuthority(t, "Corp Internal CA")
	public := newAuthority(t, "A Public Root")
	roots := x509.NewCertPool()
	roots.AddCert(public.cert)

	read := func(a authority, ca *x509.Certificate) *Result {
		t.Helper()
		s := outside(map[string]*atomic.Bool{})
		s.Roots = roots
		out, err := s.ScanInside(context.Background(), "intranet.corp", Inside{
			Address: netip.MustParseAddr("10.0.0.9"),
			Range:   netip.MustParsePrefix("10.0.0.0/24"),
			Dial:    &insideDialer{site: newSite(t, a, "")},
			CA:      ca,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	status := func(r *Result) int {
		if f := r.Observed.Secure.Final(); f != nil {
			return f.Status
		}
		return 0
	}

	under := read(theirs, theirs.cert)
	if status(under) != http.StatusOK {
		t.Errorf("a site under your authority was not read over HTTPS: %+v", under.Observed.Secure.Hops)
	}
	if !strings.Contains(strings.Join(notes(under), " "), "the public roots and your certificate authority together") {
		t.Errorf("the notes do not say which roots were trusted: %q", notes(under))
	}
	if r := read(public, theirs.cert); status(r) != http.StatusOK {
		t.Errorf("the roots were dropped for your authority: %+v", r.Observed.Secure.Hops)
	}
	if r := read(theirs, nil); status(r) == http.StatusOK {
		t.Error("a site under an authority nobody gave was read as trusted")
	}
}

// A check from the network reads a site by its name, needs the place
// internal mode located and its dialer, and refuses an excluded name as a
// check from the internet does. Nothing is dialled for any of them.
func TestAReachCheckFromYourNetworkNeedsANameAndItsDialer(t *testing.T) {
	d := &insideDialer{site: &site{secure: "127.0.0.1:1", plain: "127.0.0.1:1"}}
	at := Inside{Address: netip.MustParseAddr("10.0.0.9"), Range: netip.MustParsePrefix("10.0.0.0/24"), Dial: d}
	for name, tc := range map[string]struct {
		host string
		in   Inside
	}{
		"an address":     {"10.0.0.9", at},
		"one label":      {"intranet", at},
		"excluded":       {"army.mil", at},
		"no address":     {"intranet.corp", Inside{Range: at.Range, Dial: d}},
		"no dialer":      {"intranet.corp", Inside{Address: at.Address, Range: at.Range}},
		"a name and URL": {"https://intranet.corp/", at},
	} {
		if _, err := (&Scanner{}).ScanInside(context.Background(), tc.host, tc.in); err == nil {
			t.Errorf("%s: scanned", name)
		}
	}
	if got := d.dialled(); len(got) != 0 {
		t.Errorf("dialled %v", got)
	}
}

// A finding of a Reach check from the network says how to fix a host there.
// The word preload asks for the domain to be put in a public list compiled
// into browsers, so from the network the fix is to take it out, and from the
// internet it is still either.
func TestAReachFindingFromYourNetworkSaysHowToFixAHostThere(t *testing.T) {
	a := newAuthority(t, "Corp Internal CA")
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; preload")
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{a.leaf(t, "intranet.corp")}}
	secure.StartTLS()
	t.Cleanup(secure.Close)
	at := secure.Listener.Addr().String()

	out, err := outside(map[string]*atomic.Bool{}).ScanInside(context.Background(), "intranet.corp", Inside{
		Address: netip.MustParseAddr("10.0.0.9"),
		Range:   netip.MustParsePrefix("10.0.0.0/24"),
		Dial:    &insideDialer{site: &site{secure: at, plain: at}},
		CA:      a.cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Findings {
		if f.RuleID != "hsts.preload-ineffective" {
			continue
		}
		if _, fix := f.Advice(); fix == nil || !strings.HasPrefix(fix.Steps, "Remove the word preload") {
			t.Errorf("a host on the network is advised: %+v", fix)
		}
		return
	}
	t.Fatalf("the finding was not raised, so this proves nothing: %+v", out.Findings)
}
