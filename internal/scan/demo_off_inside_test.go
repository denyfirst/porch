//go:build !demo

package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/ctsearch"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/exposure"
	"github.com/denyfirst/porch/internal/ocspquery"
	"github.com/denyfirst/porch/internal/tlsprobe"
	"github.com/denyfirst/porch/internal/verify"
)

// insideServer serves a host on the operator's network: a leaf for
// intranet.corp from an authority nobody has installed, naming a revocation
// list and a responder, with a serial a counter would give. It returns the
// authority and the address it listens on.
func insideServer(t *testing.T) (*x509.Certificate, string) {
	t.Helper()

	ca := newTestCA(t, "Corp Internal CA")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "intranet.corp"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{"intranet.corp"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: []string{"http://lists.corp/internal.crl"},
		OCSPServer:            []string{"http://ocsp.corp"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("creating the leaf: %v", err)
	}

	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return ca.cert, l.Addr().String()
}

// insideDialer is internal mode's dialer as a test sees it: it records every
// address asked for and connects to the test's server whatever was asked.
type insideDialer struct {
	mu     sync.Mutex
	asked  []string
	server string
}

func (d *insideDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, d.server)
}

func (d *insideDialer) dialled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.asked)
}

// askedLogs is a log search that records being asked.
type askedLogs struct{ asked *atomic.Bool }

func (l askedLogs) Search(context.Context, string) ctsearch.Result {
	l.asked.Store(true)
	return ctsearch.Result{}
}

// outsideScanner is a scanner with every source outside the host configured,
// each recording whether it was asked: the certificate transparency logs, the
// revocation lists, the responders, the services that should not face the
// internet, public DNS, the prober's own dialer, and a proof of control that
// proves nothing.
func outsideScanner(asked map[string]*atomic.Bool) *Scanner {
	for _, name := range []string{"logs", "lists", "responders", "services", "dns", "prober's own dialer"} {
		asked[name] = &atomic.Bool{}
	}
	refuse := func(name string) func(context.Context, string, string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) {
			asked[name].Store(true)
			return nil, errors.New("no network in tests")
		}
	}
	return &Scanner{
		Prober: &tlsprobe.Prober{
			Dial:         refuse("prober's own dialer"),
			TotalTimeout: 20 * time.Second,
		},
		Logs:       askedLogs{asked["logs"]},
		Revocation: watchingFetcher(asked["lists"]),
		Responder:  &ocspquery.Fetcher{Dial: refuse("responders"), Timeout: 2 * time.Second},
		Exposure:   &exposure.Prober{Dial: refuse("services")},
		Resolver:   &dnsclient.Client{Server: "192.0.2.53:53", Dial: refuse("dns")},
		Verify:     &verify.Scope{},
	}
}

func insideNotes(r *Result) []string {
	var out []string
	if r.TLS != nil {
		for _, n := range r.TLS.Notes {
			out = append(out, n.Text)
		}
	}
	return out
}

// A TLS check from the operator's network connects to the address internal
// mode located, on the port asked, through internal mode's dialer, and to
// nothing else. It asks nobody but the host: not the logs, the lists, the
// responders, public DNS, nor the other services on the host, each of which
// would carry a name from the operator's network outside it. The proof of
// control a scan from the internet needs is not asked: the operator's
// ranges are the authority here (N2). The report says where it was checked
// from and in which range.
func TestATLSCheckFromYourNetworkConnectsOnlyToTheAddressGiven(t *testing.T) {
	_, server := insideServer(t)
	asked := map[string]*atomic.Bool{}
	s := outsideScanner(asked)
	d := &insideDialer{server: server}

	// Nor is this machine's resolver asked: a name on the operator's network
	// is answered by internal mode alone. Swapped for one that records, for
	// this test only; nothing in this package runs in parallel.
	asked["machine's resolver"] = &atomic.Bool{}
	was := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		asked["machine's resolver"].Store(true)
		return nil, errors.New("no network in tests")
	}}
	t.Cleanup(func() { net.DefaultResolver = was })

	out, err := s.ScanInside(context.Background(), "intranet.corp", DefaultPort, Inside{
		Address: netip.MustParseAddr("10.0.0.9"),
		Range:   netip.MustParsePrefix("10.0.0.0/24"),
		Dial:    d,
	})
	if err != nil {
		t.Fatalf("ScanInside: %v", err)
	}

	dialled := d.dialled()
	if len(dialled) == 0 {
		t.Fatal("nothing was dialled through internal mode's dialer")
	}
	for _, a := range dialled {
		if a != "10.0.0.9:443" {
			t.Errorf("dialled %s; every connection goes to the located address on the port asked", a)
		}
	}
	for name, b := range asked {
		if b.Load() {
			t.Errorf("%s: asked from your network", name)
		}
	}

	if out.From != "network" || out.Range != "10.0.0.0/24" {
		t.Errorf("from %q, range %q", out.From, out.Range)
	}
	if !slices.Contains(insideNotes(out), "Checked from your network, at 10.0.0.9, inside 10.0.0.0/24.") {
		t.Errorf("the notes do not say where it was checked from: %q", insideNotes(out))
	}
	if out.Certificate == nil || out.Certificate.Trusted || out.Certificate.TrustedBy != "" {
		t.Errorf("with no authority given, the private chain reads as trusted: %+v", out.Certificate)
	}
	if out.HTTPS != nil || out.ECH != nil {
		t.Error("the HTTPS record was read from your network")
	}
	if out.Issuance == nil || out.Issuance.Line != "not checked" {
		t.Errorf("issuance: %+v", out.Issuance)
	}
	body, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), notAskedInside) {
		t.Error("the report does not say why the revocation list was not asked")
	}
}

// The operator's certificate authority is trusted for a check from their
// network, and the report says it was theirs and not a public root that
// vouched: the chain is trusted, no public rule is applied to it (a serial a
// counter gave is the authority's business, and a private certificate need
// not be logged), and a scan of the same server from the internet does not
// trust it. An authority that did not issue the chain trusts nothing.
func TestYourCertificateAuthorityIsTrustedForAScanFromYourNetworkAlone(t *testing.T) {
	ca, server := insideServer(t)
	theirs := x509.NewCertPool()
	theirs.AddCert(ca)
	other := x509.NewCertPool()
	other.AddCert(newTestCA(t, "Somebody Else's CA").cert)

	scanWith := func(pool *x509.CertPool) *Result {
		t.Helper()
		out, err := outsideScanner(map[string]*atomic.Bool{}).ScanInside(context.Background(), "intranet.corp", DefaultPort, Inside{
			Address: netip.MustParseAddr("10.0.0.9"),
			Range:   netip.MustParsePrefix("10.0.0.0/24"),
			Dial:    &insideDialer{server: server},
			CA:      pool,
		})
		if err != nil {
			t.Fatalf("ScanInside: %v", err)
		}
		return out
	}

	out := scanWith(theirs)
	c := out.Certificate
	if c == nil || !c.Trusted || c.TrustedBy != "your certificate authority" {
		t.Fatalf("given the authority that issued it, the chain reads %+v", c)
	}
	var notes []string
	for _, n := range c.Notes {
		notes = append(notes, n.Text)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "verified against your certificate authority alone") {
		t.Errorf("the certificate's notes do not say which authority vouched: %q", notes)
	}
	if strings.Contains(joined, "browsers refuse one that is not") || !strings.Contains(joined, "private authority is under no obligation") {
		t.Errorf("a private certificate is held to the public logging rule: %q", notes)
	}
	for _, f := range out.Findings() {
		if f.RuleID == "cert.chain-untrusted" || f.RuleID == "cert.serial-entropy" {
			t.Errorf("%s raised for a chain your own authority vouches for", f.RuleID)
		}
	}

	if c := scanWith(other).Certificate; c == nil || c.Trusted || c.TrustedBy != "" {
		t.Errorf("an authority that did not issue the chain trusts it: %+v", c)
	}

	fromOutside := scanTo(t, "intranet.corp:443", server, nil, nil)
	if fromOutside.Certificate == nil || fromOutside.Certificate.Trusted || fromOutside.Certificate.TrustedBy != "" {
		t.Errorf("from the internet the operator's authority was trusted: %+v", fromOutside.Certificate)
	}
}

// A scan from the network needs the place internal mode located and its
// dialer, connects only to the ports a scan may, and refuses an excluded name
// as a scan from the internet does. Nothing is dialled for any of them.
func TestAScanFromYourNetworkNeedsAnAddressAndItsDialer(t *testing.T) {
	d := &insideDialer{server: "127.0.0.1:1"}
	at := Inside{Address: netip.MustParseAddr("10.0.0.9"), Range: netip.MustParsePrefix("10.0.0.0/24"), Dial: d}
	s := &Scanner{}
	for name, tc := range map[string]struct {
		host, port string
		in         Inside
	}{
		"no address":   {"intranet.corp", "443", Inside{Range: at.Range, Dial: d}},
		"no dialer":    {"intranet.corp", "443", Inside{Address: at.Address, Range: at.Range}},
		"a plain port": {"intranet.corp", "80", at},
		"excluded":     {"army.mil", "443", at},
	} {
		if _, err := s.ScanInside(context.Background(), tc.host, tc.port, tc.in); err == nil {
			t.Errorf("%s: scanned", name)
		}
	}
	if got := d.dialled(); len(got) != 0 {
		t.Errorf("dialled %v", got)
	}
}
