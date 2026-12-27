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
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/quicprobe"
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
// internet, public DNS, the prober's own dialer, the prober's own lookup of
// a name's addresses, which stands where this machine's resolver would be
// asked, and a proof of control that proves nothing.
//
// A recorder on the prober rather than a resolver swapped into
// net.DefaultResolver: a global written while an earlier test's connection
// is still being dialled is a data race, and CI's race detector found one
// (2026-12-20).
func outsideScanner(asked map[string]*atomic.Bool) *Scanner {
	for _, name := range []string{"logs", "lists", "responders", "renewal", "services", "HTTP/3", "dns", "prober's own dialer", "prober's own lookup"} {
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
			Dial: refuse("prober's own dialer"),
			LookupAddrs: func(context.Context, string) ([]netip.Addr, error) {
				asked["prober's own lookup"].Store(true)
				return nil, errors.New("no network in tests")
			},
			TotalTimeout: 20 * time.Second,
		},
		Logs:       askedLogs{asked["logs"]},
		Revocation: watchingFetcher(asked["lists"]),
		Responder:  &ocspquery.Fetcher{Dial: refuse("responders"), Timeout: 2 * time.Second},
		Renewal:    askedRenewal{asked: asked["renewal"]},
		Exposure:   &exposure.Prober{Dial: refuse("services")},
		HTTP3: &quicprobe.Prober{Dial: func(ctx context.Context, address string) (net.Conn, error) {
			return refuse("HTTP/3")(ctx, "udp", address)
		}},
		Resolver: &dnsclient.Client{Server: "192.0.2.53:53", Dial: refuse("dns")},
		Verify:   &verify.Scope{},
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
	if out.RenewalLine != notAskedInside || out.Renewal != nil {
		t.Errorf("when to renew reads %q, %+v", out.RenewalLine, out.Renewal)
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
	other := newTestCA(t, "Somebody Else's CA").cert

	scanWith := func(authority *x509.Certificate) *Result {
		t.Helper()
		out, err := outsideScanner(map[string]*atomic.Bool{}).ScanInside(context.Background(), "intranet.corp", DefaultPort, Inside{
			Address: netip.MustParseAddr("10.0.0.9"),
			Range:   netip.MustParsePrefix("10.0.0.0/24"),
			Dial:    &insideDialer{server: server},
			CA:      authority,
		})
		if err != nil {
			t.Fatalf("ScanInside: %v", err)
		}
		return out
	}

	out := scanWith(ca)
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

// A report from the network says what is true there, from its first line to
// its last.
//
// Three things were not, in the reports of the first lab. The advice under a
// certificate was a public authority's, which would publish the host's name.
// The limits said the verdict rested on this machine's root store, under a
// note saying the operator's authority alone had decided it. And they said the
// authority's revocation list is fetched and its responder asked, on a report
// that asks nobody but the host. From the internet all three are still said.
func TestAReportFromYourNetworkSaysOnlyWhatIsTrueThere(t *testing.T) {
	ca, server := insideServer(t)
	other := newTestCA(t, "Somebody Else's CA").cert

	scanWith := func(authority *x509.Certificate) (*Result, string) {
		t.Helper()
		out, err := outsideScanner(map[string]*atomic.Bool{}).ScanInside(context.Background(), "intranet.corp", DefaultPort, Inside{
			Address: netip.MustParseAddr("10.0.0.9"),
			Range:   netip.MustParsePrefix("10.0.0.0/24"),
			Dial:    &insideDialer{server: server},
			CA:      authority,
		})
		if err != nil {
			t.Fatalf("ScanInside: %v", err)
		}
		body, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return out, string(body)
	}
	limits := func(r *Result) []string {
		return policy.Texts(policy.NotesOfKind(r.Notes(), policy.KindStanding))
	}
	const notReached = "your certificate authority too"

	yours, yoursJSON := scanWith(ca)
	none, noneJSON := scanWith(nil)
	theirs, theirsJSON := scanWith(other)
	public := scanTo(t, "intranet.corp:443", server, nil, nil)
	publicBody, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}

	// The advice.
	if !strings.Contains(string(publicBody), "certbot") {
		t.Fatal("from the internet nothing advises a public authority, so this proves nothing")
	}
	for name, body := range map[string]string{"your authority": yoursJSON, "no authority": noneJSON, "another authority": theirsJSON} {
		if strings.Contains(body, "certbot") || strings.Contains(body, "letsencrypt") {
			t.Errorf("%s: a host on the network is advised to ask a public authority", name)
		}
	}
	if !strings.Contains(noneJSON, "give Porch that authority") {
		t.Error("an untrusted chain on the network is not told that Porch can be given the authority")
	}

	// Whose store decided it.
	if slices.Contains(limits(yours), policy.LimitOneTrustStore.Text) {
		t.Error("your authority decided it, and the limits say this machine's root store did")
	}
	if !strings.Contains(yours.Coverage, "checked against your certificate authority") {
		t.Errorf("your authority decided it, and the coverage says: %s", yours.Coverage)
	}
	if strings.Contains(yoursJSON, "the one store the limits below name") {
		t.Error("a note points at a limit this report does not carry")
	}
	for name, r := range map[string]*Result{"no authority": none, "another authority": theirs, "the internet": public} {
		if !slices.Contains(limits(r), policy.LimitOneTrustStore.Text) || !strings.Contains(r.Coverage, "checked against the trust store") {
			t.Errorf("%s: a public store decided it, and the report does not say so", name)
		}
	}
	if !strings.Contains(theirsJSON, notReached) {
		t.Error("an authority that was given and does not reach the chain is not mentioned")
	}
	if strings.Contains(noneJSON, notReached) || strings.Contains(yoursJSON, notReached) || strings.Contains(string(publicBody), notReached) {
		t.Error("an authority nobody gave, or the one that vouched, is said not to reach the chain")
	}

	// How many addresses of a name were asked.
	if hop := policy.LimitFirstHop.Text; !slices.Contains(limits(yours), hop) || !strings.Contains(hop, "none from your own network") {
		t.Error("the limits say each other address of a name was given a handshake, and from the network one address is asked")
	}

	// What was asked about revocation.
	for name, r := range map[string]*Result{"your authority": yours, "no authority": none} {
		if slices.Contains(limits(r), policy.LimitRevocationPublished.Text) {
			t.Errorf("%s: the limits say a revocation list was fetched, and nobody but the host was asked", name)
		}
		if len(limits(r)) == 0 {
			t.Errorf("%s: the report carries no limit at all", name)
		}
	}
	if !slices.Contains(limits(public), policy.LimitRevocationPublished.Text) {
		t.Error("from the internet the report no longer says where revocation is read from")
	}
}

// twoCertificates serves one certificate to a client that speaks TLS 1.3 and
// another to one that does not, as a server that keeps an older certificate
// for older clients does.
func twoCertificates(t *testing.T, current, older tls.Certificate) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
				return &current, nil
			}
			return &older, nil
		},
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
	return l.Addr().String()
}

// Every certificate a server presents is read against the operator's
// authority, not only the one the report describes. The certificate older
// clients get was read against the public roots alone, so a host holding two
// certificates from one private authority was insecure for the second. One
// that authority did not issue still is, beside one it did: which clients
// would be refused is what the second is read for.
//
// And neither is held to the lifetime public authorities are limited to: the
// report says how long it runs and grades nothing for it.
func TestEveryCertificateFromYourAuthorityIsReadAgainstIt(t *testing.T) {
	ca, stranger := newTestCA(t, "Corp Internal CA"), newTestCA(t, "Somebody Else's CA")
	leaf := func(from testCA, serial int64, days int) tls.Certificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "intranet.corp"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Duration(days) * 24 * time.Hour),
			DNSNames:     []string{"intranet.corp"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, from.cert, &key.PublicKey, from.key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	scanOf := func(server string, authority *x509.Certificate) *Result {
		t.Helper()
		out, err := outsideScanner(map[string]*atomic.Bool{}).ScanInside(context.Background(), "intranet.corp", DefaultPort, Inside{
			Address: netip.MustParseAddr("10.0.0.9"),
			Range:   netip.MustParsePrefix("10.0.0.0/24"),
			Dial:    &insideDialer{server: server},
			CA:      authority,
		})
		if err != nil {
			t.Fatalf("ScanInside: %v", err)
		}
		if out.Certificate == nil || len(out.AlternateCertificates) != 1 {
			t.Fatalf("the server presents two certificates and the report has %d beside the first, so this proves nothing",
				len(out.AlternateCertificates))
		}
		return out
	}
	found := func(r *Result, rule string) bool {
		return slices.ContainsFunc(r.Findings(), func(f policy.Finding) bool { return f.RuleID == rule })
	}
	const long = "valid for 731 days"

	both := scanOf(twoCertificates(t, leaf(ca, 7, 90), leaf(ca, 8, 730)), ca.cert)
	second := both.AlternateCertificates[0]
	if !second.Trusted || second.TrustedBy != "your certificate authority" {
		t.Errorf("the certificate older clients get reads as trusted=%v by %q; your authority issued it", second.Trusted, second.TrustedBy)
	}
	for _, rule := range []string{"cert.chain-untrusted", "cert.chain-incomplete", "cert.serial-entropy", "cert.validity-too-long"} {
		if found(both, rule) {
			t.Errorf("%s raised for two certificates your own authority issued", rule)
		}
	}
	if both.Verdict == policy.Insecure {
		t.Error("a server with two certificates from your authority is insecure")
	}
	if !strings.Contains(strings.Join(policy.Texts(second.Notes), " "), long) {
		t.Errorf("a certificate of two years is not remarked on: %q", policy.Texts(second.Notes))
	}
	if strings.Contains(strings.Join(policy.Texts(both.Certificate.Notes), " "), "A public authority could have issued") {
		t.Error("a certificate of ninety days is remarked on for its lifetime")
	}

	// A second certificate from somebody else is refused by a client that was
	// given your authority, and is still said to be.
	mixed := scanOf(twoCertificates(t, leaf(ca, 7, 90), leaf(stranger, 8, 90)), ca.cert)
	if !mixed.Certificate.Trusted || mixed.AlternateCertificates[0].Trusted ||
		!found(mixed, "cert.chain-untrusted") || mixed.Verdict != policy.Insecure {
		t.Errorf("a second certificate from another authority is passed: %s", mixed.Verdict)
	}

	// With no authority given, neither is trusted, and the public limit is
	// what a certificate nobody vouches for is read against.
	none := scanOf(twoCertificates(t, leaf(ca, 7, 90), leaf(ca, 8, 730)), nil)
	if none.Certificate.Trusted || none.AlternateCertificates[0].Trusted || !found(none, "cert.validity-too-long") {
		t.Error("with no authority given, a private certificate is read as though one had been")
	}
}

// A chain a public root vouches for is a public certificate wherever it is
// read from, and the operator's authority is not asked about it. An operator
// may hand internal mode the certificate of a public authority: read against
// that first, every certificate it ever issued would be a private one, and
// held to none of the rules that bind its issuer.
func TestAPublicChainIsNotReadAgainstYourAuthority(t *testing.T) {
	authority, server := insideServer(t)
	for name, given := range map[string]*x509.Certificate{
		"the authority that issued it": authority,
		"another authority":            newTestCA(t, "Somebody Else's CA").cert,
	} {
		s := outsideScanner(map[string]*atomic.Bool{})
		s.Roots = x509.NewCertPool()
		s.Roots.AddCert(authority)
		out, err := s.ScanInside(context.Background(), "intranet.corp", DefaultPort, Inside{
			Address: netip.MustParseAddr("10.0.0.9"),
			Range:   netip.MustParsePrefix("10.0.0.0/24"),
			Dial:    &insideDialer{server: server},
			CA:      given,
		})
		if err != nil {
			t.Fatalf("ScanInside: %v", err)
		}
		if c := out.Certificate; !c.Trusted || c.TrustedBy != "" {
			t.Errorf("given %s, a chain a public root vouches for reads as trusted=%v by %q", name, c.Trusted, c.TrustedBy)
		}
		if !slices.ContainsFunc(out.Findings(), func(f policy.Finding) bool { return f.RuleID == "cert.serial-entropy" }) {
			t.Errorf("given %s, a public certificate is not held to the rules that bind its issuer", name)
		}
		if strings.Contains(strings.Join(policy.Texts(out.Certificate.Notes), " "), "your certificate authority") {
			t.Errorf("given %s, a public chain is said to have been read against your authority", name)
		}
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
