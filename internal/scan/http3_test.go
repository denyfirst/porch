package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/quicprobe"
	"github.com/denyfirst/porch/internal/tlsprobe"
)

// quicHost answers a QUIC handshake with one result, and records where it was
// asked.
type quicHost struct {
	asked  *atomic.Value
	result quicprobe.Result
}

func (q quicHost) Probe(_ context.Context, host string, address netip.Addr) quicprobe.Result {
	q.asked.Store(host + " at " + address.String())
	return q.result
}

// HTTP/3 is tried where a browser tries it, on port 443 at the address TLS over
// TCP answered at. A certificate met only there is graded with the others, and
// one that is the same is not graded twice.
func TestTheCertificateServedOverHTTP3IsGraded(t *testing.T) {
	if demo.Enabled {
		t.Skip("a demonstration build does not scan this host")
	}
	ca, leaf := soundChain(t)
	addr := tls13Server(t, leaf)
	d := &net.Dialer{Timeout: 3 * time.Second}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	scan := func(t *testing.T, target string, result quicprobe.Result) (*Result, string) {
		t.Helper()
		asked := &atomic.Value{}
		var lists atomic.Bool
		s := &Scanner{
			Prober: &tlsprobe.Prober{
				HandshakeTimeout: 3 * time.Second, TotalTimeout: 30 * time.Second,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return d.DialContext(ctx, network, addr)
				},
			},
			Resolver:     &dnsclient.Client{Server: "127.0.0.1:1", Timeout: 300 * time.Millisecond},
			AllowAnyPort: true, AllowIPTargets: true, Roots: roots,
			Revocation: watchingFetcher(&lists),
			HTTP3:      quicHost{asked, result},
		}
		out, err := s.Scan(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		where, _ := asked.Load().(string)
		return out, where
	}
	same, _ := x509.ParseCertificate(leaf.Certificate[0])

	other, where := scan(t, "127.0.0.1:8443", quicprobe.Result{Answered: true})
	if where != "" || other.HTTP3 != nil || other.HTTP3Line != "" {
		t.Errorf("a scan of another port tried HTTP/3 at %q: %+v", where, other.HTTP3)
	}

	one, where := scan(t, "127.0.0.1:443", quicprobe.Result{
		Answered: true, Complete: true, Group: tls.X25519MLKEM768, Certificates: []*x509.Certificate{same},
	})
	if where != "127.0.0.1 at 127.0.0.1" {
		t.Errorf("HTTP/3 was tried for %q", where)
	}
	if one.HTTP3 == nil || !one.HTTP3.SameCertificate || one.HTTP3.Group != "X25519MLKEM768" || len(one.AlternateCertificates) != 0 ||
		!strings.HasPrefix(one.HTTP3Line, "answers on UDP 443, with the certificate TLS over TCP presents") {
		t.Errorf("the same certificate reads %+v, %q", one.HTTP3, one.HTTP3Line)
	}

	small, err := x509.ParseCertificate(selfSignedSmallRSA(t).Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	two, _ := scan(t, "127.0.0.1:443", quicprobe.Result{
		Answered: true, Complete: true, Group: tls.X25519, Certificates: []*x509.Certificate{small},
	})
	var rules []string
	for _, f := range two.Findings() {
		rules = append(rules, f.RuleID)
	}
	if two.HTTP3.SameCertificate || len(two.AlternateCertificates) != 1 || !slices.Contains(rules, "cert.rsa-key-too-small") || two.Verdict != policy.Insecure {
		t.Errorf("a certificate met only over HTTP/3 was not graded: %q, %v", two.Verdict, rules)
	}
	if n := two.AlternateCertificates[0].Notes; len(n) == 0 || !strings.HasPrefix(n[len(n)-1].Text, "The certificate served over HTTP/3 is ") {
		t.Errorf("the report does not say which certificate that is: %+v", n)
	}
	if one.Verdict == policy.Insecure {
		t.Fatalf("the host is insecure without it, so this shows nothing: %+v", one.Findings())
	}

	silent, _ := scan(t, "127.0.0.1:443", quicprobe.Result{Reason: "nothing came back"})
	if silent.HTTP3Line != "not offered, or not reached from here: nothing came back" || silent.Verdict != one.Verdict {
		t.Errorf("a host that does not answer reads %q, %q", silent.HTTP3Line, silent.Verdict)
	}
}

// A certificate an older version of TLS was given is one the host presents
// over TCP too.
func TestACertificateForOlderClientsIsNotAnotherOne(t *testing.T) {
	modern, _ := x509.ParseCertificate(selfSignedECDSA(t).Certificate[0])
	legacy, _ := x509.ParseCertificate(selfSignedSmallRSA(t).Certificate[0])
	stranger, _ := x509.ParseCertificate(selfSignedECDSA(t).Certificate[0])
	report := &tlsprobe.Report{
		Certificates:    []*x509.Certificate{modern},
		AlternateChains: []tlsprobe.AlternateChain{{Version: "TLS 1.2", Certificates: []*x509.Certificate{legacy}}},
	}
	if !presentedOverTCP(modern, report) || !presentedOverTCP(legacy, report) || presentedOverTCP(stranger, report) {
		t.Error("which certificates the host presents over TCP is read wrongly")
	}
}
