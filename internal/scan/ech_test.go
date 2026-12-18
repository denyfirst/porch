package scan

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/tlsprobe"
)

// The HTTPS record is asked about where a browser reads it — port 443 — and
// nowhere else, so a scan of another port asks the resolver nothing more and
// makes no ECH handshake. On 443, a record that could not be read is said to
// be that, and no ECH handshake is made without a key to make it with.
func TestTheHTTPSRecordIsAskedOnlyForPort443(t *testing.T) {
	if demo.Enabled {
		t.Skip("a demonstration build does not scan this host")
	}
	_, leaf := soundChain(t)
	addr := tls13Server(t, leaf)
	d := &net.Dialer{Timeout: 3 * time.Second}
	scanner := func() *Scanner {
		return &Scanner{
			Prober: &tlsprobe.Prober{
				HandshakeTimeout: 3 * time.Second,
				TotalTimeout:     30 * time.Second,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return d.DialContext(ctx, network, addr)
				},
			},
			// A resolver that answers nothing, so no question leaves the machine.
			Resolver:       &dnsclient.Client{Server: "127.0.0.1:1", Timeout: 500 * time.Millisecond},
			AllowAnyPort:   true,
			AllowIPTargets: true,
		}
	}

	other, err := scanner().Scan(context.Background(), "tls.example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	if other.HTTPS != nil || other.ECH != nil || other.HTTPSLine != "" || other.ECHLine != "" {
		t.Errorf("port 8443 asked about the HTTPS record: %+v %+v %q %q", other.HTTPS, other.ECH, other.HTTPSLine, other.ECHLine)
	}

	web, err := scanner().Scan(context.Background(), "tls.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if web.HTTPS == nil || !web.HTTPS.Asked || web.HTTPS.Reason == "" || web.ECH == nil || web.ECH.Asked {
		t.Fatalf("port 443 with no answer: %+v %+v", web.HTTPS, web.ECH)
	}
	if web.HTTPSLine != "not read: the resolver did not answer the question" || web.ECHLine != "not established: the HTTPS record was not read" {
		t.Errorf("lines %q / %q", web.HTTPSLine, web.ECHLine)
	}
}

// The key offered is the one in the best-priority service record that
// carries one, and a record pointing at another host or port is not
// answered for by a handshake with this one.
func TestTheECHKeyIsTheOneABrowserWouldOffer(t *testing.T) {
	near, far := []byte{1}, []byte{2}
	cases := []struct {
		name    string
		records []dnsclient.HTTPS
		key     []byte
		here    bool
	}{
		{"none", []dnsclient.HTTPS{{Priority: 1, Target: "."}}, nil, false},
		{"alias carries none", []dnsclient.HTTPS{{Priority: 0, Target: "cdn.example", ECH: far}}, nil, false},
		{"best priority", []dnsclient.HTTPS{{Priority: 2, Target: ".", ECH: far}, {Priority: 1, Target: ".", ECH: near}}, near, true},
		{"skips one without a key", []dnsclient.HTTPS{{Priority: 1, Target: "."}, {Priority: 3, Target: ".", ECH: far}}, far, true},
		{"own name as target", []dnsclient.HTTPS{{Priority: 1, Target: "www.example.test", ECH: near}}, near, true},
		{"another host", []dnsclient.HTTPS{{Priority: 1, Target: "cdn.example", ECH: near}}, near, false},
		{"another port", []dnsclient.HTTPS{{Priority: 1, Target: ".", Port: 8443, ECH: near}}, near, false},
		{"this port named", []dnsclient.HTTPS{{Priority: 1, Target: ".", Port: 443, ECH: near}}, near, true},
	}
	for _, c := range cases {
		key, here := echKey(c.records, "WWW.example.test.", "443")
		if !bytes.Equal(key, c.key) || here != c.here {
			t.Errorf("%s: got key %v here %v, want %v %v", c.name, key, here, c.key, c.here)
		}
	}
}
