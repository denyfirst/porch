//go:build !demo

package webscan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/webprobe"
)

// policyProber answers every request with one HTML page carrying the given
// Content-Security-Policy headers, over TLS.
func policyProber(t *testing.T, headers []string, body string) *webprobe.Prober {
	t.Helper()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		for _, h := range headers {
			w.Header().Add("Content-Security-Policy", h)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	addr := srv.Listener.Addr().String()
	return &webprobe.Prober{
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
		Roots:          roots,
		RequestTimeout: 5 * time.Second,
		TotalTimeout:   15 * time.Second,
		MaxRedirects:   -1,
	}
}

func declaredRow(r *Result, label string) string {
	for _, d := range r.Declared {
		if d.Label == label {
			return d.Says
		}
	}
	return ""
}

// What the policy leaves open for scripts reaches the report from the bytes
// the server sent, read together with the policies in the page's head, and
// it is reported, never graded.
//
// The header separates a directive from its sources with a tab, which a
// browser splits on. Read from the copy marked for the screen, where a tab
// is U+FFFD, the directive would be skipped and default-src would answer,
// and the row would say held about a policy that lets any inline script run.
func TestWhatThePolicyAllowsReachesTheReport(t *testing.T) {
	header := []string{"default-src 'self'; script-src\t'self' 'unsafe-inline'"}
	cases := []struct {
		name, page, want string
	}{
		{"the header alone", `<p>hello</p>`,
			"any inline script runs: 'unsafe-inline' in script-src, with no nonce or hash"},
		{"a policy in the head narrows it",
			`<head><meta http-equiv="Content-Security-Policy" content="script-src 'self' https://meta-only.example"></head><p>hello</p>`,
			"held to the sources it lists"},
		{"a policy in the body does nothing",
			`<div></div><meta http-equiv="Content-Security-Policy" content="script-src 'self'">`,
			"any inline script runs"},
	}
	for _, c := range cases {
		got, err := (&Scanner{Prober: policyProber(t, header, c.page), ReadMarkup: true}).Scan(context.Background(), pageHost)
		if err != nil {
			t.Fatalf("%s: Scan: %v", c.name, err)
		}
		if row := declaredRow(got, "Scripts under it"); !strings.HasPrefix(row, c.want) {
			t.Errorf("%s: the row reads %q, want %q", c.name, row, c.want)
		}
		for _, f := range got.Findings {
			if strings.Contains(f.RuleID, "csp") || strings.Contains(f.Title, "Content-Security-Policy") {
				t.Errorf("%s: the policy was graded: %+v", c.name, f)
			}
		}
		// The policy in the page is read and not kept: the report carries
		// the sentence about it, never its text.
		if b, err := json.Marshal(got); err != nil || strings.Contains(string(b), "meta-only.example") {
			t.Errorf("%s: the page's policy text reached the report (%v)", c.name, err)
		}
		open := strings.Contains(noteText(got), "lets any inline script run")
		if open != strings.HasPrefix(c.want, "any inline") {
			t.Errorf("%s: the note about inline scripts is %v:\n%s", c.name, open, noteText(got))
		}
	}
}
