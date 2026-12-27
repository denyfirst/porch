package scan

import (
	"context"
	"crypto/x509"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/renewal"
	"github.com/denyfirst/porch/internal/tlsprobe"
)

// askedRenewal is an authority that answers with one answer and records that
// it was asked, and about what.
type askedRenewal struct {
	asked  *atomic.Bool
	about  *atomic.Pointer[x509.Certificate]
	answer renewal.Answer
}

func (a askedRenewal) Check(_ context.Context, leaf *x509.Certificate, _ time.Time) renewal.Answer {
	a.asked.Store(true)
	if a.about != nil {
		a.about.Store(leaf)
	}
	return a.answer
}

// The authority is asked about the certificate served, and only where the
// chain reaches a public root: a certificate somebody signed for themselves
// can name any authority as its issuer. What it says is a row, and a note once
// the time it asked for has gone by, and never a grade.
func TestTheAuthorityIsAskedWhenToRenewWhatItVouchesFor(t *testing.T) {
	if demo.Enabled {
		t.Skip("the demonstration build scans this project's own hosts alone")
	}
	chain := newResponderChain(t, "http://ocsp.responder.test/")
	trusting := x509.NewCertPool()
	trusting.AddCert(chain.ca)

	now := time.Now()
	scan := func(t *testing.T, roots *x509.CertPool, answer renewal.Answer) (*Result, bool, *x509.Certificate) {
		t.Helper()
		var asked, listAsked atomic.Bool
		var about atomic.Pointer[x509.Certificate]
		d := &net.Dialer{Timeout: 5 * time.Second}
		s := &Scanner{
			Prober: &tlsprobe.Prober{
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return d.DialContext(ctx, network, chain.listen)
				},
				TotalTimeout: 20 * time.Second,
			},
			AllowAnyPort: true, AllowIPTargets: true,
			Roots:      roots,
			Revocation: watchingFetcher(&listAsked),
			Renewal:    askedRenewal{&asked, &about, answer},
			Now:        func() time.Time { return now },
		}
		out, err := s.Scan(context.Background(), "127.0.0.1")
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		return out, asked.Load(), about.Load()
	}
	noted := func(r *Result) bool {
		for _, n := range r.Certificate.Notes {
			if strings.Contains(n.Text, "asked for this certificate to be renewed by") {
				return true
			}
		}
		return false
	}

	ahead := renewal.Answer{Authority: "Let's Encrypt", Start: now.Add(24 * time.Hour), End: now.Add(72 * time.Hour)}
	due, asked, about := scan(t, trusting, ahead)
	if !asked || about == nil || !about.Equal(chain.leaf) {
		t.Fatalf("the authority was asked: %v, about %v", asked, about != nil)
	}
	if !strings.HasPrefix(due.RenewalLine, "its authority asks for it between ") || due.Renewal == nil || due.Renewal.Overdue || noted(due) {
		t.Errorf("a renewal still ahead reads %q, %+v", due.RenewalLine, due.Renewal)
	}

	gone := renewal.Answer{Authority: "Let's Encrypt", Start: now.Add(-2 * time.Hour), End: now.Add(-time.Hour)}
	late, _, _ := scan(t, trusting, gone)
	if !strings.HasPrefix(late.RenewalLine, "overdue: ") || !late.Renewal.Overdue || !noted(late) {
		t.Errorf("a renewal that has gone by reads %q, %+v", late.RenewalLine, late.Renewal)
	}
	if late.Verdict != due.Verdict {
		t.Errorf("the verdict moved from %q to %q", due.Verdict, late.Verdict)
	}

	// No window: the reason is said, and an empty one is not a date gone by.
	none, _, _ := scan(t, trusting, renewal.Answer{Reason: "its authority did not answer"})
	if none.RenewalLine != "not known: its authority did not answer" || none.Renewal.Overdue || noted(none) {
		t.Errorf("no answer reads %q, %+v", none.RenewalLine, none.Renewal)
	}

	stranger, asked, _ := scan(t, x509.NewCertPool(), ahead)
	if asked {
		t.Error("an authority was asked about a certificate no public root vouches for")
	}
	if stranger.RenewalLine != "not known: the chain is not one a public root vouches for" {
		t.Errorf("an untrusted chain reads %q", stranger.RenewalLine)
	}
}
