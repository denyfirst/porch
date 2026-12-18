//go:build demo

package sshscan

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
)

type recordingDialer struct {
	mu    sync.Mutex
	asked []string
}

func (d *recordingDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	return nil, errors.New("this test opens no connection")
}

type askedSSHFP struct{ asked []string }

func (r *askedSSHFP) LookupSSHFP(_ context.Context, name string) (dnsclient.SSHFPAnswer, error) {
	r.asked = append(r.asked, name)
	return dnsclient.SSHFPAnswer{}, nil
}

// The demonstration's SSH check reads no server this project does not own,
// and asks nothing about one: refused at Scan, before a connection or a
// question, so it holds for every entry point (N6).
func TestTheDemonstrationSSHCheckRefusesAHostItDoesNotOwn(t *testing.T) {
	d, r := &recordingDialer{}, &askedSSHFP{}
	s := &Scanner{Dial: d, Resolver: r}
	for _, host := range []string{"example.com", "github.com", "denyfirst.dev.example.com", "notdenyfirst.dev"} {
		if _, err := s.Scan(context.Background(), host); !errors.Is(err, demo.ErrNotATarget) {
			t.Errorf("%s: %v, want the demonstration refusal", host, err)
		}
	}
	if len(d.asked) != 0 || len(r.asked) != 0 {
		t.Errorf("a refused host was reached: connections %v, questions %v", d.asked, r.asked)
	}
}
