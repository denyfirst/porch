package tlsprobe

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/smtptls"
)

// The web probe and the mail probe offer the same groups, which are the ones
// browsers and mail servers offer, so the two reports describe a server's key
// exchange alike, and a Go release changing its default changes neither.
func TestBothProbesOfferTheSameGroups(t *testing.T) {
	if !slices.Equal(OfferedGroups, smtptls.OfferedGroups) {
		t.Fatalf("the web probe offers %v and the mail probe %v", OfferedGroups, smtptls.OfferedGroups)
	}
	// The hybrid first, so its share and X25519's are the two sent, as a
	// browser's are; and the classical groups a browser lists after it.
	if OfferedGroups[0] != tls.X25519MLKEM768 {
		t.Errorf("the first group offered is %v, not X25519MLKEM768", OfferedGroups[0])
	}
	for _, g := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
		if !slices.Contains(OfferedGroups, g) {
			t.Errorf("%v is not offered; browsers offer it", g)
		}
	}
}

// A handshake the probe makes without asking about particular groups offers
// OfferedGroups, all of them and nothing else, whatever Go's default is; one
// that asks about particular groups offers those alone.
func TestTheProbeOffersItsOwnGroups(t *testing.T) {
	cert, _ := twoCertificates(t)
	offered := make(chan []tls.CurveID, 2)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			offered <- slices.Clone(hello.SupportedCurves)
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	p := &Prober{Dial: (&net.Dialer{}).DialContext}

	for _, c := range []struct {
		name   string
		groups []tls.CurveID
		want   []tls.CurveID
	}{
		{"a handshake that asks about no group", nil, OfferedGroups},
		{"a handshake that asks about the post-quantum groups", postQuantumGroups, postQuantumGroups},
	} {
		if _, _, err := p.handshake(context.Background(), host, port, tls.VersionTLS13, nil, c.groups, newAddressSet()); err != nil && c.groups == nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := <-offered
		if !sameSet(got, c.want) {
			t.Errorf("%s offered %v, want %v", c.name, got, c.want)
		}
	}
}

// The shares sent first are X25519MLKEM768's and X25519's, as a browser's are,
// so a server that knows only X25519 and P-256 answers in one round trip and
// agrees X25519. Go 1.27.5's default sends P-384's instead, and such a server
// then has to ask again. Over net.Pipe, which holds nothing back, a second
// round trip cannot happen, both ends writing at once, so a handshake that
// needs one does not finish: what this test sees.
func TestAClassicalServerIsAnsweredWithX25519AtOnce(t *testing.T) {
	cert, _ := twoCertificates(t)
	p := &Prober{Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = tls.Server(server, &tls.Config{
				Certificates:     []tls.Certificate{*cert},
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			}).Handshake()
		}()
		return client, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	state, _, err := p.handshake(ctx, "example.test", "443", tls.VersionTLS13, nil, nil, newAddressSet())
	if err != nil {
		t.Fatalf("a server with X25519 and P-256 alone was not answered in one round trip: %v", err)
	}
	if state.CurveID != tls.X25519 {
		t.Errorf("the key was agreed over %v, want X25519", state.CurveID)
	}
}

func sameSet(a, b []tls.CurveID) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}
