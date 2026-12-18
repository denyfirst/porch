package tlsprobe

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"
)

// echConfig builds one ECHConfig of version 0xfe0d (RFC 9849 §4) for an
// X25519 key, HKDF-SHA256 and AES-128-GCM, and the list a DNS record would
// carry it in.
func echConfig(t *testing.T, id byte, publicName string) (config, list, private []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	var body []byte
	body = append(body, id)
	body = binary.BigEndian.AppendUint16(body, 0x0020)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = append(body, 0, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0)

	config = binary.BigEndian.AppendUint16(nil, 0xfe0d)
	config = binary.BigEndian.AppendUint16(config, uint16(len(body)))
	config = append(config, body...)
	list = binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	list = append(list, config...)
	return config, list, key.Bytes()
}

// certFor is a self-signed certificate naming the names given.
func certFor(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     names,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// echServer serves TLS 1.3 on loopback with the certificate given, and the
// ECH keys given, if any.
func echServer(t *testing.T, cert tls.Certificate, keys []tls.EncryptedClientHelloKey) (host, port string) {
	t.Helper()
	cfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: keys,
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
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
	h, p, _ := net.SplitHostPort(l.Addr().String())
	return h, p
}

// echServerOnce is echServer taking one connection and then no more.
func echServerOnce(t *testing.T, cert tls.Certificate, keys []tls.EncryptedClientHelloKey) (host, port string) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		_ = l.Close()
		if err != nil {
			return
		}
		_ = c.(*tls.Conn).Handshake()
		_ = c.Close()
	}()
	h, p, _ := net.SplitHostPort(l.Addr().String())
	return h, p
}

// The handshake a browser makes with the published key has one of four
// answers, and each is told apart: taken; declined with configurations of
// the server's own, so the one in DNS is out of date; declined with none,
// so the server does not do ECH; and a list this client cannot use.
func TestTheECHHandshakeTellsItsAnswersApart(t *testing.T) {
	p := &Prober{Dial: (&net.Dialer{}).DialContext}
	current, currentList, currentKey := echConfig(t, 1, "public.example")
	_, staleList, _ := echConfig(t, 2, "public.example")

	keys := []tls.EncryptedClientHelloKey{{Config: current, PrivateKey: currentKey, SendAsRetry: true}}
	host, port := echServer(t, certFor(t, "localhost", "public.example"), keys)
	if got := p.ECH(context.Background(), host, port, currentList); !got.Asked || !got.Accepted || got.PublicName != "public.example" {
		t.Errorf("the current key: %+v", got)
	}
	if got := p.ECH(context.Background(), host, port, staleList); got.Accepted || !got.Retry || got.NotSupported || !got.PublicNameChecked || !got.PublicNameCovered {
		t.Errorf("an out-of-date key, behind a certificate naming the public name: %+v", got)
	}

	// The same refusal behind a certificate that does not name the public
	// name, which a browser cannot authenticate and so must fail.
	bareHost, barePort := echServer(t, certFor(t, "localhost"), keys)
	if got := p.ECH(context.Background(), bareHost, barePort, staleList); !got.Retry || !got.PublicNameChecked || got.PublicNameCovered {
		t.Errorf("a refusal behind a certificate without the public name: %+v", got)
	}

	// A refusal whose public-name handshake cannot be made: the server takes
	// one connection and no more. Nothing was read, so nothing is said.
	onceHost, oncePort := echServerOnce(t, certFor(t, "localhost", "public.example"), keys)
	if got := p.ECH(context.Background(), onceHost, oncePort, staleList); !got.Retry || got.PublicNameChecked || got.PublicNameCovered {
		t.Errorf("a refusal whose public-name handshake failed: %+v", got)
	}

	plainHost, plainPort := echServer(t, certFor(t, "localhost", "public.example"), nil)
	if got := p.ECH(context.Background(), plainHost, plainPort, currentList); got.Accepted || got.Retry || !got.NotSupported {
		t.Errorf("a server without ECH: %+v", got)
	}

	_, dotless, _ := echConfig(t, 3, "localhost")
	for name, list := range map[string][]byte{"malformed": {0, 4, 0xab, 0xcd, 0, 0}, "a public name Go refuses": dotless} {
		if got := p.ECH(context.Background(), host, port, list); got.Accepted || got.Reason != "the published configuration is not one this client can use" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The public name is read from the published configuration only where it
// is shaped like a host name; anything else in a hostile record is dropped.
func TestTheECHPublicNameIsReadAndHeldToAHostName(t *testing.T) {
	_, list, _ := echConfig(t, 1, "Cloudflare-ECH.com")
	if got := ECHPublicName(list); got != "cloudflare-ech.com" {
		t.Errorf("public name %q", got)
	}
	_, bad, _ := echConfig(t, 1, "evil\r\nname")
	if got := ECHPublicName(bad); got != "" {
		t.Errorf("a name with a line break in it was kept: %q", got)
	}
	for _, junk := range [][]byte{nil, {0}, {0, 9, 1}, {0, 4, 0xfe, 0x0d, 0, 9}} {
		if got := ECHPublicName(junk); got != "" {
			t.Errorf("%x gave %q", junk, got)
		}
	}
}

// Whatever a zone publishes as its ECH configuration, reading its public
// name never panics.
func FuzzECHPublicName(f *testing.F) {
	f.Add([]byte{0, 4, 0xfe, 0x0d, 0, 0})
	f.Fuzz(func(t *testing.T, list []byte) {
		_ = ECHPublicName(list)
	})
}
