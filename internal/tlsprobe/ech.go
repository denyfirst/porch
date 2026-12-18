package tlsprobe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

// ECH is what one handshake offering the name's published ECH configuration
// established (RFC 9849, RFC 9848).
//
// Encrypted Client Hello hides which name a visitor asks for from whoever is
// on the path: the outer hello names only a public name, often a provider's,
// and the real one travels encrypted under a key the name publishes in its
// HTTPS record. The handshake made here is the one a browser makes, with the
// published key, and nothing else is asked.
//
// Four answers, kept apart because they send a reader to different places: the
// server took it; it declined and handed back configurations of its own, so
// the one in DNS is out of date and every visitor pays a second handshake; it
// declined and handed back none, so the server behind the name does not do
// ECH; or the handshake did not happen.
type ECH struct {
	// Asked is the handshake having been attempted. False where DNS published
	// no configuration, which is no question at all.
	Asked bool `json:"asked"`

	Accepted bool `json:"accepted,omitempty"`

	// Retry is a refusal carrying the server's own configurations.
	// NotSupported is a refusal carrying none.
	Retry        bool `json:"retry,omitempty"`
	NotSupported bool `json:"notSupported,omitempty"`

	// PublicName is the name the outer hello carried, read from the
	// published configuration and held to the characters a host name has.
	PublicName string `json:"publicName,omitempty"`

	// PublicNameChecked is, on a refusal, the handshake for the public name
	// having completed, and PublicNameCovered whether the certificate the
	// server presented in it names the public name. A browser that cannot
	// authenticate for the public name MUST fail the connection (RFC 9849
	// §6.1.6), which is RFC 9848 §4's "connections will fail entirely", so
	// covered is said only of a certificate that was read: a handshake that
	// did not complete is no evidence either way. The name alone is
	// compared; the chain is graded from the other handshakes.
	PublicNameChecked bool `json:"publicNameChecked,omitempty"`
	PublicNameCovered bool `json:"publicNameCovered,omitempty"`

	// Reason says why there is no answer, where there is none.
	Reason string `json:"reason,omitempty"`
}

// ECH makes one TLS 1.3 handshake offering the configuration a name's HTTPS
// record published. The connection is closed when the handshake ends; no
// request is sent over it.
func (p *Prober) ECH(ctx context.Context, host, port string, configList []byte) ECH {
	out := ECH{Asked: true, PublicName: ECHPublicName(configList)}
	parent := ctx

	ctx, cancel := context.WithTimeout(ctx, p.handshakeTimeout())
	defer cancel()
	conn, err := p.dial()(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		text, _ := classifyHandshakeError(err, tls.VersionTLS13)
		out.Reason = text
		return out
	}
	defer conn.Close()

	// #nosec G402 -- deliberate: the certificate is verified in certinfo,
	// on the chain the other handshakes collected; this one asks only whether
	// the hello was decrypted.
	cfg := &tls.Config{
		ServerName:                     host,
		MinVersion:                     tls.VersionTLS13,
		MaxVersion:                     tls.VersionTLS13,
		InsecureSkipVerify:             true,
		EncryptedClientHelloConfigList: configList,
		CurvePreferences:               OfferedGroups,

		// Go checks the outer certificate against the public name when ECH
		// is declined, whatever InsecureSkipVerify says, and fails a refusal
		// on a certificate it does not trust. The refusal is the answer
		// here, and the certificate is graded from the other handshakes, so
		// it is read rather than trusted: whether it names the public name
		// is recorded, and nothing is sent over this connection.
		EncryptedClientHelloRejectionVerify: func(tls.ConnectionState) error { return nil },
	}
	tlsConn := tls.Client(conn, cfg)
	err = tlsConn.HandshakeContext(ctx)
	var rejected *tls.ECHRejectionError
	switch {
	case err == nil:
		out.Accepted = tlsConn.ConnectionState().ECHAccepted
		out.NotSupported = !out.Accepted
		if out.NotSupported {
			out.PublicNameCovered, out.PublicNameChecked = p.coversPublicName(parent, host, port, out.PublicName)
		}
	case errors.As(err, &rejected):
		out.Retry = len(rejected.RetryConfigList) > 0
		out.NotSupported = !out.Retry
		out.PublicNameCovered, out.PublicNameChecked = p.coversPublicName(parent, host, port, out.PublicName)
	case strings.Contains(err.Error(), "EncryptedClientHello"):
		// Go refuses a list it holds no usable configuration in before a
		// byte is sent: a method it does not implement, or a version it
		// does not know.
		out.Reason = "the published configuration is not one this client can use"
	default:
		text, _ := classifyHandshakeError(err, tls.VersionTLS13)
		out.Reason = text
	}
	return out
}

// coversPublicName asks, where ECH was declined, whether the certificate the
// server presents for the public name names it: the outer hello a browser
// sends names the public name and nothing else, and a browser that cannot
// authenticate for it MUST fail the connection. Go does not hand over the
// certificate of a declined ECH handshake, so this is one more handshake,
// the one the outer hello is, made only on a refusal, with a time limit of
// its own. The name alone is compared; the chain is graded from the other
// handshakes. checked is false where no certificate was read, which says
// nothing about the server.
func (p *Prober) coversPublicName(ctx context.Context, host, port, publicName string) (covered, checked bool) {
	if publicName == "" {
		return false, false
	}
	ctx, cancel := context.WithTimeout(ctx, p.handshakeTimeout())
	defer cancel()
	conn, err := p.dial()(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false, false
	}
	defer conn.Close()
	// #nosec G402 -- deliberate: the name is compared below; the chain is
	// graded from the other handshakes.
	c := tls.Client(conn, &tls.Config{
		ServerName:         publicName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		CurvePreferences:   OfferedGroups,
	})
	if err := c.HandshakeContext(ctx); err != nil {
		return false, false
	}
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return false, false
	}
	return certs[0].VerifyHostname(publicName) == nil, true
}

// ECHPublicName reads the public name of the first configuration of the
// version RFC 9849 §4 defines (0xfe0d) in an ECHConfigList, or nothing.
//
// The list is the zone's, and hostile by assumption (N5): every length is
// checked before it is used, and the name is kept only where it is made of
// what a host name is made of.
func ECHPublicName(list []byte) string {
	if len(list) < 2 || int(binary.BigEndian.Uint16(list)) != len(list)-2 {
		return ""
	}
	rest := list[2:]
	for len(rest) >= 4 {
		version := binary.BigEndian.Uint16(rest)
		size := int(binary.BigEndian.Uint16(rest[2:]))
		if size > len(rest)-4 {
			return ""
		}
		body := rest[4 : 4+size]
		rest = rest[4+size:]
		if version != 0xfe0d {
			continue
		}
		// config_id, kem_id, public_key, cipher_suites, maximum_name_length,
		// public_name.
		if len(body) < 5 {
			return ""
		}
		at := 3
		keyLen := int(binary.BigEndian.Uint16(body[at:]))
		at += 2 + keyLen
		if at+2 > len(body) {
			return ""
		}
		suitesLen := int(binary.BigEndian.Uint16(body[at:]))
		at += 2 + suitesLen
		if at+2 > len(body) {
			return ""
		}
		at++ // maximum_name_length
		nameLen := int(body[at])
		at++
		if nameLen == 0 || at+nameLen > len(body) {
			return ""
		}
		name := strings.ToLower(string(body[at : at+nameLen]))
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
				return ""
			}
		}
		return name
	}
	return ""
}
