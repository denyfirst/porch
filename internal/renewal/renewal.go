// Package renewal asks the authority that issued a certificate when it wants
// the certificate renewed (ACME Renewal Information, RFC 9773).
//
// # Why it is worth asking
//
// Two things show here and nowhere else. An authority that finds it issued
// certificates wrongly has to revoke them within a day or five, and what it
// does first is move their renewal into the past: whoever asks learns of it
// while the certificate still works. And a renewal that has stopped working
// shows weeks before the certificate runs out, as a window that has gone by.
//
// # What it discloses, and to whom
//
// The question names one certificate, by its issuer's key and its serial, so
// the authority that issued it learns that this address looked at it: what a
// question to its OCSP responder tells it, and no more. Nobody else is asked,
// and only about a certificate for a name the scan may reach, whose chain a
// public root vouches for. RFC 9773 makes the answer public, and expects that
// others than the certificate's owner read it.
//
// # Which authorities
//
// A certificate does not name its authority's ACME service, so the services
// are a short list held here. Another authority's certificate is reported as
// not asked about, never as one whose renewal is not due (R4).
//
// Where each service keeps the answer is read from its directory, as RFC 9773
// has it, and only on the directory's own host.
package renewal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/crl"
	"github.com/denyfirst/porch/internal/display"
	"github.com/denyfirst/porch/internal/safedial"
	"github.com/denyfirst/porch/internal/truststore"
)

// authority is one whose ACME service answers the question.
type authority struct {
	// name is the organisation its certificates name as their issuer.
	name string

	// directory is where its service says what it offers.
	directory string
}

var authorities = []authority{
	{"Let's Encrypt", "https://acme-v02.api.letsencrypt.org/directory"},
	{"Google Trust Services", "https://dv.acme-v02.api.pki.goog/directory"},
}

const (
	// maxAnswer is the largest answer read. A directory is under a kilobyte
	// and a window a hundred bytes.
	maxAnswer = 64 << 10

	// maxExplanation bounds the address an authority gives for its reasons.
	maxExplanation = 300

	defaultTimeout = 5 * time.Second
)

// Answer is what asking established.
type Answer struct {
	// Authority is the issuer whose service was asked, and empty where the
	// certificate's is not one this package knows.
	Authority string

	// Start and End are the window the authority asks for the renewal in, both
	// set or neither.
	Start, End time.Time

	// Explanation is where the authority says why, where it does.
	Explanation string

	// Reason says why nothing was established, in this project's own words.
	Reason string
}

// Fetcher asks. The zero value is usable and reaches the network through
// safedial.
type Fetcher struct {
	// Dial opens the connection. Nil selects safedial.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// Roots is the trust store for the services. Nil means the system store,
	// resolved explicitly (R7).
	Roots *x509.CertPool

	// Timeout bounds the two requests together. Zero means five seconds.
	Timeout time.Duration
}

// Check asks the authority of leaf when it should be renewed.
//
// The caller has verified the chain against public roots: a certificate
// somebody signed for themselves can name any issuer it likes.
func (f *Fetcher) Check(ctx context.Context, leaf *x509.Certificate, now time.Time) Answer {
	if leaf == nil {
		return Answer{Reason: "no certificate was read"}
	}
	from, ok := issuedBy(leaf)
	if !ok {
		return Answer{Reason: "this check asks " + Known() + ", and neither issued it"}
	}
	out := Answer{Authority: from.name}
	if now.After(leaf.NotAfter) {
		// RFC 9773 section 4.3: never after it has expired.
		out.Reason = "the certificate has expired"
		return out
	}
	id, ok := identifier(leaf)
	if !ok {
		out.Reason = "the certificate does not name its issuer's key"
		return out
	}

	ctx, cancel := context.WithTimeout(ctx, f.timeout())
	defer cancel()
	client := f.client()
	defer client.CloseIdleConnections()

	var offers struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if reason := get(ctx, client, from.directory, &offers); reason != "" {
		out.Reason = reason
		return out
	}
	if offers.RenewalInfo == "" {
		out.Reason = "its authority does not offer one"
		return out
	}
	address, ok := question(from.directory, offers.RenewalInfo, id)
	if !ok {
		out.Reason = "its authority keeps the answer at an address this does not ask"
		return out
	}

	var info struct {
		Window struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		Explanation string `json:"explanationURL"`
	}
	if reason := get(ctx, client, address, &info); reason != "" {
		out.Reason = reason
		return out
	}
	// Section 4.2: a window that ends before it starts is to be read as no
	// answer at all. So is one with a date missing, which reads as year one.
	if info.Window.Start.IsZero() || !info.Window.End.After(info.Window.Start) {
		out.Reason = "its authority answered with no window"
		return out
	}
	out.Start, out.End = info.Window.Start.UTC(), info.Window.End.UTC()
	out.Explanation = explanation(info.Explanation)
	return out
}

// Known lists the authorities this package asks.
func Known() string {
	names := make([]string, len(authorities))
	for i, a := range authorities {
		names[i] = a.name
	}
	return strings.Join(names, " and ")
}

// issuedBy is the authority the certificate names as its issuer.
func issuedBy(leaf *x509.Certificate) (authority, bool) {
	for _, organisation := range leaf.Issuer.Organization {
		for _, a := range authorities {
			if organisation == a.name {
				return a, true
			}
		}
	}
	return authority{}, false
}

// identifier is what RFC 9773 section 4.1 names a certificate by: the key
// identifier of its issuer and its own serial, each as base64url without
// padding. The serial is written as DER writes it, so one whose first bit is
// set has a zero byte before it.
func identifier(leaf *x509.Certificate) (string, bool) {
	if len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return "", false
	}
	serial := leaf.SerialNumber.Bytes()
	if serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...)
	}
	b64 := base64.RawURLEncoding
	return b64.EncodeToString(leaf.AuthorityKeyId) + "." + b64.EncodeToString(serial), true
}

// question is the address to ask about one certificate. Only on the host the
// directory was read from: the list of who may be asked is this package's, and
// an answer does not add to it.
func question(directory, renewalInfo, id string) (string, bool) {
	from, err := url.Parse(directory)
	if err != nil {
		return "", false
	}
	to, err := url.Parse(renewalInfo)
	if err != nil || to.Scheme != "https" || to.Host != from.Host || to.User != nil {
		return "", false
	}
	// #nosec G125 -- two base64url words and a dot, which hold no slash
	return to.JoinPath(id).String(), true
}

// explanation is the address an authority gives for its reasons, as it may be
// shown: a web address of ordinary length, and nothing that acts on a display.
func explanation(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(raw) > maxExplanation {
		return ""
	}
	return display.Mark(raw)
}

// get reads one JSON answer into into, or says why it could not.
func get(ctx context.Context, client *http.Client, address string, into any) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "its authority's address could not be asked"
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", crl.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return "its authority could not be reached"
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "its authority does not know this certificate"
	default:
		return "its authority did not answer"
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return "its authority's answer could not be read"
	}
	if len(body) > maxAnswer {
		return "its authority's answer is larger than this reads"
	}
	if json.Unmarshal(body, into) != nil {
		return "its authority's answer could not be read"
	}
	return ""
}

func (f *Fetcher) timeout() time.Duration {
	if f.Timeout <= 0 {
		return defaultTimeout
	}
	return f.Timeout
}

func (f *Fetcher) client() *http.Client {
	dial := f.Dial
	if dial == nil {
		d := &safedial.Dialer{Timeout: f.timeout(), AllowedPorts: []string{"443"}}
		dial = d.DialContext
	}
	roots, _ := truststore.Resolve(f.Roots)

	return &http.Client{
		// A redirect would be asked wherever the answer says, and the list of
		// who may be asked is this package's.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:         dial,
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			MaxIdleConns:        1,
			IdleConnTimeout:     5 * time.Second,
			TLSHandshakeTimeout: f.timeout(),
		},
	}
}
