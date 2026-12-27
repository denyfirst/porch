package renewal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

// TestTheCertificateIsNamedAsTheStandardNamesIt uses the worked example of
// RFC 9773, section 4.1.
func TestTheCertificateIsNamedAsTheStandardNamesIt(t *testing.T) {
	key, err := hex.DecodeString("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := new(big.Int).SetString("87654321", 16)
	id, ok := identifier(&x509.Certificate{AuthorityKeyId: key, SerialNumber: serial})
	if !ok || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Errorf("the example reads %q", id)
	}
	// A serial whose first bit is clear has nothing put before it.
	if id, _ := identifier(&x509.Certificate{AuthorityKeyId: key, SerialNumber: big.NewInt(0x7f01)}); id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.fwE" {
		t.Errorf("a serial that needs no zero reads %q", id)
	}
	for what, leaf := range map[string]*x509.Certificate{
		"no issuer key": {SerialNumber: serial},
		"no serial":     {AuthorityKeyId: key},
		"a serial of 0": {AuthorityKeyId: key, SerialNumber: new(big.Int)},
	} {
		if id, ok := identifier(leaf); ok {
			t.Errorf("%s: named as %q", what, id)
		}
	}
}

const (
	letsEncrypt = "acme-v02.api.letsencrypt.org"
	directory   = `{"newOrder":"https://` + letsEncrypt + `/acme/new-order","renewalInfo":"https://` + letsEncrypt + `/acme/renewal-info"}`
	window      = `{"suggestedWindow":{"start":"2027-01-10T04:00:00Z","end":"2027-01-11T22:00:00Z"}}`
)

// service is an authority's ACME service: what it answers by path, and what
// it was asked.
type service struct {
	answers map[string]http.HandlerFunc
	asked   []string
	dialled []string
	agents  []string
}

func says(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

func code(n int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(n) }
}

// fetcher reaches the service whatever name it dials, over TLS the service's
// own authority signed for the names in the list.
func (s *service) fetcher(t *testing.T) *Fetcher {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ACME test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		DNSNames: []string{letsEncrypt, "dv.acme-v02.api.pki.goog", "elsewhere.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	own, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(own)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.asked = append(s.asked, r.Method+" "+r.Host+r.URL.RequestURI())
		s.agents = append(s.agents, r.UserAgent())
		if answer := s.answers[r.URL.Path]; answer != nil {
			answer(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	address := strings.TrimPrefix(srv.URL, "https://")
	return &Fetcher{Roots: roots, Timeout: 3 * time.Second, Dial: func(ctx context.Context, network, to string) (net.Conn, error) {
		s.dialled = append(s.dialled, to)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
}

func leaf(organisation string) *x509.Certificate {
	return &x509.Certificate{
		Issuer:         pkix.Name{Organization: []string{organisation}, CommonName: "E7"},
		AuthorityKeyId: []byte{1, 2, 3}, SerialNumber: big.NewInt(0x0403),
		NotAfter: time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC),
	}
}

var now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

const about = "/acme/renewal-info/AQID.BAM"

// The authority that issued the certificate is asked where it says it keeps
// the answer, about that certificate, in two requests and no more.
func TestTheAuthorityIsAskedWhereItSaysItAnswers(t *testing.T) {
	s := &service{answers: map[string]http.HandlerFunc{
		"/directory": says(directory),
		about:        says(`{"suggestedWindow":{"start":"2027-01-10T06:00:00+02:00","end":"2027-01-11T22:00:00Z"},"explanationURL":"https://example.org/why"}`),
	}}
	got := s.fetcher(t).Check(context.Background(), leaf("Let's Encrypt"), now)
	want := Answer{
		Authority: "Let's Encrypt", Explanation: "https://example.org/why",
		Start: time.Date(2027, 1, 10, 4, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 11, 22, 0, 0, 0, time.UTC),
	}
	if got != want {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if asked := strings.Join(s.asked, "\n"); asked != "GET "+letsEncrypt+"/directory\nGET "+letsEncrypt+about {
		t.Errorf("asked\n%s", asked)
	}
	for _, to := range s.dialled {
		if to != letsEncrypt+":443" {
			t.Errorf("dialled %s", to)
		}
	}
	for _, agent := range s.agents {
		if !strings.HasPrefix(agent, "porch/") {
			t.Errorf("the request names itself %q", agent)
		}
	}

	google := &service{answers: map[string]http.HandlerFunc{
		"/directory":             says(`{"renewalInfo":"https://dv.acme-v02.api.pki.goog/renewal-info"}`),
		"/renewal-info/AQID.BAM": says(window),
	}}
	if got := google.fetcher(t).Check(context.Background(), leaf("Google Trust Services"), now); got.Authority != "Google Trust Services" || got.Reason != "" || got.End.IsZero() {
		t.Errorf("the other authority reads %+v", got)
	}
}

// Whatever is not a window says why, and is never one.
func TestAnAnswerThatIsNoWindowIsNotOne(t *testing.T) {
	page := func(info http.HandlerFunc) map[string]http.HandlerFunc {
		return map[string]http.HandlerFunc{"/directory": says(directory), about: info}
	}
	at := func(address string) map[string]http.HandlerFunc {
		return map[string]http.HandlerFunc{"/directory": says(`{"renewalInfo":"` + address + `"}`), about: says(window), "/x/AQID.BAM": says(window)}
	}
	for _, c := range []struct {
		name    string
		answers map[string]http.HandlerFunc
		reason  string
		asked   int
	}{
		{"no service offered", map[string]http.HandlerFunc{"/directory": says(`{"newOrder":"https://x/"}`)}, "does not offer one", 1},
		{"no directory", nil, "does not know", 1},
		{"a directory that fails", map[string]http.HandlerFunc{"/directory": code(500)}, "did not answer", 1},
		{"another host", at("https://elsewhere.example/acme/renewal-info"), "at an address this does not ask", 1},
		{"another port", at("https://" + letsEncrypt + ":8443/acme/renewal-info"), "at an address this does not ask", 1},
		{"in the clear", at("http://" + letsEncrypt + "/acme/renewal-info"), "at an address this does not ask", 1},
		{"with a password", at("https://a:b@" + letsEncrypt + "/acme/renewal-info"), "at an address this does not ask", 1},
		{"not an address", at("https://%zz/"), "at an address this does not ask", 1},
		{"a certificate it does not know", page(code(404)), "does not know this certificate", 2},
		{"a failure", page(code(503)), "did not answer", 2},
		{"a redirect", page(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/x/AQID.BAM", http.StatusFound) }), "did not answer", 2},
		{"not JSON", page(says("<html>")), "could not be read", 2},
		{"more than it reads", page(says(window + strings.Repeat(" ", maxAnswer))), "larger than this reads", 2},
		{"an empty object", page(says(`{}`)), "no window", 2},
		{"no start", page(says(`{"suggestedWindow":{"end":"2027-01-11T22:00:00Z"}}`)), "no window", 2},
		{"no end", page(says(`{"suggestedWindow":{"start":"2027-01-11T22:00:00Z"}}`)), "no window", 2},
		{"an end before the start", page(says(`{"suggestedWindow":{"start":"2027-01-11T22:00:00Z","end":"2027-01-10T22:00:00Z"}}`)), "no window", 2},
		{"an end at the start", page(says(`{"suggestedWindow":{"start":"2027-01-11T22:00:00Z","end":"2027-01-11T22:00:00Z"}}`)), "no window", 2},
	} {
		s := &service{answers: c.answers}
		got := s.fetcher(t).Check(context.Background(), leaf("Let's Encrypt"), now)
		if !strings.Contains(got.Reason, c.reason) || !got.Start.IsZero() || !got.End.IsZero() {
			t.Errorf("%s reads %+v, want %q", c.name, got, c.reason)
		}
		if len(s.asked) != c.asked {
			t.Errorf("%s: %d requests, want %d: %v", c.name, len(s.asked), c.asked, s.asked)
		}
	}
}

// Nobody is asked about a certificate of another authority, one that names no
// issuer key, or one that has expired (RFC 9773, section 4.3).
func TestNobodyIsAskedWhereThereIsNothingToAsk(t *testing.T) {
	keyless := leaf("Let's Encrypt")
	keyless.AuthorityKeyId = nil
	for _, c := range []struct {
		name   string
		leaf   *x509.Certificate
		now    time.Time
		reason string
	}{
		{"no certificate", nil, now, "no certificate was read"},
		{"another authority", leaf("Example Trust"), now, "this check asks Let's Encrypt and Google Trust Services, and neither issued it"},
		{"a name that holds one of theirs", leaf("Not Let's Encrypt"), now, "neither issued it"},
		{"expired", leaf("Let's Encrypt"), time.Date(2027, 2, 10, 0, 0, 1, 0, time.UTC), "has expired"},
		{"no issuer key", keyless, now, "does not name its issuer's key"},
	} {
		s := &service{}
		got := s.fetcher(t).Check(context.Background(), c.leaf, c.now)
		if !strings.Contains(got.Reason, c.reason) {
			t.Errorf("%s reads %+v", c.name, got)
		}
		if len(s.dialled) != 0 {
			t.Errorf("%s: dialled %v", c.name, s.dialled)
		}
	}
}

// The address an authority gives for its reasons is shown to a person, so it
// is a web address of ordinary length or it is nothing.
func TestTheExplanationIsAWebAddressOrNothing(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.org/incident": "https://example.org/incident",
		"http://example.org/":          "http://example.org/",
		"javascript:alert(1)":          "",
		"ftp://example.org/x":          "",
		"https:///nohost":              "",
		"":                             "",
		"https://example.org/" + strings.Repeat("a", 300): "",
		"https://example.org/\u202egpj.exe":               "https://example.org/\ufffdgpj.exe",
	} {
		if got := explanation(raw); got != want {
			t.Errorf("%q is shown as %q, want %q", raw, got, want)
		}
	}
}

// The services are asked through the guard every other address goes through,
// on the port their directories name.
func TestTheServicesAreReachedThroughTheGuard(t *testing.T) {
	client := (&Fetcher{}).client()
	for _, address := range []string{"https://127.0.0.1/", "https://10.0.0.1/", "https://[::1]/"} {
		_, err := client.Get(address) //nolint:bodyclose // refused before there is one
		if !errors.Is(err, safedial.ErrBlocked) {
			t.Errorf("%s was refused by something other than the guard: %v", address, err)
		}
	}
	// And on no other port, whatever the address.
	if _, err := client.Get("https://192.0.2.1:8443/"); err == nil || !strings.Contains(err.Error(), "port") { //nolint:bodyclose // refused before there is one
		t.Errorf("another port was not refused for being one: %v", err)
	}
	for _, a := range authorities {
		u, err := url.Parse(a.directory)
		if err != nil || u.Scheme != "https" || u.Port() != "" {
			t.Errorf("%s: its directory is %q", a.name, a.directory)
		}
	}
}
