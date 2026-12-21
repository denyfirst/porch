package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/inside"
)

// located is internal mode answering every host with one place to connect,
// or with an error, and recording what it was asked.
type located struct {
	mu     sync.Mutex
	asked  []string
	ports  []string
	at     inside.Located
	err    error
	dialed []string

	// server, where set, is where every dial connects, whatever was asked.
	server string
}

func (l *located) Locate(_ context.Context, host string, ports ...string) (inside.Located, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, host)
	l.ports = ports
	if l.err != nil {
		return inside.Located{}, l.err
	}
	at := l.at
	at.Dial = l
	return at, nil
}

// DialContext records the address dialled, and opens nothing unless the
// test gave a server to connect to.
func (l *located) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	l.mu.Lock()
	l.dialed = append(l.dialed, address)
	server := l.server
	l.mu.Unlock()
	if server == "" {
		return nil, errors.New("connection refused")
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, server)
}

// kept records what the history was given.
type kept struct {
	check, target, from string
	report              []byte
}

func (k *kept) Keep(check, target, from, _, _ string, report []byte) error {
	k.check, k.target, k.from, k.report = check, target, from, report
	return nil
}

func fromNetwork(t *testing.T) (*Server, *located, *kept) {
	t.Helper()
	if demo.Enabled {
		t.Skip("the demonstration has no internal mode; the refusal is held under the tag")
	}
	s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
	l := &located{at: inside.Located{
		Address: netip.MustParseAddr("10.0.0.9"),
		Range:   netip.MustParsePrefix("10.0.0.0/24"),
	}}
	k := &kept{}
	s.UseInternalMode(l)
	s.KeepReports(k)
	return s, l, k
}

func ask(s *Server, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.70:5000"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// A check from the operator's own network names one host (N19): a range is
// refused as one before internal mode is asked anything, and nothing is
// dialled.
func TestACheckFromYourNetworkAsksOneHost(t *testing.T) {
	s, l, _ := fromNetwork(t)
	for _, target := range []string{"10.0.0.0/24", "10.0.0.9/32", "fd12::/64", "intranet.corp/0"} {
		w := ask(s, "/api/v1/ssh/scan", `{"target":"`+target+`","from":"network"}`)
		if errorCode(t, w) != "one_host" {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
	if len(l.asked) != 0 || len(l.dialed) != 0 {
		t.Errorf("a range reached internal mode: asked %v, dialled %v", l.asked, l.dialed)
	}
}

// From the operator's network this installation checks SSH, Transport and
// Reach: Mail and DNS refuse such a request before internal mode is asked,
// and a word other than internet or network is refused rather than read as
// the default. A proof of control is never asked from the network.
func TestOnlySSHTransportAndReachAreCheckedFromYourNetwork(t *testing.T) {
	s, l, _ := fromNetwork(t)
	for _, path := range []string{"/api/v1/mail/scan", "/api/v1/dns/scan"} {
		if w := ask(s, path, `{"target":"10.0.0.9","from":"network"}`); errorCode(t, w) != "not_from_network" {
			t.Errorf("%s from the network: %d %s", path, w.Code, w.Body)
		}
	}
	if w := ask(s, "/api/v1/ssh/scan", `{"target":"10.0.0.9","from":"elsewhere"}`); errorCode(t, w) != "bad_request" {
		t.Errorf("an unknown from: %d %s", w.Code, w.Body)
	}
	if w := ask(s, "/api/v1/verify", `{"target":"10.0.0.9","from":"network"}`); w.Code != http.StatusBadRequest {
		t.Errorf("a proof from the network: %d %s", w.Code, w.Body)
	}
	if len(l.asked) != 0 {
		t.Errorf("internal mode was asked about %v", l.asked)
	}
}

// An SSH check from the operator's network connects to the address internal
// mode located, on port 22, through internal mode's dialer, and to nothing
// else; the report says where it was asked from and in which range, and is
// kept in History like any. Fingerprints are asked of the resolver internal
// mode located the name with (inside.Located.Names), over TCP alone, and of
// nothing else (porch-ssh-v2); a host given by its address has none to ask
// about.
func TestAnSSHCheckFromYourNetworkConnectsOnlyWhereInternalModeSays(t *testing.T) {
	s, l, k := fromNetwork(t)
	var names []string
	l.at.Names = &dnsclient.Client{Server: "10.0.0.53:53", TCP: true,
		Dial: func(_ context.Context, network, address string) (net.Conn, error) {
			names = append(names, network+" "+address)
			return nil, errors.New("connection refused")
		}}
	w := ask(s, "/api/v1/ssh/scan", `{"target":"Intranet.Corp.","from":"network"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("the check: %d %s", w.Code, w.Body)
	}
	if strings.Join(l.asked, " ") != "intranet.corp" || strings.Join(l.ports, " ") != "22" {
		t.Errorf("internal mode was asked about %v on %v", l.asked, l.ports)
	}
	if strings.Join(l.dialed, " ") != "10.0.0.9:22" {
		t.Errorf("dialled %v, want the located address on port 22 alone", l.dialed)
	}

	var got struct {
		Host     string `json:"host"`
		Observed struct {
			From        string `json:"from"`
			Range       string `json:"range"`
			SSHFPRead   bool   `json:"sshfpRead"`
			SSHFPReason string `json:"sshfpReason"`
			Rows        []struct{ Label, Value string }
		} `json:"observed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Host != "intranet.corp" || got.Observed.From != "network" || got.Observed.Range != "10.0.0.0/24" {
		t.Errorf("the report says %+v", got)
	}
	if got.Observed.SSHFPRead || got.Observed.SSHFPReason != "the resolver did not answer the question" ||
		strings.Join(names, " ") != "tcp 10.0.0.53:53" {
		t.Errorf("fingerprints: read %v, %q; your resolver was dialled %v", got.Observed.SSHFPRead, got.Observed.SSHFPReason, names)
	}
	if len(got.Observed.Rows) == 0 || got.Observed.Rows[0].Label != "Checked from" || got.Observed.Rows[0].Value != "your network, inside 10.0.0.0/24" {
		t.Errorf("the first row is %+v", got.Observed.Rows)
	}
	if k.check != "ssh" || k.target != "intranet.corp" || k.from != "network" || !strings.Contains(string(k.report), `"from":"network"`) {
		t.Errorf("History kept %s %s %.80s", k.check, k.target, k.report)
	}

	// By address, internal mode hands over no resolver, and none is asked.
	names, l.at.Names = nil, nil
	w = ask(s, "/api/v1/ssh/scan", `{"target":"10.0.0.9","from":"network"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"sshfpNameless":true`) || len(names) != 0 {
		t.Errorf("by address: %d, nameless %v, resolver dialled %v", w.Code, strings.Contains(w.Body.String(), `"sshfpNameless":true`), names)
	}
}

// A TLS check from the operator's network connects to the address internal
// mode located, on 443 alone, through internal mode's dialer, and to nothing
// else; the report says where it was asked from and in which range, and is
// kept in History like any. A name is handed to internal mode as it was
// written, lower case and without its final dot, and an address as itself.
func TestATLSCheckFromYourNetworkConnectsOnlyWhereInternalModeSays(t *testing.T) {
	s, l, k := fromNetwork(t)
	w := ask(s, "/api/v1/scan", `{"target":"Intranet.Corp.","from":"network"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("the check: %d %s", w.Code, w.Body)
	}
	if strings.Join(l.asked, " ") != "intranet.corp" || strings.Join(l.ports, " ") != "443" {
		t.Errorf("internal mode was asked about %v on %v", l.asked, l.ports)
	}
	if len(l.dialed) == 0 {
		t.Fatal("nothing was dialled through internal mode's dialer")
	}
	for _, a := range l.dialed {
		if a != "10.0.0.9:443" {
			t.Errorf("dialled %s, want the located address on port 443 alone", a)
		}
	}

	var got struct {
		Target string `json:"target"`
		From   string `json:"from"`
		Range  string `json:"range"`
		TLS    struct {
			Notes []struct{ Text string } `json:"notes"`
		} `json:"tls"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Target != "intranet.corp:443" || got.From != "network" || got.Range != "10.0.0.0/24" {
		t.Errorf("the report says %+v", got)
	}
	said := false
	for _, n := range got.TLS.Notes {
		said = said || n.Text == "Checked from your network, at 10.0.0.9, inside 10.0.0.0/24."
	}
	if !said {
		t.Errorf("the notes do not say where it was checked from: %+v", got.TLS.Notes)
	}
	if k.check != "tls" || k.from != "network" || !strings.Contains(string(k.report), `"from":"network"`) {
		t.Errorf("History kept %s %s %.80s", k.check, k.target, k.report)
	}

	l.asked, l.dialed = nil, nil
	if w := ask(s, "/api/v1/scan", `{"target":"fd12::9","from":"network"}`); w.Code != http.StatusOK || strings.Join(l.asked, " ") != "fd12::9" {
		t.Errorf("an address: %d, internal mode asked about %v", w.Code, l.asked)
	}
	if w := ask(s, "/api/v1/scan", `{"target":"intranet.corp:8443","from":"network"}`); errorCode(t, w) != "invalid_target" {
		t.Errorf("a port: %d %s", w.Code, w.Body)
	}
}

// The operator's certificate authority, which internal mode hands over with
// the place it located, is the one the TLS check from the network trusts,
// and the report says that authority vouched.
func TestATLSCheckFromYourNetworkTrustsTheAuthorityInternalModeHandsOver(t *testing.T) {
	s, l, _ := fromNetwork(t)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	l.server = srv.Listener.Addr().String()
	l.at.CA = srv.Certificate()

	w := ask(s, "/api/v1/scan", `{"target":"example.com","from":"network"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("the check: %d %s", w.Code, w.Body)
	}
	var got struct {
		Certificate struct {
			Trusted   bool   `json:"trusted"`
			TrustedBy string `json:"trustedBy"`
		} `json:"certificate"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Certificate.Trusted || got.Certificate.TrustedBy != "your certificate authority" {
		t.Errorf("the certificate reads %+v", got.Certificate)
	}
}

// A Reach check from the operator's network connects to the address internal
// mode located, on 443 and 80, through internal mode's dialer, and to
// nothing else; the report says where it was asked from and in which range,
// and is kept in History like any. A site is read by its name: an address or
// a name of one label is refused before internal mode is asked anything.
func TestAReachCheckFromYourNetworkConnectsOnlyWhereInternalModeSays(t *testing.T) {
	s, l, k := fromNetwork(t)
	w := ask(s, "/api/v1/web/scan", `{"target":"Intranet.Corp.","from":"network"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("the check: %d %s", w.Code, w.Body)
	}
	if strings.Join(l.asked, " ") != "intranet.corp" || strings.Join(l.ports, " ") != "443 80" {
		t.Errorf("internal mode was asked about %v on %v", l.asked, l.ports)
	}
	if !slices.Contains(l.dialed, "10.0.0.9:443") || !slices.Contains(l.dialed, "10.0.0.9:80") {
		t.Errorf("dialled %v, want the located address on 443 and 80", l.dialed)
	}
	for _, a := range l.dialed {
		if a != "10.0.0.9:443" && a != "10.0.0.9:80" {
			t.Errorf("dialled %s", a)
		}
	}

	var got struct {
		Host  string `json:"host"`
		From  string `json:"from"`
		Range string `json:"range"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Host != "intranet.corp" || got.From != "network" || got.Range != "10.0.0.0/24" {
		t.Errorf("the report says %+v", got)
	}
	if k.check != "web" || k.from != "network" || !strings.Contains(string(k.report), `"from":"network"`) {
		t.Errorf("History kept %s %s %.80s", k.check, k.target, k.report)
	}

	l.asked = nil
	for _, target := range []string{"10.0.0.9", "intranet"} {
		if w := ask(s, "/api/v1/web/scan", `{"target":"`+target+`","from":"network"}`); errorCode(t, w) != "invalid_target" {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
	if len(l.asked) != 0 {
		t.Errorf("internal mode was asked about %v", l.asked)
	}
}

// The operator's certificate authority, which internal mode hands over, is
// trusted by the Reach check from the network: a site under it is read over
// HTTPS.
func TestAReachCheckFromYourNetworkTrustsTheAuthorityInternalModeHandsOver(t *testing.T) {
	s, l, _ := fromNetwork(t)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	l.server = srv.Listener.Addr().String()
	l.at.CA = srv.Certificate()

	w := ask(s, "/api/v1/web/scan", `{"target":"example.com","from":"network"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("the check: %d %s", w.Code, w.Body)
	}
	var got struct {
		Observed struct {
			Secure struct {
				Hops []struct {
					Status int `json:"status"`
				} `json:"hops"`
			} `json:"secure"`
		} `json:"observed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if h := got.Observed.Secure.Hops; len(h) == 0 || h[0].Status != http.StatusNotFound {
		t.Errorf("the site under the authority handed over was not read over HTTPS: %s", w.Body)
	}
}

// What the pages are told about which checks can be asked from the network
// is what this service answers: Transport, Reach and SSH, and no other.
func TestThePagesAreToldWhichChecksAnswerFromYourNetwork(t *testing.T) {
	var got []string
	for _, name := range checkNames {
		if FromNetwork(name) {
			got = append(got, name)
		}
	}
	if strings.Join(got, " ") != "tls web ssh" {
		t.Errorf("from the network: %v", got)
	}
	if FromNetwork("names") || FromNetwork("") {
		t.Error("a name that is no check answers from the network")
	}
}
