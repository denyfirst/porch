package inside

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/access"
	"github.com/denyfirst/porch/internal/demo"
)

// fixture is internal mode's settings on a machine at 10.0.0.5/24 and on a
// ULA network, with a confirmation the test answers.
type fixture struct {
	s       *Settings
	h       http.Handler
	asked   []string
	answer  error
	factor  bool
	keyByte byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if demo.Enabled {
		t.Skip("the demonstration has no internal mode; demo_inside_test.go holds it to that")
	}
	f := &fixture{factor: true, keyByte: 7}
	f.s = &Settings{
		Path: filepath.Join(t.TempDir(), "internal.sealed"),
		Key:  func() []byte { return bytes.Repeat([]byte{f.keyByte}, 32) },
		Confirm: func(_ *http.Request, password, code string) error {
			f.asked = append(f.asked, password+"/"+code)
			return f.answer
		},
		FactorOn: func() (bool, error) { return f.factor, nil },
		Networks: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24"), netip.MustParsePrefix("fd12:3456:789a:1::5/64")}, nil
		},
		Today: func() string { return "2026-12-19" },
	}
	f.h = f.s.Handler()
	return f
}

func (f *fixture) send(method, path string, body any, site string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Sec-Fetch-Site", site)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func errorCode(w *httptest.ResponseRecorder) string {
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return body.Error.Code
}

func readView(t *testing.T, w *httptest.ResponseRecorder) view {
	t.Helper()
	var v view
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("not the settings: %d %s", w.Code, w.Body)
	}
	return v
}

// certificate makes a certificate valid from notBefore to notAfter, a
// certificate authority's or not, signed by itself.
func certificate(t *testing.T, ca bool, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example Internal CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Internal mode starts off, with nothing listed, and only a change behind
// the password and a code turns it on (N2): until then the settings say off
// and name no range.
func TestInternalModeStartsOff(t *testing.T) {
	f := newFixture(t)
	st, err := f.s.Load()
	if err != nil || st.On || len(st.Ranges) != 0 {
		t.Fatalf("a new installation's internal mode: %+v, %v", st, err)
	}
	v := readView(t, f.send(http.MethodGet, Path, nil, "same-origin"))
	if v.On || len(v.Ranges) != 0 || v.Resolver != "" || v.CA != nil || !v.Factor {
		t.Errorf("the settings read %+v", v)
	}
}

// A change is the password and a code with the settings (N18): it is saved
// only when both are accepted, and the settings answer with what was kept.
func TestAChangeIsSavedOnlyWithThePasswordAndACode(t *testing.T) {
	f := newFixture(t)
	body := change{Password: "the password", Code: "123456", On: true, Ranges: []string{"10.0.0.0/24", "fd12:3456:789a:1::/64"}, Resolver: "10.0.0.2"}

	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{access.ErrNotConfirmed, http.StatusUnauthorized, "wrong_confirmation"},
		{access.ErrSessionEnded, http.StatusUnauthorized, "signed_out"},
		{access.ErrNeedsFactor, http.StatusConflict, "factor_required"},
		{access.ErrTooMany, http.StatusTooManyRequests, "rate_limited"},
		{access.ErrBusy, http.StatusServiceUnavailable, "busy"},
		{access.ErrSignedOut, http.StatusUnauthorized, "sign_in"},
		{access.ErrCrossSite, http.StatusForbidden, "cross_site"},
		{errors.New("disk"), http.StatusInternalServerError, "unavailable"},
	} {
		f.answer = c.err
		w := f.send(http.MethodPut, Path, body, "same-origin")
		if w.Code != c.status || errorCode(w) != c.code {
			t.Errorf("%v: %d %s, want %d %s", c.err, w.Code, errorCode(w), c.status, c.code)
		}
		if st, _ := f.s.Load(); st.On || len(st.Ranges) != 0 {
			t.Fatalf("a refused change was saved: %+v", st)
		}
	}
	if w := func() *httptest.ResponseRecorder {
		f.answer = access.ErrSessionEnded
		return f.send(http.MethodPut, Path, body, "same-origin")
	}(); !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Error("the session that ended was not told to forget its cookie")
	}

	f.answer = nil
	f.asked = nil
	v := readView(t, f.send(http.MethodPut, Path, body, "same-origin"))
	if len(f.asked) != 1 || f.asked[0] != "the password/123456" {
		t.Errorf("the password and the code were asked as %v", f.asked)
	}
	if !v.On || strings.Join(v.Ranges, " ") != "10.0.0.0/24 fd12:3456:789a:1::/64" || v.Resolver != "10.0.0.2" || v.Changed != "2026-12-19" {
		t.Errorf("the change was kept as %+v", v)
	}
}

// Every setting is checked before the code is asked for, so a range this
// machine cannot reach is said without spending a code, and nothing is
// saved: a range written as an address, a public range, one off this
// machine's networks, one wider than the network it sits in, one on the
// never list, a resolver that is this machine or outside the ranges, the
// mode on with nothing to reach, too many ranges, and a certificate that is
// not one certificate authority's, within its dates.
func TestEverySettingIsCheckedBeforeTheCodeIsSpent(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	ranges := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i * 8)}), 29).String())
		}
		return out
	}
	for _, c := range []struct {
		name string
		body change
		says string
	}{
		{"an address, not a network", change{Ranges: []string{"10.0.0.5/24"}}, "10.0.0.0/24"},
		{"not a range", change{Ranges: []string{"intranet"}}, "not a range"},
		{"a public range", change{Ranges: []string{"8.8.8.0/24"}}, "not a private range"},
		{"off this machine's networks", change{Ranges: []string{"10.1.0.0/24"}}, "directly connected"},
		{"wider than this machine's network", change{Ranges: []string{"10.0.0.0/8"}}, "directly connected"},
		{"on the never list", change{Ranges: []string{"fd00:ec2::254/128"}}, "never list"},
		{"link-local", change{Ranges: []string{"169.254.0.0/16"}}, "not a private range"},
		{"a resolver that is this machine", change{Ranges: []string{"10.0.0.0/24"}, Resolver: "10.0.0.5"}, "own address"},
		{"a resolver outside the ranges", change{Ranges: []string{"10.0.0.0/25"}, Resolver: "10.0.0.200"}, "outside the ranges"},
		{"a resolver that is a name", change{Ranges: []string{"10.0.0.0/24"}, Resolver: "dns.corp"}, "not an address"},
		{"on with nothing to reach", change{On: true}, "needs a range"},
		{"too many ranges", change{Ranges: ranges(MaxRanges + 1)}, "at most"},
		{"not a certificate", change{Ranges: []string{"10.0.0.0/24"}, CA: "hello"}, "PEM"},
		{"not a certificate authority's", change{Ranges: []string{"10.0.0.0/24"}, CA: certificate(t, false, now.Add(-time.Hour), now.Add(time.Hour))}, "not a certificate authority"},
		{"run out", change{Ranges: []string{"10.0.0.0/24"}, CA: certificate(t, true, now.Add(-48*time.Hour), now.Add(-24*time.Hour))}, "not now"},
		{"two certificates", change{Ranges: []string{"10.0.0.0/24"}, CA: certificate(t, true, now.Add(-time.Hour), now.Add(time.Hour)) + certificate(t, true, now.Add(-time.Hour), now.Add(time.Hour))}, "one certificate"},
	} {
		f.asked = nil
		c.body.Password, c.body.Code = "the password", "123456"
		w := f.send(http.MethodPut, Path, c.body, "same-origin")
		var body struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != http.StatusBadRequest || body.Error.Code != "invalid_settings" || !strings.Contains(body.Error.Message, c.says) {
			t.Errorf("%s: %d %s %q, want a refusal saying %q", c.name, w.Code, body.Error.Code, body.Error.Message, c.says)
		}
		if len(f.asked) != 0 {
			t.Errorf("%s: the code was asked for before the settings were read", c.name)
		}
	}
	if st, _ := f.s.Load(); st.On || len(st.Ranges) != 0 {
		t.Errorf("a refused change was saved: %+v", st)
	}
}

// Without the second factor nothing can be changed, and the page is told
// so before any code is asked for.
func TestNoSecondFactorNoInternalMode(t *testing.T) {
	f := newFixture(t)
	f.factor = false
	w := f.send(http.MethodPut, Path, change{Password: "p", Code: "123456", On: true, Ranges: []string{"10.0.0.0/24"}}, "same-origin")
	if w.Code != http.StatusConflict || errorCode(w) != "factor_required" || len(f.asked) != 0 {
		t.Errorf("a change without a second factor: %d %s, asked %v", w.Code, errorCode(w), f.asked)
	}
	if v := readView(t, f.send(http.MethodGet, Path, nil, "same-origin")); v.Factor {
		t.Error("the settings say the second factor is on")
	}
}

// Turning internal mode off takes the session alone, keeps the ranges for
// turning it on again, and is refused from another site's page; turning it
// on again takes the password and a code.
func TestTurningOffNeedsOnlyTheSession(t *testing.T) {
	f := newFixture(t)
	readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "1", On: true, Ranges: []string{"10.0.0.0/24"}}, "same-origin"))
	f.asked = nil

	if w := f.send(http.MethodPost, OffPath, nil, "cross-site"); errorCode(w) != "cross_site" {
		t.Errorf("another site's page turned it off: %d %s", w.Code, w.Body)
	}
	v := readView(t, f.send(http.MethodPost, OffPath, nil, "same-origin"))
	if v.On || strings.Join(v.Ranges, " ") != "10.0.0.0/24" || len(f.asked) != 0 {
		t.Errorf("off: %+v, asked %v", v, f.asked)
	}
	if w := f.send(http.MethodPut, Path, change{On: true, Ranges: []string{"10.0.0.0/24"}}, "cross-site"); errorCode(w) != "cross_site" {
		t.Errorf("another site's page sent a change: %d %s", w.Code, w.Body)
	}
}

// The settings are one file, readable by this user alone, that says nothing
// in the clear and opens under no other key.
func TestTheSettingsAreSealed(t *testing.T) {
	f := newFixture(t)
	ca := certificate(t, true, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	v := readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "1", On: true, Ranges: []string{"10.0.0.0/24"}, Resolver: "10.0.0.2", CA: ca}, "same-origin"))
	if v.CA == nil || !strings.HasPrefix(v.CA.Fingerprint, "SHA-256 ") || v.CA.Subject != "CN=Example Internal CA" {
		t.Errorf("the certificate authority reads %+v", v.CA)
	}
	info, err := os.Stat(f.s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the settings are %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(f.s.Path)
	for _, clear := range []string{"10.0.0", "ranges", "CERTIFICATE", "resolver"} {
		if bytes.Contains(raw, []byte(clear)) {
			t.Errorf("the sealed settings carry %q in the clear", clear)
		}
	}
	f.keyByte = 8
	if _, err := f.s.Load(); err == nil {
		t.Error("the settings opened under another key")
	}
}

// The page is offered each private network this machine sits on that a range
// may be, written as the network itself; a public network, this machine's
// own loopback and link-local are not offered, and nothing is offered where
// the networks cannot be read.
func TestThePageIsOfferedTheNetworksThisMachineSitsOn(t *testing.T) {
	f := newFixture(t)
	f.s.Networks = func() ([]netip.Prefix, error) {
		return []netip.Prefix{
			netip.MustParsePrefix("10.0.0.5/24"), netip.MustParsePrefix("10.0.0.6/24"),
			netip.MustParsePrefix("203.0.113.5/24"), netip.MustParsePrefix("127.0.0.1/8"),
			netip.MustParsePrefix("169.254.10.1/16"), netip.MustParsePrefix("fd12:3456:789a:1::5/64"),
		}, nil
	}
	v := readView(t, f.send(http.MethodGet, Path, nil, "same-origin"))
	if got := strings.Join(v.Networks, " "); got != "10.0.0.0/24 fd12:3456:789a:1::/64" {
		t.Errorf("offered %q", got)
	}

	f.s.Networks = func() ([]netip.Prefix, error) { return nil, errors.New("no interfaces") }
	if v := readView(t, f.send(http.MethodGet, Path, nil, "same-origin")); len(v.Networks) != 0 {
		t.Errorf("offered %v where the networks could not be read", v.Networks)
	}
}

// A change may keep the certificate authority already saved without sending
// it, since the page is shown its fingerprint and never the certificate; a
// change that both keeps one and sends one is refused before the code is
// spent.
func TestAChangeKeepsTheAuthorityWithoutSendingIt(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	ca := certificate(t, true, now.Add(-time.Hour), now.Add(time.Hour))
	first := readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "1", On: true, Ranges: []string{"10.0.0.0/24"}, CA: ca}, "same-origin"))
	if first.CA == nil {
		t.Fatal("the authority was not saved")
	}

	kept := readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "2", On: true, Ranges: []string{"10.0.0.0/25"}, KeepCA: true}, "same-origin"))
	if kept.CA == nil || kept.CA.Fingerprint != first.CA.Fingerprint || strings.Join(kept.Ranges, " ") != "10.0.0.0/25" {
		t.Errorf("kept %+v, want the same authority beside the new range", kept)
	}

	f.asked = nil
	w := f.send(http.MethodPut, Path, change{Password: "p", Code: "3", On: true, Ranges: []string{"10.0.0.0/24"}, CA: ca, KeepCA: true}, "same-origin")
	if errorCode(w) != "invalid_settings" || len(f.asked) != 0 {
		t.Errorf("keeping and sending: %d %s, asked %v", w.Code, w.Body, f.asked)
	}

	removed := readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "4", On: true, Ranges: []string{"10.0.0.0/24"}}, "same-origin"))
	if removed.CA != nil {
		t.Error("a change that neither kept nor sent an authority kept one")
	}
}

// The hosts Watch checks on the network are kept in the same sealed file,
// changed with the session alone and only by SetWatch: one host at a time,
// never a range, at most MaxWatch of them. A change of the settings and
// turning the mode off keep them as they are, and nothing about them is in
// the clear.
func TestTheHostsWatchChecksAreKeptSealedAndBounded(t *testing.T) {
	f := newFixture(t)
	readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "1", On: true, Ranges: []string{"10.0.0.0/24"}}, "same-origin"))
	for _, host := range []string{"10.0.0.20", "Intranet.Corp.", "fd12:3456:789a:1::20"} {
		if err := f.s.SetWatch(host, true); err != nil {
			t.Fatalf("choosing %s: %v", host, err)
		}
	}
	if err := f.s.SetWatch("10.0.0.20", true); err != nil {
		t.Errorf("choosing a host chosen already: %v", err)
	}
	on, hosts, err := f.s.Watched()
	if err != nil || !on || strings.Join(hosts, " ") != "10.0.0.20 fd12:3456:789a:1::20 intranet.corp" {
		t.Fatalf("Watch is told %v %v %v", on, hosts, err)
	}
	raw, _ := os.ReadFile(f.s.Path)
	for _, clear := range []string{"10.0.0", "intranet", "corp", "fd12", "watch"} {
		if bytes.Contains(raw, []byte(clear)) {
			t.Errorf("the sealed settings carry %q in the clear", clear)
		}
	}
	for _, refused := range []string{"10.0.0.0/24", "", "intranet.corp:443", "https://intranet.corp", "intra net", "fe80::1%eth0", ".corp", "a..corp"} {
		if err := f.s.SetWatch(refused, true); err == nil {
			t.Errorf("%q was kept as a host to watch", refused)
		}
	}

	// A change of the settings, and the mode turned off, keep the choice.
	readView(t, f.send(http.MethodPut, Path, change{Password: "p", Code: "1", On: true, Ranges: []string{"10.0.0.0/25"}}, "same-origin"))
	if _, hosts, _ := f.s.Watched(); len(hosts) != 3 {
		t.Errorf("a change of the settings left %v", hosts)
	}
	readView(t, f.send(http.MethodPost, OffPath, nil, "same-origin"))
	if on, hosts, _ := f.s.Watched(); on || len(hosts) != 3 {
		t.Errorf("turned off, Watch is told %v %v", on, hosts)
	}

	if err := f.s.SetWatch("intranet.corp", false); err != nil {
		t.Fatal(err)
	}
	if _, hosts, _ := f.s.Watched(); strings.Join(hosts, " ") != "10.0.0.20 fd12:3456:789a:1::20" {
		t.Errorf("turned off, a host is still watched: %v", hosts)
	}
	for i := 2; i < MaxWatch; i++ {
		if err := f.s.SetWatch(fmt.Sprintf("10.0.0.%d", 100+i), true); err != nil {
			t.Fatalf("host %d: %v", i, err)
		}
	}
	if err := f.s.SetWatch("10.0.0.99", true); !errors.Is(err, ErrTooManyHosts) {
		t.Errorf("a host more than %d: %v", MaxWatch, err)
	}
	if err := f.s.SetWatch("10.0.0.20", false); err != nil {
		t.Errorf("turning one off at the bound: %v", err)
	}

	f.s.Key = func() []byte { return nil }
	if err := f.s.SetWatch("10.0.0.21", true); !errors.Is(err, ErrLocked) {
		t.Errorf("locked, a host was chosen: %v", err)
	}
}

// The page is told whether this service runs in a container, where the
// network it sits on is usually its own link to the machine and not the
// operator's network, so it can say so beside what it offers. Read from the
// files Docker and Podman leave in every container they start.
func TestThePageIsToldWhenItRunsInAContainer(t *testing.T) {
	f := newFixture(t)
	for _, in := range []bool{true, false} {
		f.s.InContainer = func() bool { return in }
		if v := readView(t, f.send(http.MethodGet, Path, nil, "same-origin")); v.Container != in {
			t.Errorf("in a container %t, the page is told %t", in, v.Container)
		}
	}
	if strings.Join(containerMarks, " ") != "/.dockerenv /run/.containerenv" {
		t.Errorf("a container is known by %v", containerMarks)
	}
}
