//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/inside"
	"github.com/denyfirst/porch/internal/vault"
)

// kept is History with reports checked from the operator's network: Transport
// and SSH of an address, Reach of a name, and what the internet saw of a
// public name, which is no host on the network.
func kept() *history {
	return &history{
		entries: []vault.Entry{
			{ID: "1", Check: "tls", Target: "10.0.10.20", From: "network", Date: "2026-12-01", Seq: 1},
			{ID: "2", Check: "ssh", Target: "10.0.10.20", From: "network", Date: "2026-12-01", Seq: 2},
			{ID: "3", Check: "web", Target: "intranet.corp", From: "network", Date: "2026-12-01", Seq: 3},
			{ID: "4", Check: "tls", Target: "public.example", Date: "2026-12-01", Seq: 4},
			{ID: "5", Check: "names", Target: "10.0.10.30", From: "network", Date: "2026-12-01", Seq: 5},
		},
		reports: map[string][]byte{
			"1": []byte(clean), "2": []byte(clean), "3": []byte(clean), "4": []byte(clean),
		},
	}
}

// Watch checks a host on the operator's network only where it was chosen,
// and only while internal mode is on: from the network, as the page asks a
// check from the network, with the checks a report from the network is kept
// about for it and no other. The page is offered each such host, with those
// checks; a host nothing here checked from the network cannot be chosen, nor
// a range, and none can be turned on while internal mode is off, while one
// can always be turned off.
func TestWatchChecksAHostOnYourNetworkOnlyWhereChosen(t *testing.T) {
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	n := &network{on: true}
	s := newService(t, a, nil, kept(), nil)
	s.Network = n

	want := []Host{
		{Name: "10.0.10.20", Checks: []string{"tls", "ssh"}},
		{Name: "intranet.corp", Checks: []string{"web"}},
	}
	internal, got := s.hosts()
	if !internal || !slices.EqualFunc(got, want, func(a, b Host) bool {
		return a.Name == b.Name && a.On == b.On && slices.Equal(a.Checks, b.Checks)
	}) {
		t.Fatalf("the page is offered %v %+v, want %+v", internal, got, want)
	}
	if res := s.run(context.Background()); res.Checks != 0 || res.Hosts != 0 || len(a.asked) != 0 {
		t.Fatalf("nothing chosen, and a run asked %+v", a.asked)
	}

	for _, refused := range []string{"public.example", "10.0.10.30", "10.0.10.0/24", "10.0.10.21"} {
		if err := s.WatchHost(refused, true); !errors.Is(err, ErrHostNotOffered) {
			t.Errorf("choosing %s: %v, want ErrHostNotOffered", refused, err)
		}
	}
	if err := s.WatchHost(" 10.0.10.20 ", true); err != nil {
		t.Fatal(err)
	}
	res := s.run(context.Background())
	var asks []string
	for _, q := range a.asked {
		if q.method != http.MethodPost || q.contentType != "application/json" || q.remote != "watch" {
			t.Errorf("asked %+v, not as the page asks", q)
		}
		asks = append(asks, q.path+" "+q.target+" "+q.from)
	}
	if strings.Join(asks, ",") != "/api/v1/tls/scan 10.0.10.20 network,/api/v1/ssh/scan 10.0.10.20 network" {
		t.Errorf("with one host chosen a run asked %v", asks)
	}
	if res.Hosts != 1 || res.Domains != 0 || res.Checks != 2 || res.NotRun != 0 {
		t.Errorf("a run of one host made %+v", res)
	}

	// A domain and a host: the domain from the internet, the host from the
	// network, each with its own checks.
	a.asked = nil
	s.Domains = domains{{Name: "example.org"}}
	s.run(context.Background())
	asks = nil
	for _, q := range a.asked {
		asks = append(asks, strings.TrimSuffix(strings.TrimPrefix(q.path, "/api/v1/"), "/scan")+" "+q.target+" "+q.from)
	}
	if strings.Join(asks, ",") != "tls example.org ,web example.org ,mail example.org ,dns example.org ,tls 10.0.10.20 network,ssh 10.0.10.20 network" {
		t.Errorf("a run of a domain and a host asked %v", asks)
	}

	// Internal mode off: nothing on the network is asked or turned on, and
	// a host chosen can still be turned off.
	a.asked = nil
	s.Domains = domains(nil)
	n.on = false
	if res := s.run(context.Background()); len(a.asked) != 0 || res.Hosts != 0 {
		t.Errorf("internal mode off, and a run asked %+v", a.asked)
	}
	if err := s.WatchHost("intranet.corp", true); !errors.Is(err, ErrInternalOff) {
		t.Errorf("turning a host on while internal mode is off: %v", err)
	}
	page := s.page()
	if page.Internal || len(page.Hosts) != 2 || !page.Hosts[0].On || page.Hosts[1].On {
		t.Errorf("the page is told %v %+v", page.Internal, page.Hosts)
	}
	if err := s.WatchHost("10.0.10.20", false); err != nil {
		t.Errorf("turning a host off while internal mode is off: %v", err)
	}
	if strings.Join(n.set, ",") != "10.0.10.20 true,10.0.10.20 false" {
		t.Errorf("internal mode was asked to change %v", n.set)
	}

	// Without internal mode nothing on a network is offered or asked.
	none := newService(t, a, nil, kept(), nil)
	if internal, hosts := none.hosts(); internal || len(hosts) != 0 {
		t.Errorf("without internal mode the page is offered %+v", hosts)
	}
	if err := none.WatchHost("10.0.10.20", true); !errors.Is(err, ErrHostNotOffered) {
		t.Errorf("without internal mode a host was chosen: %v", err)
	}
}

// A host on the network is compared only with what was seen of it from the
// network, never with what the internet saw of the same name; and the
// message about it counts it and names neither the host nor its address,
// since the message leaves the network to say it.
func TestAHostOnYourNetworkIsComparedWithYourNetworkAndNeverNamed(t *testing.T) {
	h := &history{
		entries: []vault.Entry{
			{ID: "outside", Check: "tls", Target: "intranet.example.org", Date: "2026-12-02", Seq: 2},
			{ID: "inside", Check: "tls", Target: "intranet.example.org", From: "network", Date: "2026-12-01", Seq: 1},
		},
		reports: map[string][]byte{
			"outside": []byte(report("strong")),
			"inside":  []byte(report("weak", "tls.old|An old version")),
		},
	}
	found := []string{"tls.old|An old version"}
	a := &api{reply: func(string, string) (int, string) { return 200, report("weak", found...) }}
	ch := &said{}
	s := newService(t, a, nil, h, ch)
	s.Network = &network{on: true, hosts: []string{"intranet.example.org"}}

	if res := s.run(context.Background()); res.Things != 0 || len(ch.all()) != 0 {
		t.Fatalf("against the report from the network nothing is new, and a run counted %+v", res)
	}

	found = append(found, "ssh.weak|A weak cipher")
	res := s.run(context.Background())
	if res.Things != 1 || res.HostsWithThings != 1 || res.WithThings != 0 {
		t.Fatalf("a new finding on a host made %+v", res)
	}
	texts := ch.all()
	if len(texts) != 1 || texts[0] != MessageFound(1, 0, 1) || texts[0] != "porch: 1 thing to look at on 1 host on your network. Sign in to read it." {
		t.Fatalf("sent %q", texts)
	}
	for _, never := range []string{"intranet", "example", "10.", "tls", "ssh", "cipher", "weak", ".org"} {
		if strings.Contains(texts[0], never) {
			t.Errorf("the message carries %q", never)
		}
	}
	for got, want := range map[string]string{
		MessageFound(3, 1, 1): "porch: 3 things to look at on 1 domain and 1 host on your network. Sign in to read them.",
		MessageFound(2, 2, 0): "porch: 2 things to look at on 2 domains. Sign in to read them.",
		MessageFound(4, 0, 2): "porch: 4 things to look at on 2 hosts on your network. Sign in to read them.",
		MessageQuiet(3, 2):    "porch: a week of watching 3 domains and 2 hosts on your network, and nothing new to look at.",
		MessageQuiet(0, 1):    "porch: a week of watching 1 host on your network, and nothing new to look at.",
		MessageQuiet(1, 0):    "porch: a week of watching 1 domain, and nothing new to look at.",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}

	// A host internal mode cannot locate today, or one now outside the
	// ranges, is a check that could not run, not a thing to look at.
	a.reply = func(string, string) (int, string) {
		return 403, `{"error":{"code":"outside_your_network","message":"intranet.example.org has no address internal mode may reach"}}`
	}
	if res := s.run(context.Background()); res.NotRun != 1 || res.Things != 0 {
		t.Errorf("a host that could not be located made %+v", res)
	}
}

// After a restart Watch says how many hosts on the network its last run
// checked, beside the domains, and the file it keeps that in names none.
func TestARestartRemembersHowManyHostsWereCheckedAndNotWhich(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch.json")
	a := &api{reply: func(string, string) (int, string) { return 200, clean }}
	s := newService(t, a, domains{{Name: "example.org"}}, kept(), nil)
	s.Settings = &Settings{Path: path}
	if err := s.Settings.Load(); err != nil {
		t.Fatal(err)
	}
	s.Network = &network{on: true, hosts: []string{"10.0.10.20", "intranet.corp"}}
	s.run(context.Background())

	again := &Settings{Path: path}
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	restarted := &Service{Settings: again}
	last := restarted.State().Last
	if last == nil || !last.Remembered || last.Domains != 1 || last.Hosts != 2 || last.Checks != 7 {
		t.Errorf("after a restart the page is told %+v", last)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{"10.0.10.20", "intranet", "corp", "example"} {
		if strings.Contains(string(raw), never) {
			t.Errorf("the settings file carries %q", never)
		}
	}
}

// A host is chosen only from this installation's own page, one host and on
// or off, and the page is told whether internal mode is on and which hosts
// it offers.
func TestAHostOnYourNetworkIsChosenOnlyFromThisPage(t *testing.T) {
	n := &network{on: true}
	s := newService(t, &api{}, nil, kept(), nil)
	s.Network = n
	h := s.Handler()
	ask := func(site, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/watch/hosts", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	code := func(w *httptest.ResponseRecorder) string {
		var r struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		return r.Error.Code
	}

	if w := ask("cross-site", `{"host":"10.0.10.20","on":true}`); w.Code != http.StatusForbidden || len(n.set) != 0 {
		t.Errorf("another site's choice answered %d", w.Code)
	}
	for _, bad := range []string{`{"on":true}`, `{"host":"10.0.10.20"}`, `{"host":"10.0.10.20","on":true,"name":"x"}`, `{"host":["10.0.10.20"],"on":true}`} {
		if w := ask("same-origin", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s answered %d", bad, w.Code)
		}
	}
	if w := ask("same-origin", `{"host":"10.0.10.0/24","on":true}`); w.Code != http.StatusNotFound || code(w) != "not_offered" {
		t.Errorf("a range answered %d %s", w.Code, code(w))
	}
	w := ask("same-origin", `{"host":"10.0.10.20","on":true}`)
	var page struct {
		Internal bool `json:"internal"`
		Hosts    []struct {
			Name   string   `json:"name"`
			On     bool     `json:"on"`
			Checks []string `json:"checks"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != http.StatusOK {
		t.Fatalf("the page's own choice answered %d %s", w.Code, w.Body)
	}
	if !page.Internal || len(page.Hosts) != 2 || page.Hosts[0].Name != "10.0.10.20" || !page.Hosts[0].On ||
		strings.Join(page.Hosts[0].Checks, ",") != "tls,ssh" {
		t.Errorf("the page is told %+v", page)
	}

	n.on = false
	if w := ask("same-origin", `{"host":"intranet.corp","on":true}`); w.Code != http.StatusConflict || code(w) != "internal_off" {
		t.Errorf("a host turned on while internal mode is off answered %d %s", w.Code, code(w))
	}
	n.on = true
	n.refuses = inside.ErrTooManyHosts
	if w := ask("same-origin", `{"host":"intranet.corp","on":true}`); w.Code != http.StatusBadRequest || code(w) != "too_many" {
		t.Errorf("a host more than the bound answered %d %s", w.Code, code(w))
	}
}
