package httpapi

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// ownName is an installation called porch.home.lan behind a container called
// npm at 172.18.0.2, with a clock the test moves.
func ownName(t *testing.T) (own *OwnName, at *string, now *time.Time, asked *int) {
	t.Helper()
	own, err := NewOwnName("Porch.Home.lan.", "npm")
	if err != nil {
		t.Fatal(err)
	}
	address, clock, count := "172.18.0.2", time.Unix(1_800_000_000, 0), 0
	own.now = func() time.Time { return clock }
	own.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		count++
		if host != "npm." {
			t.Errorf("%q was looked up: only the name itself is, never one made with a search domain", host)
		}
		if address == "" {
			return nil, errors.New("no such container")
		}
		return []netip.Addr{netip.MustParseAddr(address)}, nil
	}
	return own, &address, &clock, &count
}

// What a request is worth behind the guard: whether it got there, over TLS or
// not, and from whom.
func through(t *testing.T, own *OwnName, r *http.Request) (code string, overTLS bool, from string) {
	t.Helper()
	s := New(offlineScanner(), Limits{Burst: 1000, Refill: time.Nanosecond}, nil)
	s.AnswerTo(own)
	w := httptest.NewRecorder()
	s.GuardHost(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		overTLS, from = r.TLS != nil, r.RemoteAddr
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(w, r)
	if w.Code == http.StatusNoContent {
		return "answered", overTLS, from
	}
	if w.Code != http.StatusMisdirectedRequest {
		t.Errorf("a refusal under a name is %d and not 421", w.Code)
	}
	if body := w.Body.String(); strings.Contains(strings.ToLower(body), "home.lan") || strings.Contains(body, "172.") {
		t.Errorf("the refusal repeats a name or an address: %s", body)
	}
	return errorCode(t, w), false, ""
}

func proxied(host, peer string, headers ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host, r.RemoteAddr = host, peer
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

// An installation behind a reverse proxy answers its own name, from its own
// proxy, over HTTPS, and nothing short of all three. Until 2026-12-24 it
// answered 421 to its operator whatever they wrote.
func TestItsOwnNameIsAnsweredThroughItsOwnProxyAlone(t *testing.T) {
	const proxy, https, visitor = "172.18.0.2:41000", "X-Forwarded-Proto", "X-Forwarded-For"
	for _, c := range []struct {
		what, code, from string
		r                *http.Request
	}{
		{"as Nginx Proxy Manager and Traefik send it", "answered", "192.168.1.50:0",
			proxied("porch.home.lan", proxy, https, "https", visitor, "192.168.1.50")},
		{"with the port the browser used", "answered", "192.168.1.50:0",
			proxied("porch.home.lan:8443", proxy, https, "https", visitor, "192.168.1.50")},
		{"in capitals and with the last dot", "answered", "192.168.1.50:0",
			proxied("PORCH.home.lan.", proxy, https, "HTTPS", visitor, "192.168.1.50")},
		{"over a mapped address", "answered", "192.168.1.50:0",
			proxied("porch.home.lan", "[::ffff:172.18.0.2]:41000", https, "https", visitor, "::ffff:192.168.1.50")},
		{"a visitor's own entry before the proxy's", "answered", "192.168.1.50:0",
			proxied("porch.home.lan", proxy, https, "https", visitor, "10.0.0.1, 192.168.1.50")},
		{"a visitor's own line before the proxy's", "answered", "192.168.1.50:0",
			proxied("porch.home.lan", proxy, https, "https", visitor, "10.0.0.1", visitor, "192.168.1.50")},
		{"no visitor named: it counts as the proxy's", "answered", proxy,
			proxied("porch.home.lan", proxy, https, "https")},
		{"nonsense for a visitor: it counts as the proxy's", "answered", proxy,
			proxied("porch.home.lan", proxy, https, "https", visitor, "unknown")},

		{"the browser came over plain HTTP", "not_over_https", "",
			proxied("porch.home.lan", proxy, https, "http", visitor, "192.168.1.50")},
		{"the proxy does not say how it came", "not_over_https", "",
			proxied("porch.home.lan", proxy, visitor, "192.168.1.50")},
		{"https in the visitor's line, http in the proxy's", "not_over_https", "",
			proxied("porch.home.lan", proxy, https, "https", https, "http")},
		{"another container saying what the proxy says", "not_through_proxy", "",
			proxied("porch.home.lan", "172.18.0.3:41000", https, "https", visitor, "192.168.1.50")},
		{"a machine on the network", "not_through_proxy", "",
			proxied("porch.home.lan", "192.168.1.50:41000", https, "https")},
		{"another name through the proxy", "host_not_served", "",
			proxied("rebound.example", proxy, https, "https", visitor, "192.168.1.50")},
		{"a name that ends in this one", "host_not_served", "",
			proxied("evil.porch.home.lan", proxy, https, "https")},
	} {
		own, _, _, _ := ownName(t)
		code, overTLS, from := through(t, own, c.r)
		if code != c.code || from != c.from || overTLS != (c.code == "answered") {
			t.Errorf("%s: %s, over TLS %v, from %q; want %s from %q", c.what, code, overTLS, from, c.code, c.from)
		}
	}

	// What needs no proxy is as it was, forged headers or none: the way in
	// through an SSH tunnel, by an address, and over this service's own TLS.
	own, _, _, asked := ownName(t)
	for _, host := range []string{"localhost:8080", "192.168.1.10:8080"} {
		code, overTLS, from := through(t, own, proxied(host, proxy, https, "https", visitor, "10.0.0.1"))
		if code != "answered" || overTLS || from != proxy {
			t.Errorf("Host %s: %s, over TLS %v, from %q", host, code, overTLS, from)
		}
	}
	if *asked != 0 {
		t.Error("the proxy was looked up for a request that is not under its name")
	}
	direct := proxied("porch.home.lan", "192.168.1.50:41000")
	direct.TLS = &tls.ConnectionState{}
	if code, overTLS, _ := through(t, own, direct); code != "answered" || !overTLS {
		t.Errorf("its own certificate no longer answers its name: %s", code)
	}

	// And TLS between the proxy and this service says nothing about the way
	// the password came to the proxy.
	inside := proxied("porch.home.lan", proxy, https, "http")
	inside.TLS = &tls.ConnectionState{}
	if code, _, _ := through(t, own, inside); code != "not_over_https" {
		t.Errorf("a password over plain HTTP is taken where the proxy speaks TLS behind it: %s", code)
	}
	if code, _, _ := through(t, nil, proxied("porch.home.lan", proxy, https, "https")); code != "host_not_served" {
		t.Errorf("an installation told no name answers one: %s", code)
	}
}

// A container's address goes with the container. The next one to get it is not
// the proxy, whatever it says.
func TestTheProxysOldAddressIsNotTheProxy(t *testing.T) {
	own, at, now, asked := ownName(t)
	from := func(peer string) string {
		code, _, _ := through(t, own, proxied("porch.home.lan", peer+":41000", "X-Forwarded-Proto", "https"))
		return code
	}
	if got := from("172.18.0.2"); got != "answered" {
		t.Fatalf("the proxy is refused: %s", got)
	}
	for range 20 {
		from("172.18.0.9")
	}
	if *asked != 1 {
		t.Errorf("the proxy was looked up %d times for requests at one moment", *asked)
	}

	*at = "172.18.0.4"
	*now = now.Add(proxyKnownFor)
	if old, moved := from("172.18.0.2"), from("172.18.0.4"); old != "not_through_proxy" || moved != "answered" {
		t.Errorf("after the proxy moved: its old address %s, its new one %s", old, moved)
	}
	*at = ""
	*now = now.Add(proxyKnownFor)
	if got := from("172.18.0.4"); got != "not_through_proxy" {
		t.Errorf("a proxy that is gone is still believed: %s", got)
	}
	if said := own.Standing(t.Context()); !strings.Contains(said, "npm has no address") || !strings.Contains(said, "docs/self-host.md") {
		t.Errorf("the start does not say what is missing: %s", said)
	}

	// One of two that is missing is said, beside the one that is there.
	two, err := NewOwnName("porch.home.lan", "caddy, npm")
	if err != nil {
		t.Fatal(err)
	}
	two.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "npm." {
			return nil, errors.New("no such container")
		}
		return []netip.Addr{netip.MustParseAddr("172.18.0.7")}, nil
	}
	if said, want := two.Standing(t.Context()), "answers to https://porch.home.lan through the proxy at 172.18.0.7; "+
		"npm has no address this installation can see"; said != want {
		t.Errorf("one proxy of two is missing, and the start says %q", said)
	}

	// Where both are there, each of them is the proxy.
	both, err := NewOwnName("porch.home.lan", "caddy,npm,172.18.0.40")
	if err != nil {
		t.Fatal(err)
	}
	both.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(map[string]string{"caddy.": "172.18.0.7", "npm.": "172.18.0.8"}[host])}, nil
	}
	for peer, want := range map[string]string{"172.18.0.7": "answered", "172.18.0.8": "answered", "172.18.0.40": "answered", "172.18.0.9": "not_through_proxy"} {
		if code, _, _ := through(t, both, proxied("porch.home.lan", peer+":41000", "X-Forwarded-Proto", "https")); code != want {
			t.Errorf("behind two containers and an address, %s is %s; want %s", peer, code, want)
		}
	}

	// A name that leads outside is no container of this machine's.
	*at = "203.0.113.9"
	*now = now.Add(proxyKnownFor)
	if got := from("203.0.113.9"); got != "not_through_proxy" {
		t.Errorf("a proxy across the internet is believed: %s", got)
	}
}

// A mistake in either setting stops the start and says what to write.
func TestTheOwnNamesSettingsAreReadAtTheStart(t *testing.T) {
	for _, bad := range []struct{ name, proxy, says string }{
		{"porch.home.lan", "", "go together"},
		{"", "npm", "go together"},
		{"https://porch.home.lan", "npm", "no https://"},
		{"porch.home.lan:8443", "npm", "no port"},
		{"porch.home.lan/", "npm", "a name alone"},
		{"192.168.1.10", "npm", "a name alone"},
		{"localhost", "npm", "a name alone"},
		{"*.home.lan", "npm", "a name alone"},
		{"porch..lan", "npm", "a name alone"},
		{"porch.home.lan", "0.0.0.0/0", "more than a proxy"},
		{"porch.home.lan", "172.16.0.0/12", "more than a proxy"},
		{"porch.home.lan", "fd00::/8", "more than a proxy"},
		{"porch.home.lan", "203.0.113.9", "public address"},
		{"porch.home.lan", "npm,2001:db8::1", "public address"},
		{"porch.home.lan", "npm,", "none of them"},
		{"porch.home.lan", "http://npm", "none of them"},
		{"porch.home.lan", "npm:80", "none of them"},
	} {
		if _, err := NewOwnName(bad.name, bad.proxy); err == nil || !strings.Contains(err.Error(), bad.says) {
			t.Errorf("-name %q -proxy %q: %v, which does not say %q", bad.name, bad.proxy, err, bad.says)
		}
	}
	for _, good := range []struct{ name, proxy, says string }{
		{"porch.home.lan", "172.30.87.1", "https://porch.home.lan through the proxy at 172.30.87.1"},
		{"porch", "172.18.0.0/16, 100.64.3.2", "at 172.18.0.0/16, 100.64.3.2"},
		{"porch.home.lan", "127.0.0.1,::1", "at 127.0.0.1, ::1"},
		{"porch.example.com", "fd00:1:2::/48", "at fd00:1:2::/48"},
	} {
		own, err := NewOwnName(good.name, good.proxy)
		if err != nil {
			t.Errorf("-name %q -proxy %q was refused: %v", good.name, good.proxy, err)
		} else if said := own.Standing(t.Context()); !strings.HasSuffix(said, good.says) {
			t.Errorf("-proxy %q: %q does not end in %q", good.proxy, said, good.says)
		}
	}
	for _, container := range []string{"nginx-proxy-manager-app-1", "Reverse_Proxy", "caddy", "traefik.proxy"} {
		if _, err := NewOwnName("porch.home.lan", container); err != nil {
			t.Errorf("the container name %q was refused: %v", container, err)
		}
	}
}
