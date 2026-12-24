package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/access"
	"github.com/denyfirst/porch/internal/httpapi"
	"github.com/denyfirst/porch/internal/web"
)

// The guard and the gate together, as run() puts them, behind a proxy.
//
// The two are told apart by nothing a caller can write: a password is taken
// from the proxy over HTTPS and from nobody who merely says so, and what one
// visitor spends on guessing is not taken from another. Until 2026-12-24 a
// proxy that wrote localhost for the name was the only way in, and everybody
// behind it shared five guesses.
func TestBehindAProxyEachVisitorSignsInAsThemselves(t *testing.T) {
	const code, password = "abcd-efgh-jkmn-pqrs", "correct horse battery staple"
	gate := access.NewGate(filepath.Join(t.TempDir(), "access"), web.PublicPaths())
	gate.AwaitSetup(code, time.Now().Add(access.SetupLife))
	own, err := httpapi.NewOwnName("porch.home.lan", "172.18.0.2")
	if err != nil {
		t.Fatal(err)
	}
	api := httpapi.New(nil, httpapi.Limits{}, nil)
	api.AnswerTo(own)
	service := api.GuardHost(gate.Wrap(http.NotFoundHandler()))

	setUp := func(peer, visitor, proto, code string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/setup",
			strings.NewReader(`{"code":"`+code+`","password":"`+password+`"}`))
		r.Host, r.RemoteAddr = "porch.home.lan", peer+":41000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-Forwarded-For", visitor)
		r.Header.Set("X-Forwarded-Proto", proto)
		w := httptest.NewRecorder()
		service.ServeHTTP(w, r)
		return w
	}
	const proxy = "172.18.0.2"

	guesses := 0
	for ; guesses < 50; guesses++ {
		// A new address of the visitor's own invention each time, before the
		// one the proxy adds.
		w := setUp(proxy, netip.AddrFrom4([4]byte{10, 0, 0, byte(guesses)}).String()+", 192.168.1.50", "https", "wrong")
		if w.Code == http.StatusTooManyRequests {
			break
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("a guess through the proxy is answered %d: %s", w.Code, w.Body)
		}
	}
	if guesses == 0 || guesses >= 50 {
		t.Fatalf("a visitor who writes a new address before each guess has %d of them", guesses)
	}
	if w := setUp(proxy, "192.168.1.51", "https", "wrong"); w.Code != http.StatusUnauthorized {
		t.Errorf("another visitor pays for the first one's guesses: %d", w.Code)
	}

	if w := setUp(proxy, "192.168.1.52", "http", code); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("a password that reached the proxy over plain HTTP is answered %d", w.Code)
	}
	if w := setUp("172.18.0.3", "192.168.1.52", "https", code); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("another container that says what the proxy says is answered %d", w.Code)
	}
	w := setUp(proxy, "192.168.1.52", "https", code)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the first password through the proxy is answered %d: %s", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || cookies[0].Name != access.CookieName {
		t.Errorf("setting up through the proxy does not sign in: %v", cookies)
	}
}

// A mistake in the name or the proxy stops the start before a secret is written
// or a setup code printed: the code would be for a service that never ran.
func TestAMistakeInTheOwnNameStopsBeforeAnythingIsWritten(t *testing.T) {
	source := repoFile(t, "cmd/porchd/main.go")
	read := strings.Index(source, "httpapi.NewOwnName(*ownName, *ownProxy)")
	for _, writes := range []string{"createSecret(*verifySecretFile)", "prepareAccess(*accessFile"} {
		if at := strings.Index(source, writes); read < 0 || at < 0 || at < read {
			t.Errorf("run() calls %s before it has read -name and -proxy", writes)
		}
	}
}

// Every step the guide gives for a proxy is one this service reads: the
// settings it writes, the lines it says to look for in the log, the codes it
// explains, and the port it sends the proxy to.
func TestTheGuidesProxyStepsAreWhatTheServiceReads(t *testing.T) {
	guide := repoFile(t, "docs/self-host.md")
	from, to := strings.Index(guide, "### Behind a reverse proxy\n"), strings.Index(guide, "### A public address, with a certificate\n")
	if from < 0 || to < from {
		t.Fatal("the guide has no section for a reverse proxy")
	}
	section := guide[from:to]
	said := strings.Join(strings.Fields(section), " ")

	settings := regexp.MustCompile(`PORCH_NAME=(\S+?)\\nPORCH_PROXY=(\S+?)\\n' >> \.env`).FindAllStringSubmatch(section, -1)
	if len(settings) != 2 {
		t.Fatalf("the guide writes the two settings %d times: for a proxy in a container, and for one on the server", len(settings))
	}
	for _, s := range settings {
		own, err := httpapi.NewOwnName(s[1], s[2])
		if err != nil {
			t.Errorf("the guide writes PORCH_NAME=%s PORCH_PROXY=%s, which is refused: %v", s[1], s[2], err)
			continue
		}
		if _, err := netip.ParseAddr(s[2]); err != nil {
			continue
		}
		if line := own.Standing(t.Context()); !strings.HasPrefix(line, "answers to https://"+s[1]+" through the proxy at ") {
			t.Errorf("the log says %q, and the guide tells its reader to look for something else", line)
		}
		if !strings.Contains(section, "gateway: "+s[2]+"\n") {
			t.Errorf("the guide names the proxy %s, which is not the gateway it fixes", s[2])
		}
	}
	for _, line := range []string{"answers to https://porch.home.lan through the proxy at", "has no address this installation can see"} {
		if !strings.Contains(said, line) {
			t.Errorf("the guide no longer says to look for %q", line)
		}
	}
	if !strings.Contains(repoFile(t, "internal/httpapi/ownname.go"), "has no address this installation can see") {
		t.Error("the log no longer says what the guide tells its reader to look for")
	}

	source := repoFile(t, "internal/httpapi/host.go")
	for _, code := range []string{"host_not_served", "not_through_proxy", "not_over_https"} {
		if !strings.Contains(section, "| `"+code+"` |") || !strings.Contains(source, `"`+code+`"`) {
			t.Errorf("the guide and the service do not both know %q", code)
		}
	}

	compose := repoFile(t, "docker-compose.yml")
	for _, line := range []string{`      - "-name=${PORCH_NAME:-}"` + "\n", `      - "-proxy=${PORCH_PROXY:-}"` + "\n"} {
		if !strings.Contains(compose, line) || !strings.Contains(section, line) {
			t.Errorf("the compose file and the guide do not both have %q", strings.TrimSpace(line))
		}
	}
	if !strings.Contains(compose, `"0.0.0.0:8080"`) || strings.Count(section, "porch:8080") != 2 ||
		!strings.Contains(section, "loadbalancer.server.port=8080") || !strings.Contains(section, "| Forward Port | `8080` |") {
		t.Error("the guide sends a proxy to another port than the one the compose file listens on")
	}
}
