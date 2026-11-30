package watch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/vault"
)

// ── Fakes ───────────────────────────────────────────────────────────────

type said struct {
	mu    sync.Mutex
	texts []string
	fail  error
}

func (s *said) Name() string { return "Telegram" }

func (s *said) Send(_ context.Context, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.texts = append(s.texts, text)
	return nil
}

func (s *said) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.texts...)
}

type domains []vault.Domain

func (d domains) List() ([]vault.Domain, error) { return d, nil }

type history struct {
	entries []vault.Entry
	reports map[string][]byte
}

func (h *history) List() ([]vault.Entry, vault.Status, error) { return h.entries, vault.Status{}, nil }

func (h *history) Get(id string) (vault.Record, error) {
	for _, e := range h.entries {
		if e.ID == id {
			return vault.Record{Entry: e, Report: h.reports[id]}, nil
		}
	}
	return vault.Record{}, vault.ErrNotFound
}

// asked is one request the API was sent.
type asked struct {
	method, path, contentType, remote, target string
}

// api answers each check with the report reply returns for it, and records
// what it was asked.
type api struct {
	mu    sync.Mutex
	asked []asked
	reply func(check, target string) (int, string)
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Target string `json:"target"`
	}
	_ = json.Unmarshal(body, &req)
	check := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/scan")
	a.mu.Lock()
	a.asked = append(a.asked, asked{r.Method, r.URL.Path, r.Header.Get("Content-Type"), r.RemoteAddr, req.Target})
	a.mu.Unlock()
	status, report := a.reply(check, req.Target)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, report)
}

func newService(t *testing.T, a http.Handler, d domains, h *history, ch Channel) *Service {
	t.Helper()
	s := &Service{
		API:      a,
		Domains:  d,
		History:  h,
		Unlocked: func() bool { return true },
		Settings: &Settings{},
		Spacing:  time.Nanosecond,
	}
	if err := s.Settings.Load(); err != nil {
		t.Fatal(err)
	}
	if ch != nil {
		s.Channels = []Channel{ch}
	}
	return s
}

const clean = `{"verdict":"strong","policy":"porch-tls-v9","findings":[]}`

func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
