//go:build demo

package inside

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// The demonstration has no internal mode at all (N6): its settings neither
// read nor save, and every path of theirs is not there.
func TestTheDemonstrationHasNoInternalSettings(t *testing.T) {
	asked := 0
	s := &Settings{
		Path:     filepath.Join(t.TempDir(), "internal.sealed"),
		Key:      func() []byte { return bytes.Repeat([]byte{7}, 32) },
		Confirm:  func(*http.Request, string, string) error { asked++; return nil },
		FactorOn: func() (bool, error) { return true, nil },
	}
	if _, err := s.Load(); !errors.Is(err, ErrDemonstration) {
		t.Errorf("Load on the demonstration: %v", err)
	}
	if err := s.Save(State{On: true, Ranges: []string{"10.0.0.0/24"}}); !errors.Is(err, ErrDemonstration) {
		t.Errorf("Save on the demonstration: %v", err)
	}
	h := s.Handler()
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, Path, ""},
		{http.MethodPut, Path, `{"password":"p","code":"1","on":true,"ranges":["10.0.0.0/24"]}`},
		{http.MethodPost, OffPath, ""},
	} {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %s on the demonstration: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	if asked != 0 {
		t.Error("the demonstration asked for a password")
	}
}
