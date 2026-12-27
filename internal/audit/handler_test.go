package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/sshsig"
	"github.com/denyfirst/porch/internal/vault"
)

// installation is a history with a report of two checks on one name and one on
// another, and the key beside it, as porchd puts them together.
func installation(t *testing.T) (h *Handler, ids map[string]string, key *vault.Signing) {
	t.Helper()
	dir := t.TempDir()
	data := func() []byte { return bytes.Repeat([]byte{9}, 32) }
	v := &vault.Vault{Dir: filepath.Join(dir, "history"), Key: data, Today: func() string { return "2026-12-26" }}
	for _, r := range []struct{ check, target string }{{"tls", "example.org"}, {"mail", "example.org"}, {"dns", "example.net"}} {
		if err := v.Keep(r.check, r.target, "", "strong", "porch-"+r.check+"-v1", []byte(`{"findings":[]}`)); err != nil {
			t.Fatal(err)
		}
	}
	entries, _, err := v.List()
	if err != nil {
		t.Fatal(err)
	}
	ids = map[string]string{}
	for _, e := range entries {
		ids[e.Check] = e.ID
	}
	key = &vault.Signing{Path: filepath.Join(dir, "signing.sealed"), Key: data}
	return &Handler{Reports: v, Key: key, Version: "v9.9.9", Today: func() string { return "2026-12-27" }}, ids, key
}

func ask(h http.Handler, method, target string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestASignedReportIsMadeFromWhatWasKept(t *testing.T) {
	h, ids, key := installation(t)
	w := ask(h, http.MethodGet, Path+"?report="+ids["mail"]+"&report="+ids["tls"], "Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for name, want := range map[string]string{
		"Content-Type":           "application/zip",
		"Content-Disposition":    `attachment; filename="porch-example.org-2026-12-27.zip"`,
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"X-Frame-Options":        "DENY",
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if !strings.HasPrefix(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("the answer permits something to be loaded")
	}
	files := unzip(t, w.Body.Bytes())
	pub, err := key.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := sshsig.Verify(pub, Namespace, files["report.json"], files["report.json.sig"]); err != nil {
		t.Errorf("the document is not signed with the installation's key: %v", err)
	}
	var doc document
	if err := json.Unmarshal(files["report.json"], &doc); err != nil || len(doc.Checks) != 2 || doc.By.Version != "v9.9.9" {
		t.Errorf("the document is not of the two reports named: %v %+v", err, doc.Checks)
	}
}

// The fingerprint is asked for without making a key, and is the one a report
// is signed with once there is one.
func TestTheKeyIsShownAndNotMadeByLooking(t *testing.T) {
	h, ids, key := installation(t)
	w := ask(h, http.MethodGet, KeyPath)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "{}" {
		t.Errorf("before one was made: %d %s", w.Code, w.Body)
	}
	if _, err := os.Lstat(key.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("looking made a key")
	}
	if w := ask(h, http.MethodGet, Path+"?report="+ids["tls"]); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	pub, err := key.Public()
	if err != nil {
		t.Fatal(err)
	}
	var said map[string]string
	w = ask(h, http.MethodGet, KeyPath)
	if err := json.Unmarshal(w.Body.Bytes(), &said); err != nil || len(said) != 1 || said["fingerprint"] != sshsig.Fingerprint(pub) {
		t.Errorf("the key is said to be %s", w.Body)
	}
}

// A request that comes to nothing makes no key, and says why without a path or
// the system's words.
func TestARequestThatComesToNothingMakesNoKey(t *testing.T) {
	h, ids, key := installation(t)
	gone := strings.Repeat("0", 32)
	for name, c := range map[string]struct {
		method, target, site string
		status               int
		code                 string
	}{
		"no report":         {http.MethodGet, Path, "", http.StatusBadRequest, "not_one_subject"},
		"too many":          {http.MethodGet, Path + "?" + strings.Repeat("report="+ids["tls"]+"&", len(checks)+1), "", http.StatusBadRequest, "not_one_subject"},
		"two names":         {http.MethodGet, Path + "?report=" + ids["tls"] + "&report=" + ids["dns"], "", http.StatusBadRequest, "not_one_subject"},
		"one twice":         {http.MethodGet, Path + "?report=" + ids["tls"] + "&report=" + ids["tls"], "", http.StatusBadRequest, "not_one_subject"},
		"one that is gone":  {http.MethodGet, Path + "?report=" + gone, "", http.StatusNotFound, "not_found"},
		"a path":            {http.MethodGet, Path + "?report=../../signing", "", http.StatusNotFound, "not_found"},
		"another site":      {http.MethodGet, Path + "?report=" + ids["tls"], "cross-site", http.StatusForbidden, "cross_site"},
		"a neighbour":       {http.MethodGet, Path + "?report=" + ids["tls"], "same-site", http.StatusForbidden, "cross_site"},
		"another site, key": {http.MethodGet, KeyPath, "cross-site", http.StatusForbidden, "cross_site"},
		"another method":    {http.MethodPost, Path + "?report=" + ids["tls"], "same-origin", http.StatusMethodNotAllowed, "method"},
		"another path":      {http.MethodGet, Path + "/x", "", http.StatusNotFound, "not_found"},
	} {
		w := ask(h, c.method, c.target, "Sec-Fetch-Site", c.site)
		if w.Code != c.status || !strings.Contains(w.Body.String(), `"code":"`+c.code+`"`) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), filepath.Dir(key.Path)) {
			t.Errorf("%s: the answer names a path: %s", name, w.Body)
		}
	}
	if _, err := os.Lstat(key.Path); !errors.Is(err, os.ErrNotExist) {
		t.Error("a request that came to nothing made a key")
	}
}

// A request may name one report of each check, and one that names more is
// refused before any is opened: each is a file read and unsealed.
func TestMoreReportsThanChecksOpensNone(t *testing.T) {
	h, _, _ := installation(t)
	opened := 0
	h.Reports = counting{&opened}
	many := Path + "?" + strings.Repeat("report="+strings.Repeat("0", 32)+"&", len(checks)+1)
	if w := ask(h, http.MethodGet, many); w.Code != http.StatusBadRequest || opened != 0 {
		t.Errorf("%d, and %d were opened", w.Code, opened)
	}
	if w := ask(h, http.MethodGet, Path+"?report="+strings.Repeat("0", 32)); w.Code != http.StatusNotFound || opened != 1 {
		t.Errorf("%d, and %d were opened", w.Code, opened)
	}
}

type counting struct{ opened *int }

func (c counting) Get(string) (vault.Record, error) {
	*c.opened++
	return vault.Record{}, vault.ErrNotFound
}

type failing struct{ err error }

func (f failing) Get(string) (vault.Record, error)     { return vault.Record{}, f.err }
func (f failing) Private() (ed25519.PrivateKey, error) { return nil, f.err }
func (f failing) Public() (ed25519.PublicKey, error)   { return nil, f.err }

func TestWhyNothingWasSignedIsSaidInWordsOfOurOwn(t *testing.T) {
	h, ids, _ := installation(t)
	for name, c := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"nobody signed in": {vault.ErrLocked, http.StatusServiceUnavailable, "locked"},
		"a damaged key":    {vault.ErrSigningKey, http.StatusConflict, "signing_key"},
		"a broken disk":    {errors.New("open /data/secret: input/output error"), http.StatusInternalServerError, "unavailable"},
	} {
		h := &Handler{Reports: h.Reports, Key: failing{c.err}}
		for _, target := range []string{Path + "?report=" + ids["tls"], KeyPath} {
			w := ask(h, http.MethodGet, target)
			if w.Code != c.status || !strings.Contains(w.Body.String(), `"code":"`+c.code+`"`) || strings.Contains(w.Body.String(), "/data") {
				t.Errorf("%s, %s: %d %s", name, target, w.Code, w.Body)
			}
		}
	}
	w := ask(&Handler{Reports: failing{vault.ErrLocked}, Key: h.Key}, http.MethodGet, Path+"?report="+ids["tls"])
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("a history that is locked: %d %s", w.Code, w.Body)
	}
}
