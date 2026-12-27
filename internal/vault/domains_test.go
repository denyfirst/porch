package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newDomains(t *testing.T) (*Domains, []byte) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return &Domains{Path: filepath.Join(t.TempDir(), "domains.sealed"), Key: func() []byte { return key }}, key
}

// Domains are added once, listed by name, removed one at a time, and kept
// with the date they were added.
func TestTheDomainListAddsListsAndRemoves(t *testing.T) {
	d, _ := newDomains(t)
	d.Today = func() string { return "2026-09-18" }

	for _, name := range []string{"b.example", "A.Example.", "a.example"} {
		if _, err := d.Add(name); err != nil {
			t.Fatalf("adding %q: %v", name, err)
		}
	}
	list, err := d.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "a.example" || list[1].Name != "b.example" {
		t.Fatalf("the list is %+v, want a.example and b.example once each, by name", list)
	}
	if list[0].Added != "2026-09-18" {
		t.Errorf("a domain was added under %q", list[0].Added)
	}
	if added, _ := d.Add("a.example"); added {
		t.Error("adding a domain already there said it was added")
	}
	if err := d.Remove("A.EXAMPLE"); err != nil {
		t.Fatal(err)
	}
	if list, _ := d.List(); len(list) != 1 || list[0].Name != "b.example" {
		t.Errorf("removing one domain left %+v", list)
	}
	if err := d.Remove("not.there"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing a domain not there: %v", err)
	}
}

// Only a domain is a domain.
func TestOnlyADomainIsAdded(t *testing.T) {
	d, _ := newDomains(t)
	for _, bad := range []string{"", "localhost", "https://example.com", "example.com/path", "exa mple.com", "-a.example", "a-.example", "a..example", "example.com:443", "user@example.com", strings.Repeat("a", 64) + ".example"} {
		if _, err := d.Add(bad); !errors.Is(err, ErrNotADomain) {
			t.Errorf("%q: %v, want ErrNotADomain", bad, err)
		}
	}
	if _, err := os.Stat(d.Path); !os.IsNotExist(err) {
		t.Error("a refused name was written")
	}
}

// Nothing on disk is readable, and without the key nothing is added or read.
func TestTheDomainListIsSealed(t *testing.T) {
	d, key := newDomains(t)
	if _, err := d.Add("secret-estate.example"); err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(d.Path)
	if bytes.Contains(body, []byte("secret-estate")) || bytes.Contains(body, key) {
		t.Error("the domain list carries a name or the key in the clear")
	}
	if os.PathSeparator == '/' {
		if info, _ := os.Stat(d.Path); info.Mode().Perm()&0o077 != 0 {
			t.Errorf("the domain list is readable by others: %v", info.Mode().Perm())
		}
	}

	locked := &Domains{Path: filepath.Join(t.TempDir(), "d"), Key: func() []byte { return nil }}
	if _, err := locked.Add("a.example"); !errors.Is(err, ErrLocked) {
		t.Errorf("a list with no key added a domain: %v", err)
	}
	other := make([]byte, 32)
	stranger := &Domains{Path: d.Path, Key: func() []byte { return other }}
	if _, err := stranger.List(); err == nil {
		t.Error("another key opened the domain list")
	}
}

// The list is bounded.
func TestTheDomainListIsBounded(t *testing.T) {
	if !strings.Contains(readFile(t, "domains.go"), "var domainBound = MaxDomains\n") {
		t.Error("the bound the program enforces is not MaxDomains")
	}
	saved := domainBound
	domainBound = 5
	t.Cleanup(func() { domainBound = saved })

	d, _ := newDomains(t)
	for i := range domainBound {
		if _, err := d.Add("d" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + "-" + itoa(i) + ".example"); err != nil {
			t.Fatalf("adding domain %d: %v", i, err)
		}
	}
	if _, err := d.Add("one-more.example"); !errors.Is(err, ErrFull) {
		t.Errorf("a full list took another: %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// Over HTTP: listed, added as JSON from this installation's own pages, and
// removed; a refusal names the rule, not the input.
func TestTheDomainHandler(t *testing.T) {
	d, _ := newDomains(t)
	h := d.Handler()
	do := func(method, path, body string, header map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := do(http.MethodPost, "/api/v1/domains", `{"domain":"example.com"}`, nil); w.Code != http.StatusCreated {
		t.Fatalf("adding: %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/domains", `{"domain":"example.com"}`, nil); w.Code != http.StatusOK {
		t.Errorf("adding again: %d", w.Code)
	}
	w := do(http.MethodPost, "/api/v1/domains", `{"domain":"<script>evil"}`, nil)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "evil") {
		t.Errorf("a bad name: %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/api/v1/domains", `{"domain":"a.example"}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
		t.Errorf("a cross-site add: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/domains", strings.NewReader("domain=a.example"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a form post: %d", rec.Code)
	}
	if w := do(http.MethodGet, "/api/v1/domains", "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"example.com"`) {
		t.Errorf("the list: %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, "/api/v1/domains/example.com", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
		t.Errorf("a cross-site removal: %d", w.Code)
	}
	if w := do(http.MethodDelete, "/api/v1/domains/example.com", "", nil); w.Code != http.StatusNoContent {
		t.Errorf("removing: %d", w.Code)
	}
	if w := do(http.MethodGet, "/api/v1/domains", "", nil); strings.Contains(w.Body.String(), "example.com") {
		t.Errorf("a removed domain is still listed: %s", w.Body.String())
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// What the last proof check said is kept per domain, for the pages that offer
// a domain to check: a domain starts unproven, a check's answer replaces the
// mark, a name not on the list is never added by marking, and nothing is
// written before anybody has signed in.
func TestTheDomainListKeepsTheLastProofAnswer(t *testing.T) {
	d, _ := newDomains(t)
	if _, err := d.Add("a.example"); err != nil {
		t.Fatal(err)
	}
	mark := func() *bool {
		t.Helper()
		list, err := d.List()
		if err != nil || len(list) != 1 {
			t.Fatalf("the list is %+v (%v)", list, err)
		}
		return list[0].Proven
	}
	if p := mark(); p == nil || *p {
		t.Fatalf("a domain just added is marked %v, want not proven", p)
	}
	if err := d.Mark("A.Example.", true); err != nil {
		t.Fatal(err)
	}
	if p := mark(); p == nil || !*p {
		t.Fatalf("a proven answer left the mark %v", p)
	}
	before, err := os.ReadFile(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Mark("a.example", true); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(d.Path); !bytes.Equal(before, after) {
		t.Error("the same answer again rewrote the list")
	}
	if err := d.Mark("a.example", false); err != nil {
		t.Fatal(err)
	}
	if p := mark(); p == nil || *p {
		t.Fatalf("a record taken away left the mark %v", p)
	}
	for _, name := range []string{"www.a.example", "b.example", "not a name"} {
		if err := d.Mark(name, true); err != nil {
			t.Fatal(err)
		}
	}
	if list, _ := d.List(); len(list) != 1 {
		t.Errorf("marking added a name: %+v", list)
	}

	locked := &Domains{Path: d.Path, Key: func() []byte { return nil }}
	if err := locked.Mark("a.example", true); err != nil {
		t.Errorf("marking before anybody signed in failed the check that asked: %v", err)
	}
	if p := mark(); *p {
		t.Error("a list nobody had opened was written")
	}

	// A list written before the mark was kept reads as having no answer.
	legacy := &Domains{Path: filepath.Join(t.TempDir(), "domains.sealed"), Key: d.Key}
	gcm, err := sealer(legacy.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.write(gcm, []Domain{{Name: "old.example", Added: "2026-10-01"}}); err != nil {
		t.Fatal(err)
	}
	if list, _ := legacy.List(); len(list) != 1 || list[0].Proven != nil {
		t.Errorf("a list from before the mark reads as %+v", list)
	}
}

// Watch is chosen domain by domain, and name by name under one, inside the
// sealed list. A domain added before the choice existed stays watched; one
// added now starts unwatched; a name under a domain is kept with the longest
// domain it is under; a name under none is refused; and nothing of it is on
// disk in the clear.
func TestWhatWatchChecksIsChosenInsideTheSealedList(t *testing.T) {
	d, key := newDomains(t)
	if _, err := d.Add("example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Add("shop.example.org"); err != nil {
		t.Fatal(err)
	}
	list, _ := d.List()
	for _, x := range list {
		if x.Watched() {
			t.Errorf("%s was added watched; a new domain starts unwatched", x.Name)
		}
	}
	if !(Domain{Name: "old.example"}).Watched() {
		t.Error("a domain added before the choice existed is no longer watched")
	}

	if err := d.SetWatch("Example.Org", true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"www.example.org", "a.b.shop.example.org", "api.example.org"} {
		if err := d.SetWatch(name, true); err != nil {
			t.Fatalf("watching %s: %v", name, err)
		}
	}
	if err := d.SetWatch("api.example.org", false); err != nil {
		t.Fatal(err)
	}
	list, _ = d.List()
	got := map[string]Domain{}
	for _, x := range list {
		got[x.Name] = x
	}
	if !got["example.org"].Watched() || strings.Join(got["example.org"].WatchNames, ",") != "www.example.org" {
		t.Errorf("example.org is %+v, want watched with www.example.org under it", got["example.org"])
	}
	if got["shop.example.org"].Watched() || strings.Join(got["shop.example.org"].WatchNames, ",") != "a.b.shop.example.org" {
		t.Errorf("shop.example.org is %+v, want a.b.shop.example.org under it, the longest domain it is under", got["shop.example.org"])
	}
	for _, bad := range []string{"example.net", "notexample.org", "https://www.example.org", ""} {
		if err := d.SetWatch(bad, true); !errors.Is(err, ErrNotFound) {
			t.Errorf("watching %q: %v, want ErrNotFound", bad, err)
		}
	}

	body, _ := os.ReadFile(d.Path)
	if bytes.Contains(body, []byte("www.example")) || bytes.Contains(body, []byte("watch")) || bytes.Contains(body, key) {
		t.Error("what Watch checks is on disk in the clear")
	}
	locked := &Domains{Path: d.Path, Key: func() []byte { return nil }}
	if err := locked.SetWatch("example.org", false); !errors.Is(err, ErrLocked) {
		t.Errorf("a choice was taken without the key: %v", err)
	}
}

// Watch checks at most MaxWatchNames names under one domain.
func TestTheNamesWatchChecksAreBounded(t *testing.T) {
	d, _ := newDomains(t)
	if _, err := d.Add("example.org"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxWatchNames; i++ {
		if err := d.SetWatch(fmt.Sprintf("n%d.example.org", i), true); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetWatch("one-more.example.org", true); !errors.Is(err, ErrTooManyNames) {
		t.Errorf("one name past the bound: %v", err)
	}
	if err := d.SetWatch("n0.example.org", true); err != nil {
		t.Errorf("choosing a name already chosen counted it twice: %v", err)
	}
}

// The names whose SSH server Watch checks are chosen apart from the names
// themselves, kept in the same sealed list with the longest domain they are
// under, bounded by the same number, and touch nothing else that was chosen.
func TestTheNamesWhoseSSHIsWatchedAreKeptApart(t *testing.T) {
	d, _ := newDomains(t)
	for _, name := range []string{"example.org", "shop.example.org"} {
		if _, err := d.Add(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetWatch("www.example.org", true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"git.example.org", "Example.Org", "git.example.org", "a.shop.example.org"} {
		if err := d.SetWatchSSH(name, true); err != nil {
			t.Fatalf("SSH on %s: %v", name, err)
		}
	}
	domain := func(name string) Domain {
		list, err := d.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if x.Name == name {
				return x
			}
		}
		t.Fatalf("%s left the list", name)
		return Domain{}
	}
	org := domain("example.org")
	if org.Watched() || strings.Join(org.WatchNames, ",") != "www.example.org" || strings.Join(org.WatchSSH, ",") != "example.org,git.example.org" {
		t.Errorf("example.org is %+v", org)
	}
	if got := domain("shop.example.org"); strings.Join(got.WatchSSH, ",") != "a.shop.example.org" {
		t.Errorf("shop.example.org is %+v, and is the longest domain a.shop.example.org is under", got)
	}
	if err := d.SetWatchSSH("example.org", false); err != nil {
		t.Fatal(err)
	}
	if got := domain("example.org"); strings.Join(got.WatchSSH, ",") != "git.example.org" || strings.Join(got.WatchNames, ",") != "www.example.org" {
		t.Errorf("turning SSH off left %+v", got)
	}
	for _, bad := range []string{"example.net", "notexample.org", ""} {
		if err := d.SetWatchSSH(bad, true); !errors.Is(err, ErrNotFound) {
			t.Errorf("SSH on %q: %v, want ErrNotFound", bad, err)
		}
	}
	for i := 1; i < MaxWatchNames; i++ {
		if err := d.SetWatchSSH(fmt.Sprintf("n%d.example.org", i), true); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetWatchSSH("one-more.example.org", true); !errors.Is(err, ErrTooManyNames) {
		t.Errorf("one name past the bound: %v", err)
	}
	body, _ := os.ReadFile(d.Path)
	if bytes.Contains(body, []byte("git.example")) || bytes.Contains(body, []byte("watchSSH")) {
		t.Error("whose SSH server is watched is on disk in the clear")
	}
	locked := &Domains{Path: d.Path, Key: func() []byte { return nil }}
	if err := locked.SetWatchSSH("example.org", true); !errors.Is(err, ErrLocked) {
		t.Errorf("a choice was taken without the key: %v", err)
	}
}
