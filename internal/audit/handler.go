package audit

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/denyfirst/porch/internal/sshsig"
	"github.com/denyfirst/porch/internal/vault"
)

// Path is where a signed report is asked for, and KeyPath where the key's
// fingerprint is.
const (
	Path    = "/api/v1/signed"
	KeyPath = "/api/v1/signed/key"
)

// Handler serves signed reports to somebody already signed in. It is mounted
// only behind internal/access's gate, beside the history it reads.
//
//	GET /api/v1/signed?report={id}&report={id}   the ZIP, one report of each check
//	GET /api/v1/signed/key                       the key's fingerprint, if there is one
type Handler struct {
	// Reports opens a kept report. internal/vault's Vault is the one there is.
	Reports interface {
		Get(id string) (vault.Record, error)
	}

	// Key signs. internal/vault's Signing is the one there is.
	Key interface {
		Private() (ed25519.PrivateKey, error)
		Public() (ed25519.PublicKey, error)
	}

	// Version is this program's, printed in the document.
	Version string

	// Today is the day a document is made. Nil means today, in UTC.
	Today func() string
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	head := w.Header()
	head.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	head.Set("X-Frame-Options", "DENY")
	head.Set("Referrer-Policy", "no-referrer")
	head.Set("Cache-Control", "no-store")
	head.Set("X-Content-Type-Options", "nosniff")

	if r.URL.Path != Path && r.URL.Path != KeyPath {
		refuse(w, http.StatusNotFound, "not_found", "There is nothing here.")
		return
	}
	if r.Method != http.MethodGet {
		head.Set("Allow", http.MethodGet)
		refuse(w, http.StatusMethodNotAllowed, "method", "Ask for a signed report with GET.")
		return
	}
	// The first one asked for makes the key, so it is asked for from this
	// installation's own pages, or typed.
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "none", "same-origin":
	default:
		refuse(w, http.StatusForbidden, "cross_site", "Ask for a signed report from this installation's own pages.")
		return
	}
	if r.URL.Path == KeyPath {
		h.key(w)
		return
	}
	h.report(w, r)
}

func (h *Handler) key(w http.ResponseWriter) {
	pub, err := h.Key.Public()
	if err != nil {
		failed(w, err)
		return
	}
	said := map[string]string{}
	if pub != nil {
		said["fingerprint"] = sshsig.Fingerprint(pub)
	}
	writeJSON(w, http.StatusOK, said)
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request) {
	// Counted before any is opened: there is one of each check at most.
	ids := r.URL.Query()["report"]
	if len(ids) > len(checks) {
		failed(w, ErrNotOneSubject)
		return
	}
	records := make([]vault.Record, 0, len(ids))
	for _, id := range ids {
		rec, err := h.Reports.Get(id)
		if err != nil {
			failed(w, err)
			return
		}
		records = append(records, rec)
	}
	// Read before the key is asked for, so that a request that comes to
	// nothing does not make one.
	if _, err := assemble(records); err != nil {
		failed(w, err)
		return
	}
	key, err := h.Key.Private()
	if err != nil {
		failed(w, err)
		return
	}
	today := time.Now().UTC().Format(time.DateOnly)
	if h.Today != nil {
		today = h.Today()
	}
	body, err := Bundle(key, h.Version, today, records)
	if err != nil {
		failed(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+Filename(records[0].Target, today)+`"`)
	_, _ = w.Write(body) // #nosec G705 -- a ZIP to save, typed as one, nosniff; the page in it escapes what it holds
}

func failed(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotOneSubject):
		refuse(w, http.StatusBadRequest, "not_one_subject",
			"A signed report is about one name, checked from one place, with one report of each check.")
	case errors.Is(err, vault.ErrNotFound):
		refuse(w, http.StatusNotFound, "not_found", "There is no such report.")
	case errors.Is(err, vault.ErrLocked):
		refuse(w, http.StatusServiceUnavailable, "locked", "Sign in again to open the history.")
	case errors.Is(err, vault.ErrSigningKey):
		refuse(w, http.StatusConflict, "signing_key",
			"The key that signs reports is there and does not open. docs/self-host.md says what to do.")
	default:
		// Paths and the system's words stay in this process.
		refuse(w, http.StatusInternalServerError, "unavailable", "The signed report could not be made.")
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]map[string]string{"error": {"code": code, "message": message}})
}
