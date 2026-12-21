package inside

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/access"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/safedial"
)

// Paths are the routes Handler answers.
const (
	Path    = "/api/v1/internal"
	Prefix  = "/api/v1/internal/"
	OffPath = "/api/v1/internal/off"
)

// maxChange bounds a change's body: a few ranges, an address and one
// certificate.
const maxChange = 32 << 10

// view is what the settings page reads.
type view struct {
	On       bool     `json:"on"`
	Ranges   []string `json:"ranges"`
	Resolver string   `json:"resolver,omitempty"`
	CA       *caView  `json:"ca,omitempty"`
	Changed  string   `json:"changed,omitempty"`
	// Factor is whether the second factor is on, without which nothing here
	// can be changed.
	Factor bool `json:"factor"`

	// Networks are the private networks this machine sits on that a range
	// may be, so the page can offer them rather than have them typed. Only
	// the signed-in operator sees them; nothing else here reads them.
	Networks []string `json:"networks"`

	// Container is this service running in a container, where the network
	// it sits on is usually its own link to the machine and not the
	// operator's: the page says so beside what it offers.
	Container bool `json:"container"`
}

type caView struct {
	CA
	// Expired is a certificate that has run out since it was saved.
	Expired bool `json:"expired,omitempty"`
}

// change is what a change sends: the whole of the settings as they should
// be, with the password and a code. KeepCA keeps the certificate authority
// already saved, which the page never holds: it is shown its fingerprint,
// not the certificate (N18).
type change struct {
	Password string   `json:"password"`
	Code     string   `json:"code"`
	On       bool     `json:"on"`
	Ranges   []string `json:"ranges"`
	Resolver string   `json:"resolver"`
	CA       string   `json:"ca"`
	KeepCA   bool     `json:"keepCA"`
}

// Handler answers internal mode's paths, behind the gate, which lets no
// request through without a session:
//
//	GET  /api/v1/internal      the settings
//	PUT  /api/v1/internal      a change, with the password and a fresh code
//	POST /api/v1/internal/off  internal mode off, with the session alone
func (s *Settings) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secure(w)
		if demo.Enabled {
			refuse(w, http.StatusNotFound, "not_found", "There is nothing here.")
			return
		}
		switch r.URL.Path {
		case Path:
			switch r.Method {
			case http.MethodGet:
				s.show(w)
			case http.MethodPut:
				s.change(w, r)
			default:
				w.Header().Set("Allow", "GET, PUT")
				refuse(w, http.StatusMethodNotAllowed, "method", "Ask with GET, or change with PUT.")
			}
		case OffPath:
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				refuse(w, http.StatusMethodNotAllowed, "method", "Turn it off with POST.")
				return
			}
			if !fromThisPage(r) {
				refuse(w, http.StatusForbidden, "cross_site", "Use this installation's own pages.")
				return
			}
			st, err := s.Off()
			if err != nil {
				failed(w, err)
				return
			}
			s.answer(w, st)
		default:
			refuse(w, http.StatusNotFound, "not_found", "There is nothing here.")
		}
	})
}

func (s *Settings) show(w http.ResponseWriter) {
	st, err := s.Load()
	if err != nil {
		failed(w, err)
		return
	}
	s.answer(w, st)
}

func (s *Settings) change(w http.ResponseWriter, r *http.Request) {
	if !fromThisPage(r) {
		refuse(w, http.StatusForbidden, "cross_site", "Use this installation's own pages.")
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		refuse(w, http.StatusUnsupportedMediaType, "unsupported_media", "Send application/json.")
		return
	}
	var body change
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxChange))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		refuse(w, http.StatusBadRequest, "invalid_body", "Send the settings, the password and a code.")
		return
	}

	// The second factor first, so a page without one says what to do
	// before anything is typed for nothing.
	if on, err := s.factorOn(); err != nil {
		failed(w, err)
		return
	} else if !on {
		refuse(w, http.StatusConflict, "factor_required", factorRequired)
		return
	}

	// The certificate authority already saved, where the change keeps it:
	// read here, so the one checked and saved is the one that was kept.
	ca := body.CA
	if body.KeepCA {
		if strings.TrimSpace(ca) != "" {
			refuse(w, http.StatusBadRequest, "invalid_settings",
				"Keep the certificate authority, or send a new one: not both.")
			return
		}
		saved, err := s.Load()
		if err != nil {
			failed(w, err)
			return
		}
		ca = saved.CA
	}

	// The settings before the code: a range this machine cannot reach is
	// said without spending a code the app will not show again.
	st, err := s.Check(State{On: body.On, Ranges: body.Ranges, Resolver: body.Resolver, CA: ca})
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_settings", err.Error())
		return
	}

	if s.Confirm == nil {
		failed(w, errors.New("nothing here can check a password"))
		return
	}
	switch err := s.Confirm(r, body.Password, body.Code); {
	case err == nil:
	case errors.Is(err, access.ErrSignedOut):
		refuse(w, http.StatusUnauthorized, "sign_in", "Sign in to use this installation.")
		return
	case errors.Is(err, access.ErrCrossSite):
		refuse(w, http.StatusForbidden, "cross_site", "Use this installation's own pages.")
		return
	case errors.Is(err, access.ErrNeedsFactor):
		refuse(w, http.StatusConflict, "factor_required", factorRequired)
		return
	case errors.Is(err, access.ErrNotConfirmed):
		refuse(w, http.StatusUnauthorized, "wrong_confirmation",
			"The password or the code is not right. A code is accepted once: wait for the next one.")
		return
	case errors.Is(err, access.ErrSessionEnded):
		http.SetCookie(w, &http.Cookie{Name: access.CookieName, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		refuse(w, http.StatusUnauthorized, "signed_out", "Five wrong answers: this session has ended. Sign in again.")
		return
	case errors.Is(err, access.ErrTooMany):
		w.Header().Set("Retry-After", strconv.Itoa(60))
		refuse(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts from this address. Wait a minute and try again.")
		return
	case errors.Is(err, access.ErrBusy):
		w.Header().Set("Retry-After", "2")
		refuse(w, http.StatusServiceUnavailable, "busy", "Another sign-in is being checked. Try again in a moment.")
		return
	default:
		failed(w, err)
		return
	}

	if err := s.Save(st); err != nil {
		failed(w, err)
		return
	}
	saved, err := s.Load()
	if err != nil {
		failed(w, err)
		return
	}
	s.answer(w, saved)
}

const factorRequired = "Turn on the second factor first: internal mode changes only with the password and a code from it."

func (s *Settings) factorOn() (bool, error) {
	if s.FactorOn == nil {
		return false, nil
	}
	return s.FactorOn()
}

func (s *Settings) answer(w http.ResponseWriter, st State) {
	factor, err := s.factorOn()
	if err != nil {
		failed(w, err)
		return
	}
	v := view{On: st.On, Ranges: st.Ranges, Resolver: st.Resolver, Changed: st.Changed, Factor: factor,
		Networks: s.offered(), Container: s.container()}
	if v.Ranges == nil {
		v.Ranges = []string{}
	}
	if st.CA != "" {
		v.CA = describeCA(st.CA)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// offered is each private network this machine sits on, written as the
// network itself, that a range may be: the page offers them, and Check
// accepts each. None where the networks cannot be read; the page then asks
// for a range to be typed, and Check says why one is refused.
func (s *Settings) offered() []string {
	out := []string{}
	networks, err := s.networks()
	if err != nil {
		return out
	}
	seen := map[netip.Prefix]bool{}
	for _, n := range networks {
		p := n.Masked()
		if seen[p] || safedial.CheckInsideRange(p, networks) != nil {
			continue
		}
		seen[p] = true
		out = append(out, p.String())
	}
	return out
}

// describeCA is a saved certificate as the page shows it, including one
// that has run out since it was saved.
func describeCA(text string) *caView {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(cert.Raw)
	return &caView{
		CA: CA{
			Fingerprint: "SHA-256 " + strings.ToUpper(hex.EncodeToString(sum[:])),
			Subject:     cert.Subject.String(),
			NotAfter:    cert.NotAfter.UTC().Format("2006-01-02"),
		},
		Expired: time.Now().After(cert.NotAfter),
	}
}

func failed(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDemonstration):
		refuse(w, http.StatusNotFound, "not_found", "There is nothing here.")
	case errors.Is(err, ErrLocked):
		refuse(w, http.StatusServiceUnavailable, "locked", "Sign in again: this installation was restarted and its key is not open.")
	default:
		refuse(w, http.StatusInternalServerError, "unavailable",
			"Internal mode's settings could not be read or kept. The operator should look at the installation's log.")
	}
}

// fromThisPage refuses a request a page on another site made the browser
// send, as the gate's own does.
func fromThisPage(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "none", "same-origin":
		return true
	}
	return false
}

func secure(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

func refuse(w http.ResponseWriter, status int, code, message string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{"error": {"code": code, "message": message}})
}
