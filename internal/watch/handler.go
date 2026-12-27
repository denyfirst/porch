package watch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/denyfirst/porch/internal/inside"
	"github.com/denyfirst/porch/internal/vault"
)

// Handler answers the Watch page. porchd puts it behind the password, like
// every route, and nowhere on the demonstration.
//
//	GET  /api/v1/watch           what the page shows
//	POST /api/v1/watch/settings  {"on": true|false, "hour": 0-23}
//	POST /api/v1/watch/test      send the test message on every channel
//	POST /api/v1/watch/run       run now, in the background
//	POST /api/v1/watch/names     {"name": "example.org", "on": true|false}
//	POST /api/v1/watch/ssh       {"name": "git.example.org", "on": true|false}
//	POST /api/v1/watch/hosts     {"host": "10.0.10.20", "on": true|false}
//
// A write is refused unless this installation's own page sent it: the
// browser says so in Sec-Fetch-Site, which a script cannot set. No answer
// carries a channel's token, password or address.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secure(w)
		post := r.Method == http.MethodPost
		if post && !fromThisPage(r) {
			refuse(w, http.StatusForbidden, "cross_site", "Change Watch from this installation's own pages.")
			return
		}
		switch {
		case r.URL.Path == "/api/v1/watch" && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, s.page())

		case r.URL.Path == "/api/v1/watch/settings" && post:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				refuse(w, http.StatusUnsupportedMediaType, "unsupported_media", "Send application/json.")
				return
			}
			var body struct {
				On   *bool `json:"on"`
				Hour *int  `json:"hour"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil || body.On == nil || body.Hour == nil || *body.Hour < 0 || *body.Hour > 23 {
				refuse(w, http.StatusBadRequest, "invalid_body", `Send {"on": true or false, "hour": 0 to 23}.`)
				return
			}
			if err := s.Choose(*body.On, *body.Hour); err != nil {
				refuse(w, http.StatusInternalServerError, "unavailable", "The choice could not be kept.")
				return
			}
			writeJSON(w, http.StatusOK, s.page())

		case (r.URL.Path == "/api/v1/watch/names" || r.URL.Path == "/api/v1/watch/ssh") && post:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				refuse(w, http.StatusUnsupportedMediaType, "unsupported_media", "Send application/json.")
				return
			}
			var body struct {
				Name *string `json:"name"`
				On   *bool   `json:"on"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil || body.Name == nil || body.On == nil {
				refuse(w, http.StatusBadRequest, "invalid_body", `Send {"name": a name the page offers, "on": true or false}.`)
				return
			}
			choose := s.Watch
			if r.URL.Path == "/api/v1/watch/ssh" {
				choose = s.WatchSSH
			}
			err := choose(*body.Name, *body.On)
			switch {
			case errors.Is(err, ErrSSHNotOffered):
				refuse(w, http.StatusNotFound, "not_offered", "The SSH server of that name is not one Watch offers: check it once on the SSH page, and it is.")
				return
			case errors.Is(err, ErrNotOffered), errors.Is(err, vault.ErrNotFound):
				refuse(w, http.StatusNotFound, "not_offered", "That name is not one Watch offers: a proven domain, or a name under one that a report is kept about.")
				return
			case errors.Is(err, vault.ErrTooManyNames):
				refuse(w, http.StatusBadRequest, "too_many", fmt.Sprintf("Watch checks at most %d names under one domain.", vault.MaxWatchNames))
				return
			case err != nil:
				refuse(w, http.StatusInternalServerError, "unavailable", "The choice could not be kept.")
				return
			}
			writeJSON(w, http.StatusOK, s.page())

		case r.URL.Path == "/api/v1/watch/hosts" && post:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				refuse(w, http.StatusUnsupportedMediaType, "unsupported_media", "Send application/json.")
				return
			}
			var body struct {
				Host *string `json:"host"`
				On   *bool   `json:"on"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil || body.Host == nil || body.On == nil {
				refuse(w, http.StatusBadRequest, "invalid_body", `Send {"host": a host on your network the page offers, "on": true or false}.`)
				return
			}
			err := s.WatchHost(*body.Host, *body.On)
			switch {
			case errors.Is(err, ErrHostNotOffered):
				refuse(w, http.StatusNotFound, "not_offered", "That host is not one Watch offers: a host on your network that a report checked from it is kept about.")
				return
			case errors.Is(err, ErrInternalOff):
				refuse(w, http.StatusConflict, "internal_off", "Internal mode is off. Turn it on under This installation before Watch checks a host on your network.")
				return
			case errors.Is(err, inside.ErrTooManyHosts):
				refuse(w, http.StatusBadRequest, "too_many", fmt.Sprintf("Watch checks at most %d hosts on your network.", inside.MaxWatch))
				return
			case err != nil:
				refuse(w, http.StatusInternalServerError, "unavailable", "The choice could not be kept.")
				return
			}
			writeJSON(w, http.StatusOK, s.page())

		case r.URL.Path == "/api/v1/watch/test" && post:
			results, err := s.Test(r.Context())
			switch {
			case errors.Is(err, ErrNoWay):
				refuse(w, http.StatusConflict, "no_channel", err.Error())
			case errors.Is(err, ErrTestSoon):
				w.Header().Set("Retry-After", "30")
				refuse(w, http.StatusTooManyRequests, "too_soon", err.Error())
			case err != nil:
				refuse(w, http.StatusForbidden, "unavailable", err.Error())
			default:
				writeJSON(w, http.StatusOK, map[string]any{"channels": results})
			}

		case r.URL.Path == "/api/v1/watch/run" && post:
			err := s.Start()
			switch {
			case errors.Is(err, ErrRunning):
				refuse(w, http.StatusConflict, "running", "A run is in progress.")
			case errors.Is(err, ErrTooSoon):
				w.Header().Set("Retry-After", "600")
				refuse(w, http.StatusTooManyRequests, "too_soon", "A run started less than ten minutes ago.")
			case err != nil:
				refuse(w, http.StatusConflict, "unavailable", err.Error())
			default:
				writeJSON(w, http.StatusAccepted, s.page())
			}

		default:
			refuse(w, http.StatusNotFound, "not_found", "There is nothing here.")
		}
	})
}

func fromThisPage(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "none", "same-origin":
		return true
	}
	return false
}

// secure sets the headers every API answer here carries: JSON that needs no
// resource and is never cached.
func secure(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]map[string]string{"error": {"code": code, "message": message}})
}
