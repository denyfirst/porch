package watch

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Handler answers the Watch page. porchd puts it behind the password, like
// every route, and nowhere on the demonstration.
//
//	GET  /api/v1/watch           what the page shows
//	POST /api/v1/watch/settings  {"on": true|false, "hour": 0-23}
//	POST /api/v1/watch/test      send the test message on every channel
//	POST /api/v1/watch/run       run now, in the background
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
			writeJSON(w, http.StatusOK, s.State())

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
			writeJSON(w, http.StatusOK, s.State())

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
				writeJSON(w, http.StatusAccepted, s.State())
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
