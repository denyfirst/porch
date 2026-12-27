package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/lookalike"
)

// writeReserve is the time kept back to write an answer in.
const writeReserve = 2 * time.Second

// handleLookalikes looks for names that pass for a domain, and says which of
// them somebody holds (internal/lookalike).
//
// Asked for by a domain this installation has been shown control of, as the
// inventory is. The names are other people's, and the proof is not about them:
// it is what keeps this from being a way for a stranger to have somebody
// else's name looked into from here. Not on the demonstration, where every
// visitor would cost a resolver a few hundred questions about one name.
func (s *Server) handleLookalikes(w http.ResponseWriter, r *http.Request) {
	t, ok := s.admit(w, r, parseNamesTarget, s.proofs, s.limits.MaxRequestBytes,
		"Too many inventories from this address. Try again shortly.")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.RequestTimeout)
	defer cancel()

	if demo.Enabled {
		s.refuse(w, http.StatusNotFound, "not_offered",
			"Looking for names like a domain's runs on a copy you host yourself.")
		return
	}
	if !s.proven(ctx, w, t.host, "Names like a domain's are only looked for") {
		return
	}
	if s.lookalikes == nil {
		s.refuse(w, http.StatusNotFound, "not_offered",
			"This installation has no resolver, so it cannot look for names like yours.")
		return
	}
	if err := s.proofSem.acquire(ctx); err != nil {
		w.Header().Set("Retry-After", "5")
		s.refuse(w, http.StatusServiceUnavailable, "too_busy",
			"Too many inventories are in flight. Try again shortly.")
		return
	}
	defer s.proofSem.release()

	// The looking ends before the request does, so what it has is written: a
	// name the resolver was slow about is one it did not answer for, and not
	// a report nobody receives.
	asked, stop := lookFor(ctx)
	defer stop()
	writeJSON(w, http.StatusOK, s.lookalikes.Look(asked, t.host))
}

// lookFor is ctx ending a little before its own deadline.
func lookFor(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, deadline.Add(-writeReserve))
}

// lookalikeReader is what looks. internal/lookalike.Reader is the one there is.
type lookalikeReader interface {
	Look(ctx context.Context, name string) lookalike.Found
}
