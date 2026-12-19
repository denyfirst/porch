package access

import (
	"errors"
	"net/http"
	"time"
)

// What ConfirmChange answers with. A caller turns each into its own refusal;
// none says which of the password and the code was wrong.
var (
	// ErrSignedOut is a request with no live session.
	ErrSignedOut = errors.New("not signed in")
	// ErrCrossSite is a request another site's page made the browser send.
	ErrCrossSite = errors.New("not sent from this installation's own pages")
	// ErrNeedsFactor is an installation whose second factor is off.
	ErrNeedsFactor = errors.New("the second factor is off")
	// ErrNotConfirmed is a wrong password, or a code the second factor does
	// not accept now: wrong, or already used.
	ErrNotConfirmed = errors.New("the password or the code is not right")
	// ErrSessionEnded is the wrong answer that ended the session.
	ErrSessionEnded = errors.New("too many wrong answers: the session has ended")
	// ErrTooMany is an address that has used up its attempts.
	ErrTooMany = errors.New("too many attempts from this address")
	// ErrBusy is another password being checked at the same moment.
	ErrBusy = errors.New("another sign-in is being checked")
)

// FactorOn reports whether the second factor is on.
func (g *Gate) FactorOn() (bool, error) {
	return factorOn(g.path)
}

// ConfirmChange is what a change that widens where this installation may
// connect asks of whoever makes it, at the moment they make it: a live
// session, from this installation's own page, with the second factor on,
// the password, and a code the second factor accepts now and has never
// accepted before (N18). A session that signed in a minute ago still gives
// both: what is being changed is what this machine may reach inside the
// operator's network, which a stolen session must not be enough to widen.
//
// It is checked as a sign-in is: one at a time, against the address's
// allowance, and a wrong answer counts against the session as one sent to
// "Confirm it's you" does, so five of them end it. A code accepted here is
// spent, and the session is fresh afterwards.
func (g *Gate) ConfirmChange(r *http.Request, password, code string) error {
	c, err := r.Cookie(CookieName)
	if err != nil || !g.SignedIn(r) {
		return ErrSignedOut
	}
	if !fromThisPage(r) {
		return ErrCrossSite
	}
	if !g.allow(clientKey(r)) {
		return ErrTooMany
	}
	select {
	case g.derive <- struct{}{}:
		defer func() { <-g.derive }()
	case <-time.After(3 * time.Second):
		return ErrBusy
	}

	on, err := factorOn(g.path)
	if err != nil {
		return err
	}
	if !on {
		return ErrNeedsFactor
	}

	wrong := func() error {
		if g.missed(c.Value) {
			return ErrSessionEnded
		}
		return ErrNotConfirmed
	}
	if password == "" || code == "" {
		return wrong()
	}
	key, err := Unlock(g.path, password)
	defer clear(key)
	if errors.Is(err, ErrWrongPassword) {
		return wrong()
	}
	if err != nil {
		return err
	}
	if _, err := g.confirmFactor(key, code); err != nil {
		if errors.Is(err, errWrongCredentials) {
			return wrong()
		}
		return err
	}
	g.confirmed(c.Value)
	return nil
}
