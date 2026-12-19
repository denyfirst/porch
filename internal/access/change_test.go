package access

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// change is a request to change internal mode, as a page sends it.
func (f *factorClock) change(session *http.Cookie, site string) *http.Request {
	f.next++
	r := httptest.NewRequest(http.MethodPut, "/api/v1/internal", nil)
	r.RemoteAddr = "198.51.100." + strconv.Itoa(f.next%250+1) + ":5000"
	r.Host = "localhost:8080"
	r.Header.Set("Sec-Fetch-Site", site)
	if session != nil {
		r.AddCookie(session)
	}
	return r
}

// A change to where this installation may connect takes the password and a
// code the second factor accepts now and never accepted before, from a live
// session on this installation's own page (N18). A session alone is not
// enough, however new; neither is the password alone, nor a code alone, nor
// a code used once already.
func TestAChangeNeedsThePasswordAndAFreshCode(t *testing.T) {
	f := newFactorClock(t)
	session, _ := f.signIn(t, testPassword, "")
	if session == nil {
		t.Fatal("could not sign in")
	}
	seed, _ := f.turnOn(t, session)
	// Two sessions, each signed in with a code of its own: five wrong
	// answers would end one, which is the next test's subject, not this one's.
	f.now = f.now.Add(30 * time.Second)
	first, _ := f.signIn(t, testPassword, f.code(t, seed))
	f.now = f.now.Add(30 * time.Second)
	session, _ = f.signIn(t, testPassword, f.code(t, seed))
	if first == nil || session == nil {
		t.Fatal("could not sign in with the second factor")
	}
	f.now = f.now.Add(30 * time.Second)
	code := f.code(t, seed)

	for _, c := range []struct {
		name, password, code string
		session              *http.Cookie
	}{
		{"no password and no code", "", "", first},
		{"the password alone", testPassword, "", first},
		{"a code alone", "", code, first},
		{"a wrong password", "not the password", code, first},
		{"a wrong code", testPassword, "000000", session},
	} {
		if err := f.g.ConfirmChange(f.change(c.session, "same-origin"), c.password, c.code); !errors.Is(err, ErrNotConfirmed) {
			t.Errorf("%s: %v, want ErrNotConfirmed", c.name, err)
		}
	}
	if err := f.g.ConfirmChange(f.change(nil, "same-origin"), testPassword, code); !errors.Is(err, ErrSignedOut) {
		t.Errorf("no session: %v", err)
	}
	if err := f.g.ConfirmChange(f.change(session, "cross-site"), testPassword, code); !errors.Is(err, ErrCrossSite) {
		t.Errorf("another site's page: %v", err)
	}

	if err := f.g.ConfirmChange(f.change(session, "same-origin"), testPassword, code); err != nil {
		t.Fatalf("the password and a fresh code were refused: %v", err)
	}
	if err := f.g.ConfirmChange(f.change(session, "same-origin"), testPassword, code); !errors.Is(err, ErrNotConfirmed) {
		t.Errorf("a code was accepted a second time: %v", err)
	}
	f.now = f.now.Add(30 * time.Second)
	if err := f.g.ConfirmChange(f.change(session, "same-origin"), testPassword, f.code(t, seed)); err != nil {
		t.Errorf("the next code was refused: %v", err)
	}
}

// With the second factor off, nothing internal mode may reach can be
// changed, even with the password: there is no code to ask for.
func TestNoSecondFactorNoChange(t *testing.T) {
	f := newFactorClock(t)
	session, _ := f.signIn(t, testPassword, "")
	if session == nil {
		t.Fatal("could not sign in")
	}
	if on, err := f.g.FactorOn(); err != nil || on {
		t.Fatalf("FactorOn = %v, %v before it was turned on", on, err)
	}
	if err := f.g.ConfirmChange(f.change(session, "same-origin"), testPassword, "123456"); !errors.Is(err, ErrNeedsFactor) {
		t.Errorf("a change went ahead without a second factor: %v", err)
	}
}

// Wrong answers to a change count against the session as wrong answers to
// "Confirm it's you" do: the fifth ends it.
func TestWrongAnswersToAChangeEndTheSession(t *testing.T) {
	f := newFactorClock(t)
	session, _ := f.signIn(t, testPassword, "")
	if session == nil {
		t.Fatal("could not sign in")
	}
	f.turnOn(t, session)
	var err error
	for i := range confirmMisses {
		err = f.g.ConfirmChange(f.change(session, "same-origin"), "not the password", "000000")
		if i < confirmMisses-1 && !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("wrong answer %d: %v", i+1, err)
		}
	}
	if !errors.Is(err, ErrSessionEnded) {
		t.Errorf("the last wrong answer: %v, want ErrSessionEnded", err)
	}
	if f.g.SignedIn(f.change(session, "same-origin")) {
		t.Error("the session outlived five wrong answers")
	}
}
