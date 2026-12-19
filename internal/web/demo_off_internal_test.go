//go:build !demo

package web

import (
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/safedial"
)

// This installation says what internal mode may never reach in the words of
// the list compiled into the dialer (N17): every address on it is named on
// the page, written as the dialer holds it, so the page cannot promise a list
// the program does not keep.
func TestThePageNamesTheNeverListTheDialerHolds(t *testing.T) {
	body := served(t, "/installation")
	for _, p := range safedial.InsideNever() {
		want := p.String()
		if p.IsSingleIP() {
			want = p.Addr().String()
		}
		if !strings.Contains(body, "<code>"+want+"</code>") {
			t.Errorf("the page does not name %s from the never list", want)
		}
	}
}

// The settings are drawn from what the installation answers and changed only
// through it: the page asks GET, changes with PUT and the password and a
// code, keeps the saved authority without holding it, turns off with POST,
// and sends a wrong code nowhere. Only a session that ended goes to sign in.
func TestTheSettingsPageAsksTheInstallationAndKeepsNothing(t *testing.T) {
	src := script(t)
	for _, want := range []string{
		`internalRequest("GET", "/api/v1/internal")`,
		`internalRequest("PUT", "/api/v1/internal", {`,
		`internalRequest("POST", "/api/v1/internal/off")`,
		`password: password.value,`,
		`keepCA: keep,`,
		`if (error.code === "sign_in" || error.code === "signed_out") {`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js does not say %s", want)
		}
	}
	start := strings.Index(src, "const INTERNAL_RANGE")
	end := strings.Index(src, "Watch, on an installation behind a password.")
	if start < 0 || end < start {
		t.Fatal("the settings script is not where it was")
	}
	part := src[start:end]
	for _, banned := range []string{"localStorage", "sessionStorage", "innerHTML", "document.cookie", "response.status === 401"} {
		if strings.Contains(part, banned) {
			t.Errorf("the settings script uses %s", banned)
		}
	}
	if regexp.MustCompile(`ca\.(pem|text|certificate)`).MatchString(part) {
		t.Error("the settings script reads a certificate it should never be given")
	}
}
