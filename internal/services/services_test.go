package services

import (
	"regexp"
	"strings"
	"testing"
)

// A host is known by the longest domain on the list it is under, itself or a
// name under it, and never by one that only looks like it.
func TestAHostIsKnownByTheDomainItIsUnder(t *testing.T) {
	for host, want := range map[string]string{
		"www.googletagmanager.com":          "Google Tag Manager",
		"googletagmanager.com":              "Google Tag Manager",
		"region1.google-analytics.com":      "Google Analytics",
		"js.stripe.com":                     "Stripe",
		"fonts.googleapis.com":              "Google Fonts",
		"ajax.googleapis.com":               "Google Hosted Libraries",
		"cdn.polyfill.io":                   "polyfill.io",
		"googletagmanager.com.evil.example": "",
		"notgoogletagmanager.com":           "",
		"stripe.com":                        "",
		"googleapis.com":                    "",
		"com":                               "",
		"":                                  "",
		"example.org":                       "",
	} {
		got, known := Of(host)
		if got.Name != want || known != (want != "") {
			t.Errorf("%q is %q (%t), want %q", host, got.Name, known, want)
		}
	}
}

// Each entry is a domain as a host is folded, with a name and a purpose short
// enough to stand beside it, and none is a bare suffix that would name half
// the internet.
func TestTheListIsWellFormed(t *testing.T) {
	domain := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	if len(byHost) < 100 {
		t.Errorf("%d services are listed, which is too few to be the list", len(byHost))
	}
	for host, s := range byHost {
		if !domain.MatchString(host) {
			t.Errorf("%q is not a domain as a host is folded", host)
		}
		if s.Name == "" || s.Purpose == "" || len(s.Name) > 32 || len(s.Purpose) > 48 {
			t.Errorf("%s: name %q, purpose %q", host, s.Name, s.Purpose)
		}
		if strings.Contains(strings.ToLower(s.Name+s.Purpose), "tracker") {
			t.Errorf("%s is judged rather than named: %+v", host, s)
		}
	}
	for _, suffix := range []string{"googleapis.com", "cloudflare.com", "google.com", "co.uk", "amazonaws.com", "cloudfront.net"} {
		if _, ok := byHost[suffix]; ok {
			t.Errorf("%s is listed as one service, and is many", suffix)
		}
	}
}
