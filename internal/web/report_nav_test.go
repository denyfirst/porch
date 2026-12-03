package web

import (
	"strings"
	"testing"
)

// The item that says which check is being read is in view in the bar. On a
// phone the bar holds two or three items and scrolls sideways, and the mark
// moved on to Mail and DNS while the bar still showed Transport and Reach
// (reported 2026-12-03). The bar is scrolled, and the page is not: an item's
// scrollIntoView moves the page under a reader who is scrolling it.
func TestTheCheckBeingReadIsInViewInTheBar(t *testing.T) {
	src := script(t)
	current := functionBody(t, src, "reportCurrent")
	for _, want := range []string{"frame.navShown !== current", "navReveal(current.navItem);"} {
		if !strings.Contains(current, want) {
			t.Errorf("reportCurrent no longer contains %s", want)
		}
	}
	reveal := functionBody(t, src, "navReveal")
	if !strings.Contains(reveal, "nav.scrollTo(") {
		t.Error("navReveal no longer scrolls the bar")
	}
	if strings.Contains(reveal, "scrollIntoView") || strings.Contains(reveal, "window.scroll") {
		t.Error("navReveal moves the page, not only the bar")
	}
	if !strings.Contains(reveal, "prefers-reduced-motion: reduce") {
		t.Error("navReveal no longer keeps still for a reader who asked for no motion")
	}
}
