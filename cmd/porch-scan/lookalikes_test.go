package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/lookalike"
)

// The names are drawn with the same words by the page and the terminal, and
// what was not answered for and what the list leaves out are on both.
func TestLookalikesAreDrawnInBothFaces(t *testing.T) {
	var buf bytes.Buffer
	printLookalikes(&buf, lookalike.Found{
		Domain: "example.com", Asked: 5, Line: "Of 5 names made from example.com, 2 are registered.",
		Names: []lookalike.Name{
			{Name: "xn--80ak6aa92e.com", Shown: "аррӏе.com", How: "every letter from another alphabet", Mail: "can take mail", Takes: true},
			{Name: "example.net", How: "another ending", Mail: "can take mail", Takes: true, Yours: true},
		},
		Unread: []string{"exarnple.com"}, Limits: []string{"Nothing here connected to any of these names."},
	})
	for _, want := range []string{
		"Of 5 names made from example.com, 2 are registered.",
		"xn--80ak6aa92e.com (reads as аррӏе.com)\n      every letter from another alphabet; can take mail\n",
		"example.net\n      another ending; can take mail; answered by your own name servers\n",
		"Not answered for: exarnple.com",
		"What this does not show\n    Nothing here connected to any of these names.",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the terminal does not say %q:\n%s", want, buf.String())
		}
	}

	page, err := os.ReadFile("../../internal/web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`el("p", "section-note", data.line || "")`,
		`name.appendChild(el("span", "lookalike-shown", "reads as " + n.shown));`,
		`n.mail + (n.yours ? "; answered by your own name servers" : "")`,
		`data.unread.length + " not answered for"`,
		`for (const text of data.limits || []) list.appendChild(el("li", null, text));`,
		`else if (CHECK_NAME === "lookalikes") lookalikesFrame(result, data);`,
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page does not say %s", want)
		}
	}
}
