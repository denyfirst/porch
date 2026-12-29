// Package licences holds the licence of Porch and those of what its programs
// are built from. Each asks to come with every copy, and a program can be
// downloaded alone, so each carries them all and prints them for -licences.
package licences

import (
	"embed"
	"strings"
)

//go:embed LICENSE docs/third-party/*-LICENSE.txt internal/web/assets/schibsted-grotesk-OFL.txt
var texts embed.FS

const source = "https://github.com/denyfirst/porch"

// parts are what the programs are built from besides Porch's own code: each
// name as docs/third-party/README.md has it, and the file with its licence.
var parts = [][2]string{
	{"Go, its runtime and standard library", "docs/third-party/go-LICENSE.txt"},
	{"QR Code generator, by Project Nayuki, whose steps internal/qrcode follows", "docs/third-party/nayuki-qrcodegen-LICENSE.txt"},
	{"CCADB, where Mozilla, Microsoft and Apple publish the roots they trust", "docs/third-party/ccadb-LICENSE.txt"},
	{"Chromium, the roots it trusts and its list of certificate transparency logs", "docs/third-party/chromium-LICENSE.txt"},
	{"Schibsted Grotesk, the typeface of the pages", "internal/web/assets/schibsted-grotesk-OFL.txt"},
}

// Text is Porch's own licence, with where the source of this release is, and
// then the text of each other one.
func Text(release string) string {
	at := source
	if strings.HasPrefix(release, "v") {
		at += "/tree/" + release
	}
	var out strings.Builder
	out.WriteString("Porch is free software under the GNU Affero General Public License, version 3.\n" +
		"Its source: " + at + "\n\n" + text("LICENSE") +
		"\nIt is built from what follows, each under a licence of its own.\n")
	for _, part := range parts {
		out.WriteString("\n--- " + part[0] + "\n\n" + text(part[1]))
	}
	return out.String()
}

// text is a file built in above. The names are written in this file, so one
// that is not there is a fault of the build, which the tests find.
func text(name string) string {
	content, err := texts.ReadFile(name)
	if err != nil {
		return "missing: " + name + "\n"
	}
	return string(content)
}
