package audit

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"net/url"
	"strconv"
	"strings"

	"github.com/denyfirst/porch/internal/policy"
)

// The document is one file that asks nobody for anything: its style is in it,
// it has no script, and its own policy refuses both a script and a request,
// whatever a report had managed to put into it. Everything from a report goes
// through html/template, which writes it as text.
//
//go:embed report.html.tmpl
var pageSource string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"verdict":  verdictWord,
	"stamp":    verdictClass,
	"standard": standardName,
	"numbers":  numbers,
	"touches":  touchesLine,
	"https":    isHTTPS,
	"plural":   plural,
}).Parse(pageSource))

func render(doc document) ([]byte, error) {
	view := struct {
		document
		Namespace, Identity string
		Found               []*finding
		Unsettled           bool
		Observed            bool
		Standing            []policy.Note
		Command             string
	}{document: doc, Namespace: Namespace, Identity: Identity, Found: doc.found, Command: command("report.html")}

	said := map[string]bool{}
	for _, c := range doc.Checks {
		view.Unsettled = view.Unsettled || len(c.Unsettled) > 0 || c.Verdict == string(policy.Ungraded)
		view.Observed = view.Observed || len(c.Observed) > 0
		// A limit several checks share is said once.
		for _, n := range c.Standing {
			if !said[n.Text] {
				said[n.Text] = true
				view.Standing = append(view.Standing, n)
			}
		}
	}
	var out bytes.Buffer
	if err := page.Execute(&out, view); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// command is what checks one of the two files.
func command(file string) string {
	return "ssh-keygen -Y verify -f signers -I " + Identity + " -n " + Namespace + " -s " + file + ".sig < " + file
}

// howToCheck is CHECK.txt: how the files are checked, and what that shows.
func howToCheck(doc document) string {
	return fmt.Sprintf(`Porch's report on %s, made on %s.

  report.html       to read, and to print
  report.json       the same findings as data, with each check's whole report
  report.html.sig   the signature on the first
  report.json.sig   the signature on the second
  signers           the key they were made with

Unpack the files into one folder, open a terminal in it, and run

  %s

  %s

ssh-keygen comes with OpenSSH, which Linux, macOS and Windows have. On Windows
run the two lines in Command Prompt: PowerShell does not take the < sign.

Each answers

  Good "%s" signature for %s with ED25519 key
  %s

That key came with these files, so by itself it shows only that they belong
together. Ask whoever runs the installation to read out the fingerprint its page
"This installation" shows, by another way than the one these files came by, and
compare it with the one above.

A good signature shows that a file is as that installation wrote it. It does
not show when: the dates are from the installation's own clock. And it does not
show that the program there was not altered: whoever runs it runs the program.
`, doc.Target, doc.Made, command("report.html"), command("report.json"), Namespace, Identity, doc.By.Key)
}

func verdictWord(v string) string {
	if v == string(policy.Ungraded) {
		return "not graded"
	}
	return v
}

// verdictClass is the class a verdict is drawn with: one of ours, whatever a
// kept report says.
func verdictClass(v string) string {
	switch policy.Verdict(v) {
	case policy.Strong, policy.Weak, policy.Insecure:
		return v
	}
	return "ungraded"
}

func standardName(id string) string {
	for _, s := range policy.Standards {
		if s.ID == id {
			return s.Name
		}
	}
	return id
}

// short is a standard's name without its edition, for a line that names three.
var short = map[string]string{"pci-dss": "PCI DSS", "iso-27001": "ISO 27001", "nis2": "NIS2"}

// touchesLine is what a finding touches, a standard at a time: "PCI DSS 4.2.1,
// ISO 27001 A.8.24 and A.8.8".
func touchesLine(list []requirement) string {
	var out []string
	last := ""
	for _, r := range list {
		if r.Standard == last {
			out[len(out)-1] += " and " + r.Number
			continue
		}
		last = r.Standard
		out = append(out, short[r.Standard]+" "+r.Number)
	}
	return strings.Join(out, ", ")
}

func numbers(list []int) string {
	out := make([]string, len(list))
	for i, n := range list {
		out[i] = strconv.Itoa(n)
	}
	return strings.Join(out, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// isHTTPS says whether an address in a kept report is one to make a link of.
func isHTTPS(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}
