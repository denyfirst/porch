// Package audit makes the report an installation hands to somebody who was not
// there: one document to read and print, the same thing as data, and a
// signature on each.
//
// # What it is made from
//
// Only from what the installation kept (internal/vault). Nothing a page sends
// is signed, only the names of reports, so a signature is never put on words
// that did not come out of a check here.
//
// # What a signature on it shows
//
// That the file is as an installation holding that key wrote it. It does not
// show when, since the only clock behind the dates is the installation's own;
// and it does not show that the installation is one nobody altered, since
// whoever runs it runs the program. Both are said in the document, next to how
// to check it, because a signature is trusted for more than it says wherever
// nobody writes down what it says.
//
// # What it does not claim
//
// Which requirements of PCI DSS, ISO/IEC 27001 and NIS2 a finding touches is
// this project's reading (internal/policy, requirements.go). The document
// never says one is met, and never says one is not.
package audit

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/denyfirst/porch/internal/display"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sshsig"
	"github.com/denyfirst/porch/internal/vault"
)

// Namespace is what a report is signed for. A release is signed for another
// (internal/updates), so neither signature can be shown as the other.
const Namespace = "porch-report@denyfirst.dev"

// Identity is whom the signers file says the key belongs to. ssh-keygen asks
// for a name; which installation it is, the key says.
const Identity = "porch"

// Format names the shape of report.json, for a program that reads it.
const Format = "porch-report/1"

// ErrNotOneSubject is a list of reports that no one document can be about.
var ErrNotOneSubject = errors.New("a signed report is about one name, checked from one place, with one report of each check")

// checks are the graded checks a document can hold, in the order it holds
// them, under the names the pages give them.
var checks = []struct{ name, label, doc string }{
	{"tls", "Transport", "tls"},
	{"web", "Reach", "web"},
	{"dns", "DNS", "dns"},
	{"mail", "Mail", "mail"},
	{"ssh", "SSH", "ssh"},
}

const checksDoc = "https://github.com/denyfirst/porch/blob/main/docs/checks.md"

// document is report.json, and what report.html is drawn from.
type document struct {
	Format string `json:"format"`

	// Target is what was checked, and From where from.
	Target string `json:"target"`
	From   string `json:"from"`

	// Made is the day the document was made, by the installation's clock.
	Made string `json:"made"`

	By maker `json:"by"`

	Checks []checked `json:"checks"`

	// Touched is each requirement a finding touches, and Standards the
	// documents they are from.
	Touched          []touched         `json:"requirementsTouched"`
	Standards        []policy.Standard `json:"standards"`
	RequirementsRead string            `json:"requirementsRead"`

	// found is every finding of every check, in the order of its number.
	found []*finding
}

type maker struct {
	Program string `json:"program"`
	Version string `json:"version"`
	Key     string `json:"key"`
}

type checked struct {
	Check   string    `json:"check"`
	Label   string    `json:"label"`
	Kept    string    `json:"kept"`
	Verdict string    `json:"verdict"`
	Policy  string    `json:"policy"`
	Found   []finding `json:"findings"`

	// Report is the check's own report, as the installation kept it.
	Report json.RawMessage `json:"report"`

	// For the page alone; the report above holds them already.
	Method    string        `json:"-"`
	Withheld  string        `json:"-"`
	Observed  []string      `json:"-"`
	Unsettled []string      `json:"-"`
	Standing  []policy.Note `json:"-"`
}

// finding is one rule found broken, numbered so that a table can point at it.
type finding struct {
	Number  int           `json:"number"`
	Rule    string        `json:"ruleId"`
	Verdict string        `json:"verdict"`
	Title   string        `json:"title"`
	Touches []requirement `json:"touches"`

	Label      string             `json:"-"`
	Rationale  string             `json:"-"`
	References []policy.Reference `json:"-"`
	Steps      string             `json:"-"`
	Examples   []policy.Example   `json:"-"`
}

// requirement is a requirement by its number, for the data.
type requirement struct {
	Standard string `json:"standard"`
	Number   string `json:"number"`
}

type touched struct {
	policy.Requirement
	Findings []int `json:"findings"`
}

// Bundle writes the whole of it as a ZIP: report.html to read, report.json for
// a program, a signature on each, the signers file they are checked with, and
// CHECK.txt, which says how.
//
// The two are signed one by one, so that either can be passed on with its own
// signature and without the other.
func Bundle(key ed25519.PrivateKey, version, today string, records []vault.Record) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("there is no key to sign with")
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	doc, err := assemble(records)
	if err != nil {
		return nil, err
	}
	doc.Made = today
	doc.By = maker{Program: "Porch", Version: version, Key: sshsig.Fingerprint(pub)}

	page, err := render(doc)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')

	var out bytes.Buffer
	z := zip.NewWriter(&out)
	put := func(name string, body []byte) error {
		// No time is written: the file would carry the hour it was made to
		// whoever it is passed on to, and the day is in the document.
		w, err := z.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(body)
		return err
	}
	for _, f := range []struct {
		name string
		body []byte
	}{{"report.html", page}, {"report.json", data}} {
		sig, err := sshsig.Sign(key, Namespace, f.body)
		if err != nil {
			return nil, err
		}
		if err := errors.Join(put(f.name, f.body), put(f.name+".sig", sig)); err != nil {
			return nil, err
		}
	}
	err = errors.Join(
		put("signers", []byte(Signer(pub)+"\n")),
		put("CHECK.txt", []byte(howToCheck(doc))),
		z.Close(),
	)
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Signer is the line of an allowed signers file for a key, good for reports
// and for nothing else.
func Signer(pub ed25519.PublicKey) string {
	return Identity + ` namespaces="` + Namespace + `" ` + sshsig.PublicKey(pub)
}

// Filename is what a document is saved as: the name it is about and the day.
// A name holds letters, digits, dots and hyphens; anything else, a port's
// colon among them, is written as a hyphen, since a system may take it to mean
// something.
func Filename(target, today string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(target))
	safe = strings.Trim(safe[:min(len(safe), 60)], "-.")
	if safe == "" {
		safe = "report"
	}
	return "porch-" + safe + "-" + today + ".zip"
}

// assemble reads the records into one document, or says why they are not one.
func assemble(records []vault.Record) (document, error) {
	if len(records) == 0 {
		return document{}, ErrNotOneSubject
	}
	first := records[0]
	doc := document{
		Format:           Format,
		Target:           display.Mark(first.Target),
		From:             "the internet",
		Standards:        policy.Standards,
		RequirementsRead: policy.RequirementsRead,
		Touched:          []touched{},
	}
	if first.From == "network" {
		doc.From = "the operator's own network"
	}

	for _, r := range records {
		known := slices.ContainsFunc(checks, func(c struct{ name, label, doc string }) bool { return c.name == r.Check })
		if !known || r.From != first.From || !strings.EqualFold(r.Target, first.Target) {
			return document{}, ErrNotOneSubject
		}
	}

	for _, c := range checks {
		var one *vault.Record
		for i := range records {
			if records[i].Check != c.name {
				continue
			}
			if one != nil {
				return document{}, ErrNotOneSubject
			}
			one = &records[i]
		}
		if one == nil {
			continue
		}
		drawn, err := read(one)
		if err != nil {
			return document{}, err
		}
		drawn.Label, drawn.Method = c.label, checksDoc+"#"+c.doc
		for i := range drawn.Found {
			drawn.Found[i].Label = c.label
		}
		doc.Checks = append(doc.Checks, drawn)
	}

	// Numbered through the whole document, the worst first, whichever check
	// found it: the reader has one list to work down, not one for each check.
	for i := range doc.Checks {
		for j := range doc.Checks[i].Found {
			doc.found = append(doc.found, &doc.Checks[i].Found[j])
		}
	}
	slices.SortStableFunc(doc.found, func(a, b *finding) int {
		return policy.Verdict(b.Verdict).Rank() - policy.Verdict(a.Verdict).Rank()
	})
	for i, f := range doc.found {
		f.Number = i + 1
	}

	for _, req := range policy.Requirements() {
		var by []int
		for _, f := range doc.found {
			if slices.Contains(f.Touches, requirement{req.Standard, req.Number}) {
				by = append(by, f.Number)
			}
		}
		if len(by) > 0 {
			doc.Touched = append(doc.Touched, touched{req, by})
		}
	}
	return doc, nil
}

// read takes one kept report apart.
func read(r *vault.Record) (checked, error) {
	out := checked{
		Check: r.Check, Kept: r.Date, Verdict: r.Verdict, Policy: display.Mark(r.Policy),
		Found: []finding{}, Report: r.Report,
	}
	// Findings is the list the pages draw, and count: the rules found broken,
	// each once. The tables under it carry some of them again, beside the row
	// that broke them, and are not read here, so that the document and the
	// page say one number (R16).
	var body struct {
		Withheld string          `json:"withheld"`
		Notes    json.RawMessage `json:"notes"`
		Findings []struct {
			policy.Finding
			Fix *policy.Fix `json:"fix"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(r.Report, &body); err != nil {
		return checked{}, err
	}
	out.Withheld = display.Mark(body.Withheld)

	// Notes written before they carried a kind were bare strings, and are
	// left to the data: which of the three they are cannot be told from the
	// sentence.
	var notes []policy.Note
	if len(body.Notes) > 0 && json.Unmarshal(body.Notes, &notes) == nil {
		for _, n := range notes {
			n.Text = display.Mark(n.Text)
			switch n.Kind {
			case policy.KindObserved:
				out.Observed = append(out.Observed, n.Text)
			case policy.KindUnsettled:
				out.Unsettled = append(out.Unsettled, n.Text)
			case policy.KindStanding:
				out.Standing = append(out.Standing, n)
			}
		}
	}

	domain := host(r.Target)
	fill := func(s string) string { return strings.ReplaceAll(s, "{domain}", domain) }
	for _, f := range body.Findings {
		one := finding{
			Rule: display.Mark(f.RuleID), Verdict: string(f.Verdict), Title: display.Mark(f.Title),
			Touches: []requirement{}, Rationale: display.Mark(f.Rationale),
		}
		for _, req := range policy.Touches(f.RuleID) {
			one.Touches = append(one.Touches, requirement{req.Standard, req.Number})
		}
		for _, ref := range f.References {
			one.References = append(one.References, policy.Reference{Label: display.Mark(ref.Label), URL: display.Mark(ref.URL)})
		}
		if f.Fix != nil {
			one.Steps = display.Mark(fill(f.Fix.Steps))
			for _, e := range f.Fix.Examples {
				lines := strings.Split(fill(e.Text), "\n")
				for i, line := range lines {
					lines[i] = display.Mark(line)
				}
				one.Examples = append(one.Examples, policy.Example{For: display.Mark(e.For), Text: strings.Join(lines, "\n")})
			}
		}
		out.Found = append(out.Found, one)
	}
	return out, nil
}

// host is the name in a target, without a port after it: what a fix's example
// names.
func host(target string) string {
	if h, _, err := net.SplitHostPort(target); err == nil {
		return h
	}
	return target
}
