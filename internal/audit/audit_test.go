package audit

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"html"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/sshsig"
	"github.com/denyfirst/porch/internal/vault"
)

var testKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))

// graded writes one finding as a report's JSON carries it.
func graded(rule, verdict, title string) string {
	return `{"ruleId":"` + rule + `","verdict":"` + verdict + `","title":"` + title + `","rationale":"Why ` + title + ` matters.",` +
		`"references":[{"label":"RFC 9846","url":"https://www.rfc-editor.org/rfc/rfc9846"}],` +
		`"fix":{"steps":"Put {domain} right.","examples":[{"for":"nginx","text":"server_name {domain};\n    listen 443;"}]}}`
}

func kept(check, verdict, body string) vault.Record {
	return vault.Record{
		Entry:  vault.Entry{ID: strings.Repeat("a", 32), Check: check, Target: "example.org", Date: "2026-12-26", Verdict: verdict, Policy: "porch-" + check + "-v1"},
		Report: json.RawMessage(body),
	}
}

func sample() []vault.Record {
	return []vault.Record{
		kept("mail", "weak", `{"findings":[`+graded("mail.dmarc-absent", "weak", "No DMARC record")+`],"notes":[
			{"kind":"observed","text":"The records were read from two servers."},
			{"kind":"unsettled","text":"Port 25 did not answer from here."},
			{"kind":"standing","text":"Only the published records are read."}]}`),
		kept("tls", "insecure", `{"findings":[`+graded("version.deprecated", "weak", "TLS 1.0 is accepted")+`,`+graded("cert.expired", "insecure", "Certificate has expired")+`],"tls":{"versions":[
			{"findings":[`+graded("version.deprecated", "weak", "TLS 1.0 is accepted, said beside its row")+`]}]},"notes":[
			{"kind":"standing","text":"Only the published records are read."}]}`),
		kept("dns", "", `{"withheld":"no name server answered"}`),
	}
}

func unzip(t *testing.T, body []byte) map[string][]byte {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if out[f.Name] != nil {
			t.Errorf("%s is in the ZIP twice", f.Name)
		}
		if !f.Modified.IsZero() && f.Modified.Year() > 1980 {
			t.Errorf("%s says when it was made, to the minute: %v", f.Name, f.Modified)
		}
		out[f.Name] = b
	}
	return out
}

func bundle(t *testing.T, records []vault.Record) map[string][]byte {
	t.Helper()
	body, err := Bundle(testKey, "v9.9.9", "2026-12-27", records)
	if err != nil {
		t.Fatal(err)
	}
	return unzip(t, body)
}

// What is handed over is two files, each with a signature of its own that
// verifies over it and over nothing else, the key they are checked with, and
// how.
func TestEachFileOfASignedReportIsSignedOnItsOwn(t *testing.T) {
	files := bundle(t, sample())
	names := slices.Sorted(func(yield func(string) bool) {
		for n := range files {
			if !yield(n) {
				return
			}
		}
	})
	if want := []string{"CHECK.txt", "report.html", "report.html.sig", "report.json", "report.json.sig", "signers"}; !slices.Equal(names, want) {
		t.Fatalf("the ZIP holds %v", names)
	}

	pub, _ := testKey.Public().(ed25519.PublicKey)
	for _, name := range []string{"report.html", "report.json"} {
		if err := sshsig.Verify(pub, Namespace, files[name], files[name+".sig"]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if sshsig.Verify(pub, Namespace, append(bytes.Clone(files[name]), ' '), files[name+".sig"]) == nil {
			t.Errorf("the signature on %s holds after it was changed", name)
		}
		if !strings.Contains(string(files["CHECK.txt"]), command(name)) {
			t.Errorf("CHECK.txt does not say how to check %s", name)
		}
	}
	if sshsig.Verify(pub, Namespace, files["report.json"], files["report.html.sig"]) == nil {
		t.Error("the signature on one file holds for the other")
	}
	if got, want := string(files["signers"]), `porch namespaces="porch-report@denyfirst.dev" `+sshsig.PublicKey(pub)+"\n"; got != want {
		t.Errorf("signers holds %q", got)
	}
	for _, name := range []string{"report.html", "report.json", "CHECK.txt"} {
		if !strings.Contains(html.UnescapeString(string(files[name])), sshsig.Fingerprint(pub)) {
			t.Errorf("%s does not name the key it is checked with", name)
		}
	}
	for name, body := range files {
		if bytes.Contains(body, testKey.Seed()) {
			t.Errorf("%s holds the key itself", name)
		}
	}
}

// The data is what the page shows and more: each check's report whole, its
// findings numbered through the document with the worst first, and what they
// touch.
func TestTheDataNumbersFindingsAndNamesWhatTheyTouch(t *testing.T) {
	files := bundle(t, sample())
	var doc document
	if err := json.Unmarshal(files["report.json"], &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Format != Format || doc.Target != "example.org" || doc.From != "the internet" || doc.Made != "2026-12-27" || doc.By.Version != "v9.9.9" {
		t.Errorf("the data describes itself as %+v", doc)
	}
	var order []string
	for _, c := range doc.Checks {
		order = append(order, c.Check+" "+c.Kept+" "+c.Policy)
	}
	if want := []string{"tls 2026-12-26 porch-tls-v1", "dns 2026-12-26 porch-dns-v1", "mail 2026-12-26 porch-mail-v1"}; !slices.Equal(order, want) {
		t.Fatalf("the checks are %v", order)
	}
	got := map[string]int{}
	for _, c := range doc.Checks {
		for _, f := range c.Found {
			got[f.Rule] = f.Number
		}
	}
	if len(got) != 3 || got["cert.expired"] != 1 || got["version.deprecated"] != 2 || got["mail.dmarc-absent"] != 3 {
		t.Errorf("the findings are numbered %v", got)
	}

	touched := map[string][]int{}
	for _, r := range doc.Touched {
		touched[r.Standard+" "+r.Number] = r.Findings
	}
	for number, want := range map[string][]int{
		"pci-dss 4.2.1": {1, 2}, "pci-dss 5.4.1": {3},
		"iso-27001 A.8.24": {1, 2}, "iso-27001 A.5.14": {3},
		"nis2 9.2(c)(ii)": {1}, "nis2 9.2(a)": {2}, "nis2 6.7.2(k)": {3},
	} {
		if !slices.Equal(touched[number], want) {
			t.Errorf("%s is touched by %v, want %v", number, touched[number], want)
		}
		delete(touched, number)
	}
	if len(touched) != 0 {
		t.Errorf("and these are named beside them: %v", touched)
	}

	var whole struct {
		TLS struct {
			Versions []struct{ Findings []policy.Finding }
		}
	}
	if err := json.Unmarshal(doc.Checks[0].Report, &whole); err != nil || len(whole.TLS.Versions) != 1 || len(whole.TLS.Versions[0].Findings) != 1 {
		t.Errorf("the check's own report is not whole in the data: %v", err)
	}
}

// The page says every finding with its reason, its document and its fix, with
// the name filled in; what was not measured, as that; and a limit two checks
// share, once.
func TestThePageSaysWhatWasFoundAndWhatWasNot(t *testing.T) {
	page := string(bundle(t, sample())["report.html"])
	for _, want := range []string{
		"Checked from the internet.", "Made on 2026-12-27 by an installation of Porch v9.9.9",
		"3 rules were found broken, the worst first.",
		"Certificate has expired", "Why Certificate has expired matters.", "<code>cert.expired</code>",
		`<a href="https://www.rfc-editor.org/rfc/rfc9846">RFC 9846</a>`,
		"Put example.org right.", "server_name example.org;\n    listen 443;",
		"PCI DSS 4.2.1, ISO 27001 A.8.24, NIS2 9.2(c)(ii)",
		"Not graded: no name server answered.", `<span class="stamp stamp-ungraded">not graded</span>`,
		"Port 25 did not answer from here.", "The records were read from two servers.",
		"PCI DSS v4.0.1", "ISO/IEC 27001:2022, Annex A", "NIS2, Implementing Regulation (EU) 2024/2690, Annex",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	if n := strings.Count(page, "Only the published records are read."); n != 1 {
		t.Errorf("a limit two checks share is said %d times", n)
	}
	// The list the pages count, and not what the tables under it say again.
	if strings.Contains(page, "said beside its row") {
		t.Error("a finding is counted once in the list and again beside its row")
	}
	if first, last := strings.Index(page, "Certificate has expired"), strings.Index(page, "TLS 1.0 is accepted"); first > last {
		t.Error("the worst finding is not first")
	}

	clean := string(bundle(t, []vault.Record{kept("tls", "strong", `{"findings":[]}`)})["report.html"])
	for _, want := range []string{
		"No rule of these rule sets was found broken.", "a rule that was not measured was not passed",
		"None, since no rule was found broken.",
	} {
		if !strings.Contains(clean, want) {
			t.Errorf("a page with nothing found does not say %q", want)
		}
	}
	for _, never := range []string{"What could not be established", "What was measured and is not graded", "What these checks never see", "PCI DSS v4.0.1"} {
		if strings.Contains(clean, never) {
			t.Errorf("a page with nothing under it has the heading %q", never)
		}
	}

	bare := string(bundle(t, []vault.Record{kept("tls", "", `{}`)})["report.html"])
	if !strings.Contains(bare, "This is not a clean result; it is an absent one.") {
		t.Error("a check that measured nothing is not said to be that")
	}
}

// It says what the signature does not show and what the table of requirements
// does not mean, and never that a standard is met.
func TestASignedReportClaimsNoMoreThanItShows(t *testing.T) {
	files := bundle(t, sample())
	page, check := html.UnescapeString(string(files["report.html"])), string(files["CHECK.txt"])
	for _, want := range []string{
		"This is not a statement that the requirement is not met, and a requirement that is not listed is not one that is met",
		"The reading is Porch's own, and the numbers were last checked on " + policy.RequirementsRead + " against published lists of them",
		"by itself it shows only that the two belong together",
		"It does not show when, and it does not show that the program there was not altered",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	for _, want := range []string{"by itself it shows only that they belong\ntogether", "It does\nnot show when", "does not\nshow that the program there was not altered"} {
		if !strings.Contains(check, want) {
			t.Errorf("CHECK.txt does not say %q", want)
		}
	}
	claims := regexp.MustCompile(`(?i)\bcomplian(t|ce)\b|\bcomplies\b|\bcertified\b|\bpassed the\b`)
	for name, body := range files {
		if m := claims.Find(body); m != nil {
			t.Errorf("%s says %q", name, m)
		}
	}
}

// What a kept report holds was written, in part, by whoever was checked. None
// of it is markup here, none of it is a link that is not https, and none of it
// acts on what shows it (R10).
func TestNothingFromAReportActsOnThePage(t *testing.T) {
	hostile := `<script>alert(1)</script>"><img src=x onerror=alert(2)>` + "\u202egpj\x1b[2J"
	quoted, _ := json.Marshal(hostile)
	q := string(quoted)
	r := kept("tls", "weak", `{"withheld":`+q+`,"findings":[{"ruleId":`+q+`,"verdict":"weak","title":`+q+`,"rationale":`+q+`,
		"references":[{"label":`+q+`,"url":"javascript:alert(3)"},{"label":"plain","url":"http://example.net/"}],
		"fix":{"steps":`+q+`,"examples":[{"for":`+q+`,"text":`+q+`}]}}],
		"notes":[{"kind":"observed","text":`+q+`},{"kind":"unsettled","text":`+q+`},{"kind":"standing","text":`+q+`}]}`)
	r.Target, r.Policy = "a"+hostile, hostile
	// Why a check graded nothing is printed only for one that did not.
	silent := kept("mail", "", `{"withheld":`+q+`}`)
	silent.Target = r.Target
	files := bundle(t, []vault.Record{r, silent})
	page := string(files["report.html"])
	for _, never := range []string{"<script", "<img", "javascript:", "http://", "\u202e", "\x1b"} {
		if strings.Contains(page, never) {
			t.Errorf("the page holds %q", never)
		}
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("what the report said is not on the page as text")
	}
	if strings.Contains(string(files["CHECK.txt"]), "\x1b") {
		t.Error("CHECK.txt would act on a terminal")
	}

	// A verdict nobody here gives is a word, and never a class of ours.
	odd := kept("tls", `strong" onclick="x`, `{}`)
	if p := string(bundle(t, []vault.Record{odd})["report.html"]); strings.Contains(p, `onclick="x`) || !strings.Contains(p, "stamp-ungraded") {
		t.Error("a verdict that is not one of ours reached the markup")
	}
}

// The file asks nobody for anything when it is opened, and could not if it
// tried: no script, no request, and a policy of its own that refuses both.
func TestThePageAsksNobodyForAnything(t *testing.T) {
	page := string(bundle(t, sample())["report.html"])
	if !strings.Contains(page, `content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"`) {
		t.Error("the page has no policy of its own")
	}
	if m := regexp.MustCompile(`(?i)<(script|link|img|iframe|form|object|embed|video|audio|base)\b|@import|url\(|\ssrc=|\son[a-z]+=`).FindString(page); m != "" {
		t.Errorf("the page holds %q", m)
	}
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		if !strings.HasPrefix(m[1], "https://") {
			t.Errorf("the page links to %q", m[1])
		}
	}
}

// One document is about one name, checked from one place, with one report of
// each check, all of them checks that grade.
func TestOneDocumentIsAboutOneSubject(t *testing.T) {
	tls, mail := kept("tls", "strong", `{}`), kept("mail", "strong", `{}`)
	with := func(r vault.Record, change func(*vault.Record)) vault.Record { change(&r); return r }
	for name, records := range map[string][]vault.Record{
		"nothing":          nil,
		"one check twice":  {tls, tls},
		"two names":        {tls, with(mail, func(r *vault.Record) { r.Target = "example.net" })},
		"two places":       {tls, with(mail, func(r *vault.Record) { r.From = "network" })},
		"an inventory":     {with(tls, func(r *vault.Record) { r.Check = "names" })},
		"an unknown check": {tls, with(mail, func(r *vault.Record) { r.Check = "x" })},
		"no check":         {with(tls, func(r *vault.Record) { r.Check = "" })},
	} {
		if body, err := Bundle(testKey, "v", "2026-12-27", records); !errors.Is(err, ErrNotOneSubject) || body != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Bundle(testKey, "v", "2026-12-27", []vault.Record{tls, with(mail, func(r *vault.Record) { r.Target = "Example.ORG" })}); err != nil {
		t.Errorf("a name typed in capitals is another name: %v", err)
	}
	if _, err := Bundle(testKey, "v", "2026-12-27", []vault.Record{kept("tls", "strong", `not json`)}); err == nil {
		t.Error("a report that cannot be read was signed")
	}
	if _, err := Bundle(nil, "v", "2026-12-27", []vault.Record{tls}); err == nil {
		t.Error("a document was signed with no key")
	}

	inside := with(tls, func(r *vault.Record) { r.From = "network"; r.Target = "10.0.0.7:8443" })
	page := html.UnescapeString(string(bundle(t, []vault.Record{inside})["report.html"]))
	if !strings.Contains(page, "Checked from the operator's own network.") {
		t.Error("a host checked from inside is not said to be")
	}
}

// Notes written before they carried a kind were bare strings. They are left to
// the data, and the rest of that report is read as any other.
func TestAReportFromBeforeNotesHadAKindIsRead(t *testing.T) {
	files := bundle(t, []vault.Record{kept("tls", "weak", `{"findings":[`+graded("version.deprecated", "weak", "TLS 1.0 is accepted")+`],"notes":["a sentence of its time"]}`)})
	if page := string(files["report.html"]); !strings.Contains(page, "TLS 1.0 is accepted") || !strings.Contains(page, "1 rule was found broken") || strings.Contains(page, "a sentence of its time") {
		t.Error("the page guesses what an old note was, or lost the findings beside it")
	}
	if !strings.Contains(string(files["report.json"]), "a sentence of its time") {
		t.Error("an old note is not in the data either")
	}
}

// A fix names the host and not the port that was asked, and a finding that
// touches two requirements of one standard names the standard once.
func TestAFindingOnAPortIsPutRightByName(t *testing.T) {
	r := kept("tls", "insecure", `{"findings":[`+graded("cert.roca", "insecure", "A key from a broken generator")+`]}`)
	r.Target = "example.org:8443"
	page := string(bundle(t, []vault.Record{r})["report.html"])
	for _, want := range []string{
		"<h1>example.org:8443</h1>", "Put example.org right.",
		"<dt>Touches</dt><dd>PCI DSS 4.2.1, ISO 27001 A.8.8 and A.8.24, NIS2 6.6.1(a) and 9.2(a)</dd>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
}

// A rule this build does not know is printed and touches nothing: nothing is
// guessed for it.
func TestARuleFromAnotherBuildTouchesNothing(t *testing.T) {
	page := string(bundle(t, []vault.Record{kept("tls", "weak", `{"findings":[`+graded("cert.renamed-since", "weak", "An old finding")+`]}`)})["report.html"])
	if !strings.Contains(page, "An old finding") || strings.Contains(page, "<dt>Touches</dt>") || strings.Contains(page, "PCI DSS v4.0.1") {
		t.Error("something is said about what an unknown rule touches")
	}
}

func TestTheFileIsNamedForWhatItIsAbout(t *testing.T) {
	for target, want := range map[string]string{
		"example.org":            "porch-example.org-2026-12-27.zip",
		"Example.org:8443":       "porch-example.org-8443-2026-12-27.zip",
		"[2001:db8::1]:443":      "porch-2001-db8--1--443-2026-12-27.zip",
		`../"x"` + "\r\n":        "porch-x-2026-12-27.zip",
		"":                       "porch-report-2026-12-27.zip",
		strings.Repeat("a", 300): "porch-" + strings.Repeat("a", 60) + "-2026-12-27.zip",
	} {
		if got := Filename(target, "2026-12-27"); got != want {
			t.Errorf("Filename(%q) = %q, want %q", target, got, want)
		}
	}
}

// The checks a document holds are the graded ones the pages draw, under the
// names the pages give them, so that a check added later is not one an
// auditor's document refuses without anybody having decided it.
func TestADocumentHoldsEveryGradedCheckUnderItsName(t *testing.T) {
	src, err := os.ReadFile("../web/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	order := regexp.MustCompile(`const CHECK_ORDER = \[([^\]]*)\]`).FindSubmatch(src)
	if order == nil {
		t.Fatal("app.js no longer says which checks a report draws")
	}
	var drawn []string
	for _, m := range regexp.MustCompile(`"([a-z]+)"`).FindAllSubmatch(order[1], -1) {
		drawn = append(drawn, string(m[1]))
	}
	var here []string
	for _, c := range checks {
		here = append(here, c.name)
		label := regexp.MustCompile(`(?m)^  ` + c.name + `: \{\n    label: "([^"]+)"`).FindSubmatch(src)
		if label == nil || string(label[1]) != c.label {
			t.Errorf("%s is called %q here and %q on the pages", c.name, c.label, label)
		}
	}
	slices.Sort(drawn)
	slices.Sort(here)
	if len(drawn) == 0 || !slices.Equal(drawn, here) {
		t.Errorf("the pages draw %v and a document holds %v", drawn, here)
	}
	doc, err := os.ReadFile("../../docs/checks.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if !regexp.MustCompile(`(?mi)^## ` + c.doc + `\b|<a id="` + c.doc + `"|name="` + c.doc + `"`).Match(doc) {
			t.Errorf("docs/checks.md has no part %q to link to", c.doc)
		}
	}
}
