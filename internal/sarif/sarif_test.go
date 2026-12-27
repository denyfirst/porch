package sarif

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
)

func grade(rule string, v policy.Verdict, title, rationale string) policy.Finding {
	return policy.Finding{
		RuleID: rule, Verdict: v, Title: title, Rationale: rationale, Policy: "porch-web-v0",
		References: []policy.Reference{{Label: "RFC 1", URL: "https://www.rfc-editor.org/rfc/rfc1"}, {Label: "RFC 2", URL: "https://www.rfc-editor.org/rfc/rfc2"}},
	}
}

// report is shaped as the reports are: findings in a list of their own, and
// inside the rows of a table.
func report() any {
	return map[string]any{
		"verdict": "insecure",
		"findings": []policy.Finding{
			grade("hsts.absent", policy.Weak, "No HSTS", "The first visit can be intercepted."),
			grade("version.deprecated", policy.Insecure, policy.BothDeprecatedTitle, "Both."),
		},
		"tls": map[string]any{"versions": []any{
			map[string]any{"name": "TLS 1.1", "findings": []policy.Finding{grade("version.deprecated", policy.Insecure, "TLS 1.1 is deprecated", "Accepted here.")}},
			map[string]any{"name": "TLS 1.0", "findings": []policy.Finding{grade("version.deprecated", policy.Insecure, "TLS 1.0 is deprecated", "Accepted here.")}},
			map[string]any{"name": "TLS 1.3", "findings": []policy.Finding{grade("version.current", policy.Strong, "TLS 1.3", "Nothing wrong with it.")}},
			map[string]any{"name": "again", "findings": []policy.Finding{grade("hsts.absent", policy.Weak, "No HSTS", "Said twice.")}},
		}},
		"notes": []any{map[string]any{"title": "a title alone is not a finding"}},
	}
}

func read(t *testing.T, version string, reports ...Report) log {
	t.Helper()
	b, err := Write(version, reports)
	if err != nil {
		t.Fatal(err)
	}
	var out log
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every finding of the report is in the list once, the worst first, with the
// words, the documents and the fix the report gives it.
func TestEveryFindingIsInTheListOnce(t *testing.T) {
	out := read(t, "v0.51.0", Report{Check: "web", Target: "example.com", Verdict: policy.Insecure, Body: report()})
	if out.Version != "2.1.0" || len(out.Runs) != 1 {
		t.Fatalf("%d runs of version %q", len(out.Runs), out.Version)
	}
	r := out.Runs[0]
	if d := r.Tool.Driver; d.Name != "Porch" || d.Version != "0.51.0" {
		t.Errorf("made by %q %q", d.Name, d.Version)
	}
	if r.Automation.ID != "porch/web/example.com/" {
		t.Errorf("the list is kept apart as %q", r.Automation.ID)
	}

	var got []string
	for _, x := range r.Results {
		got = append(got, x.Level+" "+x.RuleID+": "+x.Message.Text)
		if r.Tool.Driver.Rules[x.RuleIndex].ID != x.RuleID {
			t.Errorf("%s points at the rule %s", x.RuleID, r.Tool.Driver.Rules[x.RuleIndex].ID)
		}
		if x.Locations[0].Physical.Artifact.URI != "example.com" || x.Locations[0].Physical.Region.StartLine != 1 {
			t.Errorf("%s is at %+v", x.RuleID, x.Locations[0])
		}
	}
	want := []string{
		"error version.deprecated: TLS 1.0 is deprecated. Accepted here.",
		"error version.deprecated: TLS 1.1 is deprecated. Accepted here.",
		"warning hsts.absent: No HSTS. The first visit can be intercepted.",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the list is\n%s", strings.Join(got, "\n"))
	}

	if len(r.Tool.Driver.Rules) != 2 {
		t.Fatalf("%d rules for two", len(r.Tool.Driver.Rules))
	}
	hsts := r.Tool.Driver.Rules[1]
	if hsts.Defaults.Level != "warning" || hsts.HelpURI != "https://www.rfc-editor.org/rfc/rfc1" || hsts.Help == nil {
		t.Fatalf("the rule reads %+v", hsts)
	}
	_, fix := policy.Finding{RuleID: "hsts.absent"}.Advice()
	for _, text := range []string{hsts.Help.Text, hsts.Help.Markdown} {
		if !strings.HasPrefix(text, strings.ReplaceAll(fix.Steps, "{domain}", "example.com")) || strings.Contains(text, "{domain}") {
			t.Errorf("the help does not begin with the fix, or leaves the name blank:\n%s", text)
		}
		for _, e := range fix.Examples {
			if !strings.Contains(text, e.For) || !strings.Contains(text, strings.ReplaceAll(e.Text, "{domain}", "example.com")) {
				t.Errorf("the help leaves out the example for %s", e.For)
			}
		}
		if !strings.Contains(text, "https://www.rfc-editor.org/rfc/rfc2") {
			t.Error("the help leaves out a document")
		}
	}

	// The same report makes the same list.
	again, err := Write("v0.51.0", []Report{{Check: "web", Target: "example.com", Verdict: policy.Insecure, Body: report()}})
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if b, _ := Write("v0.51.0", []Report{{Check: "web", Target: "example.com", Verdict: policy.Insecure, Body: report()}}); string(b) != string(again) {
			t.Fatal("the same report makes two lists")
		}
	}
}

// A list with nothing in it says that nothing is wrong, and the tools that
// read it close what an earlier one raised. So a report that graded nothing is
// not written, and a strong one is.
func TestAReportThatGradedNothingHasNoList(t *testing.T) {
	strong := Report{Check: "dns", Target: "example.com", Verdict: policy.Strong, Body: map[string]any{}}
	out := read(t, "dev", strong)
	if len(out.Runs) != 1 || len(out.Runs[0].Results) != 0 {
		t.Errorf("a strong report reads %+v", out)
	}
	b, _ := Write("dev", []Report{strong})
	if !strings.Contains(string(b), `"results": []`) || !strings.Contains(string(b), `"rules": []`) {
		t.Errorf("an empty list is written as none:\n%s", b)
	}

	ungraded := Report{Check: "dns", Target: "example.org", Body: report()}
	if b, err := Write("dev", []Report{strong, ungraded}); !errors.Is(err, ErrUngraded) || b != nil {
		t.Errorf("a report that graded nothing was written: %v", err)
	}
}

// A finding is told from another by the check, the host, the rule and the
// title, and is the same one when the sentence after it changes.
func TestAFindingIsTheSameOneInTheNextList(t *testing.T) {
	print := func(check, target string, f policy.Finding) string {
		out := read(t, "dev", Report{Check: check, Target: target, Verdict: policy.Weak, Body: []policy.Finding{f}})
		return out.Runs[0].Results[0].Fingerprints["porchFinding/v1"]
	}
	f := grade("cert.expiring", policy.Weak, "The certificate runs out soon", "In 9 days.")
	first := print("tls", "example.com", f)
	later := f
	later.Rationale = "In 8 days."
	if print("tls", "Example.com", later) != first {
		t.Error("the same finding a day later is another one")
	}
	other := f
	other.Title = "Another title"
	rule := f
	rule.RuleID = "cert.other"
	for what, x := range map[string]string{
		"another check": print("mail", "example.com", f), "another host": print("tls", "example.org", f),
		"another title": print("tls", "example.com", other), "another rule": print("tls", "example.com", rule),
	} {
		if x == first {
			t.Errorf("%s is the same finding", what)
		}
	}
}

// A host stands where the format has a file's path, so it has to read as a
// relative address: never as a scheme, never as a way up.
func TestAHostIsWrittenAsARelativeAddress(t *testing.T) {
	for target, want := range map[string]string{
		"example.com":      "example.com",
		"example.com:8443": "example.com/8443",
		"192.0.2.1:443":    "192.0.2.1/443",
		"[2001:db8::1]:22": "2001%3Adb8%3A%3A1/22",
		"2001:db8::1":      "2001%3Adb8%3A%3A1",
	} {
		got := place(target)
		if got != want {
			t.Errorf("%s is written %s, want %s", target, got, want)
		}
		if u, err := url.Parse(got); err != nil || u.IsAbs() || u.Host != "" {
			t.Errorf("%s reads as %+v, %v", got, u, err)
		}
	}
	out := read(t, "dev", Report{Check: "tls", Target: "example.com:8443", Verdict: policy.Weak, Body: []policy.Finding{grade("cert.self-signed", policy.Weak, "T", "R.")}})
	if h := out.Runs[0].Tool.Driver.Rules[0].Help; h != nil && strings.Contains(h.Text, "8443") {
		t.Errorf("the port is in the help, where a name goes: %s", h.Text)
	}
}
