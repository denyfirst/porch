// Package sarif writes a report's findings as SARIF 2.1.0 (OASIS), the format
// GitHub's Security tab and other code scanning tools read.
//
// It is the findings and nothing else of the report: what was measured, the
// notes and the limits have no place in the format, so a reader who has only
// this file has less than the report says. Each finding keeps the words, the
// documents and the fix the report gives it.
//
// # An empty list is a claim
//
// A tool that is handed a new list closes every alert the list leaves out. So
// a run with no results says that nothing is wrong, and it is written only for
// a report that was graded: one that did not finish, or graded nothing, is
// left out whole (R4), and what an earlier list raised stays open.
//
// # The grade, and no score
//
// SARIF has levels, and a finding is an error where it is insecure and a
// warning where it is weak. GitHub also reads a severity from 0 to 10; the
// documents behind these rules give none, so none is written (R21).
package sarif

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/denyfirst/porch/internal/policy"
)

// Report is one graded report to write.
type Report struct {
	// Check is the check that made it, as the command line names it.
	Check string

	// Target is the host or domain it is about, with its port where one was
	// given.
	Target string

	// Verdict is the report's own. An ungraded report cannot be written.
	Verdict policy.Verdict

	// Body is the report, as it is written as JSON.
	Body any
}

// ErrUngraded is the answer to a report that graded nothing.
var ErrUngraded = errors.New("sarif: a report that graded nothing has no list of findings to write")

// Everything below is the shape of the format, and only the parts of it this
// writes. The names are SARIF's.
type (
	log struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}
	run struct {
		Tool       tool       `json:"tool"`
		Automation automation `json:"automationDetails"`
		ColumnKind string     `json:"columnKind"`
		Results    []result   `json:"results"`
	}
	tool struct {
		Driver driver `json:"driver"`
	}
	driver struct {
		Name           string `json:"name"`
		Version        string `json:"version"`
		InformationURI string `json:"informationUri"`
		Rules          []rule `json:"rules"`
	}
	automation struct {
		ID string `json:"id"`
	}
	rule struct {
		ID       string     `json:"id"`
		Short    text       `json:"shortDescription"`
		Full     text       `json:"fullDescription"`
		HelpURI  string     `json:"helpUri,omitempty"`
		Help     *help      `json:"help,omitempty"`
		Defaults defaults   `json:"defaultConfiguration"`
		Bag      properties `json:"properties"`
	}
	text struct {
		Text string `json:"text"`
	}
	help struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown"`
	}
	defaults struct {
		Level string `json:"level"`
	}
	properties struct {
		Tags   []string `json:"tags,omitempty"`
		Policy string   `json:"policy,omitempty"`
	}
	result struct {
		RuleID       string            `json:"ruleId"`
		RuleIndex    int               `json:"ruleIndex"`
		Level        string            `json:"level"`
		Message      text              `json:"message"`
		Locations    []location        `json:"locations"`
		Fingerprints map[string]string `json:"partialFingerprints"`
	}
	location struct {
		Physical physical `json:"physicalLocation"`
	}
	physical struct {
		Artifact artifact `json:"artifactLocation"`
		Region   region   `json:"region"`
	}
	artifact struct {
		URI string `json:"uri"`
	}
	region struct {
		StartLine int `json:"startLine"`
	}
)

// finding is one finding as a report's JSON carries it.
type finding struct {
	policy.Finding
	Fix *policy.Fix `json:"fix"`
}

// Write returns the log: one run for each report, in the order given. version
// is the release that made them.
func Write(version string, reports []Report) ([]byte, error) {
	out := log{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []run{}}
	for _, r := range reports {
		if r.Verdict == policy.Ungraded {
			return nil, ErrUngraded
		}
		one, err := write(version, r)
		if err != nil {
			return nil, err
		}
		out.Runs = append(out.Runs, one)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func write(version string, r Report) (run, error) {
	found, err := findings(r.Body)
	if err != nil {
		return run{}, err
	}
	out := run{
		Tool: tool{Driver: driver{
			// The number without the v before it, which the format asks for.
			Name: "Porch", Version: strings.TrimPrefix(version, "v"), InformationURI: "https://porch.denyfirst.dev/", Rules: []rule{},
		}},
		// What a tool keeps this list apart by: the same check of the same
		// host replaces the list before it, and no other. Everything before
		// the last slash is the category; what would follow it is the run.
		Automation: automation{ID: "porch/" + r.Check + "/" + place(r.Target) + "/"},
		ColumnKind: "utf16CodeUnits",
		Results:    []result{},
	}

	at := map[string]int{}
	for _, f := range found {
		index, known := at[f.RuleID]
		if !known {
			index = len(out.Tool.Driver.Rules)
			at[f.RuleID] = index
			out.Tool.Driver.Rules = append(out.Tool.Driver.Rules, describe(r, f))
		}
		out.Results = append(out.Results, result{
			RuleID:    f.RuleID,
			RuleIndex: index,
			Level:     level(f.Verdict),
			Message:   text{sentence(f.Title) + " " + f.Rationale},
			Locations: []location{{physical{
				// The format was made for files, and a host is not one. The
				// host stands where the file's path does, which is where a
				// reader looks for what an alert is about.
				Artifact: artifact{URI: place(r.Target)},
				Region:   region{StartLine: 1},
			}}},
			Fingerprints: map[string]string{"porchFinding/v1": fingerprint(r, f)},
		})
	}
	return out, nil
}

// findings is every finding in the report, each once: by rule and title, as
// History and Watch tell two apart, the worst first and then by rule. The one
// that names both retired versions of TLS is left out, since the version table
// carries one for each.
func findings(body any) ([]finding, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var out []finding
	var walk func(node any) error
	walk = func(node any) error {
		switch v := node.(type) {
		case []any:
			for _, item := range v {
				if err := walk(item); err != nil {
					return err
				}
			}
		case map[string]any:
			rule, isRule := v["ruleId"].(string)
			title, isTitle := v["title"].(string)
			if !isRule || !isTitle {
				// In a fixed order: a map has none, and which of two findings
				// with one name is kept would change between runs.
				for _, key := range slices.Sorted(maps.Keys(v)) {
					if err := walk(v[key]); err != nil {
						return err
					}
				}
				return nil
			}
			key := rule + "\x00" + title
			if seen[key] || title == policy.BothDeprecatedTitle {
				return nil
			}
			seen[key] = true
			one, err := json.Marshal(v)
			if err != nil {
				return err
			}
			var f finding
			if err := json.Unmarshal(one, &f); err != nil {
				return err
			}
			if f.Verdict == policy.Weak || f.Verdict == policy.Insecure {
				out = append(out, f)
			}
		}
		return nil
	}
	if err := walk(doc); err != nil {
		return nil, err
	}
	slices.SortStableFunc(out, func(a, b finding) int {
		return cmp.Or(
			cmp.Compare(level(a.Verdict), level(b.Verdict)), // error before warning
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Title, b.Title),
		)
	})
	return out, nil
}

// describe is the rule behind a finding: what it is called, how to put it
// right, and the documents it follows.
func describe(r Report, f finding) rule {
	out := rule{
		ID: f.RuleID, Short: text{f.Title}, Full: text{sentence(f.Title)},
		Defaults: defaults{level(f.Verdict)},
		Bag:      properties{Tags: []string{"security", r.Check}, Policy: f.Policy},
	}
	if len(f.References) > 0 {
		out.HelpURI = f.References[0].URL
	}

	var plain, marked strings.Builder
	if f.Fix != nil {
		fill := func(s string) string { return strings.ReplaceAll(s, "{domain}", host(r.Target)) }
		plain.WriteString(fill(f.Fix.Steps))
		marked.WriteString(fill(f.Fix.Steps))
		for _, e := range f.Fix.Examples {
			plain.WriteString("\n\n" + e.For + ":\n" + fill(e.Text))
			marked.WriteString("\n\n**" + e.For + "**\n\n```\n" + fill(e.Text) + "\n```")
		}
	}
	for i, ref := range f.References {
		if i == 0 {
			plain.WriteString("\n\nDocuments:")
			marked.WriteString("\n\n**Documents**\n")
		}
		plain.WriteString("\n" + ref.Label + ": " + ref.URL)
		marked.WriteString("\n- [" + ref.Label + "](" + ref.URL + ")")
	}
	if plain.Len() > 0 {
		out.Help = &help{Text: strings.TrimSpace(plain.String()), Markdown: strings.TrimSpace(marked.String())}
	}
	return out
}

func level(v policy.Verdict) string {
	if v == policy.Insecure {
		return "error"
	}
	return "warning"
}

// sentence is a title with the full stop a title does not have.
func sentence(title string) string {
	return strings.TrimRight(title, ".") + "."
}

// place is the target as a relative address: the host, and the port as a
// step under it, since a colon would make the host read as a scheme.
func place(target string) string {
	step := func(s string) string { return strings.ReplaceAll(url.PathEscape(s), ":", "%3A") }
	if name, port, err := net.SplitHostPort(target); err == nil {
		return step(name) + "/" + step(port)
	}
	return step(target)
}

// host is the target without a port.
func host(target string) string {
	if name, _, err := net.SplitHostPort(target); err == nil {
		return name
	}
	return target
}

// fingerprint is what tells a tool that a finding in this list is the one in
// the list before: the check, the host, the rule and the title. Not the
// sentence after it, which can hold a date or a count that changes while the
// finding does not.
func fingerprint(r Report, f finding) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{r.Check, strings.ToLower(r.Target), f.RuleID, f.Title}, "\x00")))
	return hex.EncodeToString(sum[:16])
}
