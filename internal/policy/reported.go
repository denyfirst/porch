package policy

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
)

// Reported is one finding as a report's JSON carries it, with the fix that was
// written beside it when the report was made.
type Reported struct {
	Finding
	Fix *Fix `json:"fix"`
}

// FindingsIn is every finding in a report's JSON, each once: by rule and
// title, as History and Watch tell two apart, the worst first and then by
// rule. The one that names both retired versions of TLS is left out, since the
// version table carries one for each.
//
// Read from the JSON rather than from the report's own type, so that a report
// that was kept is read as one just made is, whichever check it is of.
func FindingsIn(report []byte) ([]Reported, error) {
	var doc any
	if err := json.Unmarshal(report, &doc); err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var out []Reported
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
			if seen[key] || title == BothDeprecatedTitle {
				return nil
			}
			seen[key] = true
			one, err := json.Marshal(v)
			if err != nil {
				return err
			}
			var f Reported
			if err := json.Unmarshal(one, &f); err != nil {
				return err
			}
			if f.Verdict == Weak || f.Verdict == Insecure {
				out = append(out, f)
			}
		}
		return nil
	}
	if err := walk(doc); err != nil {
		return nil, err
	}
	slices.SortStableFunc(out, func(a, b Reported) int {
		return cmp.Or(
			cmp.Compare(b.Verdict.Rank(), a.Verdict.Rank()),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Title, b.Title),
		)
	})
	return out, nil
}
