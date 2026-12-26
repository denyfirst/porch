//go:build !demo

package watch

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/vault"
	"github.com/denyfirst/porch/internal/webscan"
)

// reach is a strong Reach report whose page has code from the hosts given,
// written by the rules' own list so that Watch reads the fields a report has.
func reach(t *testing.T, content policy.ContentFacts, hosts ...string) string {
	t.Helper()
	content.Read = true
	for _, h := range hosts {
		content.Others = append(content.Others, policy.OtherHost{Host: h, Kind: "script"})
	}
	content.Others = append(content.Others, policy.OtherHost{Host: "images.example.net", Kind: "image"})
	body, err := json.Marshal(webscan.Result{Host: "example.org", Policy: policy.WebVersion, Verdict: policy.Strong, Elsewhere: policy.WhoElse(content)})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Code from a host no kept report has listed in the page is something to look
// at: it is how a page is made to send what is typed into it elsewhere, and
// no rule grades it. Each such host is one thing, an image is none, code that
// went is none, and a list that is not whole says nothing either way.
func TestNewCodeInThePageIsSomethingToLookAt(t *testing.T) {
	whole := policy.ContentFacts{}
	partial := policy.ContentFacts{Truncated: true}
	for _, c := range []struct {
		name string
		kept []string // oldest first
		now  string
		want int
	}{
		{"the first report ever", nil, reach(t, whole, "cdn.example.net"), 0},
		{"the same code", []string{reach(t, whole, "cdn.example.net")}, reach(t, whole, "cdn.example.net"), 0},
		{"another host", []string{reach(t, whole, "cdn.example.net")}, reach(t, whole, "cdn.example.net", "stolen.example"), 1},
		{"two others, where there was none", []string{reach(t, whole)}, reach(t, whole, "a.example", "b.example"), 2},
		{"an image from another host", []string{reach(t, whole, "a.example")}, reach(t, policy.ContentFacts{Others: []policy.OtherHost{{Host: "new.example", Kind: "image"}}}, "a.example"), 0},
		{"one that went", []string{reach(t, whole, "a.example", "b.example")}, reach(t, whole, "a.example"), 0},
		{"one listed before the last report", []string{reach(t, whole, "a.example"), reach(t, whole)}, reach(t, whole, "a.example"), 0},
		{"a kept page read in part", []string{reach(t, partial, "a.example")}, reach(t, whole, "b.example"), 0},
		{"a page read in part now", []string{reach(t, whole, "a.example")}, reach(t, partial, "b.example"), 0},
		{"kept before the list existed", []string{clean}, reach(t, whole, "a.example"), 0},
	} {
		h := &history{reports: map[string][]byte{}}
		for i, r := range c.kept {
			id := fmt.Sprint(i)
			h.entries = append(h.entries, vault.Entry{ID: id, Check: "web", Target: "example.org", Date: "2026-12-0" + fmt.Sprint(i+1), Seq: int64(i)})
			h.reports[id] = []byte(r)
		}
		a := &api{reply: func(check, _ string) (int, string) {
			if check == "web" {
				return 200, c.now
			}
			return 200, clean
		}}
		s := newService(t, a, domains{{Name: "example.org"}}, h, nil)
		if res := s.run(context.Background()); res.Things != c.want {
			t.Errorf("%s: %d to look at, want %d", c.name, res.Things, c.want)
		}
	}
}
