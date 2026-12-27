package mailscan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/denyfirst/porch/internal/dnsclient"
	"github.com/denyfirst/porch/internal/mailports"
	"github.com/denyfirst/porch/internal/policy"
	"github.com/denyfirst/porch/internal/smtptls"
)

// served is a zone that also says where its mail programs should go.
type served struct {
	*zone
	services map[string][]dnsclient.SRV
}

func (s served) LookupSRV(_ context.Context, name string) (dnsclient.SRVAnswer, error) {
	records, ok := s.services[name]
	if !ok {
		return dnsclient.SRVAnswer{}, errors.New("timeout")
	}
	return dnsclient.SRVAnswer{Records: records, Existed: true}, nil
}

// ports answers every host the same, and records which it was asked about.
type ports struct {
	mu     sync.Mutex
	asked  []string
	answer []mailports.Answer
}

func (p *ports) Probe(_ context.Context, host string) []mailports.Answer {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, host)
	return p.answer
}

// refusing is an exchanger nobody could reach, for a test about other ports.
type refusing struct{}

func (refusing) Probe(_ context.Context, host string) smtptls.Result {
	return smtptls.Result{Host: host, Reason: "a reason"}
}

// The ports are asked at the servers the domain itself names, its exchangers
// and its service records, and of those only at one inside the domain and not
// behind an alias: the rest are somebody else's, and are named as not asked.
// No name is guessed, and a deployment that contacts no mail server contacts
// none here either.
func TestMailProgramsPortsAreAskedOnlyAtTheDomainsOwnServers(t *testing.T) {
	skipUnderDemo(t)
	mx := func(hosts ...string) map[string][]dnsclient.MX {
		var out []dnsclient.MX
		for _, h := range hosts {
			out = append(out, dnsclient.MX{Preference: 10, Host: h})
		}
		return map[string][]dnsclient.MX{"example.com": out}
	}
	records := map[string][]string{"example.com": {"v=spf1 mx -all"}}
	for _, c := range []struct {
		name     string
		zone     *zone
		services map[string][]dnsclient.SRV
		want     []string
		line     string
	}{
		{"its own exchanger", &zone{records: records, exchangers: mx("mail.example.com")}, nil,
			[]string{"mail.example.com"}, "Asked at mail.example.com, without signing in."},
		{"a provider's", &zone{records: records, exchangers: mx("mx.provider.example")}, nil,
			nil, "Not asked: the servers the domain names are somebody else's."},
		{"its own name in front of a provider", &zone{records: records, exchangers: mx("mail.example.com"),
			aliases: map[string][]string{"mail.example.com": {"mx.provider.example"}}}, nil,
			nil, "Not asked: the servers the domain names are somebody else's."},
		{"none", &zone{records: records}, nil, nil, "Not asked: the domain names no mail server of its own."},
		{"a provider's exchanger and its own IMAP server", &zone{records: records, exchangers: mx("mx.provider.example")},
			map[string][]dnsclient.SRV{
				"_imaps._tcp.example.com":       {{Port: 993, Host: "imap.example.com"}},
				"_submissions._tcp.example.com": {{Port: 465, Host: "smtp.example.com"}, {Port: 465, Host: "smtp.provider.example"}},
				"_pop3s._tcp.example.com":       {{Port: 0, Host: "."}},
			}, []string{"imap.example.com", "smtp.example.com"},
			"Asked at imap.example.com and smtp.example.com, without signing in. Not asked at mx.provider.example and smtp.provider.example: outside the domain or behind an alias, so somebody else's."},
		{"one server named twice", &zone{records: records, exchangers: mx("mail.example.com")},
			map[string][]dnsclient.SRV{"_imaps._tcp.example.com": {{Port: 993, Host: "Mail.example.com"}}},
			[]string{"mail.example.com"}, "Asked at mail.example.com, without signing in."},
		{"more than are asked", &zone{records: records, exchangers: mx("a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com")}, nil,
			[]string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}, "Asked at a.example.com, b.example.com, c.example.com and d.example.com, without signing in."},
	} {
		p := &ports{answer: []mailports.Answer{{Service: mailports.Services[2], Open: true, Measured: true, Offered: true, Encrypted: true,
			Version: "TLS 1.3", Trusted: true, NameMatches: true}}}
		var r Resolver = c.zone
		if c.services != nil {
			r = served{c.zone, c.services}
		}
		got, err := (&Scanner{Resolver: r, ReadExchangers: true, Exchangers: refusing{}, ClientPorts: p}).Scan(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(p.asked)
		if !slices.Equal(p.asked, c.want) {
			t.Errorf("%s: asked %v, want %v", c.name, p.asked, c.want)
		}
		if got.Observed.ClientPortsLine != c.line {
			t.Errorf("%s: the report says\n%q, want\n%q", c.name, got.Observed.ClientPortsLine, c.line)
		}
		for i, x := range got.Observed.ClientPorts {
			if x.Host != got.Observed.ClientHosts[i] || x.Port != "993" || !strings.HasPrefix(x.Line, "TLS 1.3 from the first byte, certificate verifies") {
				t.Errorf("%s: %+v", c.name, x)
			}
		}

		silent := &ports{}
		quiet, err := (&Scanner{Resolver: r, Exchangers: refusing{}, ClientPorts: silent}).Scan(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if len(silent.asked) != 0 || !strings.Contains(quiet.Observed.ClientPortsLine, "does not contact mail servers") {
			t.Errorf("%s: a deployment that contacts no mail server asked %v and says %q", c.name, silent.asked, quiet.Observed.ClientPortsLine)
		}
	}
}

// What a port answered reaches the rules: a password taken before encryption
// is found, by the host and the port.
func TestWhatAPortAnswersReachesTheRules(t *testing.T) {
	skipUnderDemo(t)
	p := &ports{answer: []mailports.Answer{{Service: mailports.Services[3], Open: true, Measured: true, Offered: true, Encrypted: true,
		Version: "TLS 1.3", Trusted: true, NameMatches: true, ClearSignIn: true}}}
	z := &zone{records: map[string][]string{"example.com": {"v=spf1 mx -all"}},
		exchangers: map[string][]dnsclient.MX{"example.com": {{Preference: 10, Host: "mail.example.com"}}}}
	got, err := (&Scanner{Resolver: z, ReadExchangers: true, Exchangers: refusing{}, ClientPorts: p}).Scan(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got.Findings {
		if f.RuleID == "mail.client-port-password-in-clear" {
			if f.Verdict != policy.Weak || !strings.Contains(f.Rationale, "mail.example.com on 143") {
				t.Errorf("the finding is %+v", f)
			}
			return
		}
	}
	t.Errorf("no finding about the password among %v", findingIDs(got))
}

// A caller that brings its own way to the exchangers and none to these ports
// reaches no network by the other: nothing is asked, and that is said.
func TestAGivenProberIsNotJoinedByAnotherThatReachesTheNetwork(t *testing.T) {
	skipUnderDemo(t)
	z := &zone{records: map[string][]string{"example.com": {"v=spf1 mx -all"}},
		exchangers: map[string][]dnsclient.MX{"example.com": {{Preference: 10, Host: "mail.example.com"}}}}
	got, err := (&Scanner{Resolver: z, ReadExchangers: true, Exchangers: refusing{}}).Scan(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if f := got.Observed; len(f.ClientPorts) != 0 || f.ClientPortsLine != "Not asked: this scan was given no way to ask them." {
		t.Errorf("asked %v, and says %q", f.ClientPorts, f.ClientPortsLine)
	}
}
