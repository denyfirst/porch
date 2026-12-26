package mailscan

import (
	"context"
	"slices"
	"sync"

	"github.com/denyfirst/porch/internal/budget"
	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/exclusion"
	"github.com/denyfirst/porch/internal/mailports"
	"github.com/denyfirst/porch/internal/policy"
)

// clientServices are where a domain says its mail programs should go (RFC
// 6186, and RFC 8314 for _submissions).
var clientServices = []string{
	"_submissions._tcp.", "_submission._tcp.", "_imaps._tcp.", "_imap._tcp.", "_pop3s._tcp.", "_pop3._tcp.",
}

// maxClientHosts bounds how many servers are asked: six connections each.
const maxClientHosts = 4

// clientPorts is what asking found, apart from the rest of the facts: it is
// filled while the exchangers' part of them is written.
type clientPorts struct {
	hosts, elsewhere []string
	ports            []policy.ClientPort
	reason           string
}

// readClientPorts asks the domain's own mail servers what they offer on the
// ports people's mail programs use.
//
// The servers are the ones the domain names: its exchangers, and the hosts its
// service records give. No name is guessed. Of those, only a host inside the
// domain and not behind an alias, for the reason the relay question has: one
// outside it is a provider's, whose ports are theirs to answer for, and what
// this finds is only worth anything to whoever can change the server. The rest
// are named in the report as not asked.
func (s *Scanner) readClientPorts(ctx context.Context, r Resolver, domain string, exchangers []string) clientPorts {
	var out clientPorts
	prober := s.ClientPorts
	switch {
	case !s.ReadExchangers:
		out.reason = "this deployment does not contact mail servers"
		return out
	case prober == nil && s.Exchangers != nil:
		out.reason = "this scan was given no way to ask them"
		return out
	case prober == nil:
		prober = &mailports.Prober{Roots: s.Roots, HeloName: s.HeloName, Now: s.Now}
	}
	var named []string
	add := func(host string) {
		if host = fold(host); host != "" && !slices.Contains(named, host) {
			named = append(named, host)
		}
	}
	for _, h := range exchangers {
		add(h)
	}
	for _, h := range servedAt(ctx, r, domain) {
		add(h)
	}
	for _, h := range named {
		switch {
		case !within(h, domain), aliased(ctx, r, h), exclusion.Covers(h), demo.Refusal(h):
			out.elsewhere = append(out.elsewhere, h)
		case len(out.hosts) < maxClientHosts:
			out.hosts = append(out.hosts, h)
		}
	}
	if len(out.hosts) == 0 {
		out.reason = "the domain names no mail server of its own"
		if len(out.elsewhere) > 0 {
			out.reason = "the servers the domain names are somebody else's"
		}
		return out
	}

	// Short of the caller's deadline, as the exchangers are (N4).
	ctx, cancel := budget.ShortOf(ctx, budget.Reserve)
	defer cancel()
	answers := make([][]mailports.Answer, len(out.hosts))
	var wg sync.WaitGroup
	for i, host := range out.hosts {
		wg.Go(func() { answers[i] = prober.Probe(ctx, host) })
	}
	wg.Wait()
	for i, list := range answers {
		for _, a := range list {
			p := policy.ClientPort{
				Host: out.hosts[i], Port: a.Port, For: a.Name, Implicit: a.Implicit,
				Open: a.Open, Measured: a.Measured, Offered: a.Offered, Encrypted: a.Encrypted,
				Version: a.Version, Trusted: a.Trusted, NameMatches: a.NameMatches,
				CertificateReason: a.CertificateReason, Expires: a.Expires,
				ClearSignIn: a.ClearSignIn, OnThisMachine: a.OnThisMachine, Reason: a.Reason,
			}
			p.Line = policy.ClientPortLine(p)
			out.ports = append(out.ports, p)
		}
	}
	return out
}

// servedAt is every host the domain's service records name for mail programs,
// in the order of clientServices. A question that went unanswered adds nothing:
// the servers known without it are still asked.
func servedAt(ctx context.Context, r Resolver, domain string) []string {
	srv, ok := r.(SRVResolver)
	if !ok {
		return nil
	}
	found := make([][]string, len(clientServices))
	var wg sync.WaitGroup
	for i, service := range clientServices {
		wg.Go(func() {
			answer, err := srv.LookupSRV(ctx, service+domain)
			if err != nil {
				return
			}
			for _, record := range answer.Records {
				if len(found[i]) < maxClientHosts {
					found[i] = append(found[i], record.Host)
				}
			}
		})
	}
	wg.Wait()
	return slices.Concat(found...)
}

// aliased is whether a host's name is an alias, or could not be asked about:
// the server behind an alias may be somebody else's.
func aliased(ctx context.Context, r Resolver, host string) bool {
	answer, err := r.LookupCNAME(ctx, host)
	return err != nil || len(answer.Alias) > 0
}
