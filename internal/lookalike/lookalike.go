// Package lookalike looks for names that pass for a domain: the same name with
// a letter swapped, a hyphen put in, another alphabet or another ending, and
// which of those somebody holds.
//
// # Why
//
// Mail from examp1e.com is not mail from example.com, and SPF, DKIM and DMARC
// say nothing about it: they protect a name, and this is another one, with
// policies of its own that its holder writes. A name like that which can take
// mail also takes the mail of whoever mistypes the address. The only way to
// know is to look, and to look again later.
//
// # Not the inventory
//
// The names inventory invents no name (internal/knownnames says why). This
// makes them up by rule, on purpose, so it is kept apart: none of these names
// is the operator's unless they registered it, and nothing found here goes
// into the inventory.
//
// # What is asked, and who sees it
//
// The resolver this installation uses, and nobody else: which servers a name
// is delegated to, and, for a name that has some, whether it takes mail and has
// an address. To answer the second, the resolver asks the name's own servers.
// Their holder can see that a resolver asked, by the resolver's address, and
// not who asked it; where the resolver runs on this machine, that address is
// this machine's. Nothing connects to any of the names: no page is opened and
// no mail server is greeted.
//
// Nothing is graded. Most of what is found is somebody's ordinary name, and
// nothing in DNS says what it is for.
package lookalike

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/denyfirst/porch/internal/display"
	"github.com/denyfirst/porch/internal/dnsclient"
)

// asking bounds how many questions are out at once.
const asking = 16

// Resolver is what the questions are put to. internal/dnsclient satisfies it.
type Resolver interface {
	LookupNS(ctx context.Context, name string) (dnsclient.ZoneAnswer, error)
	LookupMX(ctx context.Context, name string) (dnsclient.MXAnswer, error)
	LookupAddresses(ctx context.Context, name string, qtype uint16) (dnsclient.ZoneAnswer, error)
}

// Name is one that somebody holds.
type Name struct {
	// Name is what DNS calls it, and Shown what a reader sees, where the two
	// differ.
	Name  string `json:"name"`
	Shown string `json:"shown,omitempty"`

	// How says what sets it apart from the domain.
	How string `json:"how"`

	// Mail says whether it can take mail, and Takes is that as an answer.
	Mail  string `json:"mail"`
	Takes bool   `json:"takes,omitempty"`

	// Yours is that it is delegated to exactly the domain's own name servers,
	// which is what a name its owner registered too usually looks like.
	Yours bool `json:"yours,omitempty"`
}

// Found is what looking established.
type Found struct {
	// Domain is the one the names were made from: the registered domain that
	// the name asked about is under.
	Domain string `json:"domain"`

	// Asked is how many names were asked about, Names the ones somebody holds
	// and Unread the ones the resolver did not answer for, which are not names
	// nobody holds (R4).
	Asked  int      `json:"asked"`
	Names  []Name   `json:"names,omitempty"`
	Unread []string `json:"unread,omitempty"`

	// Left is how many more names the rules made than were asked about.
	Left int `json:"left,omitempty"`

	// Encoded is that the domain is an internationalised one, for which only
	// other endings are asked about.
	Encoded bool `json:"encoded,omitempty"`

	// Line is what was found, and Limits what that leaves out and what to do
	// about a name, each a sentence both faces print (R16).
	Line   string   `json:"line"`
	Limits []string `json:"limits,omitempty"`
}

// limits are printed under every list, the empty ones too: those are where a
// reader is most inclined to take it for all there is.
var limits = []string{
	"Nothing here connected to any of these names: no page was opened and no mail server was greeted.",
	"The names are made by fixed rules, so one made another way is not here. One that is registered and " +
		"given no name servers does not show in DNS.",
	"Most of these are somebody's ordinary name, and nothing in DNS says what a name is for. A name that " +
		"is used against you is the registrar's to stop: its registration names the registrar and where to complain.",
	"The closest ones that nobody holds can be yours for the price of a registration. Publish the records " +
		"of a domain that sends no mail on each, which the Mail check gives you.",
}

// Reader looks.
type Reader struct {
	Resolver Resolver
}

// Look asks about every name the rules make from the domain that name is
// under. It answers with what it has when ctx ends: the names it did not reach
// are among the unread.
func (r *Reader) Look(ctx context.Context, name string) Found {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	label, ending, ok := registered(name)
	if !ok {
		return Found{Domain: name, Line: "Not established: that is not a domain."}
	}
	made, more := variants(label, ending)
	out := Found{Domain: label + "." + ending, Asked: len(made), Left: more, Encoded: strings.HasPrefix(label, "xn--")}

	own := serversOf(ctx, r.Resolver, out.Domain)
	results := make([]result, len(made))
	var wg sync.WaitGroup
	slots := make(chan struct{}, asking)
	for i, v := range made {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			results[i] = r.one(ctx, v, own)
		}()
	}
	wg.Wait()

	for i, x := range results {
		switch {
		case x.unread:
			out.Unread = append(out.Unread, made[i].name)
		case x.held:
			out.Names = append(out.Names, x.name)
		}
	}
	// The ones that can take mail first, the operator's own last, and
	// otherwise in the order the rules made them: the closest to the eye first.
	slices.SortStableFunc(out.Names, func(a, b Name) int {
		return cmp.Or(truth(a.Yours, b.Yours), truth(b.Takes, a.Takes))
	})
	out.Line, out.Limits = line(out), limits
	return out
}

type result struct {
	name         Name
	held, unread bool
}

// one asks about one name: whether anybody holds it, and only then the rest.
func (r *Reader) one(ctx context.Context, v variant, own []string) result {
	answer, err := r.Resolver.LookupNS(ctx, v.name)
	if err != nil {
		return result{unread: true}
	}
	if len(answer.NS) == 0 {
		return result{}
	}
	out := Name{Name: v.name, How: v.how}
	if v.shown != v.name {
		out.Shown = display.Mark(v.shown)
	}
	out.Yours = slices.Equal(sorted(answer.NS), own)
	out.Mail, out.Takes = r.mail(ctx, v.name)
	return result{name: out, held: true}
}

// mail says whether a name can take mail. A name with no MX takes it at its
// address, where it has one (RFC 5321, section 5.1), and one that publishes a
// single "." takes none (RFC 7505).
func (r *Reader) mail(ctx context.Context, name string) (string, bool) {
	answer, err := r.Resolver.LookupMX(ctx, name)
	if err != nil {
		return "not known whether it takes mail", false
	}
	if len(answer.Records) == 1 && strings.Trim(answer.Records[0].Host, ".") == "" {
		return "says it takes no mail", false
	}
	if len(answer.Records) > 0 {
		return "can take mail", true
	}
	for _, qtype := range []uint16{dnsclient.TypeA, dnsclient.TypeAAAA} {
		address, err := r.Resolver.LookupAddresses(ctx, name, qtype)
		if err != nil {
			return "not known whether it takes mail", false
		}
		if len(address.Addresses) > 0 {
			return "names no mail server, and mail goes to its address", true
		}
	}
	return "has neither a mail server nor an address", false
}

// serversOf is the domain's own delegation, sorted, and nothing where it was
// not read: then no name is said to share it.
func serversOf(ctx context.Context, r Resolver, domain string) []string {
	answer, err := r.LookupNS(ctx, domain)
	if err != nil {
		return nil
	}
	return sorted(answer.NS)
}

func sorted(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, strings.ToLower(strings.TrimSuffix(n, ".")))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// truth orders two answers, the untrue one first.
func truth(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// line says what was found, and what was not established beside it.
func line(f Found) string {
	takes, yours := 0, 0
	for _, n := range f.Names {
		switch {
		case n.Yours:
			yours++
		case n.Takes:
			takes++
		}
	}
	if len(f.Unread) == f.Asked {
		return "Not established: the resolver did not answer for any of the " + strconv.Itoa(f.Asked) + " names."
	}
	out := "Of " + strconv.Itoa(f.Asked) + " names made from " + f.Domain + ", "
	switch len(f.Names) {
	case 0:
		out += "none is registered, as far as DNS shows."
	case 1:
		out += "1 is registered."
	default:
		out += strconv.Itoa(len(f.Names)) + " are registered."
	}
	switch {
	case takes == 1 && len(f.Names) == 1:
		out += " It can take mail."
	case takes > 0:
		out += " " + strconv.Itoa(takes) + " of them can take mail."
	}
	switch {
	case yours == 1:
		out += " 1 is answered by your own name servers and is probably yours."
	case yours > 1:
		out += " " + strconv.Itoa(yours) + " are answered by your own name servers and are probably yours."
	}
	if n := len(f.Unread); n > 0 {
		out += " The resolver did not answer for " + strconv.Itoa(n) + ", which is not the same as their being free."
	}
	if f.Left > 0 {
		out += " " + strconv.Itoa(f.Left) + " more were not asked about: the name is long, and the list is bounded."
	}
	if f.Encoded {
		out += " The domain is in another alphabet, so only other endings were asked about."
	}
	return out
}
