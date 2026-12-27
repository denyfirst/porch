package lookalike

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/denyfirst/porch/internal/dnsclient"
)

// zone is a resolver that knows a few names and answers no such name for the
// rest.
type zone struct {
	ns      map[string][]string
	mx      map[string][]string
	address map[string]bool
	fail    map[string]bool // by "TYPE name"

	mu    sync.Mutex
	asked []string
}

func (z *zone) ask(kind, name string) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.asked = append(z.asked, kind+" "+name)
	if z.fail[kind+" "+name] || z.fail[kind] {
		return errors.New("dnsclient: no answer")
	}
	return nil
}

func (z *zone) LookupNS(ctx context.Context, name string) (dnsclient.ZoneAnswer, error) {
	if err := cmpErr(ctx.Err(), z.ask("NS", name)); err != nil {
		return dnsclient.ZoneAnswer{}, err
	}
	return dnsclient.ZoneAnswer{NS: z.ns[name], Existed: len(z.ns[name]) > 0}, nil
}

func (z *zone) LookupMX(_ context.Context, name string) (dnsclient.MXAnswer, error) {
	if err := z.ask("MX", name); err != nil {
		return dnsclient.MXAnswer{}, err
	}
	var out dnsclient.MXAnswer
	for _, host := range z.mx[name] {
		out.Records = append(out.Records, dnsclient.MX{Host: host})
	}
	return out, nil
}

func (z *zone) LookupAddresses(_ context.Context, name string, qtype uint16) (dnsclient.ZoneAnswer, error) {
	kind := "A"
	if qtype == dnsclient.TypeAAAA {
		kind = "AAAA"
	}
	if err := z.ask(kind, name); err != nil {
		return dnsclient.ZoneAnswer{}, err
	}
	if z.address[kind+" "+name] {
		return dnsclient.ZoneAnswer{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}, nil
	}
	return dnsclient.ZoneAnswer{}, nil
}

func cmpErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func namesOf(made []variant) map[string]string {
	out := map[string]string{}
	for _, v := range made {
		out[v.name] = v.how
	}
	return out
}

// Each rule makes the names it says, each once and never the domain itself,
// and every one is a name DNS can carry.
func TestTheNamesAreMadeByTheRules(t *testing.T) {
	made, more := variants("modest-shop", "com.az")
	got := namesOf(made)
	if more != 0 || len(got) != len(made) {
		t.Errorf("%d names, %d of them once, %d more", len(made), len(got), more)
	}
	for name, how := range map[string]string{
		"m0dest-shop.com.az":         "0 for o",
		"rnodest-shop.com.az":        "rn for m",
		"moclest-shop.com.az":        "cl for d",
		"xn--mdest-shop-7w3e.com.az": "ọ for o",
		"modst-shop.com.az":          "one letter left out",
		"mdoest-shop.com.az":         "two letters changed places",
		"moodest-shop.com.az":        "one letter twice",
		"nodest-shop.com.az":         "n typed for m",
		"mod-est-shop.com.az":        "a hyphen put in",
		"modestshop.com.az":          "one letter left out",
		"wwwmodest-shop.com.az":      "the dot after www left out",
		"www-modest-shop.com.az":     "a hyphen for the dot after www",
		"modest-shop-login.com.az":   "with login",
		"modest-shoplogin.com.az":    "with login",
		"login-modest-shop.com.az":   "with login",
		"modest-shop.com":            "another ending",
		"modest-shop.az":             "another ending",
	} {
		if got[name] != how {
			t.Errorf("%s is %q, want %q", name, got[name], how)
		}
	}
	if _, ok := got["modest-shop.com.az"]; ok {
		t.Error("the domain itself is on the list")
	}
	// And of names that make the others easily: two hyphens side by side, one
	// at an end, and no room for a letter more.
	longest, _ := variants(strings.Repeat("dwillow", 9), "com")
	short, _ := variants("a-b", "com")
	pair, _ := variants("ab-cd", "com")
	for _, v := range slices.Concat(made, longest, short, pair) {
		label, _, _ := strings.Cut(v.name, ".")
		if len(label) > 63 || strings.Trim(label, "-") != label || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			t.Errorf("%q cannot be a name", v.name)
		}
		if len(label) > 3 && label[2:4] == "--" && !strings.HasPrefix(label, "xn--") {
			t.Errorf("%q has the two hyphens a registry keeps for encodings", v.name)
		}
	}

	// Two hyphens leave out both at once, which the rule for one letter does not.
	two, _ := variants("a-b-cd", "com")
	if namesOf(two)["abcd.com"] != "the hyphen left out" {
		t.Error("the hyphens are not left out together")
	}

	// A whole name in Cyrillic, only where every letter has one.
	apple, _ := variants("apple", "com")
	if namesOf(apple)["xn--80ak6aa92e.com"] != "every letter from another alphabet" {
		t.Error("the name every browser once showed as apple.com is not made")
	}
	for _, v := range made {
		if v.how == "every letter from another alphabet" {
			t.Errorf("%s is made whole, and m has no such letter", v.shown)
		}
	}
	if _, ok := inCyrillic("123"); ok {
		t.Error("a name with no letters is another alphabet's")
	}

	// A country's other ending, both ways.
	country, _ := variants("example", "az")
	for _, name := range []string{"example.com.az", "example.co.az", "example.com"} {
		if namesOf(country)[name] != "another ending" {
			t.Errorf("%s is not asked about", name)
		}
	}
	british, _ := variants("example", "co.uk")
	for _, name := range []string{"example.uk", "example.com.uk"} {
		if namesOf(british)[name] != "another ending" {
			t.Errorf("%s is not asked about", name)
		}
	}

	// Bounded, and the rest counted. The longest label makes the most.
	long, more := variants(strings.Repeat("dwillow", 8), "com")
	if len(long) != maxVariants || more == 0 {
		t.Errorf("%d names and %d more", len(long), more)
	}

	// One already in another alphabet has its endings alone.
	encoded, _ := variants("xn--bcher-kva", "example")
	for _, v := range encoded {
		if v.how != "another ending" {
			t.Errorf("%s is made by the letters of its encoding", v.name)
		}
	}
	if len(encoded) == 0 {
		t.Error("nothing is asked about a name in another alphabet")
	}
}

func TestTheDomainANameIsUnder(t *testing.T) {
	for name, want := range map[string]string{
		"example.com": "example com", "a.b.example.com": "example com", "example.co.uk": "example co.uk",
		"www.example.com.az": "example com.az", "shop.example.io": "example io", "x.bbc.co": "bbc co",
		"x.net.org": "net org", "co.uk": "co uk", "mail.net.example.org": "example org",
	} {
		label, ending, ok := registered(name)
		if !ok || label+" "+ending != want {
			t.Errorf("%s is under %s %s, want %s", name, label, ending, want)
		}
	}
	if _, _, ok := registered("localhost"); ok {
		t.Error("a name with no domain above it is a domain")
	}
}

// The names somebody holds are listed with what sets them apart and whether
// they take mail: the ones that can first, and the operator's own last.
func TestWhoHoldsANameAndWhetherItTakesMail(t *testing.T) {
	z := &zone{
		ns: map[string][]string{
			"example.com": {"NS2.own.example.", "ns1.own.example"},
			"examp1e.com": {"ns1.other.example"}, "exampie.com": {"ns1.other.example"},
			"examle.com": {"ns1.other.example"}, "exmple.com": {"ns1.other.example"},
			"example.net": {"ns1.own.example", "ns2.own.example"}, "example.org": {"ns1.own.example"},
			"exampl.com": {"ns1.other.example"}, "xample.com": {"ns1.other.example"},
		},
		mx: map[string][]string{
			"examp1e.com": {"mail.other.example"}, "exampie.com": {"."}, "example.net": {"mail.own.example"},
		},
		address: map[string]bool{"A examle.com": true, "AAAA exmple.com": true},
		fail:    map[string]bool{"MX exampl.com": true, "AAAA xample.com": true},
	}
	got := (&Reader{Resolver: z}).Look(context.Background(), " WWW.Example.com. ")
	if got.Domain != "example.com" || len(got.Unread) != 0 {
		t.Fatalf("looked for %+v", got)
	}
	var rows []string
	for _, n := range got.Names {
		row := n.Name + ": " + n.How + "; " + n.Mail
		if n.Takes {
			row += " (takes)"
		}
		if n.Yours {
			row += " (yours)"
		}
		rows = append(rows, row)
	}
	want := []string{
		"examp1e.com: 1 for l; can take mail (takes)",
		"exmple.com: one letter left out; names no mail server, and mail goes to its address (takes)",
		"examle.com: one letter left out; names no mail server, and mail goes to its address (takes)",
		"exampie.com: i for l; says it takes no mail",
		"xample.com: one letter left out; not known whether it takes mail",
		"exampl.com: one letter left out; not known whether it takes mail",
		"example.org: another ending; has neither a mail server nor an address",
		"example.net: another ending; can take mail (takes) (yours)",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("the list is\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if !strings.HasSuffix(got.Line, " names made from example.com, 8 are registered. 3 of them can take mail. "+
		"1 is answered by your own name servers and is probably yours.") {
		t.Errorf("the line reads %q", got.Line)
	}
	if len(got.Limits) == 0 {
		t.Error("the list says nothing of what it leaves out")
	}
}

// Nothing is asked but the resolver, and the second and third question only
// of a name somebody holds.
func TestNothingButTheResolverIsAsked(t *testing.T) {
	z := &zone{ns: map[string][]string{"examp1e.com": {"ns1.other.example"}}}
	got := (&Reader{Resolver: z}).Look(context.Background(), "example.com")
	delegations := 0
	for _, q := range z.asked {
		kind, name, _ := strings.Cut(q, " ")
		if kind == "NS" {
			delegations++
		} else if name != "examp1e.com" {
			t.Errorf("asked %s, of a name nobody holds", q)
		}
	}
	if delegations != got.Asked+1 { // and the domain's own
		t.Errorf("%d delegations asked about for %d names", delegations, got.Asked)
	}
	if !strings.HasSuffix(got.Line, " 1 is registered.") {
		t.Errorf("the line reads %q", got.Line)
	}
}

// A name the resolver did not answer for is one of those, and not free (R4):
// for one name, where the time ran out, and where it answered for none.
func TestANameTheResolverDidNotAnswerForIsNotFree(t *testing.T) {
	one := (&Reader{Resolver: &zone{fail: map[string]bool{"NS examp1e.com": true}}}).Look(context.Background(), "example.com")
	if !slices.Equal(one.Unread, []string{"examp1e.com"}) ||
		!strings.HasSuffix(one.Line, "none is registered, as far as DNS shows. The resolver did not answer for 1, which is not the same as their being free.") {
		t.Errorf("one unanswered reads %v, %q", one.Unread, one.Line)
	}

	none := (&Reader{Resolver: &zone{fail: map[string]bool{"NS": true}}}).Look(context.Background(), "example.com")
	if len(none.Unread) != none.Asked || !strings.HasPrefix(none.Line, "Not established: ") {
		t.Errorf("a resolver that answers nothing reads %q", none.Line)
	}

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	late := (&Reader{Resolver: &zone{}}).Look(ended, "example.com")
	if len(late.Unread) != late.Asked {
		t.Errorf("%d of %d names are unread when there was no time", len(late.Unread), late.Asked)
	}

	// Without the domain's own delegation, no name is said to share it.
	z := &zone{ns: map[string][]string{"example.net": {"ns1.own.example"}}, fail: map[string]bool{"NS example.com": true}}
	if got := (&Reader{Resolver: z}).Look(context.Background(), "example.com"); len(got.Names) != 1 || got.Names[0].Yours {
		t.Errorf("a name is said to be the operator's by a delegation nobody read: %+v", got.Names)
	}

	if got := (&Reader{Resolver: &zone{}}).Look(context.Background(), "localhost"); got.Asked != 0 || !strings.HasPrefix(got.Line, "Not established: ") {
		t.Errorf("a name that is no domain reads %+v", got)
	}
	encoded := (&Reader{Resolver: &zone{}}).Look(context.Background(), "xn--bcher-kva.example")
	if !encoded.Encoded || !strings.HasSuffix(encoded.Line, "so only other endings were asked about.") {
		t.Errorf("a domain in another alphabet reads %q", encoded.Line)
	}
	long := (&Reader{Resolver: &zone{}}).Look(context.Background(), strings.Repeat("dwillow", 8)+".com")
	if long.Left == 0 || !strings.Contains(long.Line, " more were not asked about: ") {
		t.Errorf("a long name reads %q", long.Line)
	}
}
