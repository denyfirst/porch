// Package dnsclient asks a recursive resolver for record types the standard
// library does not expose.
//
// It exists for one of them. net.Resolver can look up A, AAAA, TXT, MX, NS and
// a few more, and there is no general query. CAA is not among them, so asking
// for CAA means building the message.
//
// That is the whole justification, and it is worth stating because the cost is
// real: everything below parses bytes chosen by whoever answers, which is the
// shape of code this project has found six defects in. What follows is written
// as though the resolver is hostile, because on a plaintext UDP path anyone
// able to answer first is the resolver.
//
// # What this does not do
//
// It does not validate DNSSEC. It reads the AD bit the resolver set and
// reports it, which is a claim about what somebody else did, and it keeps the
// signatures and keys that came with an answer so internal/dnsscan can check
// the ones at the top of a zone itself. On a path an
// attacker controls the bit can be flipped like anything else in the message;
// what makes it worth reading at all is that the alternative — running a
// validating resolver here — puts this machine's address in front of every
// nameserver it asks, and that is a change to what a scanned party sees.
//
// It does not cache. A scan asks once and forgets, which is the same promise
// the rest of the service makes.
//
// It does not follow CNAME or DNAME chains. RFC 8659 removed the alias
// handling RFC 6844 had, and the walk up the tree replaces it.
package dnsclient

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	// TypeCAA is the record type from RFC 8659.
	TypeCAA = 257

	// TypeTXT is the record type from RFC 1035.
	TypeTXT = 16

	// TypeCNAME is the record type from RFC 1035. A name that is an alias has
	// one, and a resolver following it returns the target's records under the
	// target's name — which is why parseAnswers has to know about it.
	TypeCNAME = 5

	// TypeMX is the record type from RFC 1035. It names the hosts that accept
	// mail for a domain, each with a preference.
	TypeMX = 15

	// TypeTLSA is the record type from RFC 6698, which is how DANE binds a
	// certificate to a name.
	TypeTLSA = 52

	// TypeSRV is the record type from RFC 2782, which names the host and port
	// of a service. RFC 6186 has mail programs find a domain's servers by it.
	TypeSRV = 33

	// TypeSSHFP is the record type from RFC 4255, which publishes the
	// fingerprint of an SSH server's host key in DNS.
	TypeSSHFP = 44

	// TypeHTTPS is the record type from RFC 9460 that tells a browser how to
	// reach a name over HTTPS, and where RFC 9848 puts the key its encrypted
	// ClientHello is made with.
	TypeHTTPS = 65

	// TypeA and TypeAAAA are the addresses a name resolves to, from RFC 1035
	// and RFC 3596.
	TypeA    = 1
	TypeAAAA = 28

	// TypeNS names the servers a zone is delegated to, and TypeSOA is the
	// record that says a zone begins here and carries its timers. Both from
	// RFC 1035.
	TypeNS = 2

	// TypePTR is the name an address answers to, read under in-addr.arpa or
	// ip6.arpa. It is the one lookup here whose question is an address rather
	// than a name (N12).
	TypePTR = 12
	TypeSOA = 6

	// TypeDS is the digest of a zone's key held by its parent, and TypeDNSKEY
	// is the key itself. The two together are the link in the DNSSEC chain
	// that a parent and a child each hold one end of (RFC 4034).
	TypeDS     = 43
	TypeDNSKEY = 48

	// TypeNSEC3PARAM is the record a signed zone publishes to say it proves a
	// name does not exist with hashed names rather than plain ones (RFC 5155).
	// Its absence in a signed zone means the plain kind, which anybody can walk
	// to list every name in the zone.
	TypeNSEC3PARAM = 51

	// TypeNSEC is the record a signed zone publishes to prove a name does not
	// exist, by naming the two names it lies between (RFC 4034 §4).
	//
	// It is the plain kind NSEC3PARAM says a zone has replaced. Each record
	// names the next name in the zone, so following them from the apex lists
	// every name in it — which is what the DNS check already reports as a
	// consequence of not using NSEC3, and what internal/nsecnames reads for an
	// estate that is the asker's own.
	TypeNSEC = 47

	// TypeRRSIG is the signature over a record set (RFC 4034). Every query here
	// already asks for DNSSEC data, so these arrive beside the records they
	// cover and cost no extra question: what they carry that nothing else does
	// is the date the signature stops being accepted.
	TypeRRSIG = 46

	// TypeAXFR asks a server for the whole zone (RFC 5936). It is not a record
	// type, and two callers here ask it for two different reasons.
	//
	// AskTransfer asks whether a server will begin the transfer for anybody who
	// asks, and the first reply settles that: it reads the header and closes
	// the connection, because the records are the scanned party's own zone and
	// a scanner holding one would be the thing it is warning them about.
	//
	// Transfer reads the zone, and is asked only about an estate the person
	// asking owns — a domain a service has been shown control of, or one an
	// operator named on their own machine with the flag that says so. Reading
	// your own zone is not holding somebody else's.
	TypeAXFR = 252

	classIN = 1

	// classCH is the class a server answers for itself in rather than for a
	// zone (RFC 4892, section 3).
	classCH = 3
	typeOPT = 41

	// udpPayload is advertised through EDNS0. Larger than the 512 bytes a
	// message without EDNS0 allows, and small enough to survive a path that
	// fragments: 1232 is the figure the DNS Flag Day recommendation settled
	// on, being 1280 minus room for IPv6 and UDP headers.
	udpPayload = 1232

	// maxMessage bounds a reply read over TCP. A CAA answer is a few hundred
	// bytes; anything approaching this is not one.
	maxMessage = 4096

	// maxResolvers bounds how many of a machine's configured resolvers one
	// lookup will try. resolv.conf's own limit is three; Windows can hold more
	// across several adapters. A bound rather than a rule: a machine with more
	// than this is one to read the beginning of, not a reason to read none.
	maxResolvers = 6

	maxName     = 255
	maxLabel    = 63
	maxPointers = 16

	headerLen = 12
)

// Errors a caller may want to tell apart. Everything else is wrapped.
var (
	ErrNoResolver = errors.New("dnsclient: no resolver configured")
	ErrRefused    = errors.New("dnsclient: the resolver refused the query")
	ErrServerFail = errors.New("dnsclient: the resolver failed the query")

	// ErrNoTransfer is a server declining to hand over the zone, which is the
	// ordinary answer and the good one.
	//
	// Its own error rather than ErrRefused, because servers say it in three
	// codes and none of them means what ErrRefused means elsewhere here. BIND
	// answers REFUSED; deSEC and others answer NOTAUTH, which RFC 8945 gives
	// for a transfer the asker is not authorised for; a server without the
	// query type answers NOTIMP. All three are "you are not getting this zone",
	// and a check that recognised only the first would report the other two as
	// a question that never completed — which is how this was written first,
	// and what a live scan of denyfirst.dev showed on 2026-09-24.
	ErrNoTransfer = errors.New("dnsclient: the server does not hand over the zone")

	// ErrNoRootReached is a walk that could not open a connection to any
	// root server. Nothing below the root can be asked then, so it is the
	// installation's network that fails and not the name: most often a host
	// firewall that drops what a container sends (reported on 2026-11-17,
	// where every proof said only that the record could not be looked up).
	ErrNoRootReached = errors.New("dnsclient: no root name server could be reached over TCP port 53")

	// errNotReached is a connection to a server that could not be opened,
	// as against a server that answered badly.
	errNotReached = errors.New("dnsclient: reaching the name server")
)

// Answer is one reply, already checked against the question that produced it.
type Answer struct {
	// Records holds the CAA properties found, in the order they arrived.
	Records []CAA

	// Name is the domain the records were found at, which is not always the
	// domain that was asked about: CAA is inherited, so a lookup for
	// www.example.com that finds nothing there tries example.com next.
	Name string

	// Validated is the AD bit the resolver set, on every answer the walk read.
	//
	// It means the resolver says it verified the DNSSEC chain. It does not
	// mean this service verified anything, and a report that presents it as
	// though it did is claiming somebody else's work. False is ambiguous by
	// construction: an unsigned zone and a validation this resolver did not
	// attempt look identical from here.
	//
	// Every answer, not the last. The walk reads the first name that has
	// records, so each empty answer below it is part of the result: one the
	// resolver did not vouch for could be hiding a record, and the walk would
	// then read a parent's policy in its place. Until 2026-10-25 this was the
	// last answer's bit alone, and a name in an unsigned zone beneath a signed
	// top-level domain was reported validated on the strength of the
	// top-level domain's answer.
	Validated bool

	// Existed is false when the resolver said the name asked about does not
	// exist. Separate from an empty Records, which means the name exists and
	// has no CAA: the walk up the tree treats those the same, and a report
	// should not have to guess which happened.
	//
	// It describes the name that was asked about and nothing else. The walk
	// continues past a name that does not exist, because a parent may carry a
	// policy that would have governed it, and taking this from wherever the
	// walk ended would report a name as existing on the strength of its
	// grandparent existing.
	Existed bool

	// Complete is false when the walk ran out of budget before it reached the
	// top of the name.
	//
	// An empty Records list means one of two things, and they lead to
	// opposite conclusions. The walk reached the root and found no policy, so
	// any authority may issue — or the walk stopped partway and the name that
	// carries the policy was never asked. A caller that cannot tell them
	// apart will publish the first sentence in both cases, which is how a
	// restricted name comes to be reported as unrestricted.
	Complete bool

	// Queries counts the lookups the walk took, so a caller can charge them
	// against a budget and say so when the budget ran out.
	Queries int
}

// MX is one mail exchanger: which host accepts mail, and at what preference.
type MX struct {
	// Preference is the number in the record. Lower is tried first.
	Preference uint16 `json:"preference"`

	// Host is the name that accepts the mail, lowercased and without its
	// trailing dot. A single "." means the domain accepts none — RFC 7505's
	// null MX — and is kept as "." rather than turned into an empty string,
	// because a domain that says it sends and receives nothing is making a
	// statement and an empty field would read as a record nobody could parse.
	Host string `json:"host"`
}

// SOA is the record at the top of a zone: which server is named as primary,
// the address responsible for the zone, and the timers a secondary reads
// (RFC 1035 §3.3.13).
//
// The timers are carried as they were published and are not judged here. RFC
// 1912 §2.2 gives ranges it calls recommendations, and a value outside them is
// a choice somebody made rather than a fault — which is exactly the kind of
// threshold this project reports instead of grading (R21).
type SOA struct {
	// Primary is the server the zone names as its primary, lowercased and
	// without its trailing dot, and Mailbox is the responsible address in the
	// form DNS carries it.
	Primary string `json:"primary"`
	Mailbox string `json:"mailbox"`

	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	Minimum uint32 `json:"minimum"`

	// RDATA is the record in the form a signature over it is taken: both names
	// expanded and lowercased, then the five numbers (RFC 4034 §6.2). Kept as
	// bytes because the names above are cleaned for display, and a signature
	// is over what was published rather than over what is safe to print.
	RDATA []byte `json:"-"`
}

// DS is what a parent zone holds about its child's key: enough to recognise
// the key, and a digest of it, but not the key itself (RFC 4034 §5).
type DS struct {
	KeyTag     uint16 `json:"keyTag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digestType"`

	// Digest is the hash the parent published, as bytes. What it is a hash of
	// depends on DigestType, and checking it against a key is internal/dnsscan's
	// job rather than this package's: reading records and judging them are
	// different jobs, and this package does the first.
	Digest []byte `json:"-"`
}

// DNSKEY is a key a zone signs with (RFC 4034 §2).
type DNSKEY struct {
	Flags     uint16 `json:"flags"`
	Protocol  uint8  `json:"protocol"`
	Algorithm uint8  `json:"algorithm"`

	// Key is the public key as published. Kept as bytes for the same reason a
	// DS digest is.
	Key []byte `json:"-"`
}

// NSEC is a plain absence proof: the name it is published at, and the next
// name in the zone (RFC 4034 §4).
//
// Only the next name is kept. The record also carries a bitmap of the types
// that exist at its owner, and nothing here asks that question — a caller
// walking the zone wants the names, and a caller asking what a name serves
// asks for the record itself.
type NSEC struct {
	// Next is the name that follows this one in the zone's own ordering. At
	// the last name it is the apex, which is how a walk knows it has come
	// round.
	Next string
}

// NSEC3PARAM says how a zone hashes the names it proves absent (RFC 5155).
//
// The iterations and the salt are what RFC 9276 — a best current practice —
// has something to say about: every iteration costs every resolver work, and
// the protection it was meant to buy was measured and found not to be there.
type NSEC3PARAM struct {
	Hash       uint8  `json:"hash"`
	Flags      uint8  `json:"flags"`
	Iterations uint16 `json:"iterations"`

	// Salt is what the zone adds before hashing. Empty is what RFC 9276 asks
	// for; the bytes themselves are nobody's business but the zone's, so only
	// their length travels.
	SaltLength int `json:"saltLength"`
}

// RRSIG is a signature over a record set (RFC 4034 §3.1).
//
// Two things a report needs from it. When it stops being accepted: a
// validating resolver refuses a signature outside its validity period, and a
// zone whose signatures have expired is off the internet for everybody behind
// one — the same failure a broken chain causes, arriving on a date nobody was
// watching. And whether it holds at all, which internal/dnsscan checks with
// the zone's own keys rather than taking a resolver's word for it; this
// package reads the record and keeps what that check needs, and judging it is
// the other package's job.
type RRSIG struct {
	// Covered is the record type this signature is over, so a caller can tell
	// the signature on the zone's own record from one that came with it.
	Covered   uint16 `json:"covered"`
	Algorithm uint8  `json:"algorithm"`
	KeyTag    uint16 `json:"keyTag"`

	// Signer is the zone whose key made it, which is not always the owner of
	// the records: at a delegation the parent signs.
	Signer string `json:"signer,omitempty"`

	// Inception and Expiration are absolute times, as RFC 4034 §3.1.5 writes
	// them. Seconds since the epoch in 32 bits, which is a date this program
	// reads plainly and will have to read modularly before 2106.
	Inception  time.Time `json:"inception"`
	Expiration time.Time `json:"expiration"`

	// Labels is how many labels the owner name had when it was signed, which
	// is how a validator tells a record expanded from a wildcard from one
	// published at its name; OriginalTTL is the TTL it was signed with, which
	// a resolver's cache counts down and the signature does not.
	Labels      uint8  `json:"labels"`
	OriginalTTL uint32 `json:"originalTTL"`

	// SignerWire is the signer's name as the record carries it, folded to
	// lowercase, and Signature the signature's own bytes. Both are what
	// checking it needs, and neither is shown.
	//
	// Nil where the signer's name was compressed: RFC 4034 §3.1.7 forbids
	// that, the record's own bytes then do not say where the signature
	// starts, and a signature that cannot be located is not checked rather
	// than checked against the wrong bytes.
	SignerWire []byte `json:"-"`
	Signature  []byte `json:"-"`
}

// TLSA is one DANE record.
//
// Data is the certificate association data. It was once deliberately not kept,
// because nothing could check it and a field nothing verifies invites a report
// claiming the binding was checked. The mail check now holds a conversation
// with each exchanger, so there is a certificate to check it against, and
// internal/dane does. It is not written into a report: a digest is not a
// sentence a reader acts on, and a whole certificate published in DNS is
// kilobytes of somebody else's bytes.
type TLSA struct {
	Usage    uint8  `json:"usage"`
	Selector uint8  `json:"selector"`
	Matching uint8  `json:"matching"`
	Data     []byte `json:"-"`
}

// CAA is one property from a CAA record set.
type CAA struct {
	// Critical is the top bit of the flags octet. A property marked critical
	// that an authority does not understand must stop issuance, so an unknown
	// tag carrying it is a different situation from an unknown tag without.
	Critical bool

	// Tag is the property name: issue, issuewild, iodef, and others since.
	Tag string

	// Value is the property value, as text.
	//
	// Chosen by whoever controls the zone, which on a hostile target means
	// chosen by the target. Non-printable bytes are refused during parsing
	// rather than passed on, so what reaches a caller is printable ASCII.
	Value string
}

// Client asks one resolver.
type Client struct {
	// Server is the resolver's address, host and port. Empty means read the
	// system configuration.
	Server string

	// Timeout bounds one exchange. The walk up the tree makes several.
	Timeout time.Duration

	// MaxQueries bounds the walk. CAA is inherited from parents, so a name
	// with many labels could take many lookups.
	//
	// Six rather than four since 2026-08-22, and the two extra are not
	// arbitrary. The walk goes label by label towards the root, so a budget of
	// four stops after four names — which reaches the registrable domain for
	// anything up to five labels and misses it from six. a.b.c.d.example.com
	// was answered by searching as far as d.example.com and concluding that
	// any authority may issue for it, while example.com may carry a policy
	// governing the whole tree. Six covers seven labels, which is past
	// anything ordinary.
	//
	// It is still a bound, so it can still stop short, and Answer.Complete
	// now says when it did. A budget that quietly changes the meaning of the
	// answer is worse than a smaller one that admits it.
	MaxQueries int

	// Dial is the network dialler, for tests. Nil means net.Dialer.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// TCP asks over TCP alone, never UDP first. For a resolver reached
	// through a dialler that holds TCP and refuses UDP: internal mode's
	// (safedial.Inside), which reaches the operator's resolver on port 53.
	TCP bool
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 2 * time.Second
	}
	return c.Timeout
}

func (c *Client) maxQueries() int {
	if c.MaxQueries <= 0 {
		return 6
	}
	return c.MaxQueries
}

func (c *Client) servers() ([]string, error) {
	if c.Server != "" {
		return []string{withPort(c.Server)}, nil
	}
	return systemResolvers()
}

// withPort adds the DNS port to an address that has none.
//
// The resolvers read from this machine's own configuration have had it added
// since resolverList was written; an address an operator typed did not, so
// `-resolver 8.8.8.8` failed every lookup and reported it as the name being
// unresolvable. A flag that needs a port nobody mentions is a flag that reads
// as broken, and the failure it produced pointed at the wrong thing entirely:
// the report said the names could not be looked up, which is a statement about
// somebody's estate arrived at from a missing colon.
//
// Left alone where a port is given, so a resolver on another port still works,
// and bracketed correctly for an IPv6 literal — which is the case that would
// otherwise be silently wrong rather than loudly wrong.
func withPort(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, "53")
}

// resolverList turns the addresses a platform found into the list a lookup will
// ask, in the order they were found.
//
// Here rather than in each platform's file, which is where it was first
// written. Two copies of "skip what cannot be dialled, drop a repeat, stop at
// the bound" are two copies that drift, and only one of them can be tested on
// any given machine: a sabotage that stopped suppressing duplicates passed
// every test, because the machine running them happens to have none. One
// implementation, tested on every platform.
//
// What each rule is for:
//
//   - An address that will not parse, or names no host, is a timeout spent to
//     learn nothing. 0.0.0.0 appears in a Windows registry as a placeholder and
//     is the commonest of them.
//   - A repeat is the same timeout paid twice. One router's address under both
//     a wired and a wireless adapter is the ordinary way to get one.
//   - The bound is a bound. A machine with more configured resolvers than this
//     is one to read the beginning of, not a reason to read none of it — but a
//     lookup that tried every entry of a long list would outlast the scan that
//     asked for it.
func resolverList(addrs []string) []string {
	var out []string
	seen := map[string]bool{}

	for _, raw := range addrs {
		if len(out) >= maxResolvers {
			break
		}

		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.IsUnspecified() {
			continue
		}

		at := net.JoinHostPort(ip.String(), "53")
		if seen[at] {
			continue
		}
		seen[at] = true
		out = append(out, at)
	}
	return out
}

// resolverSet is the resolvers one lookup may ask, and which of them last
// answered.
//
// A machine configures more than one on purpose, and the second is there
// because the first is allowed to be unreachable. Asking only the first is how
// a check that works everywhere reports "not checked" on a laptop whose primary
// resolver belongs to a virtual adapter — which is what every scan on this
// project's own development machine did until this existed.
//
// Remembering the one that answered is what keeps the cost bounded. A CAA walk
// makes up to six queries, and paying a dead resolver's timeout on each of them
// would spend more of the scan budget than the whole check is worth. It is paid
// once.
type resolverSet struct {
	servers []string
	chosen  int

	// unchecked sets the checking-disabled bit on every query to this set.
	unchecked bool
}

// ask sends one query, moving to the next resolver until one answers.
//
// An answer includes "that name does not exist": exchange reports that as a
// reply rather than as an error, so a walk is never restarted over a name that
// simply is not there. What moves to the next resolver is a resolver that could
// not be reached, refused the query, or failed it — the three a stub resolver
// treats the same way, because none of them is an answer about the name.
//
// The first error is the one returned when every resolver is exhausted, so a
// caller that distinguishes ErrRefused from ErrServerFail still can.
func (c *Client) ask(ctx context.Context, set *resolverSet, name string, qtype uint16) (reply, error) {
	if len(set.servers) == 0 {
		return reply{}, ErrNoResolver
	}

	var first error
	for i := range set.servers {
		at := (set.chosen + i) % len(set.servers)

		r, err := c.exchange(ctx, set.servers[at], name, qtype, set.unchecked)
		if err == nil {
			set.chosen = at
			return r, nil
		}
		if first == nil {
			first = err
		}
	}
	return reply{}, first
}

// LookupCAA walks from name towards the root until it finds a CAA record set
// or runs out of budget.
//
// The walk is what RFC 8659 requires of an authority deciding whether to
// issue: a policy on example.com governs www.example.com unless that name
// carries one of its own. A lookup that stopped at the name asked about would
// report no policy for most of the names that have one.
func (c *Client) LookupCAA(ctx context.Context, name string) (Answer, error) {
	servers, err := c.servers()
	if err != nil {
		return Answer{}, err
	}
	set := &resolverSet{servers: servers}

	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	out := Answer{Existed: true}

	// Complete until the budget says otherwise. A walk that ran out partway
	// and one that reached the top produce the same empty record list, and
	// only one of them supports the sentence "no authority is restricted".
	out.Complete = len(labels) <= c.maxQueries()

	for i := 0; i < len(labels) && out.Queries < c.maxQueries(); i++ {
		at := strings.Join(labels[i:], ".")

		reply, err := c.ask(ctx, set, at, TypeCAA)
		out.Queries++
		if err != nil {
			return out, err
		}

		if i == 0 {
			out.Validated = reply.validated
			out.Existed = reply.existed
		} else {
			out.Validated = out.Validated && reply.validated
		}
		if len(reply.records) > 0 {
			out.Records = reply.records
			out.Name = at
			return out, nil
		}

		// The walk continues past a name that does not exist, because the
		// parent may carry a policy. Existed is not touched here: it was set
		// on the first pass and describes the name that was asked about.
		out.Name = at
	}

	return out, nil
}

type reply struct {
	records []CAA

	// txt holds the TXT record values found, one entry per record.
	//
	// A separate field rather than a second use of records, because the two
	// carry different things and a caller that had to switch on which one was
	// filled would be reading the query type back out of the answer.
	txt []string

	// mx and tlsa hold what an MX or TLSA query found, for the same reason txt
	// is separate from records: a caller switching on which field was filled
	// would be reading the query type back out of the answer.
	mx    []MX
	tlsa  []TLSA
	sshfp []SSHFP
	srv   []SRV
	https []HTTPS

	// What a zone says about itself, filled by the lookups below for the same
	// reason the fields above are separate: a caller switching on which one is
	// filled would be reading the query type back out of the answer.
	addresses []netip.Addr
	ns        []string
	ptr       []string
	soa       []SOA
	ds        []DS
	keys      []DNSKEY
	cname     []string
	nsec3     []NSEC3PARAM
	nsec      []NSEC

	// signatures are the RRSIG records covering the type that was asked for.
	// They arrive with the records because every query here asks for DNSSEC
	// data, and what they carry that nothing else does is the date the zone's
	// signatures stop being accepted.
	signatures []RRSIG

	// glue holds the addresses a referral carried for the servers it named,
	// keyed by name. It is what a resolver starting at the root uses to reach a
	// server that lives inside the zone it serves, and it is a second copy of
	// an address the zone also publishes — which is the whole reason to read it.
	glue map[string][]netip.Addr

	// referral holds the NS records the authority section named for the
	// question, and is filled only where a caller asked for that section. It
	// is separate from ns for the reason above and for one more: these are
	// what somebody else says serves the name, while ns is what the name
	// itself says, and the whole point of reading them is that the two can
	// disagree.
	referral []string

	validated bool
	existed   bool

	// What the server said about itself: the AA bit, and the RA bit. Both are
	// read only where a name server is asked directly; a resolver sets them
	// about itself and they mean nothing about the zone.
	authoritative    bool
	recursionOffered bool
}

func (c *Client) exchange(ctx context.Context, server, name string, qtype uint16, unchecked bool) (reply, error) {
	id, err := randomUint16()
	if err != nil {
		return reply{}, fmt.Errorf("dnsclient: generating a query id: %w", err)
	}

	// The question is built once and compared byte for byte against the copy
	// the reply echoes. That comparison is what the randomised case below is
	// for, so the two must be the same bytes rather than the same name.
	question, err := encodeName(name, true)
	if err != nil {
		return reply{}, err
	}

	query := buildQuery(id, question, qtype)
	if unchecked {
		withCheckingDisabled(query)
	}

	raw, err := c.roundTrip(ctx, server, query)
	if err != nil {
		return reply{}, err
	}
	r, err := parseReply(raw, id, question, qtype)
	if unchecked {
		// Asked not to check, a resolver's AD bit says nothing a caller can
		// lean on, so it is not passed on as though it did.
		r.validated = false
	}
	return r, err
}

// withCheckingDisabled sets the CD bit in a query's header (RFC 4035 §3.2.2).
func withCheckingDisabled(query []byte) {
	const checkingDisabled = 0x0010
	flags := binary.BigEndian.Uint16(query[2:4])
	binary.BigEndian.PutUint16(query[2:4], flags|checkingDisabled)
}

func (c *Client) roundTrip(ctx context.Context, server string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	if c.TCP {
		return c.exchangeTCP(ctx, server, query)
	}
	raw, truncated, err := c.exchangeUDP(ctx, server, query)
	if err != nil {
		return nil, err
	}
	if !truncated {
		return raw, nil
	}

	// The reply did not fit. TCP has no such limit, and a resolver that sets
	// the truncation bit is asking for exactly this.
	return c.exchangeTCP(ctx, server, query)
}

func (c *Client) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial(ctx, network, address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (c *Client) exchangeUDP(ctx context.Context, server string, query []byte) (raw []byte, truncated bool, err error) {
	conn, err := c.dial(ctx, "udp", server)
	if err != nil {
		return nil, false, fmt.Errorf("dnsclient: reaching the resolver: %w", err)
	}
	defer conn.Close() //nolint:errcheck // nothing was written that a close could fail to flush

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := conn.Write(query); err != nil {
		return nil, false, fmt.Errorf("dnsclient: sending the query: %w", err)
	}

	// One datagram, bounded by what EDNS0 advertised. A resolver sending more
	// than it was told this side would accept has the truncation bit for that.
	buf := make([]byte, udpPayload)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, false, fmt.Errorf("dnsclient: reading the reply: %w", err)
	}
	if n < headerLen {
		return nil, false, errors.New("dnsclient: the reply is shorter than a header")
	}

	const truncationBit = 0x0200
	if binary.BigEndian.Uint16(buf[2:4])&truncationBit != 0 {
		return nil, true, nil
	}
	return buf[:n], false, nil
}

func (c *Client) exchangeTCP(ctx context.Context, server string, query []byte) ([]byte, error) {
	conn, err := c.dial(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("dnsclient: reaching the resolver over TCP: %w", err)
	}
	defer conn.Close() //nolint:errcheck // the reply is already read or the error already returned

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	// TCP frames a message with its length in two bytes, so a query longer
	// than those two bytes can express cannot be sent at all. It never is —
	// a CAA question is a few dozen bytes — but the conversion below is
	// narrowing, and a narrowing conversion that nothing checks is how a
	// length silently becomes a different, smaller length.
	querySize := len(query)
	if querySize > maxMessage {
		return nil, fmt.Errorf("dnsclient: the query is %d bytes, more than %d", querySize, maxMessage)
	}
	framed := make([]byte, 2+querySize)
	binary.BigEndian.PutUint16(framed, uint16(querySize))
	copy(framed[2:], query)

	if _, err := conn.Write(framed); err != nil {
		return nil, fmt.Errorf("dnsclient: sending the query over TCP: %w", err)
	}

	var length [2]byte
	if _, err := readFull(conn, length[:]); err != nil {
		return nil, fmt.Errorf("dnsclient: reading the reply length: %w", err)
	}

	// The length is the resolver's, so it is checked rather than trusted. A
	// figure accepted as given is an allocation somebody else chose.
	size := int(binary.BigEndian.Uint16(length[:]))
	if size < headerLen || size > maxMessage {
		return nil, fmt.Errorf("dnsclient: the reply announces %d bytes", size)
	}

	raw := make([]byte, size)
	if _, err := readFull(conn, raw); err != nil {
		return nil, fmt.Errorf("dnsclient: reading the reply: %w", err)
	}
	return raw, nil
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	read := 0
	for read < len(buf) {
		n, err := conn.Read(buf[read:])
		read += n
		if err != nil {
			return read, err
		}
		if n == 0 {
			return read, errors.New("dnsclient: the connection returned nothing")
		}
	}
	return read, nil
}

// buildQuery assembles the message.
//
// Two things in the header are defences rather than protocol. The identifier
// is random so that an off-path attacker has to guess it, and the AD bit is
// set because a validating resolver reports its result only when asked. EDNS0
// carries the DO bit for the same reason and raises the size a reply may be.
func buildQuery(id uint16, question []byte, qtype uint16) []byte {
	return buildQueryWith(id, question, qtype, true)
}

// buildQueryWith is buildQuery with the recursion bit a caller chooses.
//
// A resolver is asked to recurse, which is what a resolver is for. A name
// server asked directly is not: the question is what that server itself holds,
// and asking it to go and find out would measure the internet rather than the
// server.
func buildQueryWith(id uint16, question []byte, qtype uint16, recursion bool) []byte {
	return buildQueryIn(classIN, id, question, qtype, recursion)
}

// buildQueryIn is buildQueryWith in a class a caller chooses.
func buildQueryIn(class, id uint16, question []byte, qtype uint16, recursion bool) []byte {
	const (
		recursionDesired = 0x0100
		authenticData    = 0x0020
	)

	flags := uint16(authenticData)
	if recursion {
		flags |= recursionDesired
	}

	msg := make([]byte, 0, headerLen+len(question)+4+11)

	header := make([]byte, headerLen)
	binary.BigEndian.PutUint16(header[0:2], id)
	binary.BigEndian.PutUint16(header[2:4], flags)
	binary.BigEndian.PutUint16(header[4:6], 1)   // one question
	binary.BigEndian.PutUint16(header[10:12], 1) // one additional, the OPT below
	msg = append(msg, header...)

	msg = append(msg, question...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, class)

	// EDNS0: an OPT pseudo-record on the root name. The class field carries
	// the payload size, and the TTL field is four fields in one (RFC 6891
	// §6.1.3): the extended RCODE and the version, a byte each, then sixteen
	// bits of flags whose top bit is DO.
	//
	// So DO is 0x00008000 of the TTL. Until 2026-09-16 it was written shifted
	// sixteen bits up, which asked for no DNSSEC records at all and sent an
	// extended RCODE of 128 in a query, where it must be zero. The test beside
	// this read the same wrong bytes and agreed with it; the audit (A08) read
	// the wire.
	const dnssecOK = 0x00008000
	msg = append(msg, 0) // root name
	msg = binary.BigEndian.AppendUint16(msg, typeOPT)
	msg = binary.BigEndian.AppendUint16(msg, udpPayload)
	msg = binary.BigEndian.AppendUint32(msg, dnssecOK) // extended RCODE 0, version 0, DO
	msg = binary.BigEndian.AppendUint16(msg, 0)        // no options

	return msg
}

// encodeName writes a domain name in wire form, optionally randomising case.
//
// The randomisation is the cheapest defence available against an off-path
// forger. A resolver copies the question into its reply unchanged, so a reply
// whose question does not match the exact bytes sent was written by something
// that did not see them. Guessing sixteen bits of identifier is one thing;
// guessing them and the case of every letter is another.
//
// It costs nothing: DNS comparison is case-insensitive, so wWw.ExAmPlE.cOm and
// www.example.com are the same name to everything that matters.
func encodeName(name string, randomiseCase bool) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}, nil
	}
	if len(name) > maxName {
		return nil, fmt.Errorf("dnsclient: the name is %d bytes", len(name))
	}

	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		// maxLabel is 63, which is what the two high bits of a length byte
		// being reserved for compression pointers leaves. The check is the
		// protocol's; it also happens to be what makes the conversion below
		// safe, and stating that here is cheaper than discovering later that
		// removing one broke the other.
		length := len(label)
		if length == 0 || length > maxLabel {
			return nil, fmt.Errorf("dnsclient: a label is %d bytes", length)
		}
		out = append(out, byte(length))
		out = append(out, label...)
	}
	out = append(out, 0)

	if randomiseCase {
		if err := randomiseASCIICase(out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func randomiseASCIICase(name []byte) error {
	bits := make([]byte, len(name))
	if _, err := rand.Read(bits); err != nil {
		return fmt.Errorf("dnsclient: randomising the question: %w", err)
	}
	for i, b := range name {
		switch {
		case b >= 'a' && b <= 'z':
			if bits[i]&1 == 1 {
				name[i] = b - 32
			}
		case b >= 'A' && b <= 'Z':
			if bits[i]&1 == 1 {
				name[i] = b + 32
			}
		}
	}
	return nil
}

func randomUint16() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// systemResolver returns the resolver this machine is configured to ask, as
// host:port.
//
// It is per platform, in resolver_unix.go and resolver_windows.go, because the
// answer lives in a different place on each and there is no portable way to
// ask. Go's own resolver knows, and does not expose what it found.
//
// Reading the machine's own configuration is the point rather than an
// implementation detail. A CAA lookup goes to the resolver this machine
// already asks about every target, so the scan tells nobody anything they were
// not already going to be told. Falling back to a public resolver when the
// local one cannot be found would quietly move that, which is a change to who
// learns what is being scanned — so instead the lookup fails, and the report
// says the check did not happen (R4).
//
// Client.Server overrides it, and an operator whose machine this guesses wrong
// about should set it rather than work around it.

// TXTAnswer is what a TXT lookup found.
type TXTAnswer struct {
	// Values holds one entry per TXT record at the name, in the order they
	// arrived. A record split across several character-strings is joined.
	Values []string

	// Existed is false when the resolver said the name does not exist.
	// Separate from an empty Values, which means the name exists and carries
	// no TXT: a caller that could not tell them apart would report "no proof
	// published" for a domain that does not exist, and the two lead a reader
	// to different places.
	Existed bool

	// Validated is the AD bit the resolver set. It means the resolver says it
	// verified the DNSSEC chain, not that this program verified anything, and
	// a caller presenting it as its own work would be claiming somebody
	// else's.
	Validated bool
}

// LookupTXT reads the TXT records at one name.
//
// No walk up the tree, which is the difference from LookupCAA and the whole of
// it. CAA is inherited, so a name with none is governed by its parent's; a
// challenge is not, and a walk would let a record published at example.com
// prove control of a name delegated to somebody else — the failure
// docs/scope.md is written about, arriving through the lookup instead of
// through the rule.
func (c *Client) LookupTXT(ctx context.Context, name string) (TXTAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return TXTAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers}, name, TypeTXT)
	if err != nil {
		return TXTAnswer{Existed: reply.existed, Validated: reply.validated}, err
	}

	return TXTAnswer{
		Values:    reply.txt,
		Existed:   reply.existed,
		Validated: reply.validated,
	}, nil
}

// LookupChallenge reads TXT records in the narrow shape a boundary asks for.
//
// internal/verify decides what may be scanned and deliberately imports nothing
// of this project's own, the way internal/policy does: a rule about who may be
// reached should be readable without reading a DNS client. So the adapter is
// here rather than there, and it is one method rather than a closure written
// at every place a scope is constructed.
//
// Validated is not in this shape. It is the resolver's claim that it checked
// DNSSEC, and a boundary that treated it as its own work would be presenting
// somebody else's verification as this program's — the same objection the CAA
// report already makes about the same bit. LookupChallengeValidated carries
// it, for the one caller that names it as the resolver's word.
func (c *Client) LookupChallenge(ctx context.Context, name string) (values []string, existed bool, err error) {
	answer, err := c.LookupTXT(ctx, name)
	return answer.Values, answer.Existed, err
}

// LookupChallengeValidated is LookupChallenge with the AD bit: whether the
// resolver reported the answer DNSSEC-validated. internal/verify shows it as
// that, and can be told to accept nothing else (A06).
func (c *Client) LookupChallengeValidated(ctx context.Context, name string) (values []string, validated bool, err error) {
	answer, err := c.LookupTXT(ctx, name)
	return answer.Values, answer.Validated, err
}

// MXAnswer is what asking for a domain's mail exchangers found.
type MXAnswer struct {
	// Records are the exchangers, in the order the reply carried them.
	Records []MX

	// Existed is false when the name itself does not exist, which is a
	// different fact from a name that exists and publishes no MX (R4).
	Existed bool
}

// LookupMX reads the hosts that accept mail for a domain.
//
// No walk up the tree. MX is not inherited: a name with none does not fall back
// to its parent's, it falls back to its own address record, and a walk would
// report the parent's mail servers as this name's.
func (c *Client) LookupMX(ctx context.Context, name string) (MXAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return MXAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers}, name, TypeMX)
	if err != nil {
		return MXAnswer{Existed: reply.existed}, err
	}
	return MXAnswer{Records: reply.mx, Existed: reply.existed}, nil
}

// SRV is one service record (RFC 2782): where a service answers.
type SRV struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`

	// Host is lowercased and without its trailing dot. A single "." says the
	// service is not offered here, and is kept as ".", as a null MX is.
	Host string `json:"host"`
}

// SRVAnswer is what asking where a service answers found.
type SRVAnswer struct {
	Records []SRV
	Existed bool
}

// LookupSRV reads the servers of one service, at a name such as
// _imaps._tcp.example.org.
func (c *Client) LookupSRV(ctx context.Context, name string) (SRVAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return SRVAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers}, name, TypeSRV)
	if err != nil {
		return SRVAnswer{Existed: reply.existed}, err
	}
	return SRVAnswer{Records: reply.srv, Existed: reply.existed}, nil
}

// SSHFP is one SSH host key fingerprint record (RFC 4255 §3.1): the kind of
// key it is for, the digest it was made with, and the digest.
//
// Algorithm is 1 RSA and 2 DSA (RFC 4255), 3 ECDSA (RFC 6594), 4 Ed25519
// (RFC 7479) and 6 Ed448 (RFC 8709); FingerprintType is 1 SHA-1 (RFC 4255)
// and 2 SHA-256 (RFC 6594). Kept as numbers: a record with a number this
// program does not know is still a record, and the comparison is by number.
type SSHFP struct {
	Algorithm       uint8  `json:"algorithm"`
	FingerprintType uint8  `json:"fingerprintType"`
	Fingerprint     []byte `json:"-"`
}

// SSHFPAnswer is what asking for SSH host key fingerprints found.
type SSHFPAnswer struct {
	Records []SSHFP
	Existed bool

	// Validated is the AD bit the resolver set: its claim to have verified the
	// DNSSEC chain, not this program's. RFC 4255 §2.4 has a client trust a
	// fingerprint only where it was, so a report has to say which it was told.
	Validated bool
}

// LookupSSHFP reads the SSH host key fingerprints published at one name.
func (c *Client) LookupSSHFP(ctx context.Context, name string) (SSHFPAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return SSHFPAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers}, name, TypeSSHFP)
	if err != nil {
		return SSHFPAnswer{Existed: reply.existed, Validated: reply.validated}, err
	}
	return SSHFPAnswer{Records: reply.sshfp, Existed: reply.existed, Validated: reply.validated}, nil
}

// HTTPS is one HTTPS record (RFC 9460 §9): its priority, where it points,
// and the parameters this program reads. Priority 0 is an alias to Target
// and carries no parameters; any other is a service endpoint. Parameters this
// program does not read are counted in Unread rather than dropped silently.
type HTTPS struct {
	Priority uint16 `json:"priority"`

	// Target is the name the record points at; "." means the name itself.
	Target string `json:"target"`

	ALPN          []string     `json:"alpn,omitempty"`
	NoDefaultALPN bool         `json:"noDefaultAlpn,omitempty"`
	Port          uint16       `json:"port,omitempty"`
	IPv4Hint      []netip.Addr `json:"ipv4hint,omitempty"`
	IPv6Hint      []netip.Addr `json:"ipv6hint,omitempty"`

	// ECH is the ECHConfigList the record carries for encrypting the
	// ClientHello (RFC 9848 §3), kept for the handshake and not printed.
	ECH []byte `json:"-"`

	Unread int `json:"unread,omitempty"`
}

// HTTPSAnswer is what asking for HTTPS records found.
type HTTPSAnswer struct {
	Records []HTTPS
	Existed bool

	// Validated is the resolver's AD bit: its claim, not this program's.
	Validated bool
}

// LookupHTTPS reads the HTTPS records at one name.
//
// The name is the caller's to build: RFC 9460 §9.1 puts the record for port
// 443 at the host itself and the record for any other port under
// _<port>._https.
func (c *Client) LookupHTTPS(ctx context.Context, name string) (HTTPSAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return HTTPSAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers}, name, TypeHTTPS)
	if err != nil {
		return HTTPSAnswer{Existed: reply.existed, Validated: reply.validated}, err
	}
	return HTTPSAnswer{Records: reply.https, Existed: reply.existed, Validated: reply.validated}, nil
}

// TLSAAnswer is what asking for a DANE binding found.
type TLSAAnswer struct {
	Records []TLSA
	Existed bool

	// Validated is the AD bit the resolver set: its claim to have verified the
	// DNSSEC chain, not this program's. It matters more here than anywhere
	// else, because RFC 7672 has a sender apply DANE only to records that
	// validate, so a report has to be able to say which it was told.
	Validated bool
}

// LookupTLSA reads the DANE records at one name.
//
// The name is built by the caller rather than here, because the shape is the
// caller's question: DANE for SMTP lives at _25._tcp.<host>, and a different
// protocol would put it somewhere else. This resolver does not decide what is
// being asked about.
func (c *Client) LookupTLSA(ctx context.Context, name string) (TLSAAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return TLSAAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers}, name, TypeTLSA)
	if err != nil {
		return TLSAAnswer{Existed: reply.existed, Validated: reply.validated}, err
	}
	return TLSAAnswer{Records: reply.tlsa, Existed: reply.existed, Validated: reply.validated}, nil
}

// ZoneAnswer is what one lookup about a zone found: the records, whether the
// name exists at all, and what the resolver said about DNSSEC.
//
// One type for six lookups, because they differ in which field is filled and
// in nothing else. Existed and Validated mean here exactly what they mean on
// Answer and TXTAnswer.
type ZoneAnswer struct {
	Addresses []netip.Addr
	NS        []string

	// PTR is what an address answers to, where the question was one.
	PTR   []string
	SOA   []SOA
	DS    []DS
	Keys  []DNSKEY
	NSEC3 []NSEC3PARAM

	// NSEC are the plain absence proofs at this name, each naming the next
	// name in the zone.
	NSEC []NSEC

	// Alias is what a CNAME at the name points to, where the name is one. A
	// name that is an alias has that record and no others, which is the whole
	// of RFC 1034 §3.6.2.
	Alias []string

	// Signatures are the RRSIG records covering what was asked for. They come
	// with the answer rather than from a question of their own, and the date in
	// them is what nothing else here carries.
	Signatures []RRSIG

	Existed   bool
	Validated bool
}

// LookupAddresses reads the addresses a name resolves to, one type at a time.
//
// A and AAAA are separate questions and are asked as such: a name with an A
// and no AAAA is ordinary, and a single answer could not tell that apart from
// a name with neither. The two results are merged by the caller, which is also
// the caller that has to say which it found.
func (c *Client) LookupAddresses(ctx context.Context, name string, qtype uint16) (ZoneAnswer, error) {
	return c.zone(ctx, name, qtype)
}

// LookupNS reads the servers a zone is delegated to, as the resolver sees
// them. That is the child's own list: what the parent publishes is a separate
// question, and asking it means asking the parent's servers directly.
func (c *Client) LookupNS(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeNS)
}

// LookupPTR reads the name an address answers to.
//
// The name asked for is the reverse form — 4.3.2.1.in-addr.arpa, or the
// nibble form under ip6.arpa — and building it is the caller's job, because
// what a caller has is usually a range rather than one address.
func (c *Client) LookupPTR(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypePTR)
}

// LookupSOA reads the record at the top of a zone.
func (c *Client) LookupSOA(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeSOA)
}

// LookupDS reads what the parent holds about this zone's key. It is published
// in the parent zone, so a resolver answers it for the child's name and the
// answer says whether the chain is anchored at all.
func (c *Client) LookupDS(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeDS)
}

// LookupNSEC reads the plain absence proof at a name.
//
// One record, naming the next name in the zone. A signed zone that has not
// moved to NSEC3 publishes one at every name it holds, so a caller following
// them from the apex is reading a list the zone itself hands out to any
// resolver — which is the property RFC 5155 was written to remove, and the
// one the DNS check reports where it finds it.
func (c *Client) LookupNSEC(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeNSEC)
}

// LookupDNSKEY reads the keys the zone signs with.
func (c *Client) LookupDNSKEY(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeDNSKEY)
}

// LookupUnchecked asks one question with the checking-disabled bit set, so a
// validating resolver hands over what the zone publishes even where the
// signatures over it fail (RFC 4035 §3.2.2).
//
// That is the only way to say what failed. A validating resolver answers a
// zone whose DNSSEC does not hold with SERVFAIL and nothing else, which is
// the same answer it gives for a server that is down; asked again with this
// bit, it returns the records and their signatures, and internal/dnsscan
// checks them itself. Nothing is believed because it came back: Validated is
// always false here, and what the answer is worth is the caller's own check.
//
// The same resolver, the same question, one bit different. Nobody is asked
// who was not asked already.
func (c *Client) LookupUnchecked(ctx context.Context, name string, qtype uint16) (ZoneAnswer, error) {
	return c.zoneWith(ctx, name, qtype, true)
}

// zone asks one question about one name and sorts the answer into ZoneAnswer.
func (c *Client) zone(ctx context.Context, name string, qtype uint16) (ZoneAnswer, error) {
	return c.zoneWith(ctx, name, qtype, false)
}

func (c *Client) zoneWith(ctx context.Context, name string, qtype uint16, unchecked bool) (ZoneAnswer, error) {
	servers, err := c.servers()
	if err != nil {
		return ZoneAnswer{}, err
	}

	reply, err := c.ask(ctx, &resolverSet{servers: servers, unchecked: unchecked}, name, qtype)
	out := ZoneAnswer{Existed: reply.existed, Validated: reply.validated}
	if err != nil {
		return out, err
	}

	out.Addresses = reply.addresses
	out.NS = reply.ns
	out.PTR = reply.ptr
	out.SOA = reply.soa
	out.DS = reply.ds
	out.Keys = reply.keys
	out.Alias = reply.cname
	out.NSEC3 = reply.nsec3
	out.NSEC = reply.nsec
	out.Signatures = reply.signatures
	return out, nil
}

// LookupCNAME reads the alias at a name, where there is one.
//
// A name that is an alias carries a CNAME and nothing else, so this answers
// two questions at once: what the name points at, and whether it is an alias
// at all. The chain is not followed — one step is what the record says, and
// where the target leads is the target's question.
func (c *Client) LookupCNAME(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeCNAME)
}

// LookupNSEC3PARAM reads how a signed zone proves a name does not exist.
//
// A signed zone with no such record uses the plain kind, where the proof
// names the next name that does exist — which is what lets anybody walk a
// zone and list everything in it.
func (c *Client) LookupNSEC3PARAM(ctx context.Context, name string) (ZoneAnswer, error) {
	return c.zone(ctx, name, TypeNSEC3PARAM)
}
