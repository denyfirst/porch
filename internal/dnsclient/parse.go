package dnsclient

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// parseReply reads a reply and checks it answers the question that was asked.
//
// Every length in what follows was chosen by whoever sent the message, and on
// a plaintext UDP path that is anyone who answered first. Each is therefore
// checked against what is actually left rather than trusted, and a length that
// does not fit ends the parse. Clamping a bad length to fit is how a parser is
// made to read one field as another.
//
// The checks before any record is read matter more than the record parsing.
// A reply that fails them was written by something that did not see the query,
// and reading its contents at all would be reading an attacker's answer.
func parseReply(raw []byte, id uint16, question []byte, qtype uint16) (reply, error) {
	return parseReplyWith(classIN, raw, id, question, qtype, false)
}

// parseReferral reads a reply and, beyond the answer section, the NS records
// the authority section holds for the name that was asked about.
//
// That section is where a delegation lives. A server holding the parent zone
// answers a question about a child by pointing at the child's servers rather
// than by answering it, and the pointer arrives in the authority section with
// the authoritative bit clear — so a reply that looks empty by every measure
// this package took until now is the one carrying the answer.
//
// Separate from parseReply rather than always on, because it is one more
// section of somebody else's bytes to walk. A malformed authority section ends
// this parse, which is right where the section is what was asked for and wrong
// everywhere else: a stray record there would otherwise cost a caller the
// answer it did get.
func parseReferral(raw []byte, id uint16, question []byte, qtype uint16) (reply, error) {
	return parseReplyWith(classIN, raw, id, question, qtype, true)
}

func parseReplyWith(class uint16, raw []byte, id uint16, question []byte, qtype uint16, authority bool) (reply, error) {
	if len(raw) < headerLen {
		return reply{}, errors.New("dnsclient: the reply is shorter than a header")
	}

	const (
		flagResponse    = 0x8000
		maskOpcode      = 0x7800
		flagAuthentic   = 0x0020
		maskRcode       = 0x000F
		rcodeNoError    = 0
		rcodeServerFail = 2
		rcodeNXDomain   = 3
		rcodeRefused    = 5
	)

	if got := binary.BigEndian.Uint16(raw[0:2]); got != id {
		return reply{}, fmt.Errorf("dnsclient: the reply answers query %d, not %d", got, id)
	}

	flags := binary.BigEndian.Uint16(raw[2:4])
	if flags&flagResponse == 0 {
		return reply{}, errors.New("dnsclient: the reply is not marked as one")
	}
	if flags&maskOpcode != 0 {
		return reply{}, errors.New("dnsclient: the reply is to a different kind of query")
	}

	if binary.BigEndian.Uint16(raw[4:6]) != 1 {
		return reply{}, errors.New("dnsclient: the reply does not carry exactly one question")
	}

	// The question, byte for byte. This is what the randomised case in the
	// query is for: a forger who did not see the request cannot reproduce it.
	wantQuestion := make([]byte, 0, len(question)+4)
	wantQuestion = append(wantQuestion, question...)
	wantQuestion = binary.BigEndian.AppendUint16(wantQuestion, qtype)
	wantQuestion = binary.BigEndian.AppendUint16(wantQuestion, class)

	end := headerLen + len(wantQuestion)
	if len(raw) < end || !bytes.Equal(raw[headerLen:end], wantQuestion) {
		return reply{}, errors.New("dnsclient: the reply echoes a different question")
	}

	const (
		flagAuthoritative = 0x0400
		flagRecursionOK   = 0x0080
	)

	out := reply{
		validated:        flags&flagAuthentic != 0,
		authoritative:    flags&flagAuthoritative != 0,
		recursionOffered: flags&flagRecursionOK != 0,
		existed:          true,
	}

	switch rcode := flags & maskRcode; rcode {
	case rcodeNoError:
	case rcodeNXDomain:
		out.existed = false
		return out, nil
	case rcodeServerFail:
		// Among other things, this is what a validating resolver returns when
		// DNSSEC does not check out. It is a refusal to answer rather than an
		// answer of none, and reporting it as the second would turn a broken
		// chain into a clean result.
		return out, ErrServerFail
	case rcodeRefused:
		return out, ErrRefused
	default:
		return out, fmt.Errorf("dnsclient: the resolver answered with code %d", rcode)
	}

	answers := int(binary.BigEndian.Uint16(raw[6:8]))
	found, after, err := parseAnswers(raw, end, answers, qtype, foldName(question))
	if err != nil {
		return out, err
	}
	out.records = found.caa
	out.txt = found.txt
	out.mx = found.mx
	out.tlsa = found.tlsa
	out.sshfp = found.sshfp
	out.srv = found.srv
	out.https = found.https
	out.addresses = found.addresses
	out.ns = found.ns
	out.ptr = found.ptr
	out.soa = found.soa
	out.ds = found.ds
	out.keys = found.keys
	out.cname = found.cname
	out.nsec3 = found.nsec3
	out.nsec = found.nsec
	out.signatures = found.signatures

	if authority {
		// The same reader over the next section, with the same owner check: a
		// server pointing at a delegation writes the child's name there, and a
		// record for any other name answers a question nobody asked.
		delegated, next, err := parseAnswers(raw, after,
			int(binary.BigEndian.Uint16(raw[8:10])), TypeNS, foldName(question))
		if err != nil {
			return out, err
		}
		out.referral = delegated.ns

		// And the addresses the same reply carries for those names, which is
		// the glue.
		//
		// A server inside the zone it serves cannot be reached any other way:
		// looking up ns1.example.com means asking example.com's servers, which
		// means knowing where they are. So the parent hands the addresses out
		// beside the delegation, and what a resolver starting at the root uses
		// is that copy — not the one the zone publishes for the same name.
		//
		// Owned by the names in the referral, not by the question: this is the
		// one section where a record for another name is the answer.
		glue, err := parseGlue(raw, next, int(binary.BigEndian.Uint16(raw[10:12])), delegated.ns)
		if err != nil {
			return out, err
		}
		out.glue = glue
	}

	return out, nil
}

// parseAnswers reads the answer section, keeping only the records that answer
// the question that was asked.
//
// The owner name is checked rather than assumed, and that check is the point
// of the wantName argument. Everything above establishes that the message came
// from something that saw the query; none of it establishes that the records
// inside describe the name the query was about. A resolver — hostile, broken,
// or merely expanding a CNAME this client does not follow — can put a record
// set belonging to some other name here, and without this the report would
// present that other name's policy as this one's: "issuance limited to X (from
// example.com)" about a record that governs nothing of the sort.
//
// A record for another name is skipped rather than treated as an error, which
// is how RRSIG and every other type in the section are already handled. The
// walk then reports no CAA at this name and carries on to the parent, which is
// the honest answer: nothing was found for the name that was asked about.
// The offset returned is where the section ended, so that a caller wanting the
// section after it does not have to walk the records a second time to find out
// where they stopped.
func parseAnswers(raw []byte, offset, count int, qtype uint16, wantName []byte) (answerSet, int, error) {
	var out answerSet

	// Read the section once, then decide what answers the question.
	//
	// One pass was enough while every answer sat at the name that was asked
	// about. It is not enough for a name that is an alias: a resolver
	// following a CNAME returns the alias and the records at its target, and
	// the target's owner name is not the question's. Deciding as it read, this
	// skipped exactly those records — so a DKIM key published as a CNAME, which
	// is how most mail providers publish one, came back as nothing at all.
	//
	// The owner check itself is not the mistake and is not being loosened. A
	// resolver is hostile (N5) and a reply can carry records for any name it
	// likes; what changes is that the set of names this accepts is now the
	// chain the reply itself draws from the question, rather than the question
	// alone.
	var records []answerRecord

	for i := 0; i < count; i++ {
		owner, next, err := readName(raw, offset)
		if err != nil {
			return answerSet{}, 0, err
		}
		offset = next

		// Type, class, TTL, and the length of what follows: ten bytes before
		// anything variable.
		if offset+10 > len(raw) {
			return answerSet{}, 0, errors.New("dnsclient: a record ends before its header does")
		}
		rrType := binary.BigEndian.Uint16(raw[offset : offset+2])
		rdLength := int(binary.BigEndian.Uint16(raw[offset+8 : offset+10]))
		offset += 10

		if rdLength < 0 || offset+rdLength > len(raw) {
			return answerSet{}, 0, errors.New("dnsclient: a record announces more data than the reply holds")
		}
		rdata := raw[offset : offset+rdLength]

		// Where this record's data begins in the whole message. A name inside
		// it may be compressed — a pointer back into the message — so a parser
		// handed only the record's own bytes could not follow one.
		rdataAt := offset
		offset += rdLength

		records = append(records, answerRecord{owner: owner, rrType: rrType, rdata: rdata, rdataAt: rdataAt})
	}

	// The names this reply says answer the question: the one that was asked,
	// plus whatever a CNAME at it points to, followed as far as the reply goes.
	answering := chainFrom(raw, wantName, records)

	for _, r := range records {
		owner, rrType, rdata, rdataAt := r.owner, r.rrType, r.rdata, r.rdataAt

		// Anything else in the section is skipped rather than refused: a
		// reply carrying RRSIG alongside the records asked for is what asking
		// for DNSSEC produces, and treating it as a fault would reject every
		// signed zone. A record for a name outside the chain above is skipped
		// for the same reason and with more cause: it answers a question
		// nobody asked.
		// The signature over what was asked for, kept beside it.
		//
		// Every query this package sends already asks for DNSSEC data, so these
		// are on the wire whether or not anybody reads them: what is added here
		// is reading the date in one, not a question. Only signatures over the
		// type that was asked about, and only at a name in the chain — the same
		// two tests the records themselves pass, for the same reason.
		if rrType == TypeRRSIG && answering[string(owner)] {
			// One that cannot be read is skipped, and that is deliberate.
			//
			// A signature is extra: it arrives beside every answer to every
			// query because the DO bit is always set, and it is not what was
			// asked for. Ending the parse on one would mean a zone with a
			// record this cannot read loses the record it publishes correctly —
			// which is what TestOtherRecordTypesAreSkipped has guarded since
			// before anything here read a signature at all. The records
			// themselves stay strict; what is lenient is the thing nobody
			// asked for, and its absence is reported as unread rather than as
			// a date (R4).
			if signature, err := parseRRSIG(raw, rdata, rdataAt); err == nil && signature.Covered == qtype {
				out.signatures = append(out.signatures, signature)
			}
			continue
		}

		if rrType != qtype || !answering[string(owner)] {
			continue
		}

		switch qtype {
		case TypeCAA:
			record, err := parseCAA(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.caa = append(out.caa, record)
		case TypeTXT:
			value, err := parseTXT(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.txt = append(out.txt, value)
		case TypeMX:
			record, err := parseMX(raw, rdata, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.mx = append(out.mx, record)
		case TypeTLSA:
			record, err := parseTLSA(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.tlsa = append(out.tlsa, record)
		case TypeSRV:
			record, err := parseSRV(raw, rdata, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.srv = append(out.srv, record)
		case TypeSSHFP:
			record, err := parseSSHFP(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.sshfp = append(out.sshfp, record)
		case TypeHTTPS:
			record, err := parseHTTPS(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.https = append(out.https, record)
		case TypeA, TypeAAAA:
			size := 4
			if qtype == TypeAAAA {
				size = 16
			}
			addr, err := parseAddress(rdata, size)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.addresses = append(out.addresses, addr)
		case TypeNS:
			host, err := parseName(raw, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.ns = append(out.ns, host)
		case TypePTR:
			// The same wire form as an NS record — a name — and its own field,
			// because a caller switching on which field was filled would be
			// reading the query type back out of the answer.
			host, err := parseName(raw, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.ptr = append(out.ptr, host)
		case TypeNSEC3PARAM:
			record, err := parseNSEC3PARAM(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.nsec3 = append(out.nsec3, record)
		case TypeNSEC:
			// The next name, read from the start of the record's data. RFC
			// 4034 §6.2 says it is not compressed, and it is read with the
			// reader that handles both anyway: a server that compressed it
			// would otherwise cost a caller the answer over a rule it broke.
			next, err := parseName(raw, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.nsec = append(out.nsec, NSEC{Next: next})
		case TypeCNAME:
			target, err := parseName(raw, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.cname = append(out.cname, target)
		case TypeSOA:
			record, err := parseSOA(raw, rdata, rdataAt)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.soa = append(out.soa, record)
		case TypeDS:
			record, err := parseDS(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.ds = append(out.ds, record)
		case TypeDNSKEY:
			record, err := parseDNSKEY(rdata)
			if err != nil {
				return answerSet{}, 0, err
			}
			out.keys = append(out.keys, record)
		}
	}

	return out, offset, nil
}

// answerSet is what one answer section held, sorted by type.
//
// A struct rather than a growing list of return values: this returned two
// slices and an error while there were two record types, and a fourth type
// would have made every call site read a signature to find out which position
// meant what.
type answerSet struct {
	caa   []CAA
	txt   []string
	mx    []MX
	tlsa  []TLSA
	sshfp []SSHFP
	srv   []SRV
	https []HTTPS

	// What a zone publishes about itself: the addresses a name resolves to,
	// the servers it is delegated to, the record at the top of it, and the two
	// halves of the DNSSEC link.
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
	signatures []RRSIG
}

// parseCAA reads one property: a flags octet, a length-prefixed tag, and the
// value, which runs to the end of the record.
func parseCAA(rdata []byte) (CAA, error) {
	if len(rdata) < 2 {
		return CAA{}, errors.New("dnsclient: a CAA record is shorter than its own header")
	}

	tagLen := int(rdata[1])
	if tagLen == 0 || 2+tagLen > len(rdata) {
		return CAA{}, fmt.Errorf("dnsclient: a CAA tag announces %d bytes", tagLen)
	}

	tag := string(rdata[2 : 2+tagLen])
	if !printableASCII(tag) {
		return CAA{}, errors.New("dnsclient: a CAA tag is not printable")
	}

	value := string(rdata[2+tagLen:])
	if !printableASCII(value) {
		// The zone chooses this text and a hostile target chooses the zone.
		// A refusal here is reported as a malformed record, which is more
		// useful to a reader than the same bytes rendered somewhere.
		return CAA{}, errors.New("dnsclient: a CAA value is not printable")
	}

	const criticalBit = 0x80
	return CAA{
		Critical: rdata[0]&criticalBit != 0,
		Tag:      tag,
		Value:    value,
	}, nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// skipName walks past a name and returns where it ends.
//
// A wrapper rather than a second walker. Two functions that both have to get
// compression pointers right are two chances to get them wrong, and the one
// nobody is fuzzing is the one that will be wrong.
func skipName(raw []byte, offset int) (int, error) {
	_, next, err := readName(raw, offset)
	return next, err
}

// readName walks a name and returns both the name and where the record
// continues.
//
// The name comes back canonical: uncompressed, and with A-Z folded to
// lowercase. DNS comparison is case-insensitive, and a name written out in
// full and the same name written as a pointer are the same name, so anything
// comparing owner names has to compare this form rather than the bytes as they
// arrived. It is also what makes the randomised case in the query harmless
// here: the reply echoes the question with its case intact, and folding is
// what lets that name still match a record's owner.
//
// Names are compressed: a label may be replaced by a pointer to an earlier
// one, which is how a reply repeating the same domain a dozen times stays
// small. It is also the oldest way to make a DNS parser loop forever, by
// pointing a name at itself.
//
// Two rules close that. A pointer must go backwards, so a chain of them
// strictly decreases and cannot return to where it started; and the number
// followed is capped, so a chain descending one byte at a time through a long
// reply still ends. Either alone would do. Both are here because this is the
// bug every hand-written DNS parser has had at least once.
func readName(raw []byte, offset int) (name []byte, next int, err error) {
	const (
		pointerMask  = 0xC0
		pointerValue = 0xC0
	)

	start := offset
	pointers := 0
	length := 0
	name = make([]byte, 0, 32)

	for {
		if offset >= len(raw) {
			return nil, 0, errors.New("dnsclient: a name runs past the end of the reply")
		}

		size := int(raw[offset])

		switch {
		case size == 0:
			// The root label ends the name. If a pointer was followed, the
			// name in the record ended at the pointer rather than here.
			name = append(name, 0)
			if pointers > 0 {
				return name, start, nil
			}
			return name, offset + 1, nil

		case size&pointerMask == pointerValue:
			if offset+2 > len(raw) {
				return nil, 0, errors.New("dnsclient: a compression pointer is cut short")
			}
			target := int(binary.BigEndian.Uint16(raw[offset:offset+2]) &^ 0xC000)

			if target >= offset {
				return nil, 0, errors.New("dnsclient: a compression pointer does not point backwards")
			}
			pointers++
			if pointers > maxPointers {
				return nil, 0, errors.New("dnsclient: too many compression pointers")
			}
			if pointers == 1 {
				start = offset + 2
			}
			offset = target

		case size <= maxLabel:
			length += size + 1
			if length > maxName {
				return nil, 0, errors.New("dnsclient: a name is longer than a name may be")
			}
			if offset+1+size > len(raw) {
				return nil, 0, errors.New("dnsclient: a label runs past the end of the reply")
			}
			name = append(name, byte(size))
			name = appendFolded(name, raw[offset+1:offset+1+size])
			offset += 1 + size

		default:
			return nil, 0, fmt.Errorf("dnsclient: a label length byte is %#x", size)
		}
	}
}

// foldName returns a wire-form name with A-Z folded to lowercase.
//
// One pass over the whole buffer, length bytes included, and that is safe
// rather than sloppy: a label is at most 63 bytes, so a length byte can never
// hold a value in the letter range. A byte-wise fold rather than
// bytes.ToLower, because a label carries arbitrary bytes and a UTF-8 aware
// fold would rewrite the ones that are not valid text.
func foldName(name []byte) []byte {
	return appendFolded(make([]byte, 0, len(name)), name)
}

func appendFolded(dst, src []byte) []byte {
	for _, b := range src {
		if b >= 'A' && b <= 'Z' {
			b += 32
		}
		dst = append(dst, b)
	}
	return dst
}

// parseTXT joins the character-strings a TXT record is made of.
//
// A TXT record is one or more length-prefixed strings, each at most 255 bytes,
// and a value longer than that arrives split across several. Joining them with
// nothing between is what every consumer of a DNS-published token does — ACME
// among them — because the split is a wire format detail and not part of the
// value somebody published.
//
// Records are kept separate from each other. A name can carry several TXT
// records for unrelated purposes, and concatenating those would invent a value
// nobody wrote.
func parseTXT(rdata []byte) (string, error) {
	var b strings.Builder

	for i := 0; i < len(rdata); {
		n := int(rdata[i])
		i++
		if i+n > len(rdata) {
			return "", errors.New("dnsclient: a TXT string runs past the end of its record")
		}
		b.Write(rdata[i : i+n])
		i += n
	}

	return b.String(), nil
}

// parseMX reads one mail exchanger: a preference and a name.
//
// The name is read through readName rather than sliced out, because a name in
// an answer may be compressed — a pointer back into the message — and a parser
// that treated the bytes literally would produce a host nobody can resolve out
// of a reply that is perfectly ordinary.
func parseMX(raw, rdata []byte, rdataAt int) (MX, error) {
	if len(rdata) < 3 {
		return MX{}, errors.New("dnsclient: an MX record is shorter than its own header")
	}

	// Read through readName, from the position in the whole message, because
	// the name may be compressed. A parser that sliced the bytes literally
	// would produce a host nobody can resolve out of a reply that is perfectly
	// ordinary — and most real answers compress this name.
	host, _, err := readName(raw, rdataAt+2)
	if err != nil {
		return MX{}, err
	}

	return MX{
		Preference: binary.BigEndian.Uint16(rdata[0:2]),
		Host:       nameText(host),
	}, nil
}

// parseSRV reads one service record: three numbers and a name. RFC 2782 says
// the name is not compressed, and it is read as one that may be, since a
// server that compressed it all the same has still said where the service is.
func parseSRV(raw, rdata []byte, rdataAt int) (SRV, error) {
	if len(rdata) < 7 {
		return SRV{}, errors.New("dnsclient: an SRV record is shorter than its own header")
	}
	host, _, err := readName(raw, rdataAt+6)
	if err != nil {
		return SRV{}, err
	}
	return SRV{
		Priority: binary.BigEndian.Uint16(rdata[0:2]),
		Weight:   binary.BigEndian.Uint16(rdata[2:4]),
		Port:     binary.BigEndian.Uint16(rdata[4:6]),
		Host:     nameText(host),
	}, nil
}

// parseTLSA reads one DANE record: its three selectors and the association data.
//
// The data is copied rather than sliced. rdata is a window onto the whole reply,
// and a record that held on to it would keep every other byte of the message
// alive for as long as the record lived. Its length is already bounded by the
// message it came in.
func parseTLSA(rdata []byte) (TLSA, error) {
	if len(rdata) < 4 {
		return TLSA{}, errors.New("dnsclient: a TLSA record is shorter than its own header")
	}
	return TLSA{
		Usage:    rdata[0],
		Selector: rdata[1],
		Matching: rdata[2],
		Data:     bytes.Clone(rdata[3:]),
	}, nil
}

// parseSSHFP reads one fingerprint record: two octets and the digest (RFC
// 4255 §3.1). A record with no digest at all is refused rather than kept as
// one that matches nothing, because it is not a record anybody could publish
// on purpose.
func parseSSHFP(rdata []byte) (SSHFP, error) {
	if len(rdata) < 3 {
		return SSHFP{}, errors.New("dnsclient: an SSHFP record is shorter than its own header")
	}
	return SSHFP{
		Algorithm:       rdata[0],
		FingerprintType: rdata[1],
		Fingerprint:     bytes.Clone(rdata[2:]),
	}, nil
}

// Bounds on what one HTTPS record may carry. A record is whatever the zone
// published, and N5 treats it as hostile.
const (
	maxHTTPSParams = 32
	maxALPN        = 16
	maxHints       = 16
	maxECHList     = 8192
)

var errBadHTTPS = errors.New("dnsclient: an HTTPS record does not parse")

// parseHTTPS reads one HTTPS record (RFC 9460 §2.2): a priority, a target
// name that MUST NOT be compressed and so is read from the record alone, and
// parameters in strictly increasing key order.
func parseHTTPS(rdata []byte) (HTTPS, error) {
	if len(rdata) < 3 {
		return HTTPS{}, errBadHTTPS
	}
	out := HTTPS{Priority: binary.BigEndian.Uint16(rdata)}
	rest := rdata[2:]

	// The target, label by label, inside the record: never compressed
	// (RFC 9460 §2.2), so it is read from these bytes alone.
	name := rest
	for labels := 0; ; labels++ {
		if len(rest) == 0 {
			return HTTPS{}, errBadHTTPS
		}
		n := int(rest[0])
		rest = rest[1:]
		if n == 0 {
			break
		}
		if n > 63 || n > len(rest) || labels >= 127 {
			return HTTPS{}, errBadHTTPS
		}
		rest = rest[n:]
	}
	out.Target = nameText(name[:len(name)-len(rest)])

	last := -1
	for count := 0; len(rest) > 0; count++ {
		if count >= maxHTTPSParams || len(rest) < 4 {
			return HTTPS{}, errBadHTTPS
		}
		key := int(binary.BigEndian.Uint16(rest))
		size := int(binary.BigEndian.Uint16(rest[2:]))
		rest = rest[4:]
		if key <= last || size > len(rest) {
			return HTTPS{}, errBadHTTPS
		}
		last = key
		value := rest[:size]
		rest = rest[size:]

		switch key {
		case 1: // alpn: length-prefixed protocol ids
			for v := value; len(v) > 0; {
				n := int(v[0])
				if n == 0 || n+1 > len(v) || len(out.ALPN) >= maxALPN {
					return HTTPS{}, errBadHTTPS
				}
				id := string(v[1 : 1+n])
				if !printableID(id) {
					return HTTPS{}, errBadHTTPS
				}
				out.ALPN = append(out.ALPN, id)
				v = v[1+n:]
			}
		case 2: // no-default-alpn
			if size != 0 {
				return HTTPS{}, errBadHTTPS
			}
			out.NoDefaultALPN = true
		case 3: // port
			if size != 2 {
				return HTTPS{}, errBadHTTPS
			}
			out.Port = binary.BigEndian.Uint16(value)
		case 4, 6: // ipv4hint, ipv6hint
			width := 4
			if key == 6 {
				width = 16
			}
			if size == 0 || size%width != 0 || size/width > maxHints {
				return HTTPS{}, errBadHTTPS
			}
			for i := 0; i < size; i += width {
				addr, _ := netip.AddrFromSlice(value[i : i+width])
				if key == 4 {
					out.IPv4Hint = append(out.IPv4Hint, addr)
				} else {
					out.IPv6Hint = append(out.IPv6Hint, addr)
				}
			}
		case 5: // ech (RFC 9848 §3)
			if size == 0 || size > maxECHList {
				return HTTPS{}, errBadHTTPS
			}
			out.ECH = bytes.Clone(value)
		default:
			out.Unread++
		}
	}
	return out, nil
}

// printableID is an ALPN protocol id a report can print: visible ASCII.
func printableID(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// nameText turns a name in wire form into text a report can carry.
//
// The value comes from a resolver, which N5 treats as hostile, so it is
// bounded, stripped of anything that is not an ordinary name character, and
// lowercased for comparison (I7). A host name that reached a terminal report
// carrying a newline would forge a line in it.
//
// The root — a single zero byte — comes back as "." rather than as an empty
// string. A domain publishing MX "." is making RFC 7505's statement that it
// accepts no mail at all, and an empty field would read as a record nobody
// could parse instead of as the declaration it is.
func nameText(encoded []byte) string {
	var parts []string
	for i := 0; i < len(encoded); {
		size := int(encoded[i])
		if size == 0 || i+1+size > len(encoded) {
			break
		}
		parts = append(parts, string(encoded[i+1:i+1+size]))
		i += 1 + size
	}

	name := strings.ToLower(strings.Join(parts, "."))
	if name == "" {
		return "."
	}
	if len(name) > maxNameLength {
		name = name[:maxNameLength]
	}

	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r == '.' || r == '-' || r == '_':
			return r
		}
		return -1
	}, name)
}

// maxNameLength is the longest name RFC 1035 allows, and the bound on anything
// a resolver hands back.
const maxNameLength = 253

// chainFrom returns the names a reply says answer the question.
//
// The question's own name, plus each name a CNAME at it points to, followed
// while the reply keeps drawing the chain. A resolver asked for TXT at a name
// that is an alias returns the CNAME and the records at its target, and the
// target's owner name is not the one that was asked about — so a client that
// accepted only the question's name saw the alias and nothing else.
//
// Bounded, and the bound is not a formality. A reply is bytes from a resolver
// this project treats as hostile (N5), and a CNAME pointing at itself is two
// records and an endless walk. A name already on the chain ends it.
//
// What this deliberately does not do is accept any name the reply happens to
// carry. The chain has to start at the question and be drawn by the reply's own
// CNAMEs; a record for a name nothing points at is still skipped, which is the
// property the owner check existed for.
func chainFrom(raw []byte, wantName []byte, records []answerRecord) map[string]bool {
	const maxChain = 8

	out := map[string]bool{string(wantName): true}
	at := wantName

	for range maxChain {
		var next []byte
		for _, r := range records {
			if r.rrType != TypeCNAME || !bytes.Equal(r.owner, at) {
				continue
			}
			target, _, err := readName(raw, r.rdataAt)
			if err != nil {
				return out
			}
			next = foldName(target)
			break
		}

		if next == nil || out[string(next)] {
			return out
		}
		out[string(next)] = true
		at = next
	}

	return out
}

// answerRecord is one record out of an answer section, before anything decides
// whether it answers the question.
type answerRecord struct {
	owner   []byte
	rrType  uint16
	rdata   []byte
	rdataAt int
}

// parseAddress reads an A or AAAA record, which is the address and nothing
// else.
func parseAddress(rdata []byte, want int) (netip.Addr, error) {
	if len(rdata) != want {
		return netip.Addr{}, fmt.Errorf("dnsclient: an address record carries %d bytes, not %d", len(rdata), want)
	}
	addr, ok := netip.AddrFromSlice(rdata)
	if !ok {
		return netip.Addr{}, errors.New("dnsclient: an address record does not hold an address")
	}
	return addr.Unmap(), nil
}

// parseName reads a record whose whole content is one domain name: NS, and
// nothing else here today.
//
// Read through readName from the position in the message, for the reason
// parseMX gives: the name may be a pointer back into the message, and most
// real answers compress it.
func parseName(raw []byte, rdataAt int) (string, error) {
	name, _, err := readName(raw, rdataAt)
	if err != nil {
		return "", err
	}
	return nameText(name), nil
}

// parseSOA reads the record at the top of a zone: two names, then five
// thirty-two bit numbers.
func parseSOA(raw, rdata []byte, rdataAt int) (SOA, error) {
	primary, next, err := readName(raw, rdataAt)
	if err != nil {
		return SOA{}, err
	}
	mailbox, next, err := readName(raw, next)
	if err != nil {
		return SOA{}, err
	}
	// The numbers follow the two names, and where the names were compressed
	// they take fewer bytes in the message than they do expanded — so the
	// end of the record is the only reliable place to read them from.
	end := rdataAt + len(rdata)
	if next+20 > end || end > len(raw) {
		return SOA{}, errors.New("dnsclient: a start of authority record ends before its timers do")
	}
	numbers := raw[next : next+20]

	canonical := make([]byte, 0, len(primary)+len(mailbox)+20)
	canonical = append(append(append(canonical, primary...), mailbox...), numbers...)

	return SOA{
		RDATA:   canonical,
		Primary: nameText(primary),
		Mailbox: nameText(mailbox),
		Serial:  binary.BigEndian.Uint32(numbers[0:4]),
		Refresh: binary.BigEndian.Uint32(numbers[4:8]),
		Retry:   binary.BigEndian.Uint32(numbers[8:12]),
		Expire:  binary.BigEndian.Uint32(numbers[12:16]),
		Minimum: binary.BigEndian.Uint32(numbers[16:20]),
	}, nil
}

// parseDS reads what a parent holds about its child's key.
//
// The digest is copied rather than sliced, for the reason parseTLSA gives:
// rdata is a window onto the whole reply, and a record holding on to it would
// keep every other byte of the message alive with it.
func parseDS(rdata []byte) (DS, error) {
	if len(rdata) <= 4 {
		return DS{}, errors.New("dnsclient: a delegation signer record carries no digest")
	}
	return DS{
		KeyTag:     binary.BigEndian.Uint16(rdata[0:2]),
		Algorithm:  rdata[2],
		DigestType: rdata[3],
		Digest:     bytes.Clone(rdata[4:]),
	}, nil
}

// parseDNSKEY reads a key a zone signs with.
func parseDNSKEY(rdata []byte) (DNSKEY, error) {
	if len(rdata) <= 4 {
		return DNSKEY{}, errors.New("dnsclient: a key record carries no key")
	}
	return DNSKEY{
		Flags:     binary.BigEndian.Uint16(rdata[0:2]),
		Protocol:  rdata[2],
		Algorithm: rdata[3],
		Key:       bytes.Clone(rdata[4:]),
	}, nil
}

// parseNSEC3PARAM reads how a zone hashes the names it proves absent: the
// algorithm, a flags octet, the iteration count, and a length-prefixed salt.
func parseNSEC3PARAM(rdata []byte) (NSEC3PARAM, error) {
	if len(rdata) < 5 {
		return NSEC3PARAM{}, errors.New("dnsclient: an nsec3 parameter record is shorter than its own header")
	}
	saltLen := int(rdata[4])
	if 5+saltLen > len(rdata) {
		return NSEC3PARAM{}, fmt.Errorf("dnsclient: an nsec3 salt announces %d bytes", saltLen)
	}
	return NSEC3PARAM{
		Hash:       rdata[0],
		Flags:      rdata[1],
		Iterations: binary.BigEndian.Uint16(rdata[2:4]),
		SaltLength: saltLen,
	}, nil
}

// parseRRSIG reads a signature: eighteen fixed bytes, then the signer's name,
// then the signature itself (RFC 4034 §3.1).
//
// The signer's name is read from the whole message, so the date in a record
// that compressed it is still read: that date is what the report has always
// carried, and a server breaking §3.1.7 does not make it wrong. The signature
// is located from the record's own bytes, and only where the name in them is
// written out in full, because a compressed name does not say where it ends
// within the record — and a parser that trusted the message to have followed
// the rule would be trusting whoever wrote it.
func parseRRSIG(raw, rdata []byte, rdataAt int) (RRSIG, error) {
	const fixed = 18
	if len(rdata) < fixed {
		return RRSIG{}, errors.New("dnsclient: a signature record is shorter than its own header")
	}

	out := RRSIG{
		Covered:     binary.BigEndian.Uint16(rdata[0:2]),
		Algorithm:   rdata[2],
		Labels:      rdata[3],
		OriginalTTL: binary.BigEndian.Uint32(rdata[4:8]),
		Expiration:  time.Unix(int64(binary.BigEndian.Uint32(rdata[8:12])), 0).UTC(),
		Inception:   time.Unix(int64(binary.BigEndian.Uint32(rdata[12:16])), 0).UTC(),
		KeyTag:      binary.BigEndian.Uint16(rdata[16:18]),
	}

	signer, err := parseName(raw, rdataAt+fixed)
	if err != nil {
		return RRSIG{}, err
	}
	out.Signer = signer

	if wire, next, ok := literalName(rdata, fixed); ok && next < len(rdata) {
		out.SignerWire = wire
		out.Signature = bytes.Clone(rdata[next:])
	}
	return out, nil
}

// literalName reads a name written out in full inside a record's own bytes,
// folded to lowercase, and says where it ends. A compression pointer, a label
// that runs past the record, or a name longer than a name may be is not one.
func literalName(rdata []byte, at int) (name []byte, next int, ok bool) {
	length := 0
	for at < len(rdata) {
		size := int(rdata[at])
		switch {
		case size == 0:
			return append(name, 0), at + 1, true
		case size > maxLabel:
			return nil, 0, false
		}
		length += size + 1
		if length > maxName || at+1+size > len(rdata) {
			return nil, 0, false
		}
		name = append(name, byte(size))
		name = appendFolded(name, rdata[at+1:at+1+size])
		at += 1 + size
	}
	return nil, 0, false
}

// parseGlue reads the addresses a referral carries for the servers it names.
//
// The additional section of a referral, filtered to the names the delegation
// pointed at. Every other section here is read against the question that was
// asked; this one is read against the answer, because that is what glue is —
// the addresses of names nobody asked about, sent because a resolver cannot
// look them up without them.
//
// Records for any other name are skipped rather than refused, which is how
// every section here treats a record it did not ask for: the additional
// section is where a server puts whatever it thought might help, and a reply
// carrying something unrelated is ordinary rather than hostile.
func parseGlue(raw []byte, offset, count int, names []string) (map[string][]netip.Addr, error) {
	if count == 0 || len(names) == 0 {
		return nil, nil
	}

	// Keyed by the name in wire form, folded, which is what readName returns:
	// comparing text would mean rebuilding a name from bytes a server chose,
	// and the bytes are the thing that has to match.
	wanted := make(map[string]string, len(names))
	for _, name := range names {
		wire, err := encodeName(name, false)
		if err != nil {
			continue
		}
		wanted[string(foldName(wire))] = name
	}

	out := map[string][]netip.Addr{}
	for i := 0; i < count; i++ {
		owner, next, err := readName(raw, offset)
		if err != nil {
			return nil, err
		}
		offset = next

		if offset+10 > len(raw) {
			return nil, errors.New("dnsclient: a record ends before its header does")
		}
		rrType := binary.BigEndian.Uint16(raw[offset : offset+2])
		rdLength := int(binary.BigEndian.Uint16(raw[offset+8 : offset+10]))
		offset += 10

		if rdLength < 0 || offset+rdLength > len(raw) {
			return nil, errors.New("dnsclient: a record announces more data than the reply holds")
		}
		rdata := raw[offset : offset+rdLength]
		offset += rdLength

		if rrType != TypeA && rrType != TypeAAAA {
			continue
		}
		host, ok := wanted[string(owner)]
		if !ok {
			continue
		}

		size := 4
		if rrType == TypeAAAA {
			size = 16
		}
		addr, err := parseAddress(rdata, size)
		if err != nil {
			return nil, err
		}
		out[host] = append(out[host], addr)
	}
	return out, nil
}

// transferNames walks one message of a zone transfer and returns the name each
// record is for, and how many of them are the zone's SOA.
//
// # Why this is not parseAnswers
//
// parseAnswers reads one answer to one question: it knows the type that was
// asked for, it checks every record against the name that was asked about, and
// it decodes what it finds. None of that applies here. A transfer carries every
// record in the zone, of every type, for every name under it, and the question
// this asks of them is only "what are they called". So the record's data is
// stepped over rather than read — the names are the answer, and a record's
// contents belong to whoever asked for that record.
//
// The SOA count is how a transfer ends. RFC 5936: a zone begins with its SOA
// and closes with the same record, so the second one is the end of the answer
// rather than a record in it.
func transferNames(raw []byte) (names []string, soas int, err error) {
	if len(raw) < headerLen {
		return nil, 0, errors.New("dnsclient: a transfer message is shorter than a header")
	}

	questions := int(binary.BigEndian.Uint16(raw[4:6]))
	answers := int(binary.BigEndian.Uint16(raw[6:8]))

	offset := headerLen
	for i := 0; i < questions; i++ {
		next, err := skipName(raw, offset)
		if err != nil {
			return nil, 0, err
		}
		// The type and class that follow a question.
		if next+4 > len(raw) {
			return nil, 0, errors.New("dnsclient: a transfer message ends inside its question")
		}
		offset = next + 4
	}

	for i := 0; i < answers; i++ {
		name, next, err := readName(raw, offset)
		if err != nil {
			return nil, 0, err
		}

		// Type, class, time to live, and the length of what follows.
		const fixed = 10
		if next+fixed > len(raw) {
			return nil, 0, errors.New("dnsclient: a transfer record ends inside its header")
		}
		rrtype := binary.BigEndian.Uint16(raw[next : next+2])
		rdlength := int(binary.BigEndian.Uint16(raw[next+8 : next+fixed]))

		end := next + fixed + rdlength
		if end > len(raw) || end < next {
			return nil, 0, errors.New("dnsclient: a transfer record announces more data than the message holds")
		}
		offset = end

		if rrtype == TypeSOA {
			soas++
		}
		names = append(names, nameText(name))
	}

	return names, soas, nil
}
