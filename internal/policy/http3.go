package policy

import "slices"

// HTTP3Facts is what one QUIC handshake on UDP port 443 established
// (internal/quicprobe).
//
// Reported and not graded (R21): no document these rules follow asks a site to
// offer HTTP/3, or grades a key exchange for lacking a post-quantum half. The
// certificate presented there is graded, by the rules that grade every other
// one: a browser that comes in by this door is given it.
type HTTP3Facts struct {
	// Asked is the handshake having been tried, and Address where.
	Asked   bool   `json:"asked"`
	Address string `json:"address,omitempty"`

	// Announced is the name's HTTPS record telling browsers to try HTTP/3.
	Announced bool `json:"announced,omitempty"`

	// Answered is a QUIC server having answered, Complete the handshake having
	// finished, and OtherVersions and NotHTTP3 the two ways a server answers
	// and does not speak it.
	Answered      bool `json:"answered,omitempty"`
	Complete      bool `json:"complete,omitempty"`
	OtherVersions bool `json:"otherVersions,omitempty"`
	NotHTTP3      bool `json:"notHttp3,omitempty"`

	// Group is the key exchange the server chose, and SameCertificate that it
	// presented a certificate it also presents over TCP. Both only where the
	// handshake finished.
	Group           string `json:"group,omitempty"`
	SameCertificate bool   `json:"sameCertificate,omitempty"`

	Reason string `json:"reason,omitempty"`
}

// AnnouncesHTTP3 is a service record telling browsers to try HTTP/3.
func AnnouncesHTTP3(h HTTPSRecordFacts) bool {
	return slices.ContainsFunc(h.Records, func(r HTTPSRecordSummary) bool {
		return r.Priority > 0 && slices.Contains(r.ALPN, "h3")
	})
}

// HTTP3Line says what answered, in the sentence both faces show (R16). Empty
// where nothing was asked.
func HTTP3Line(f HTTP3Facts) string {
	switch {
	case !f.Asked:
		return ""
	case f.Complete:
		line := "answers on UDP 443, with "
		if f.SameCertificate {
			line += "the certificate TLS over TCP presents"
		} else {
			line += "another certificate than TLS over TCP presents"
		}
		if PostQuantumGroup(f.Group) {
			return line + ", and chose " + f.Group + ", which is post-quantum"
		}
		return line + ", and chose " + f.Group + ", which is not post-quantum"
	case f.NotHTTP3:
		return "not offered: what answers on UDP 443 speaks QUIC and not HTTP/3"
	case f.OtherVersions:
		return "not read: the server speaks QUIC in versions this does not, and not in version 1"
	case f.Answered:
		return "answers on UDP 443; what it presents was not read: " + f.Reason
	case f.Announced:
		return "announced in the HTTPS record, and not reached from here: " + f.Reason
	}
	return "not offered, or not reached from here: " + f.Reason
}

// DescribeHTTP3 is what a reader does about it. tcp is the key exchange
// measured over TCP.
func DescribeHTTP3(f HTTP3Facts, tcp PostQuantumFacts) []Note {
	var out []Note
	if f.Announced && f.Asked && !f.Complete {
		out = append(out, Observed("The name's HTTPS record tells browsers to try HTTP/3, and a handshake from here did not "+
			"finish. A browser tries it first and falls back to TCP, which its user waits for. Let UDP 443 through to the "+
			"server, or take h3 out of the record."))
	}
	if f.Complete && tcp.Offered && !PostQuantumGroup(f.Group) {
		out = append(out, Observed("The key exchange is post-quantum over TCP and was not over HTTP/3, where the server chose "+
			f.Group+" with a post-quantum group offered first. A browser that has been told of HTTP/3 uses it, so its "+
			"traffic goes without. "+harvestNow))
	}
	return out
}
