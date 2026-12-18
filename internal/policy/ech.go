package policy

import (
	"strconv"
	"strings"
)

// What a name's HTTPS record publishes, and what a handshake with its
// Encrypted Client Hello key found.
//
// Reported and not graded (R21): RFC 9460 lets a name publish an HTTPS
// record and RFC 9848 lets it carry an ECH key, and no document these rules
// follow asks for either. What the lines say is what a browser does with
// them, because that is what an operator who published one needs to know.

// HTTPSRecordFacts is what the resolver answered about the name's HTTPS
// records (RFC 9460).
type HTTPSRecordFacts struct {
	// Asked is the question having been put. False for a port other than
	// 443, where the record lives under another name and is not asked.
	Asked bool `json:"asked"`

	// Reason says why no answer was read, where none was.
	Reason string `json:"reason,omitempty"`

	Records   []HTTPSRecordSummary `json:"records,omitempty"`
	Validated bool                 `json:"validated,omitempty"`
}

// HTTPSRecordSummary is one record, as much of it as a report says.
type HTTPSRecordSummary struct {
	Priority uint16   `json:"priority"`
	Target   string   `json:"target"`
	ALPN     []string `json:"alpn,omitempty"`
	Port     uint16   `json:"port,omitempty"`
	ECH      bool     `json:"ech,omitempty"`
}

// ECHFacts is what one handshake offering the published key established.
type ECHFacts struct {
	Asked             bool   `json:"asked"`
	Accepted          bool   `json:"accepted,omitempty"`
	Retry             bool   `json:"retry,omitempty"`
	NotSupported      bool   `json:"notSupported,omitempty"`
	PublicName        string `json:"publicName,omitempty"`
	PublicNameChecked bool   `json:"publicNameChecked,omitempty"`
	PublicNameCovered bool   `json:"publicNameCovered,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

// HTTPSRecordLine says what the name's HTTPS records publish, in the
// sentence both faces show (R16). Empty where the question was not put.
func HTTPSRecordLine(h HTTPSRecordFacts) string {
	switch {
	case !h.Asked:
		return ""
	case h.Reason != "":
		return "not read: " + h.Reason
	case len(h.Records) == 0:
		return "none published"
	}

	var service []HTTPSRecordSummary
	var alias string
	for _, r := range h.Records {
		if r.Priority == 0 {
			alias = r.Target
			continue
		}
		service = append(service, r)
	}
	if len(service) == 0 {
		return "an alias to " + alias + ", which is not followed here"
	}

	best := service[0]
	for _, r := range service[1:] {
		if r.Priority < best.Priority {
			best = r
		}
	}
	var parts []string
	if len(best.ALPN) > 0 {
		parts = append(parts, "speaks "+strings.Join(best.ALPN, ", "))
	}
	if best.Port != 0 && best.Port != 443 {
		parts = append(parts, "on port "+strconv.Itoa(int(best.Port)))
	}
	if best.Target != "." && best.Target != "" {
		parts = append(parts, "at "+best.Target)
	}
	if best.ECH {
		parts = append(parts, "with an ECH key")
	}
	line := "published"
	if len(parts) > 0 {
		line += ": " + strings.Join(parts, ", ")
	}
	if more := len(service) - 1; more > 0 {
		line += "; and " + strconv.Itoa(more) + " more"
	}
	return line
}

// ECHLine says whether the name a visitor asks for travels encrypted, in the
// sentence both faces show (R16). Empty where the record was not asked.
func ECHLine(h HTTPSRecordFacts, e ECHFacts) string {
	if !h.Asked {
		return ""
	}
	if !e.Asked {
		if h.Reason != "" {
			return "not established: the HTTPS record was not read"
		}
		return "not offered: no HTTPS record carries an ECH key, so the name a visitor asks for " +
			"travels in the clear, as it does on most of the web"
	}
	outer := ""
	if e.PublicName != "" {
		outer = "; the hello names " + e.PublicName + " on the outside"
	}
	// Whether a browser can go on after a refusal rests on the certificate
	// for the public name, so it is said only where that certificate was
	// read; otherwise the sentence says it was not.
	unread := ""
	if !e.PublicNameChecked {
		unread = "; whether the certificate names the public name was not established"
	}
	switch {
	case e.Accepted:
		return "accepted: the name a visitor asks for travels encrypted" + outer
	case (e.Retry || e.NotSupported) && e.PublicNameChecked && !e.PublicNameCovered:
		return "declined, and the server's certificate does not name the public name " + e.PublicName +
			", so a browser that uses ECH cannot connect at all (RFC 9848 §4)"
	case e.Retry:
		return "declined with a key of the server's own: the one in DNS is out of date, so every " +
			"browser that uses ECH makes a second handshake with the new one" + unread
	case e.NotSupported:
		return "declined: the server does not do ECH, so a browser retries without it and the " +
			"name travels in the clear" + unread
	case e.Reason != "":
		return "not established: " + e.Reason
	}
	return "not established"
}
