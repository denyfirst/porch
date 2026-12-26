package policy

import (
	"sort"
	"strconv"
	"strings"
)

// Who else is on a page.
//
// A page served perfectly can still hand its visitors to other people: a
// script from somebody else's host runs with the page's own authority, and
// even an image tells that host who opened the page. The owner of a site
// rarely has the list, because each entry was put there by a different person
// for a good reason. So the report names every other host the page loads from,
// what it gets there, whose it is where that is known, and what that lets it
// do.
//
// Reported and not graded, for the reason GradeContent gives: no document
// says a page may not do this, and whether one of these belongs there is for
// its owner to say. The one exception is a script from a host that was
// published as serving malicious code (GradeContent).

// OtherHost is one thing a page gets from a host that is not its own, already
// reduced to a host by internal/markup.
type OtherHost struct {
	Host string

	// Service and Purpose are who is behind the host and what for, where
	// internal/services knows it.
	Service string
	Purpose string

	// Kind is what the page gets, in internal/markup's words, or "named" for
	// a service an inline script of the page names in an address.
	Kind string

	// Integrity is a script or a stylesheet carrying one.
	Integrity bool
}

// ElsewhereLabel is the title both faces draw the list under.
const ElsewhereLabel = "Who else is on the page"

// NamedInScript is the kind of a service an inline script names.
const NamedInScript = "named"

// Elsewhere is who else is on the page a visitor lands on.
type Elsewhere struct {
	// Read is that the page was read. Without it there is no list, and that
	// is not a page with nobody else on it (R4).
	Read bool `json:"read"`

	// Partial is that only part of it is known: the page was longer than is
	// read, or stopped, or held more than is listed.
	Partial bool `json:"partial,omitempty"`

	// Line says how many there are and what they can do, or why it is not
	// known, in the words both faces print (R16).
	Line string `json:"line"`

	Hosts []ElsewhereHost `json:"hosts,omitempty"`
}

// ElsewhereHost is one of them.
type ElsewhereHost struct {
	Host    string `json:"host"`
	Service string `json:"service,omitempty"`
	Purpose string `json:"purpose,omitempty"`

	// Gets is what the page gets from it, and Means what that lets it do.
	Gets  string `json:"gets"`
	Means string `json:"means"`

	// Code is that its code runs in the page, or that a script of the page
	// names it and can load its code.
	Code bool `json:"code,omitempty"`
}

// elsewhereKinds is what each kind is called and what it lets the host do,
// strongest first: a host that gives a page two things is said to do what the
// first of them allows.
var elsewhereKinds = []struct{ kind, gets, means string }{
	{"script", "a script", "Runs code in this page: it can read what is typed here, and change what is shown."},
	{"script pinned", "a script, pinned", "Runs code in this page, and only a file that matches the page's hash."},
	{NamedInScript, "named in the page's own script", "The page's own script names it, and can load code from it. Only a browser can tell whether it does."},
	{"object", "an embedded object", "Shows something of its own inside this page."},
	{"stylesheet", "a stylesheet", "Decides how this page looks, and can hide or cover any part of it."},
	{"stylesheet pinned", "a stylesheet, pinned", "Decides how this page looks, with only a file that matches the page's hash."},
	{"form", "a form that posts to it", "Receives what is typed into a form on this page."},
	{"frame", "a frame", "Shows a page of its own inside this one."},
	{"font", "a font", "Learns each visitor's IP address."},
	{"image", "an image", "Learns each visitor's IP address."},
	{"media", "audio or video", "Learns each visitor's IP address."},
	{"file", "a file fetched ahead", "Learns each visitor's IP address."},
	{"connection", "a connection opened ahead", "Learns each visitor's IP address."},
}

// WhoElse is who else is on the page, from what was read of it.
func WhoElse(f ContentFacts) *Elsewhere {
	out := &Elsewhere{Read: f.Read, Partial: f.Truncated || f.Incomplete || f.MoreThanListed}
	if !f.Read {
		out.Line = "Not known: the page was not read."
		return out
	}

	type found struct {
		service, purpose string
		kinds            map[string]bool
	}
	byHost := map[string]*found{}
	for _, o := range f.Others {
		if o.Host == "" {
			continue
		}
		h := byHost[o.Host]
		if h == nil {
			h = &found{service: o.Service, purpose: o.Purpose, kinds: map[string]bool{}}
			byHost[o.Host] = h
		}
		kind := o.Kind
		if o.Integrity {
			kind += " pinned"
		}
		h.kinds[kind] = true
	}

	rank := map[string]int{}
	for host, h := range byHost {
		row := ElsewhereHost{Host: host, Service: h.service, Purpose: h.purpose}
		var gets []string
		for i, k := range elsewhereKinds {
			if !h.kinds[k.kind] {
				continue
			}
			if row.Means == "" {
				row.Means, rank[host] = k.means, i
				row.Code = strings.HasPrefix(k.kind, "script") || k.kind == NamedInScript
			}
			gets = append(gets, k.gets)
		}
		if row.Means == "" {
			continue
		}
		row.Gets = strings.Join(gets, ", ")
		out.Hosts = append(out.Hosts, row)
	}
	sort.Slice(out.Hosts, func(i, j int) bool {
		a, b := out.Hosts[i], out.Hosts[j]
		if rank[a.Host] != rank[b.Host] {
			return rank[a.Host] < rank[b.Host]
		}
		return a.Host < b.Host
	})

	out.Line = elsewhereLine(out)
	return out
}

// elsewhereLine says it in one line: how many other hosts, and which of them
// have code in the page or can have.
func elsewhereLine(e *Elsewhere) string {
	runs, named := 0, 0
	for _, h := range e.Hosts {
		switch {
		case h.Code && strings.HasPrefix(h.Gets, "a script"):
			runs++
		case h.Code:
			named++
		}
	}

	var line string
	switch {
	case len(e.Hosts) == 0:
		line = "Nobody: all that the page's markup loads comes from its own host."
	default:
		var do []string
		switch {
		case runs == 1:
			do = append(do, "one runs code in the page")
		case runs > 1:
			do = append(do, strconv.Itoa(runs)+" run code in the page")
		}
		switch {
		case named == 1:
			do = append(do, "the page's own script names one that can")
		case named > 1:
			do = append(do, "the page's own script names "+strconv.Itoa(named)+" that can")
		}
		if len(do) == 0 {
			do = append(do, "none runs code in the page")
		}
		n := strconv.Itoa(len(e.Hosts)) + " other host"
		if len(e.Hosts) > 1 {
			n += "s"
		}
		line = n + ": " + strings.Join(do, ", and ") + "."
	}
	if e.Partial {
		line += " Only part of the page was read, or of what it loads listed."
	}
	return line
}
