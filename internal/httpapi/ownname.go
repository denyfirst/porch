package httpapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// OwnName is the one name an installation answers to behind a reverse proxy,
// and the proxy it answers to it through.
//
// # Why there is one
//
// People who run many services on one machine put a proxy in front of all of
// them and give each a name. A proxy passes the name on over plain HTTP, and
// GuardHost refuses every name that arrives that way: until 2026-12-24 such an
// installation answered 421 to its own operator, and nothing in the guide said
// why.
//
// # What it changes, and for whom
//
// A request counts as one from the named proxy only when the connection comes
// from the proxy's own address and the Host header is the one name. Then, and
// only then, two headers are read: X-Forwarded-Proto, which says whether the
// browser spoke HTTPS to the proxy, and the last entry of X-Forwarded-For,
// which is the address the proxy itself saw. The request goes on as the one the
// proxy received: over TLS or not, and from that address. So the rules behind
// this one stay as they are and none has an exception for a proxy: a password
// is taken over HTTPS alone, and the allowance for guessing it is the
// visitor's own and not everybody's together.
//
// Anybody else's headers say nothing. A container beside this one, or a machine
// on the network that reaches the port, writes what it likes in them, and
// believed it would guess passwords with a fresh allowance for each.
//
// A page that points its own name at this machine (GuardHost) gains nothing:
// the name it sends is its own, and the one answered to here is another.
type OwnName struct {
	name  string
	nets  []netip.Prefix
	hosts []string

	// lookup and now are the system's, replaceable by a test.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	now    func() time.Time

	mu      sync.Mutex
	asked   time.Time
	known   []netip.Addr
	missing []string
}

const (
	// A proxy named by its container is looked up again after this long. The
	// address goes with the container, and may be another one's next.
	proxyKnownFor = 10 * time.Second
	proxyLookup   = 2 * time.Second

	// The widest network taken for a proxy's: one Docker network, which is a
	// /16 at the most. A wider one holds more than the proxy.
	widestProxy4 = 16
	widestProxy6 = 48
)

// carrierShared is the range a mesh VPN numbers its machines from.
var carrierShared = netip.MustParsePrefix("100.64.0.0/10")

// NewOwnName reads the two settings. proxies is a list with commas between:
// the name of the proxy's container, its address, or its network.
func NewOwnName(name, proxies string) (*OwnName, error) {
	if name == "" || proxies == "" {
		return nil, errors.New("PORCH_NAME (-name) and PORCH_PROXY (-proxy) go together: the name this installation is opened by, " +
			"such as porch.home.lan, and the reverse proxy it is opened through")
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if _, err := netip.ParseAddr(name); err == nil || name == "localhost" || !hostName(name, false) {
		return nil, fmt.Errorf("PORCH_NAME (-name) takes a name alone, such as porch.home.lan, with no https:// and no port; %q is not one", name)
	}

	o := &OwnName{
		name: name,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		now: time.Now,
	}
	for _, one := range strings.Split(proxies, ",") {
		one = strings.TrimSpace(one)
		if addr, err := netip.ParseAddr(one); err == nil {
			one = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()).String()
		}
		if network, err := netip.ParsePrefix(one); err == nil {
			widest := widestProxy4
			if network.Addr().Is6() {
				widest = widestProxy6
			}
			switch {
			case network.Bits() < widest:
				return nil, fmt.Errorf("PORCH_PROXY (-proxy) %s holds more than a proxy. Everything in it could name itself any "+
					"visitor; name the proxy's container, its address, or its own Docker network", network)
			case !near(network.Addr()):
				return nil, fmt.Errorf("PORCH_PROXY (-proxy) %s is a public address. What passes between a proxy and this installation is "+
					"not encrypted, the password included, so the two have to share a machine or a private network", network)
			}
			o.nets = append(o.nets, network.Masked())
			continue
		}
		if !hostName(one, true) {
			return nil, fmt.Errorf("PORCH_PROXY (-proxy) takes the name of the proxy's container, its address or its network; %q is none of them", one)
		}
		o.hosts = append(o.hosts, one)
	}
	return o, nil
}

// hostName is a name as DNS writes one, or as Docker names a container, which
// may hold an underscore.
func hostName(s string, container bool) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			case container && (c >= 'A' && c <= 'Z' || c == '_'):
			default:
				return false
			}
		}
	}
	return true
}

// near reports an address whose traffic does not cross the internet by itself.
func near(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback() || carrierShared.Contains(addr)
}

// AnswerTo gives the installation a name of its own behind a reverse proxy. It
// is called once, before anything is served.
func (s *Server) AnswerTo(own *OwnName) { s.own = own }

// receive returns the request as the proxy received it, where it came through
// the named proxy under the installation's name, and r itself otherwise. The
// second value says why a request under that name is not answered.
func (o *OwnName) receive(r *http.Request) (*http.Request, refusedName) {
	if o == nil || !o.named(r.Host) {
		return r, notOurs
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !o.isProxy(r.Context(), peer.Addr().Unmap()) {
		return r, notThroughProxy
	}

	got := r.WithContext(r.Context())
	// The one entry the proxy wrote itself is the last, whether it added to
	// the visitor's header or sent a line of its own. Where that is not an
	// address, the request counts as the proxy's.
	if from, err := netip.ParseAddr(lastOf(r.Header, "X-Forwarded-For")); err == nil {
		got.RemoteAddr = netip.AddrPortFrom(from.WithZone("").Unmap(), 0).String()
	}
	if !strings.EqualFold(lastOf(r.Header, "X-Forwarded-Proto"), "https") {
		// Said even where the proxy spoke TLS to this service: what counts is
		// how the password reached the proxy.
		got.TLS = nil
		return got, notOverHTTPS
	}
	// Everything behind this asks one thing of TLS, whether there was any.
	if got.TLS == nil {
		got.TLS = &tls.ConnectionState{}
	}
	return got, notRefused
}

func lastOf(h http.Header, name string) string {
	all := strings.Split(strings.Join(h.Values(name), ","), ",")
	return strings.TrimSpace(all[len(all)-1])
}

func (o *OwnName) named(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), o.name)
}

func (o *OwnName) isProxy(ctx context.Context, addr netip.Addr) bool {
	for _, network := range o.nets {
		if network.Contains(addr) {
			return true
		}
	}
	for _, known := range o.addresses(ctx) {
		if known == addr {
			return true
		}
	}
	return false
}

// addresses is where the containers named are now. A name that no longer
// resolves has no address: the last one may belong to another container.
func (o *OwnName) addresses(ctx context.Context) []netip.Addr {
	if len(o.hosts) == 0 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := o.now(); o.asked.IsZero() || now.Sub(o.asked) >= proxyKnownFor {
		o.asked = now
		o.known, o.missing = nil, nil
		// Not the visitor's to end: another request waits for the same answer.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proxyLookup)
		defer cancel()
		for _, host := range o.hosts {
			// The name itself, and none made from it with a search domain: npm
			// must not become whatever answers to npm.home.lan.
			found, _ := o.lookup(ctx, host+".")
			before := len(o.known)
			for _, addr := range found {
				if addr = addr.WithZone("").Unmap(); near(addr) {
					o.known = append(o.known, addr)
				}
			}
			if len(o.known) == before {
				o.missing = append(o.missing, host)
			}
		}
	}
	return o.known
}

// Standing says, for the log of a start, by which name and through what the
// installation is opened, or what keeps that from working yet.
func (o *OwnName) Standing(ctx context.Context) string {
	where := make([]string, 0, len(o.nets)+len(o.hosts))
	for _, network := range o.nets {
		if network.IsSingleIP() {
			where = append(where, network.Addr().String())
		} else {
			where = append(where, network.String())
		}
	}
	for _, addr := range o.addresses(ctx) {
		where = append(where, addr.String())
	}
	o.mu.Lock()
	missing := strings.Join(o.missing, ", ")
	o.mu.Unlock()
	if missing != "" {
		missing += " has no address this installation can see"
	}
	switch {
	case len(where) == 0:
		return fmt.Sprintf("%s, so https://%s is not answered yet. Porch and the proxy have to share a "+
			"Docker network: docs/self-host.md, Behind a reverse proxy", missing, o.name)
	case missing != "":
		missing = "; " + missing
	}
	return fmt.Sprintf("answers to https://%s through the proxy at %s%s", o.name, strings.Join(where, ", "), missing)
}

// refusedName is why a request under the installation's own name is not
// answered.
type refusedName int

const (
	notRefused refusedName = iota
	// notOurs is a name the installation was never told is its own.
	notOurs
	// notThroughProxy is its own name, on a connection from somewhere else.
	notThroughProxy
	// notOverHTTPS is its own name through the proxy, which the browser
	// reached over plain HTTP, or which does not say.
	notOverHTTPS
)
