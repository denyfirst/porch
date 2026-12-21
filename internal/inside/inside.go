// Package inside keeps internal mode's settings: whether it is on, the
// networks it may reach, the operator's own resolver for internal names, and
// the certificate of the operator's own certificate authority.
//
// Internal mode is checks run from the operator's network at hosts on it.
// What it may reach is decided here and nowhere else (N2), and only behind
// the password and a fresh code from the second factor (N18): a session is
// enough to read the settings and to turn the mode off, and never enough to
// widen what it reaches. Every range is held to safedial's rules for a range
// and the resolver to the rules Inside holds every address to, so nothing
// saved here names an address the dialer would refuse. The settings are one
// file, sealed under the installation's data key like the domain list.
//
// The demonstration has no internal mode at all (N6): porchd never builds
// these settings there, and every read and change refuses when demo.Enabled.
package inside

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/porch/internal/demo"
	"github.com/denyfirst/porch/internal/safedial"
)

// MaxRanges bounds the networks internal mode may be given. Each is a
// network this machine sits on, and no machine sits on many.
const MaxRanges = 16

// maxCA bounds the certificate the operator pastes: one certificate in PEM
// is a few kilobytes.
const maxCA = 16 << 10

const seal = "porch-internal-v1"

// Errors a caller turns into its own words.
var (
	// ErrLocked is an installation nobody has signed into since it started:
	// there is no key to open the settings with.
	ErrLocked = errors.New("nobody has signed in since this installation started")
	// ErrDemonstration is the demonstration, which has no internal mode.
	ErrDemonstration = errors.New("the demonstration has no internal mode")
)

// Settings is internal mode's sealed file.
type Settings struct {
	// Path is the sealed file, beside the access file.
	Path string

	// Key returns the data key, or nil before anybody has signed in.
	Key func() []byte

	// Confirm checks the password and a fresh second-factor code given with
	// a change (access.Gate.ConfirmChange).
	Confirm func(r *http.Request, password, code string) error

	// FactorOn reports whether the second factor is on
	// (access.Gate.FactorOn): the page says so before asking for a code.
	FactorOn func() (bool, error)

	// Networks is this machine's networks; nil reads them
	// (safedial.MachineNetworks). Today is the date a change is saved under;
	// nil is today in UTC. Both for the tests.
	Networks func() ([]netip.Prefix, error)
	Today    func() string

	// Lookup asks the operator's resolver for a name's addresses; nil asks
	// it over TCP through internal mode's own dialer. For the tests.
	Lookup func(ctx context.Context, resolver netip.Addr, host string) ([]netip.Addr, error)

	// InContainer says whether this service runs in a container; nil looks
	// for the file Docker or Podman leaves at the container's root. For the
	// tests.
	InContainer func() bool

	mu sync.Mutex
}

// State is what is kept. Off, with nothing listed, until somebody chooses
// otherwise.
type State struct {
	On bool `json:"on"`

	// Ranges are the networks internal mode may reach, each written as the
	// network itself.
	Ranges []string `json:"ranges,omitempty"`

	// Resolver is the operator's DNS server for internal names, an address
	// inside Ranges; empty means internal checks take addresses only.
	Resolver string `json:"resolver,omitempty"`

	// CA is the operator's certificate authority's certificate, in PEM,
	// trusted for internal checks and for nothing else.
	CA string `json:"ca,omitempty"`

	// Changed is the date of the last change.
	Changed string `json:"changed,omitempty"`

	// Watch are the hosts on the operator's network that Watch checks once
	// a day, each as a check from the network names it: kept here, sealed
	// beside the ranges, because the hosts are as private as the network.
	// Only SetWatch changes them; a change of the settings keeps them.
	Watch []string `json:"watch,omitempty"`
}

// MaxWatch bounds the hosts on the operator's network Watch checks: each is
// a few checks a day, half a minute apart.
const MaxWatch = 20

// ErrTooManyHosts is a host more than MaxWatch for Watch to check.
var ErrTooManyHosts = fmt.Errorf("at most %d hosts on your network are checked every day", MaxWatch)

// Load reads the settings. A missing file is internal mode off.
func (s *Settings) Load() (State, error) {
	if demo.Enabled {
		return State{}, ErrDemonstration
	}
	gcm, err := s.sealer()
	if err != nil {
		return State{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(gcm)
}

// Check reads a State as a change would save it: every range written as a
// network this machine sits on, the resolver an address Inside would reach
// through those ranges, the certificate one certificate authority's, and on
// only with a range to reach. It returns the state as it would be kept.
func (s *Settings) Check(st State) (State, error) {
	networks, err := s.networks()
	if err != nil {
		return State{}, fmt.Errorf("this machine's networks could not be read: %w", err)
	}
	if len(st.Ranges) > MaxRanges {
		return State{}, fmt.Errorf("internal mode takes at most %d ranges", MaxRanges)
	}
	var out State
	out.On = st.On
	seen := map[netip.Prefix]bool{}
	var ranges []netip.Prefix
	for _, raw := range st.Ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return State{}, fmt.Errorf("%q is not a range such as 10.0.0.0/24", raw)
		}
		if err := safedial.CheckInsideRange(p, networks); err != nil {
			return State{}, reason(err)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		ranges = append(ranges, p)
		out.Ranges = append(out.Ranges, p.String())
	}
	if out.On && len(ranges) == 0 {
		return State{}, errors.New("internal mode needs a range to reach before it can be turned on")
	}
	if r := strings.TrimSpace(st.Resolver); r != "" {
		addr, err := netip.ParseAddr(r)
		if err != nil || addr.Zone() != "" {
			return State{}, fmt.Errorf("%q is not an address such as 10.0.0.2", st.Resolver)
		}
		if err := safedial.CheckInside(addr, ranges, networks); err != nil {
			return State{}, fmt.Errorf("the resolver: %w", reason(err))
		}
		out.Resolver = addr.Unmap().String()
	}
	if ca := strings.TrimSpace(st.CA); ca != "" {
		if _, err := ReadCA(ca); err != nil {
			return State{}, err
		}
		out.CA = ca + "\n"
	}
	return out, nil
}

// Save keeps st, which Check has read, dated today. The hosts Watch checks
// are kept as they are: a change of the settings is not a choice of what
// Watch checks, and settings that could not be read had none to keep.
func (s *Settings) Save(st State) error {
	if demo.Enabled {
		return ErrDemonstration
	}
	gcm, err := s.sealer()
	if err != nil {
		return err
	}
	st.Changed = s.today()
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Watch = nil
	if kept, err := s.read(gcm); err == nil {
		st.Watch = kept.Watch
	}
	return s.write(gcm, st)
}

// Watched is whether internal mode is on, and the hosts Watch checks from the
// operator's network.
func (s *Settings) Watched() (bool, []string, error) {
	st, err := s.Load()
	if err != nil {
		return false, nil, err
	}
	return st.On, st.Watch, nil
}

// SetWatch turns Watch's daily check of one host on the operator's network on
// or off. The session alone is enough, as it is for a domain: a host chosen
// here is checked from the network exactly as a check the session could ask
// for itself, through the same ranges and the same never list, which only
// the password and a fresh code change (N18). Whether the host is one Watch
// may offer is for Watch to say; this keeps the choice.
func (s *Settings) SetWatch(host string, on bool) error {
	if demo.Enabled {
		return ErrDemonstration
	}
	host, err := watchHost(host)
	if err != nil {
		return err
	}
	gcm, err := s.sealer()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read(gcm)
	if err != nil {
		return err
	}
	at := slices.Index(st.Watch, host)
	switch {
	case on && at >= 0, !on && at < 0:
		return nil
	case on && len(st.Watch) >= MaxWatch:
		return ErrTooManyHosts
	case on:
		st.Watch = append(st.Watch, host)
		slices.Sort(st.Watch)
	default:
		st.Watch = slices.Delete(st.Watch, at, at+1)
	}
	return s.write(gcm, st)
}

// Off turns internal mode off and keeps everything else as it is.
func (s *Settings) Off() (State, error) {
	if demo.Enabled {
		return State{}, ErrDemonstration
	}
	gcm, err := s.sealer()
	if err != nil {
		return State{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read(gcm)
	if err != nil {
		return State{}, err
	}
	if !st.On {
		return st, nil
	}
	st.On = false
	st.Changed = s.today()
	return st, s.write(gcm, st)
}

// watchHost is one host as a check from the network writes it: an address,
// or a name with no port, path or scheme. A range is not a host (N19).
func watchHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), nil
	}
	if host == "" || len(host) > 253 || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" ||
		strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "", errors.New("a host on your network is one address or one name, never a range, a port or a path")
	}
	return host, nil
}

// CA is what a page shows of the operator's certificate authority: enough to
// compare with the one they meant, and nothing to copy.
type CA struct {
	Fingerprint string `json:"fingerprint"`
	Subject     string `json:"subject"`
	NotAfter    string `json:"notAfter"`
}

// ReadCA reads one certificate authority's certificate in PEM: one
// CERTIFICATE block and nothing else, marked as a certificate authority,
// within its dates.
func ReadCA(text string) (CA, error) {
	if len(text) > maxCA {
		return CA{}, fmt.Errorf("the certificate is longer than %d kilobytes; paste one certificate", maxCA>>10)
	}
	block, rest := pem.Decode([]byte(strings.TrimSpace(text)))
	if block == nil || block.Type != "CERTIFICATE" {
		return CA{}, errors.New("paste one certificate in PEM, from -----BEGIN CERTIFICATE----- to its end")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return CA{}, errors.New("paste one certificate: there is more after the first")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CA{}, errors.New("that is not a certificate this program can read")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return CA{}, errors.New("that certificate is not a certificate authority's: it does not say it may sign others")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return CA{}, fmt.Errorf("that certificate is valid from %s to %s, which is not now",
			cert.NotBefore.UTC().Format("2006-01-02"), cert.NotAfter.UTC().Format("2006-01-02"))
	}
	sum := sha256.Sum256(cert.Raw)
	return CA{
		Fingerprint: "SHA-256 " + strings.ToUpper(hex.EncodeToString(sum[:])),
		Subject:     cert.Subject.String(),
		NotAfter:    cert.NotAfter.UTC().Format("2006-01-02"),
	}, nil
}

// reason is safedial's refusal in a sentence a page can show.
func reason(err error) error {
	msg := strings.TrimPrefix(err.Error(), safedial.ErrBlocked.Error()+": ")
	if msg == "" {
		return err
	}
	return errors.New(strings.ToUpper(msg[:1]) + msg[1:])
}

func (s *Settings) networks() ([]netip.Prefix, error) {
	if s.Networks != nil {
		return s.Networks()
	}
	return safedial.MachineNetworks()
}

// containerMarks are the files a container engine leaves in every container
// it starts: Docker's, and Podman's. Neither is written by anything else, and
// a machine that is not a container has neither.
var containerMarks = []string{"/.dockerenv", "/run/.containerenv"}

func (s *Settings) container() bool {
	if s.InContainer != nil {
		return s.InContainer()
	}
	for _, mark := range containerMarks {
		if _, err := os.Stat(mark); err == nil {
			return true
		}
	}
	return false
}

func (s *Settings) today() string {
	if s.Today != nil {
		return s.Today()
	}
	return time.Now().UTC().Format("2006-01-02")
}

func (s *Settings) sealer() (cipher.AEAD, error) {
	if s.Key == nil {
		return nil, ErrLocked
	}
	key := s.Key()
	defer clear(key)
	if len(key) != 32 {
		return nil, ErrLocked
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Settings) read(gcm cipher.AEAD) (State, error) {
	body, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return State{}, nil
		}
		return State{}, fmt.Errorf("internal mode's settings could not be read: %w", err)
	}
	if len(body) < gcm.NonceSize() {
		return State{}, errors.New("internal mode's settings are not ones this key opens")
	}
	plain, err := gcm.Open(nil, body[:gcm.NonceSize()], body[gcm.NonceSize():], []byte(seal))
	if err != nil {
		return State{}, errors.New("internal mode's settings are not ones this key opens")
	}
	var st State
	if err := json.Unmarshal(plain, &st); err != nil {
		return State{}, errors.New("internal mode's settings are not ones this key opens")
	}
	return st, nil
}

func (s *Settings) write(gcm cipher.AEAD, st State) error {
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("a nonce could not be generated: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, body, []byte(seal))

	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("internal mode's settings could not be kept: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".internal-*")
	if err != nil {
		return fmt.Errorf("internal mode's settings could not be kept: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("internal mode's settings could not be kept: %w", err)
	}
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("internal mode's settings could not be kept: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("internal mode's settings could not be kept: %w", err)
	}
	if err := os.Rename(name, s.Path); err != nil {
		return fmt.Errorf("internal mode's settings could not be kept: %w", err)
	}
	return nil
}
