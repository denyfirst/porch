package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// signingBase binds a sealed key to being this one, so that no other file the
// data key seals opens as a signing key, nor this one as anything else.
const signingBase = "porch-signing-v1"

// ErrSigningKey is a signing key that is there and does not open: sealed
// under another key, or damaged.
var ErrSigningKey = errors.New("the key that signs reports does not open")

// Signing is the key an installation signs a report with: an Ed25519 key of
// its own, made the first time one is asked for, and sealed beside the history
// under the same data key. It signs reports and nothing else, and leaves the
// installation in no form.
type Signing struct {
	// Path is the sealed file.
	Path string

	// Key returns the data key, or nil before anybody has signed in.
	Key func() []byte

	mu sync.Mutex
}

// Private returns the key, making it where there is none.
//
// A file that is there and does not open is refused, never replaced. Reports
// signed with it may be in somebody's hands, and a new key made in its place
// would make every one of them look like another installation's, with nothing
// said.
func (s *Signing) Private() (ed25519.PrivateKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.read()
	if err != nil || key != nil {
		return key, err
	}

	_, key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("a signing key could not be made: %w", err)
	}
	if err := s.write(key.Seed()); err != nil {
		return nil, err
	}
	return key, nil
}

// Public returns the public half, or nil where no report was signed yet: to
// look at the key is not to make one.
func (s *Signing) Public() (ed25519.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.read()
	if err != nil || key == nil {
		return nil, err
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	return pub, nil
}

// read opens the sealed key; nil and no error where there is none.
func (s *Signing) read() (ed25519.PrivateKey, error) {
	gcm, err := sealer(s.Key)
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the key that signs reports could not be read: %w", err)
	}
	if len(body) < gcm.NonceSize() {
		return nil, ErrSigningKey
	}
	seed, err := gcm.Open(nil, body[:gcm.NonceSize()], body[gcm.NonceSize():], []byte(signingBase))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrSigningKey
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// write seals the seed and puts it in place by a rename, so a key is never
// half-written: half a key is one that never opens again.
func (s *Signing) write(seed []byte) error {
	gcm, err := sealer(s.Key)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("a nonce could not be generated: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, seed, []byte(signingBase))

	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".signing-*")
	if err != nil {
		return fmt.Errorf("the key that signs reports could not be kept: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	_, err = tmp.Write(sealed)
	if err == nil {
		err = tmp.Sync()
	}
	if closed := tmp.Close(); err == nil {
		err = closed
	}
	if err == nil {
		err = os.Rename(name, s.Path)
	}
	if err != nil {
		return fmt.Errorf("the key that signs reports could not be kept: %w", err)
	}
	return nil
}
