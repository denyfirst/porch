package vault

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func newSigning(t *testing.T) *Signing {
	t.Helper()
	key := bytes.Repeat([]byte{7}, 32)
	return &Signing{Path: filepath.Join(t.TempDir(), "signing.sealed"), Key: func() []byte { return key }}
}

// The key is made once and is the same one from then on, across a restart: a
// second key would make every report signed with the first look like another
// installation's.
func TestTheSigningKeyIsMadeOnceAndKept(t *testing.T) {
	s := newSigning(t)
	if pub, err := s.Public(); err != nil || pub != nil {
		t.Fatalf("a key is said to be there before one was made: %v %v", pub, err)
	}
	if _, err := os.Lstat(s.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("looking at the key made one")
	}
	first, err := s.Private()
	if err != nil {
		t.Fatal(err)
	}
	again := &Signing{Path: s.Path, Key: s.Key}
	second, err := again.Private()
	if err != nil || !second.Equal(first) {
		t.Fatalf("a second key was made: %v", err)
	}
	pub, err := again.Public()
	if err != nil || !pub.Equal(first.Public()) {
		t.Errorf("the public half is not that key's: %v", err)
	}

	other, err := newSigning(t).Private()
	if err != nil || other.Equal(first) {
		t.Errorf("two installations have one key: %v", err)
	}
	left, _ := os.ReadDir(filepath.Dir(s.Path))
	if len(left) != 1 {
		t.Errorf("%d files were left behind", len(left))
	}
}

// On disk there is nothing to sign with: not the seed, not the key, and
// nobody but its owner may read what is there.
func TestTheSigningKeyIsSealedOnDisk(t *testing.T) {
	s := newSigning(t)
	key, err := s.Private()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	if bytes.Contains(body, key.Seed()) || bytes.Contains(body, pub) {
		t.Error("the sealed file holds the key as it is")
	}
	if info, err := os.Stat(s.Path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the sealed file is readable by others: %v %v", info.Mode(), err)
	}
}

// Before anybody has signed in there is no key to seal under, and none is
// made.
func TestWithoutTheDataKeyNothingSigns(t *testing.T) {
	s := newSigning(t)
	s.Key = func() []byte { return nil }
	if _, err := s.Private(); !errors.Is(err, ErrLocked) {
		t.Errorf("Private before a sign-in: %v", err)
	}
	if _, err := s.Public(); !errors.Is(err, ErrLocked) {
		t.Errorf("Public before a sign-in: %v", err)
	}
	if _, err := os.Lstat(s.Path); !errors.Is(err, os.ErrNotExist) {
		t.Error("a key was written")
	}
}

// A file that is there and does not open is said to be that, and left as it
// is: damaged, cut short, sealed under another key, or sealed for something
// else.
func TestASigningKeyThatDoesNotOpenIsNeverReplaced(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, s *Signing){
		"altered": func(t *testing.T, s *Signing) {
			body, _ := os.ReadFile(s.Path)
			body[len(body)-1] ^= 1
			put(t, s.Path, body)
		},
		"empty":     func(t *testing.T, s *Signing) { put(t, s.Path, nil) },
		"cut short": func(t *testing.T, s *Signing) { put(t, s.Path, []byte("short")) },
		"another password's": func(t *testing.T, s *Signing) {
			s.Key = func() []byte { return bytes.Repeat([]byte{8}, 32) }
		},
		"another file of this vault": func(t *testing.T, s *Signing) {
			gcm, err := sealer(s.Key)
			if err != nil {
				t.Fatal(err)
			}
			nonce := make([]byte, gcm.NonceSize())
			put(t, s.Path, gcm.Seal(nonce, nonce, make([]byte, ed25519.SeedSize), []byte(domainsSeal)))
		},
		"a seed of another length": func(t *testing.T, s *Signing) {
			gcm, err := sealer(s.Key)
			if err != nil {
				t.Fatal(err)
			}
			nonce := make([]byte, gcm.NonceSize())
			put(t, s.Path, gcm.Seal(nonce, nonce, make([]byte, ed25519.SeedSize-1), []byte(signingBase)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSigning(t)
			if _, err := s.Private(); err != nil {
				t.Fatal(err)
			}
			spoil(t, s)
			before, _ := os.ReadFile(s.Path)
			if key, err := s.Private(); !errors.Is(err, ErrSigningKey) || key != nil {
				t.Errorf("Private: %v", err)
			}
			if pub, err := s.Public(); !errors.Is(err, ErrSigningKey) || pub != nil {
				t.Errorf("Public: %v", err)
			}
			if after, _ := os.ReadFile(s.Path); !bytes.Equal(before, after) {
				t.Error("the file was replaced")
			}
		})
	}
}

// A key that could not be written down is not used: a report signed with it
// would be the only one it ever signed.
func TestAKeyThatCannotBeKeptSignsNothing(t *testing.T) {
	s := newSigning(t)
	s.Path = filepath.Join(filepath.Dir(s.Path), "no-such-folder", "signing.sealed")
	if key, err := s.Private(); err == nil || key != nil {
		t.Errorf("a key that was not kept was handed out: %v", err)
	}
}

// A file that is there and cannot be read is not one that is not there: a key
// made in its place would be a second one.
func TestASigningKeyThatCannotBeReadIsNotMissing(t *testing.T) {
	s := newSigning(t)
	if err := os.MkdirAll(filepath.Join(s.Path, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if key, err := s.Private(); err == nil || errors.Is(err, os.ErrNotExist) || key != nil {
		t.Errorf("Private: %v", err)
	}
	if pub, err := s.Public(); err == nil || pub != nil {
		t.Errorf("Public: %v", err)
	}

	// And one that cannot be put in place leaves nothing beside it.
	if err := s.write(make([]byte, ed25519.SeedSize)); err == nil {
		t.Error("a key was written over a folder")
	}
	if left, _ := os.ReadDir(filepath.Dir(s.Path)); len(left) != 1 {
		t.Errorf("%d files are there, and one was", len(left))
	}
}

func put(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}
