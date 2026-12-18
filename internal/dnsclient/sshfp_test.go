package dnsclient

import (
	"bytes"
	"context"
	"testing"
)

// An SSH host key fingerprint is read whole — the kind of key, the digest it
// was made with and the digest — with the resolver's AD bit beside it,
// because RFC 4255 §2.4 has a client trust only a record that validated.
func TestAnSSHFingerprintIsReadWithItsValidation(t *testing.T) {
	q := name(t, "host.example.net")
	c := answering(t, TypeSSHFP, "host.example.net",
		record{q, TypeSSHFP, []byte{4, 2, 0xde, 0xad, 0xbe, 0xef}},
		record{q, TypeSSHFP, []byte{1, 1, 0x01, 0x02}},
	)

	got, err := c.LookupSSHFP(context.Background(), "host.example.net")
	if err != nil {
		t.Fatalf("LookupSSHFP: %v", err)
	}
	if len(got.Records) != 2 {
		t.Fatalf("got %+v", got.Records)
	}
	r := got.Records[0]
	if r.Algorithm != 4 || r.FingerprintType != 2 || !bytes.Equal(r.Fingerprint, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("the first record is %+v", r)
	}
	if !got.Validated || !got.Existed {
		t.Errorf("validated %v, existed %v: the resolver set the AD bit on a name that exists", got.Validated, got.Existed)
	}
}

// A fingerprint is not a window onto the reply it came in, and a record with
// no fingerprint at all is refused rather than kept as one that matches
// nothing.
func TestAnSSHFingerprintIsCopiedAndAShortOneRefused(t *testing.T) {
	rdata := []byte{3, 2, 0xaa, 0xbb}
	r, err := parseSSHFP(rdata)
	if err != nil {
		t.Fatalf("parseSSHFP: %v", err)
	}
	rdata[2] = 0
	if r.Fingerprint[0] != 0xaa {
		t.Error("changing the reply changed the record: the fingerprint aliases the message")
	}

	c := answering(t, TypeSSHFP, "host.example.net",
		record{name(t, "host.example.net"), TypeSSHFP, []byte{4, 2}},
	)
	if _, err := c.LookupSSHFP(context.Background(), "host.example.net"); err == nil {
		t.Error("an SSHFP record with no fingerprint was accepted")
	}
}
