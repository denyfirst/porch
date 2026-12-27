package quicprobe

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

// standard reads one packet out of RFC 9001, appendix A.
func standard(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/rfc9001.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if text, ok := strings.CutPrefix(line, name+" "); ok {
			out, err := hex.DecodeString(text)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	t.Fatalf("the test data has no %s", name)
	return nil
}

// clientID is the identifier the appendix's client chose for its server.
var clientID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

// What is written and read is what the standard writes: the client's first
// packet byte for byte, the server's answer, and a Retry that holds for the
// packet it answers and for no other.
func TestThePacketsAreTheStandardsOwn(t *testing.T) {
	client, server, err := initialKeys(clientID)
	if err != nil {
		t.Fatal(err)
	}

	payload := append(standard(t, "hello"), make([]byte, 1162-245)...)
	if got := seal(client, typeInitial, clientID, nil, nil, 2, payload); !bytes.Equal(got, standard(t, "client")) {
		t.Errorf("the client's packet is written\n%x", got)
	}
	h, err := readLong(standard(t, "client"))
	if err != nil {
		t.Fatal(err)
	}
	number, opened, err := h.open(client, -1)
	if err != nil || number != 2 || !bytes.Equal(opened, payload) {
		t.Errorf("the client's packet reads as number %d, %v", number, err)
	}

	h, err = readLong(append(standard(t, "server"), 0xAB))
	if err != nil || !bytes.Equal(h.rest, []byte{0xAB}) || len(h.to) != 0 || hex.EncodeToString(h.from) != "f067a5502a4262b5" {
		t.Fatalf("the server's header reads %+v, %v", h, err)
	}
	number, opened, err = h.open(server, -1)
	if err != nil || number != 1 || !bytes.Equal(opened, standard(t, "server-payload")) {
		t.Errorf("the server's packet reads as number %d, %v", number, err)
	}
	if _, _, err := h.open(client, -1); err == nil {
		t.Error("a packet opens with the other direction's keys")
	}

	h, err = readLong(standard(t, "retry"))
	if err != nil || h.kind != typeRetry || string(h.token) != "token" {
		t.Fatalf("the Retry reads %+v, %v", h, err)
	}
	if !h.retryHolds(clientID) {
		t.Error("the standard's Retry does not hold")
	}
	if h.retryHolds([]byte{1, 2, 3}) {
		t.Error("a Retry holds for a packet it does not answer")
	}

	if _, err := newKeys(tls.TLS_CHACHA20_POLY1305_SHA256, make([]byte, 32)); !errors.Is(err, errSuite) {
		t.Errorf("a suite this cannot open: %v", err)
	}
	if k, err := newKeys(tls.TLS_AES_256_GCM_SHA384, make([]byte, 48)); err != nil || k == nil {
		t.Errorf("AES-256: %v", err)
	}
}

// A number is written short and read against the highest seen (RFC 9000,
// appendix A.3, with its own example).
func TestAShortNumberIsReadAgainstTheHighestSeen(t *testing.T) {
	k, _, err := initialKeys(clientID)
	if err != nil {
		t.Fatal(err)
	}
	// write is seal with the number cut to size bytes.
	write := func(number uint64, size int) []byte {
		out := []byte{0xC0 | byte(size-1), 0, 0, 0, 1, 0, 0, 0}
		payload := make([]byte, 20)
		out = append(out, 0x40, byte(size+len(payload)+16))
		at := len(out)
		for i := size - 1; i >= 0; i-- {
			out = append(out, byte(number>>(8*i)))
		}
		out = k.aead.Seal(out, k.nonce(number), payload, append([]byte(nil), out...))
		m, _ := k.mask(out, at)
		out[0] ^= m[0] & 0x0F
		for i := range size {
			out[at+i] ^= m[1+i]
		}
		return out
	}
	for _, c := range []struct {
		number  uint64
		size    int
		largest int64
	}{
		{0xa82f9b32, 2, 0xa82f30ea}, // the standard's
		{0, 1, -1}, {255, 1, 200}, {256, 1, 255}, {257, 1, 200}, {250, 1, 256}, {130, 1, 1}, {1, 4, 0}, {70000, 3, 69999},
		{512, 1, 383}, // half a window ahead, to the number
	} {
		h, err := readLong(write(c.number, c.size))
		if err != nil {
			t.Fatal(err)
		}
		if got, _, err := h.open(k, c.largest); err != nil || got != c.number {
			t.Errorf("%d in %d bytes after %d reads %d, %v", c.number, c.size, c.largest, got, err)
		}
	}
}

func TestANumberIsWrittenInTheLeastRoom(t *testing.T) {
	for v, size := range map[uint64]int{0: 1, 63: 1, 64: 2, 16383: 2, 16384: 4, 1<<30 - 1: 4, 1 << 30: 8, 1<<62 - 1: 8} {
		b := appendVarint(nil, v)
		r := reader{b: b}
		if got := r.varint(); got != v || len(b) != size || r.bad || r.more() {
			t.Errorf("%d is written %x and reads %d", v, b, got)
		}
		// And cut short it is not a number.
		if r := (reader{b: b[:len(b)-1]}); r.varint() != 0 && !r.bad {
			t.Errorf("%d reads from %d of its bytes", v, len(b)-1)
		}
	}
}

func TestWhatIsNoPacketIsNotRead(t *testing.T) {
	whole := standard(t, "server")
	for i := range len(whole) {
		if h, err := readLong(whole[:i]); err == nil && h.version == version1 {
			t.Errorf("a packet cut at %d of %d reads as one", i, len(whole))
		}
	}
	for name, b := range map[string][]byte{
		"a short header":       {0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		"an identifier of 21":  append([]byte{0xC0, 0, 0, 0, 1, 21}, make([]byte, 60)...),
		"a Retry with no seal": {0xF0, 0, 0, 0, 1, 0, 0, 1, 2, 3},
		"a length past it":     {0xE0, 0, 0, 0, 1, 0, 0, 0x7F, 0xFF, 1},
		"nothing":              {},
	} {
		if _, err := readLong(b); err == nil {
			t.Errorf("%s reads as a packet", name)
		}
	}
	short := append([]byte(nil), whole...)
	short[0] &^= 0x80
	if _, err := readLong(short); err == nil {
		t.Error("a packet with the short header's mark reads as one with a long header")
	}
	// One with too little after its number to take the protection off by.
	_, server, _ := initialKeys(clientID)
	for n := range 24 {
		h, err := readLong(append([]byte{0xE0, 0, 0, 0, 1, 0, 0, byte(n)}, make([]byte, n)...))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := h.open(server, -1); err == nil {
			t.Errorf("a packet of %d bytes opens", n)
		}
	}
}
