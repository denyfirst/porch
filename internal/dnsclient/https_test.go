package dnsclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
)

// httpsRecord builds an HTTPS record's data: a priority, a target in wire
// form, and parameters as given, in the order given.
func httpsRecord(priority uint16, target []byte, params ...[]byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, priority)
	out = append(out, target...)
	for _, p := range params {
		out = append(out, p...)
	}
	return out
}

func param(key uint16, value []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, key)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

var echList = []byte{0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 1, 2, 3, 4}

// A service endpoint is read whole: what it speaks, its address hints and
// the ECH configuration, which is kept for the handshake and not printed.
func TestAnHTTPSRecordIsReadWhole(t *testing.T) {
	q := name(t, "example.net")
	rdata := httpsRecord(1, []byte{0},
		param(1, []byte{2, 'h', '3', 2, 'h', '2'}),
		param(3, []byte{0x01, 0xbb}),
		param(4, []byte{192, 0, 2, 1}),
		param(5, echList),
		param(6, netip.MustParseAddr("2001:db8::1").AsSlice()),
		param(7, []byte{1}),
	)
	c := answering(t, TypeHTTPS, "example.net", record{q, TypeHTTPS, rdata})
	got, err := c.LookupHTTPS(context.Background(), "example.net")
	if err != nil {
		t.Fatalf("LookupHTTPS: %v", err)
	}
	if len(got.Records) != 1 {
		t.Fatalf("got %+v", got.Records)
	}
	r := got.Records[0]
	if r.Priority != 1 || r.Target != "." || len(r.ALPN) != 2 || r.ALPN[0] != "h3" || r.Port != 443 {
		t.Errorf("record %+v", r)
	}
	if len(r.IPv4Hint) != 1 || r.IPv4Hint[0].String() != "192.0.2.1" || len(r.IPv6Hint) != 1 {
		t.Errorf("hints %v %v", r.IPv4Hint, r.IPv6Hint)
	}
	if !bytes.Equal(r.ECH, echList) || r.Unread != 1 || !got.Validated {
		t.Errorf("ech %x, unread %d, validated %v", r.ECH, r.Unread, got.Validated)
	}
	rdata[len(rdata)-1] = 0
	if r.ECH[2] != 0xfe {
		t.Error("the ECH configuration aliases the reply")
	}
}

// An alias record points somewhere and carries nothing else.
func TestAnHTTPSAliasNamesItsTarget(t *testing.T) {
	r, err := parseHTTPS(httpsRecord(0, []byte{3, 'c', 'd', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}))
	if err != nil {
		t.Fatal(err)
	}
	if r.Priority != 0 || r.Target != "cdn.example" {
		t.Errorf("alias %+v", r)
	}
}

// What RFC 9460 does not allow is refused rather than read around: a
// compressed target, parameters out of order, a value longer than the
// record, a port that is not two bytes, an empty ALPN id.
func TestAMalformedHTTPSRecordIsRefused(t *testing.T) {
	for name, rdata := range map[string][]byte{
		"compressed target": httpsRecord(1, []byte{0xc0, 0x0c}),
		"out of order":      httpsRecord(1, []byte{0}, param(3, []byte{1, 187}), param(1, []byte{2, 'h', '2'})),
		"repeated key":      httpsRecord(1, []byte{0}, param(1, []byte{2, 'h', '2'}), param(1, []byte{2, 'h', '3'})),
		"value too long":    append(httpsRecord(1, []byte{0}), 0, 1, 0, 9, 2, 'h', '2'),
		"short port":        httpsRecord(1, []byte{0}, param(3, []byte{1})),
		"empty alpn id":     httpsRecord(1, []byte{0}, param(1, []byte{0})),
		"odd ipv4 hint":     httpsRecord(1, []byte{0}, param(4, []byte{1, 2, 3})),
		"unterminated":      {0, 1, 3, 'a', 'b'},
	} {
		if _, err := parseHTTPS(rdata); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Whatever a zone publishes as an HTTPS record, reading it never panics, and
// nothing unprintable reaches a protocol name.
func FuzzParseHTTPS(f *testing.F) {
	f.Add(httpsRecord(1, []byte{0}, param(1, []byte{2, 'h', '3'}), param(5, echList)))
	f.Add(httpsRecord(0, []byte{3, 'c', 'd', 'n', 0}))
	f.Fuzz(func(t *testing.T, rdata []byte) {
		r, err := parseHTTPS(rdata)
		if err != nil {
			return
		}
		for _, id := range r.ALPN {
			if !printableID(id) || id == "" {
				t.Fatalf("protocol id %q was accepted", id)
			}
		}
		if len(r.ECH) > maxECHList || len(r.ALPN) > maxALPN {
			t.Fatalf("bounds passed: %d bytes of ECH, %d protocols", len(r.ECH), len(r.ALPN))
		}
	})
}
