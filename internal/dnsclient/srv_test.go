package dnsclient

import (
	"context"
	"encoding/binary"
	"testing"
)

func srvRecord(t *testing.T, priority, weight, port uint16, host string) []byte {
	t.Helper()
	out := binary.BigEndian.AppendUint16(nil, priority)
	out = binary.BigEndian.AppendUint16(out, weight)
	out = binary.BigEndian.AppendUint16(out, port)
	return append(out, name(t, host)...)
}

// Where a service answers is read whole: the three numbers and the name, in
// small letters and without its trailing dot. A single dot says the service
// is not offered and stays one, and a record too short to hold a name is
// refused.
func TestWhereAServiceAnswersIsRead(t *testing.T) {
	const service = "_imaps._tcp.example.com"
	q := name(t, service)
	c := answering(t, TypeSRV, service,
		record{q, TypeSRV, srvRecord(t, 10, 5, 993, "IMAP.example.com")},
		record{q, TypeSRV, srvRecord(t, 0, 0, 0, "")},
	)
	got, err := c.LookupSRV(context.Background(), service)
	if err != nil {
		t.Fatal(err)
	}
	want := []SRV{{Priority: 10, Weight: 5, Port: 993, Host: "imap.example.com"}, {Host: "."}}
	if len(got.Records) != 2 || got.Records[0] != want[0] || got.Records[1] != want[1] || !got.Existed {
		t.Errorf("read %+v, want %+v", got, want)
	}

	// Followed by another, whose bytes are not the name it lacks.
	short := answering(t, TypeSRV, service,
		record{q, TypeSRV, []byte{0, 1, 0, 1, 3, 225}},
		record{q, TypeSRV, srvRecord(t, 0, 0, 993, "imap.example.com")})
	if _, err := short.LookupSRV(context.Background(), service); err == nil {
		t.Error("an SRV record with no name was accepted")
	}
}
