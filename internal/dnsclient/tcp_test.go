package dnsclient

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

// A client told to use TCP asks over TCP alone: internal mode reaches the
// operator's resolver through a dialler that refuses UDP (safedial.Inside),
// and a client that tried UDP first would never get an answer from it. Asked
// for SSHFP, which is what the SSH check asks the operator's resolver for.
func TestATCPClientNeverAsksOverUDP(t *testing.T) {
	q := name(t, "ssh.lab")
	var asked []string
	c := &Client{
		Server: "10.0.0.53:53",
		TCP:    true,
		Dial: func(_ context.Context, network, address string) (net.Conn, error) {
			asked = append(asked, network+" "+address)
			if network != "tcp" {
				return nil, errors.New("this dialler holds TCP alone")
			}
			client, server := net.Pipe()
			go func() {
				defer server.Close() //nolint:errcheck // the test half of a pipe
				var length [2]byte
				if _, err := readFull(server, length[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(length[:]))
				if _, err := readFull(server, query); err != nil {
					return
				}
				end, err := skipName(query, headerLen)
				if err != nil {
					return
				}
				id := binary.BigEndian.Uint16(query[0:2])
				reply := message(id, 0x8180, query[headerLen:end], TypeSSHFP,
					record{q, TypeSSHFP, []byte{4, 2, 0xab, 0xcd}})
				framed := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(framed, uint16(len(reply)))
				copy(framed[2:], reply)
				_, _ = server.Write(framed)
			}()
			return client, nil
		},
	}

	got, err := c.LookupSSHFP(context.Background(), "ssh.lab")
	if err != nil {
		t.Fatalf("LookupSSHFP over TCP: %v (dialled %v)", err, asked)
	}
	if len(got.Records) != 1 || got.Records[0].Algorithm != 4 {
		t.Errorf("records %+v", got.Records)
	}
	if len(asked) != 1 || asked[0] != "tcp 10.0.0.53:53" {
		t.Errorf("dialled %v, want one TCP connection to the resolver", asked)
	}
}
