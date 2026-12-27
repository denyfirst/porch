package dnsclient

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

// inClass answers one framed query, in the class it was asked in, with the
// records and the code given, and keeps the query.
type inClass struct {
	class  uint16
	code   uint16
	texts  []string
	bare   bool // the header alone, as a server that knows no such class may send
	id     uint16
	silent bool
	query  bool // the bit that marks a reply left out
	asked  []byte
}

func (s *inClass) dial(_ context.Context, _, _ string) (net.Conn, error) {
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
		s.asked = append([]byte(nil), query...)
		if s.silent {
			return
		}
		end, err := skipName(query, headerLen)
		if err != nil {
			return
		}
		question := query[headerLen:end]

		reply := make([]byte, headerLen)
		binary.BigEndian.PutUint16(reply, binary.BigEndian.Uint16(query[0:2])^s.id)
		flags := 0x8400 | s.code
		if s.query {
			flags &^= 0x8000
		}
		binary.BigEndian.PutUint16(reply[2:], flags)
		if !s.bare {
			binary.BigEndian.PutUint16(reply[4:], 1)
			binary.BigEndian.PutUint16(reply[6:], uint16(len(s.texts)))
			reply = append(reply, query[headerLen:end+2]...)
			reply = binary.BigEndian.AppendUint16(reply, s.class)
			for _, text := range s.texts {
				reply = append(reply, question...)
				reply = binary.BigEndian.AppendUint16(reply, TypeTXT)
				reply = binary.BigEndian.AppendUint16(reply, s.class)
				reply = binary.BigEndian.AppendUint32(reply, 0)
				reply = binary.BigEndian.AppendUint16(reply, uint16(len(text)+1))
				reply = append(reply, byte(len(text)))
				reply = append(reply, text...)
			}
		}
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
		_, _ = server.Write(append(framed, reply...))
	}()
	return client, nil
}

// A server is asked which software it runs in the class it answers for itself
// in, and every way of not saying is the same answer. Only a server that sent
// no reply to this question established nothing.
func TestAServerIsAskedWhichSoftwareItRuns(t *testing.T) {
	ask := func(s *inClass) (string, error) {
		if s.class == 0 {
			s.class = classCH
		}
		return (&Client{Dial: s.dial, Timeout: 3 * time.Second}).AskVersion(context.Background(), "192.0.2.53")
	}

	says := &inClass{texts: []string{"NSD 4.8.0"}}
	if got, err := ask(says); err != nil || got != "NSD 4.8.0" {
		t.Errorf("a server that says reads %q, %v", got, err)
	}
	end, err := skipName(says.asked, headerLen)
	if err != nil {
		t.Fatal(err)
	}
	if name := string(foldName(says.asked[headerLen:end])); name != "\x07version\x04bind\x00" {
		t.Errorf("the name asked about is %q", name)
	}
	if qtype, class := binary.BigEndian.Uint16(says.asked[end:]), binary.BigEndian.Uint16(says.asked[end+2:]); qtype != TypeTXT || class != 3 {
		t.Errorf("asked for type %d in class %d", qtype, class)
	}
	if binary.BigEndian.Uint16(says.asked[2:])&0x0100 != 0 {
		t.Error("the query asked the server to recurse")
	}

	// SERVFAIL, NXDOMAIN, NOTIMP, REFUSED and NOTAUTH, whole or as a header
	// alone; an answer with no record; and an empty one.
	for _, code := range []uint16{1, 2, 3, 4, 5, 9} {
		for _, bare := range []bool{false, true} {
			if got, err := ask(&inClass{code: code, bare: bare}); err != nil || got != "" {
				t.Errorf("code %d (header alone: %v) reads %q, %v", code, bare, got, err)
			}
		}
	}
	for _, texts := range [][]string{nil, {""}} {
		if got, err := ask(&inClass{texts: texts}); err != nil || got != "" {
			t.Errorf("an answer of %q reads %q, %v", texts, got, err)
		}
	}

	for what, s := range map[string]*inClass{
		"a reply to another query":          {texts: []string{"NSD 4.8.0"}, id: 0xFFFF},
		"a refusal of another query":        {code: 5, id: 0xFFFF},
		"an answer in the internet's class": {texts: []string{"NSD 4.8.0"}, class: classIN},
		"a header alone with no code":       {bare: true},
		"a refusal not marked as a reply":   {code: 5, query: true},
		"no reply":                          {silent: true},
	} {
		if got, err := ask(s); err == nil || got != "" {
			t.Errorf("%s reads %q, %v", what, got, err)
		}
	}

	refused := &Client{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }}
	if _, err := refused.AskVersion(context.Background(), "192.0.2.53"); err == nil {
		t.Error("a server that was not reached is read as one that does not say")
	}
}

// The address comes out of the zone being measured, so it goes through the
// same guard as every other direct question.
func TestTheQuestionAboutSoftwareGoesThroughTheGuard(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.0.0.53", "169.254.169.254", "::1"} {
		if _, err := (&Client{}).AskVersion(context.Background(), address); !errors.Is(err, safedial.ErrBlocked) {
			t.Errorf("%s was refused by something other than the guard: %v", address, err)
		}
	}
}
