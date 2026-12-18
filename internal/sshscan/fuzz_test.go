package sshscan

import (
	"bufio"
	"bytes"
	"testing"
)

// Whatever a server sends as its list, the parser neither panics nor lets a
// name through that RFC 4251 §6 does not allow, since each one can reach a
// report.
func FuzzParseKexInit(f *testing.F) {
	f.Add(modernList().marshal())
	f.Add([]byte{msgKexInit})
	f.Add(append([]byte{msgKexInit}, make([]byte, 60)...))
	f.Fuzz(func(t *testing.T, payload []byte) {
		k, err := parseKexInit(payload)
		if err != nil {
			return
		}
		for _, list := range [][]string{k.kex, k.hostKey, k.ciphersToServer, k.ciphersToClient,
			k.macsToServer, k.macsToClient, k.compToServer, k.compToClient} {
			if len(list) > maxNames {
				t.Fatalf("a list of %d names was accepted", len(list))
			}
			for _, n := range list {
				if n == "" || len(n) > 64 {
					t.Fatalf("name %q was accepted", n)
				}
				for i := 0; i < len(n); i++ {
					if n[i] <= 0x20 || n[i] >= 0x7f || n[i] == ',' {
						t.Fatalf("name %q holds byte %#x", n, n[i])
					}
				}
			}
		}
	})
}

// Whatever comes before and as the identification line, reading it neither
// panics nor accepts a line holding anything unprintable.
func FuzzReadIdentification(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"))
	f.Add([]byte("Welcome\r\nSSH-1.99-Cisco-1.25\r\n"))
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		id, err := readIdentification(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return
		}
		if id.protocol == "" || !printable(id.line) || !printable(id.software) {
			t.Fatalf("accepted %+v", id)
		}
	})
}

// Whatever a server sends as a packet, reading it neither panics nor hands
// back a payload larger than the bound or with nothing in it.
func FuzzReadPacket(f *testing.F) {
	f.Add(packet(modernList().marshal()))
	f.Add([]byte{0, 0, 0, 12, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, err := readPacket(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(payload) == 0 || len(payload) > maxPacket {
			t.Fatalf("a payload of %d bytes was returned", len(payload))
		}
	})
}

// Whatever a server sends as its host key and signature, taking them apart
// and checking one against the other never panics.
func FuzzParseHostKey(f *testing.F) {
	var ed writer
	ed.str([]byte("ssh-ed25519"))
	ed.str(make([]byte, 32))
	f.Add(ed.b, []byte{})
	var rsa writer
	rsa.str([]byte("ssh-rsa"))
	rsa.mpintBytes([]byte{1, 0, 1})
	rsa.mpintBytes(bytes.Repeat([]byte{0xc5}, 128))
	f.Add(rsa.b, []byte{0, 0, 0, 12})
	f.Fuzz(func(t *testing.T, blob, sig []byte) {
		key, err := parseHostKey(blob)
		if err != nil {
			return
		}
		for _, method := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "ssh-rsa"} {
			_ = key.verify(method, []byte("exchange hash"), sig)
		}
	})
}

// modernList is what OpenSSH 9.6 offers, for a fuzz seed and for the
// tests of the ordinary build.
func modernList() kexInit {
	ciphers := []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"}
	macs := []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"}
	return kexInit{
		kex:             []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"},
		hostKey:         []string{"rsa-sha2-512", "ssh-ed25519"},
		ciphersToServer: ciphers, ciphersToClient: ciphers,
		macsToServer: macs, macsToClient: macs,
		compToServer: []string{"none", "zlib@openssh.com"}, compToClient: []string{"none", "zlib@openssh.com"},
	}
}
