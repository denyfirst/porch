package watch

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "123456789:AAH-secret-token-abcdefghijklmnopqrstu"

// ── Telegram ────────────────────────────────────────────────────────────

// A message goes to the bot's sendMessage, for the one chat, and what
// Telegram answers is said in this package's words. No error carries the
// token, which is part of the address the request goes to.
func TestTelegramSendsAndNeverSaysItsToken(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotChat, gotText string
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		gotPath, gotChat, gotText = r.URL.Path, r.PostForm.Get("chat_id"), r.PostForm.Get("text")
		code := status
		mu.Unlock()
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Unauthorized: ` + testToken + `"}`))
	}))
	defer srv.Close()
	tg := &Telegram{token: testToken, chat: "424242", Client: srv.Client(), Base: srv.URL}

	if err := tg.Send(context.Background(), MessageTest); err != nil {
		t.Fatalf("a message Telegram took: %v", err)
	}
	if gotPath != "/bot"+testToken+"/sendMessage" || gotChat != "424242" || gotText != MessageTest {
		t.Errorf("sent to %s, chat %s, text %q", gotPath, gotChat, gotText)
	}
	for code, want := range map[int]error{
		http.StatusUnauthorized:        ErrTelegramToken,
		http.StatusNotFound:            ErrTelegramToken,
		http.StatusBadRequest:          ErrTelegramChat,
		http.StatusForbidden:           ErrTelegramChat,
		http.StatusInternalServerError: ErrTelegramUnreachable,
	} {
		mu.Lock()
		status = code
		mu.Unlock()
		err := tg.Send(context.Background(), MessageTest)
		if !errors.Is(err, want) {
			t.Errorf("%d answered %v, want %v", code, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "secret-token") {
			t.Errorf("%d: the error carries the token", code)
		}
	}
	srv.Close()
	if err := tg.Send(context.Background(), MessageTest); !errors.Is(err, ErrTelegramUnreachable) || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("an unreachable Telegram answered %v", err)
	}

	// The real client follows no redirect, and dials through safedial.
	c := (&Telegram{}).client()
	if c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("a redirect would be followed, with the token in its address")
	}
	if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("the client is not the one this package builds")
	}
}

// A bot token is a bot token and a chat is a chat's number or a channel's
// name; anything else in the file is refused, and the refusal does not repeat
// what the file holds.
func TestATelegramFileIsReadStrictlyAndOnlyByItsOwner(t *testing.T) {
	for _, bad := range []string{
		`{"token":"not-a-token","chat":"1"}`,
		`{"token":"` + testToken + `","chat":"me and you"}`,
		`{"token":"` + testToken + `","chat":"1","extra":true}`,
		`{"token":"` + testToken + `"}`,
		`{"token":"` + testToken + `","chat":"1"}{"token":"x"}`,
	} {
		if _, err := parseTelegram([]byte(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		} else if strings.Contains(err.Error(), "secret-token") {
			t.Errorf("the refusal of %s repeats the token", bad)
		}
	}
	for _, chat := range []string{"424242", "-1001234567890", "@porch_alerts"} {
		if _, err := parseTelegram([]byte(`{"token":"` + testToken + `","chat":"` + chat + `"}`)); err != nil {
			t.Errorf("chat %s was refused: %v", chat, err)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, TelegramFile), `{"token":"`+testToken+`","chat":"1"}`, 0o644)
	channels, states := LoadChannels(dir, nil)
	if len(channels) != 0 || states[0].Configured || !strings.Contains(states[0].Problem, "chmod 600") {
		t.Errorf("a token other users can read was used: %+v", states[0])
	}
	if strings.Contains(states[0].Problem, "secret-token") {
		t.Error("the problem repeats the token")
	}
	if _, states := LoadChannels(t.TempDir(), nil); states[0].Configured || states[0].Problem != "" || states[1].Configured || states[1].Problem != "" {
		t.Errorf("no file is not a problem: %+v", states)
	}
}

// ── Mail ────────────────────────────────────────────────────────────────

// A mail server of the operator's, on 465 or 587, one address each way, and
// nothing that could end a header line.
func TestAMailFileIsReadStrictly(t *testing.T) {
	good := `{"server":"smtp.example.net:587","from":"porch@example.net","to":"me@example.net","username":"me","password":"pw"}`
	if _, err := parseMail([]byte(good)); err != nil {
		t.Fatalf("a good file was refused: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(good, ":587", ":25", 1),
		strings.Replace(good, "smtp.example.net", "192.0.2.1", 1),
		strings.Replace(good, `"me@example.net"`, `"me@example.net\r\nBcc: them@example.com"`, 1),
		strings.Replace(good, `"me@example.net"`, `"Me <me@example.net>"`, 1),
		strings.Replace(good, `"me@example.net"`, `"me@example.net, them@example.com"`, 1),
		strings.Replace(good, `"password":"pw"`, `"password":""`, 1),
		strings.Replace(good, `"username":"me"`, `"username":"me\r\nRCPT TO:<x@y>"`, 1),
		strings.Replace(good, `}`, `,"cc":"x@y.z"}`, 1),
	} {
		if _, err := parseMail([]byte(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		} else if strings.Contains(err.Error(), "pw") && !strings.Contains(bad, `"password":""`) {
			t.Errorf("the refusal repeats the password: %v", err)
		}
	}
}

// Mail goes only over TLS whose certificate is the server's: STARTTLS on 587,
// which a server that does not offer it is never sent a password or a message
// over, and TLS from the first byte on 465. A refused sign-in is said without
// the password.
func TestMailGoesOnlyOverTLS(t *testing.T) {
	cert, roots := certificateFor(t, "smtp.example.net")
	mail := func(port string, srv *smtpServer, password string) *Mail {
		return &Mail{
			host: "smtp.example.net", port: port, from: "porch@example.net", to: "me@example.net",
			username: "me", password: password, Roots: roots,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.addr())
			},
		}
	}

	// 587, STARTTLS offered: everything after the greeting is encrypted.
	srv := serveSMTP(t, cert, smtpOptions{startTLS: true, acceptAuth: true})
	if err := mail("587", srv, "the-password").Send(context.Background(), MessageFound(2, 1, 0)); err != nil {
		t.Fatalf("a submission over STARTTLS: %v", err)
	}
	for _, line := range srv.lines() {
		if strings.HasPrefix(line, "plain ") && !strings.HasPrefix(line, "plain EHLO") && line != "plain STARTTLS" {
			t.Errorf("sent before TLS: %q", line)
		}
	}
	data := srv.message()
	for _, want := range []string{"From: porch <porch@example.net>\r\n", "To: <me@example.net>\r\n", "Subject: " + MessageFound(2, 1, 0) + "\r\n", "\r\n\r\n" + MessageFound(2, 1, 0)} {
		if !strings.Contains(data, want) {
			t.Errorf("the message lacks %q:\n%s", want, data)
		}
	}

	// 587, no STARTTLS: nothing is sent, the password least of all.
	srv = serveSMTP(t, cert, smtpOptions{acceptAuth: true})
	if err := mail("587", srv, "the-password").Send(context.Background(), MessageTest); !errors.Is(err, ErrMailNoTLS) {
		t.Errorf("a server without STARTTLS answered %v", err)
	}
	for _, line := range srv.lines() {
		if strings.Contains(line, "AUTH") || strings.Contains(line, "MAIL") {
			t.Errorf("sent without TLS: %q", line)
		}
	}

	// 465: TLS from the first byte.
	srv = serveSMTP(t, cert, smtpOptions{implicit: true, acceptAuth: true})
	if err := mail("465", srv, "the-password").Send(context.Background(), MessageTest); err != nil {
		t.Errorf("a submission on 465: %v", err)
	}

	// A certificate for another name is not the server's.
	srv = serveSMTP(t, cert, smtpOptions{implicit: true, acceptAuth: true})
	other := mail("465", srv, "the-password")
	other.host = "smtp.example.com"
	if err := other.Send(context.Background(), MessageTest); !errors.Is(err, ErrMailUnreachable) {
		t.Errorf("a certificate for another name answered %v", err)
	}

	// A refused sign-in, said without the password.
	srv = serveSMTP(t, cert, smtpOptions{startTLS: true})
	err := mail("587", srv, "the-password").Send(context.Background(), MessageTest)
	if !errors.Is(err, ErrMailAuth) || strings.Contains(err.Error(), "the-password") {
		t.Errorf("a refused sign-in answered %v", err)
	}
}

// smtpServer is just enough of a submission server to see what a client
// sends, and whether it was encrypted when it did.
type smtpOptions struct {
	startTLS, implicit, acceptAuth bool
}

type smtpServer struct {
	smtpOptions

	ln   net.Listener
	mu   sync.Mutex
	seen []string
	data string
}

func serveSMTP(t *testing.T, cert tls.Certificate, s smtpOptions) *smtpServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &smtpServer{smtpOptions: s, ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		var conn net.Conn = raw
		encrypted := false
		if srv.implicit {
			conn = tls.Server(raw, cfg)
			encrypted = true
		}
		r := bufio.NewReader(conn)
		say := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
		say("220 smtp.example.net ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			prefix := "plain "
			if encrypted {
				prefix = "tls "
			}
			srv.mu.Lock()
			srv.seen = append(srv.seen, prefix+line)
			srv.mu.Unlock()
			verb := strings.ToUpper(strings.Fields(line + " x")[0])
			switch verb {
			case "EHLO", "HELO":
				say("250-smtp.example.net")
				if srv.startTLS && !encrypted {
					say("250-STARTTLS")
				}
				say("250 AUTH PLAIN")
			case "STARTTLS":
				say("220 go ahead")
				conn = tls.Server(raw, cfg)
				r = bufio.NewReader(conn)
				encrypted = true
			case "AUTH":
				if srv.acceptAuth {
					say("235 accepted")
				} else {
					say("535 refused")
				}
			case "MAIL", "RCPT":
				say("250 ok")
			case "DATA":
				say("354 go ahead")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				srv.mu.Lock()
				srv.data = b.String()
				srv.mu.Unlock()
				say("250 queued")
			case "QUIT":
				say("221 bye")
				return
			default:
				say("502 not here")
			}
		}
	}()
	return srv
}

func (s *smtpServer) addr() string { return s.ln.Addr().String() }

func (s *smtpServer) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func (s *smtpServer) message() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data
}

// certificateFor makes a certificate for name, and a pool that trusts it.
func certificateFor(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, pool
}
