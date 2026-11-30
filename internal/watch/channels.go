package watch

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/denyfirst/porch/internal/safedial"
)

// A Channel carries a message to the operator.
//
// Two exist: a Telegram bot and a mail server, both the operator's own, both
// configured in a file the operator writes beside the access file and never
// through a page. A session somebody took over can switch Watch off; it cannot
// send its messages anywhere else, and it cannot read the credentials, which
// no page and no answer carries.
type Channel interface {
	// Name is what the pages call it.
	Name() string

	// Send delivers one message. Its error is one of this package's fixed
	// sentences: nothing a server said is repeated, and no token, password
	// or address is in it.
	Send(ctx context.Context, text string) error
}

// The files, beside the access file.
const (
	TelegramFile = "watch-telegram.json"
	MailFile     = "watch-mail.json"
)

const (
	maxChannelFile = 4 << 10
	sendTimeout    = 30 * time.Second
)

// ChannelState is what the pages are told about a channel: its name, whether
// it is configured, and what is wrong with it if anything. Never what it is
// configured with.
type ChannelState struct {
	Name       string `json:"name"`
	Configured bool   `json:"configured"`
	Problem    string `json:"problem,omitempty"`
}

// LoadChannels reads the channel files in dir. A file that is not there is a
// channel not configured; one that is there and cannot be used is said, in a
// sentence that names the file and not what is in it.
func LoadChannels(dir string, roots *x509.CertPool) ([]Channel, []ChannelState) {
	var channels []Channel
	var states []ChannelState

	tg := ChannelState{Name: "Telegram"}
	if body, err := readChannelFile(filepath.Join(dir, TelegramFile)); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			tg.Problem = TelegramFile + ": " + err.Error()
		}
	} else if t, err := parseTelegram(body); err != nil {
		tg.Problem = TelegramFile + ": " + err.Error()
	} else {
		t.Roots = roots
		channels = append(channels, t)
		tg.Configured = true
	}
	states = append(states, tg)

	ml := ChannelState{Name: "Mail"}
	if body, err := readChannelFile(filepath.Join(dir, MailFile)); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			ml.Problem = MailFile + ": " + err.Error()
		}
	} else if m, err := parseMail(body); err != nil {
		ml.Problem = MailFile + ": " + err.Error()
	} else {
		m.Roots = roots
		channels = append(channels, m)
		ml.Configured = true
	}
	states = append(states, ml)

	return channels, states
}

// readChannelFile reads a credentials file, refusing one that anybody but its
// owner can read: a token readable by every user on the machine is a token
// every user on the machine can send as.
func readChannelFile(path string) ([]byte, error) {
	// #nosec G304 -- the access file's folder, from the command line, and a
	// name fixed in this package; never anything a request supplied.
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, errors.New("it could not be read")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("other users can read it; make it readable by porchd alone (chmod 600)")
	}
	body, err := io.ReadAll(io.LimitReader(f, maxChannelFile+1))
	if err != nil {
		return nil, errors.New("it could not be read")
	}
	if len(body) > maxChannelFile {
		return nil, errors.New("it is larger than a channel's settings are")
	}
	return body, nil
}

func decodeStrict(body []byte, into any) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return errors.New("it is not one JSON object with the fields docs/self-host.md names")
	}
	return nil
}

// ── Telegram ────────────────────────────────────────────────────────────

// Telegram sends through a bot the operator made, to one chat.
//
// One request per message, to api.telegram.org on port 443, through safedial,
// with no redirect followed and no proxy. The bot's token is part of the
// address Telegram's API is called at, so no error from the request is ever
// passed on: Go's would carry the address, and the address carries the token.
type Telegram struct {
	token string
	chat  string

	// Roots judges Telegram's certificate. Nil means the system store.
	Roots *x509.CertPool

	// Client and Base are for tests. Nil and empty are the real ones.
	Client *http.Client
	Base   string
}

var (
	telegramToken = regexp.MustCompile(`^[0-9]{5,16}:[A-Za-z0-9_-]{30,64}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

func parseTelegram(body []byte) (*Telegram, error) {
	var f struct {
		Token string `json:"token"`
		Chat  string `json:"chat"`
	}
	if err := decodeStrict(body, &f); err != nil {
		return nil, err
	}
	if !telegramToken.MatchString(f.Token) {
		return nil, errors.New(`"token" is not a bot token as BotFather gives it`)
	}
	if !telegramChat.MatchString(f.Chat) {
		return nil, errors.New(`"chat" is not a chat's number or a channel's @name`)
	}
	return &Telegram{token: f.Token, chat: f.Chat}, nil
}

// What sending through Telegram can fail with.
var (
	ErrTelegramUnreachable = errors.New("Telegram could not be reached")
	ErrTelegramToken       = errors.New("Telegram refused the bot's token")
	ErrTelegramChat        = errors.New("Telegram refused the chat: send the bot a message from it first, and check its number")
)

// Name says which channel this is.
func (t *Telegram) Name() string { return "Telegram" }

// Send posts one message.
func (t *Telegram) Send(ctx context.Context, text string) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	base := t.Base
	if base == "" {
		base = "https://api.telegram.org"
	}
	form := url.Values{
		"chat_id":                  {t.chat},
		"text":                     {text},
		"disable_web_page_preview": {"true"},
	}
	// #nosec G704 -- the host is api.telegram.org, fixed here; the token is
	// one parseTelegram matched against BotFather's form, so it cannot add a
	// host, a port or a path of its own.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/bot"+t.token+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return ErrTelegramUnreachable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "porch")
	client := t.Client
	if client == nil {
		client = t.client()
	}
	// #nosec G704 -- the request above, through safedial to public addresses
	// on 443 only, following no redirect.
	resp, err := client.Do(req)
	if err != nil {
		// Not err: a *url.Error names the address, and the address holds
		// the token.
		return ErrTelegramUnreachable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound:
		return ErrTelegramToken
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden:
		return ErrTelegramChat
	default:
		return ErrTelegramUnreachable
	}
}

func (t *Telegram) client() *http.Client {
	d := &safedial.Dialer{Timeout: 10 * time.Second, AllowedPorts: []string{"443"}}
	return &http.Client{
		Timeout: sendTimeout,
		// Telegram's API does not redirect; a response that does is not
		// followed anywhere, with the token in its address or not.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{RootCAs: t.Roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConnsPerHost: 1,
			IdleConnTimeout:     5 * time.Second,
		},
	}
}

// ── Mail ────────────────────────────────────────────────────────────────

// Mail sends through the operator's own mail server, as a submission: port
// 465 with TLS from the first byte, or port 587 with STARTTLS, which a server
// that does not offer it is not sent anything over. The certificate is checked
// against the server's name, and the password goes only over that TLS.
type Mail struct {
	host     string
	port     string
	from     string
	to       string
	username string
	password string

	// Roots judges the server's certificate. Nil means the system store.
	Roots *x509.CertPool

	// Dial is for tests. Nil dials through safedial, to 465 and 587 only.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

var mailHost = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func parseMail(body []byte) (*Mail, error) {
	var f struct {
		Server   string `json:"server"`
		From     string `json:"from"`
		To       string `json:"to"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeStrict(body, &f); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(f.Server)
	host = strings.ToLower(host)
	if err != nil || !mailHost.MatchString(host) || (port != "465" && port != "587") {
		return nil, errors.New(`"server" is a mail server's name and port 465 or 587, such as smtp.example.net:465`)
	}
	from, ok := bareAddress(f.From)
	if !ok {
		return nil, errors.New(`"from" is not one mail address`)
	}
	to, ok := bareAddress(f.To)
	if !ok {
		return nil, errors.New(`"to" is not one mail address`)
	}
	if (f.Username == "") != (f.Password == "") || strings.ContainsAny(f.Username+f.Password, "\r\n\x00") {
		return nil, errors.New(`"username" and "password" are given together, or neither`)
	}
	return &Mail{host: host, port: port, from: from, to: to, username: f.Username, password: f.Password}, nil
}

// bareAddress accepts one address and nothing around it: no name, no second
// address, nothing that could end a header line.
func bareAddress(s string) (string, bool) {
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n\x00<>,;\" ") {
		return "", false
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" {
		return "", false
	}
	return s, true
}

// What sending mail can fail with.
var (
	ErrMailUnreachable = errors.New("the mail server could not be reached")
	ErrMailNoTLS       = errors.New("the mail server offers no TLS, and nothing is sent without it")
	ErrMailAuth        = errors.New("the mail server refused the username and password")
	ErrMailRefused     = errors.New("the mail server refused the message")
)

// Name says which channel this is.
func (m *Mail) Name() string { return "Mail" }

// Send submits one message.
func (m *Mail) Send(ctx context.Context, text string) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	dial := m.Dial
	if dial == nil {
		d := &safedial.Dialer{Timeout: 10 * time.Second, AllowedPorts: []string{"465", "587"}}
		dial = d.DialContext
	}
	raw, err := dial(ctx, "tcp", net.JoinHostPort(m.host, m.port))
	if err != nil {
		return ErrMailUnreachable
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)

	cfg := &tls.Config{ServerName: m.host, RootCAs: m.Roots, MinVersion: tls.VersionTLS12}
	var c *smtp.Client
	if m.port == "465" {
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			return ErrMailUnreachable
		}
		c, err = smtp.NewClient(conn, m.host)
		if err != nil {
			return ErrMailUnreachable
		}
	} else {
		c, err = smtp.NewClient(raw, m.host)
		if err != nil {
			return ErrMailUnreachable
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			_ = c.Close()
			return ErrMailNoTLS
		}
		if err := c.StartTLS(cfg); err != nil {
			_ = c.Close()
			return ErrMailNoTLS
		}
	}
	defer c.Close()

	if m.username != "" {
		// PlainAuth itself refuses to send the password over a connection
		// that is not TLS; both paths above have made sure it is.
		if err := c.Auth(smtp.PlainAuth("", m.username, m.password, m.host)); err != nil {
			return ErrMailAuth
		}
	}
	// #nosec G707 -- addresses bareAddress accepted: one bare address each,
	// with no CR, LF, angle bracket, comma or space to end a command with.
	if err := c.Mail(m.from); err != nil {
		return ErrMailRefused
	}
	// #nosec G707 -- as above.
	if err := c.Rcpt(m.to); err != nil {
		return ErrMailRefused
	}
	w, err := c.Data()
	if err != nil {
		return ErrMailRefused
	}
	if _, err := w.Write(m.message(text)); err != nil {
		return ErrMailRefused
	}
	if err := w.Close(); err != nil {
		return ErrMailRefused
	}
	_ = c.Quit()
	return nil
}

// message is the whole message: the text as its subject and its body, and
// headers built from addresses parseMail accepted.
func (m *Mail) message(text string) []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	domain := m.from[strings.LastIndex(m.from, "@")+1:]
	text = strings.NewReplacer("\r", " ", "\n", " ").Replace(text)
	var b strings.Builder
	b.WriteString("From: porch <" + m.from + ">\r\n")
	b.WriteString("To: <" + m.to + ">\r\n")
	b.WriteString("Subject: " + text + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	b.WriteString(text + "\r\n")
	return []byte(b.String())
}
