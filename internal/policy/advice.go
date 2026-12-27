package policy

import (
	"encoding/json"
	"slices"
)

// What a finding means to the person reading it, and what to do about it.
//
// A finding is graded against a standard and cites it, which is what makes it
// checkable; it is also, read on its own, an answer to a question the reader
// did not ask. "DMARC p=none, RFC 7489" is true, and the reader's question is
// whether somebody can send mail in their name. So every rule says which of
// five questions it answers, and how to put it right, here, in one table: the
// report opens with the five answers, and each finding carries its fix.
//
// Both travel with the finding in its JSON, so the service's pages, a saved
// report and the command line's JSON say the same thing. A rule with no entry
// here fails a test (TestEveryRuleSaysWhatItAnswersAndHowToFixIt).

// Concern is which of the five questions a finding answers.
type Concern string

// The five, in the order a report asks them.
const (
	// Can someone send mail as you?
	SendAsYou Concern = "send-as-you"
	// Can someone pass for you: forge a certificate, a key or an answer in
	// your name, or take the name itself?
	PassForYou Concern = "pass-for-you"
	// Is anything broken, or about to break, for the people who reach you?
	Breaks Concern = "breaks"
	// Is what travels to and from you protected on the way?
	InTransit Concern = "in-transit"
	// Can strangers reach or use what they should not?
	OpenToStrangers Concern = "open-to-strangers"
)

// Concerns are the five, in the order a report asks them.
var Concerns = []Concern{SendAsYou, PassForYou, Breaks, InTransit, OpenToStrangers}

// Fix says how to put a finding right.
type Fix struct {
	// Steps is what to do, in a sentence or a few.
	Steps string `json:"steps"`

	// Examples are configuration to copy, each for one server or one kind of
	// record. {domain} stands for the domain the report is about, and a page
	// that shows the example puts the domain in its place.
	Examples []Example `json:"examples,omitempty"`
}

// Example is configuration for one server or one kind of record.
type Example struct {
	For  string `json:"for"`
	Text string `json:"text"`
}

// advice is what one rule answers and how to fix it.
type advice struct {
	concern Concern
	fix     *Fix
}

// Advice is the question a finding answers and how to fix it; neither, for
// a rule nothing here speaks for. A finding made from the operator's own
// network carries the fix for a host there, where that is another one
// (advice_network.go).
func (f Finding) Advice() (Concern, *Fix) {
	a := advised[f.RuleID]
	if fix, ok := advisedFromNetwork[f.RuleID]; ok && f.network {
		return a.concern, fix
	}
	return a.concern, a.fix
}

// concernsOf is the questions a set of rules answers, each once, in the
// order a report asks them.
func concernsOf(rules []string) []Concern {
	asked := map[Concern]bool{}
	for _, id := range rules {
		asked[advised[id].concern] = true
	}
	var out []Concern
	for _, c := range Concerns {
		if asked[c] {
			out = append(out, c)
		}
	}
	return out
}

// MarshalJSON writes a finding with the question it answers, its fix, and
// the rows of the report that settle it (evidence.go).
func (f Finding) MarshalJSON() ([]byte, error) {
	type plain Finding
	concern, fix := f.Advice()
	return json.Marshal(struct {
		plain
		Concern Concern  `json:"concern,omitempty"`
		Fix     *Fix     `json:"fix,omitempty"`
		SeenIn  []string `json:"seenIn,omitempty"`
	}{plain(f), concern, fix, seenIn[f.RuleID]})
}

// Fixes shared by several rules.
var (
	fixProtocols = &Fix{
		Steps: "Accept TLS 1.2 and TLS 1.3 and nothing older. Every browser in use today speaks one of them, and so does every mail server kept up to date.",
		Examples: []Example{
			{"nginx", "ssl_protocols TLSv1.2 TLSv1.3;"},
			{"Apache", "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
			{"Caddy", "tls {\n    protocols tls1.2 tls1.3\n}"},
		},
	}
	fixCiphers = &Fix{
		Steps: "Offer only suites with forward secrecy and authenticated encryption: ECDHE with AES-GCM or ChaCha20-Poly1305. TLS 1.3 suites need no setting. Caddy chooses these unless told otherwise, so remove any cipher list from its configuration.",
		Examples: []Example{
			{"nginx", "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\nssl_prefer_server_ciphers off;"},
			{"Apache", "SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305\nSSLHonorCipherOrder off"},
		},
	}
	fixNewCertificate = &Fix{
		Steps: "Get a new certificate from a public authority, with a fresh key: ECDSA P-256, or RSA of at least 2048 bits. Install it with the chain the authority gives you, and take the old one out of service.",
		Examples: []Example{
			{"certbot", "sudo certbot certonly --key-type ecdsa --elliptic-curve secp256r1 -d {domain}"},
		},
	}
	fixReissue = &Fix{
		Steps: "Ask your certificate authority for a new certificate for the names you serve. An authority that still issues this shape of certificate is one to move away from; Let's Encrypt and every authority browsers trust issue the ordinary kind.",
		Examples: []Example{
			{"certbot", "sudo certbot certonly -d {domain} -d www.{domain}"},
		},
	}
	fixChain = &Fix{
		Steps: "The problem is in a certificate your authority signs with, not in yours. Install the chain your authority publishes today; if it still shows, ask the authority, or move to one whose chain is current.",
	}
	fixRenew = &Fix{
		Steps: "Renew the certificate now, then find out why it was not renewed on its own: an automated renewal that has stopped will stop again.",
		Examples: []Example{
			{"certbot", "sudo certbot renew --dry-run\nsudo certbot renew"},
		},
	}
	fixFullChain = &Fix{
		Steps: "Serve the certificate together with the intermediate certificates your authority gave you, in one file, so every client can build the path to a root.",
		Examples: []Example{
			{"nginx", "ssl_certificate     /etc/letsencrypt/live/{domain}/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;"},
			{"Apache", "SSLCertificateFile    /etc/letsencrypt/live/{domain}/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/{domain}/privkey.pem"},
		},
	}
	fixRevocation = &Fix{
		Steps: "Replace the certificate now with a new one and a new key. Ask the authority why it no longer vouches for this one: a certificate is revoked when its key may have been exposed.",
		Examples: []Example{
			{"certbot", "sudo certbot certonly --force-renewal --key-type ecdsa -d {domain}"},
		},
	}
	fixStapling = &Fix{
		Steps: "Turn on OCSP stapling, so the server hands each visitor the authority's proof that the certificate stands; or ask for a certificate without the must-staple flag.",
		Examples: []Example{
			{"nginx", "ssl_stapling on;\nssl_stapling_verify on;\nresolver 127.0.0.53;  # the resolver this server already uses"},
			{"Apache", "SSLUseStapling on\nSSLStaplingCache shmcb:/var/run/ocsp(128000)"},
		},
	}
	fixHSTS = &Fix{
		Steps: "Send a Strict-Transport-Security header over HTTPS with a max-age of at least six months, so a browser that has visited once never comes back in the clear. Add includeSubDomains once every name under the domain answers over HTTPS.",
		Examples: []Example{
			{"nginx", "add_header Strict-Transport-Security \"max-age=63072000\" always;"},
			{"Apache", "Header always set Strict-Transport-Security \"max-age=63072000\""},
			{"Caddy", "header Strict-Transport-Security \"max-age=63072000\""},
		},
	}
	fixRedirect = &Fix{
		Steps: "Answer every plaintext request with one permanent redirect to the same address over HTTPS, and serve nothing else on port 80. Caddy does this by itself unless automatic HTTPS has been turned off.",
		Examples: []Example{
			{"nginx", "server {\n    listen 80;\n    listen [::]:80;\n    server_name {domain};\n    return 301 https://$host$request_uri;\n}"},
			{"Apache", "<VirtualHost *:80>\n    ServerName {domain}\n    Redirect permanent / https://{domain}/\n</VirtualHost>"},
		},
	}
	fixCookies = &Fix{
		Steps: "Mark every cookie set over HTTPS Secure, so it never travels in the clear, and HttpOnly unless a script must read it. A cookie named __Host- must also be Secure, have Path=/ and no Domain.",
		Examples: []Example{
			{"Header", "Set-Cookie: __Host-session=…; Path=/; Secure; HttpOnly; SameSite=Lax"},
		},
	}
	fixDNSSEC = &Fix{
		Steps: "Sign the zone with algorithm 13 (ECDSA P-256 with SHA-256) at your DNS host, then publish the new DS record, with a SHA-256 digest, at your registrar. Remove the old DS record only once the new one is in place everywhere.",
	}
	fixDNSSECBroken = &Fix{
		Steps: "Resolvers that check DNSSEC cannot reach this domain at all while this lasts. Make the DS record at your registrar match a key the zone publishes now, or remove the DS record until the zone is signed again.",
	}
	fixNameServers = &Fix{
		Steps: "List at least two name servers, on different networks, that answer for this zone with its own records, and make the list at your registrar the same as the list in the zone.",
	}
	fixSPFOne = &Fix{
		Steps: "Publish one SPF record that names the servers that send your mail and ends in -all, which tells receivers to refuse the rest.",
		Examples: []Example{
			{"DNS record", "{domain}.  3600  IN  TXT  \"v=spf1 mx -all\""},
		},
	}
	fixDMARC = &Fix{
		Steps: "Publish a DMARC policy that asks receivers to act on mail that fails it. Start with quarantine and an address of yours for reports; once two weeks of reports show only your own servers, change it to reject.",
		Examples: []Example{
			{"DNS record", "_dmarc.{domain}.  3600  IN  TXT  \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}\""},
		},
	}
	fixMailTLS = &Fix{
		Steps: "Offer STARTTLS with a certificate for the exchanger's name, and accept TLS 1.2 and newer only. The >=TLSv1.2 form needs Postfix 3.6 or newer; before it, write !SSLv2, !SSLv3, !TLSv1, !TLSv1.1.",
		Examples: []Example{
			{"Postfix", "smtpd_tls_cert_file = /etc/letsencrypt/live/mail.{domain}/fullchain.pem\nsmtpd_tls_key_file = /etc/letsencrypt/live/mail.{domain}/privkey.pem\nsmtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.2\nsmtpd_tls_mandatory_protocols = >=TLSv1.2"},
		},
	}
	fixClientPorts = &Fix{
		Steps: "Serve mail programs with encryption from the first byte: IMAP on 993, POP3 on 995 and sending on 465, TLS 1.2 or newer, with a certificate for the name people type into their program. Refuse sign-in before encryption, and close 143 and 110 to the internet once nobody uses them.",
		Examples: []Example{
			{"Dovecot 2.3", "ssl = required\nssl_min_protocol = TLSv1.2\nssl_cert = </etc/letsencrypt/live/mail.{domain}/fullchain.pem\nssl_key = </etc/letsencrypt/live/mail.{domain}/privkey.pem\ndisable_plaintext_auth = yes"},
			{"Postfix (main.cf)", "smtpd_tls_auth_only = yes\nsmtpd_tls_mandatory_protocols = >=TLSv1.2"},
		},
	}
	fixMTASTS = &Fix{
		Steps: "Serve a policy at https://mta-sts.{domain}/.well-known/mta-sts.txt that names every mail exchanger, each with a certificate for its own name, then change the id in the _mta-sts record so senders read the policy again.",
		Examples: []Example{
			{"Policy file", "version: STSv1\nmode: enforce\nmx: mail.{domain}\nmax_age: 604800"},
			{"DNS record", "_mta-sts.{domain}.  3600  IN  TXT  \"v=STSv1; id=20261129\""},
		},
	}
	fixCORS = &Fix{
		Steps: "Name the exact origins that may read responses with credentials, never * and never whatever the request says it came from.",
		Examples: []Example{
			{"Header", "Access-Control-Allow-Origin: https://app.{domain}\nAccess-Control-Allow-Credentials: true\nVary: Origin"},
		},
	}
	// A server refusing every path that begins with a dot, except the one
	// directory the web's own standards put files in for anybody to read
	// (RFC 8615): ACME's challenges, security.txt and MTA-STS live there.
	servedDotFiles = []Example{
		{"nginx", "location ~ /\\.(?!well-known/) {\n    deny all;\n}"},
		{"Apache", "<LocationMatch \"/\\.(?!well-known/)\">\n    Require all denied\n</LocationMatch>"},
	}
	fixPlaintextContent = &Fix{
		Steps: "Load every script, style, image and form target over https://. A browser blocks the rest, or sends what the visitor typed in the clear.",
	}
)

// advised is every rule's question and fix.
var advised = map[string]advice{
	// Protocol versions and suites: how a connection is protected.
	"version.ssl3":       {InTransit, fixProtocols},
	"version.deprecated": {InTransit, fixProtocols},
	"version.unknown":    {InTransit, fixProtocols},
	"version.no-tls13": {InTransit, &Fix{
		Steps: "Accept TLS 1.3 beside TLS 1.2. Servers built on OpenSSL 1.1.1 or newer support it; on Windows, IIS needs Windows Server 2022 or newer.",
		Examples: []Example{
			{"nginx", "ssl_protocols TLSv1.2 TLSv1.3;"},
			{"Apache", "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
		},
	}},
	"cipher.null":                 {InTransit, fixCiphers},
	"cipher.no-encryption":        {InTransit, fixCiphers},
	"cipher.anonymous":            {InTransit, fixCiphers},
	"cipher.export":               {InTransit, fixCiphers},
	"cipher.rc4":                  {InTransit, fixCiphers},
	"cipher.3des":                 {InTransit, fixCiphers},
	"cipher.des":                  {InTransit, fixCiphers},
	"cipher.md5":                  {InTransit, fixCiphers},
	"cipher.ffdhe":                {InTransit, fixCiphers},
	"cipher.no-forward-secrecy":   {InTransit, fixCiphers},
	"cipher.cbc":                  {InTransit, fixCiphers},
	"cipher.unrecognised":         {InTransit, fixCiphers},
	"cipher.not-current-practice": {InTransit, fixCiphers},

	// The certificate: whether clients accept it, and whether anyone could
	// make one that passes for it.
	"cert.expired":       {Breaks, fixRenew},
	"cert.expiring-soon": {Breaks, fixRenew},
	"cert.not-yet-valid": {Breaks, &Fix{
		Steps: "Check the server's clock, then serve a certificate whose validity has begun. A certificate dated in the future was installed early or the clock is wrong.",
	}},
	"cert.hostname-mismatch": {Breaks, &Fix{
		Steps: "Serve a certificate that names this host. Every name a visitor uses needs to be in the certificate, or covered by a wildcard one level down.",
		Examples: []Example{
			{"certbot", "sudo certbot certonly -d {domain} -d www.{domain}"},
		},
	}},
	"cert.chain-incomplete":                 {Breaks, fixFullChain},
	"cert.chain-untrusted":                  {Breaks, fixNewCertificate},
	"cert.self-signed":                      {Breaks, fixNewCertificate},
	"cert.no-san":                           {Breaks, fixReissue},
	"cert.cn-not-in-san":                    {Breaks, fixReissue},
	"cert.no-server-auth":                   {Breaks, fixReissue},
	"cert.no-digital-signature":             {Breaks, fixReissue},
	"cert.critical-extension-unrecognised":  {Breaks, fixReissue},
	"cert.key-algorithm-unrecognised":       {Breaks, fixNewCertificate},
	"cert.signature-algorithm-unrecognised": {Breaks, fixReissue},
	"cert.validity-too-long":                {Breaks, fixReissue},
	"cert.wildcard-shape":                   {Breaks, fixReissue},
	"cert.revoked":                          {Breaks, fixRevocation},
	"cert.revocation-unknown":               {Breaks, fixRevocation},
	"cert.must-staple-not-stapled":          {Breaks, fixStapling},
	"cert.staple-unverifiable":              {Breaks, fixStapling},
	"cert.rsa-key-too-small":                {PassForYou, fixNewCertificate},
	"cert.ec-key-too-small":                 {PassForYou, fixNewCertificate},
	"cert.roca":                             {PassForYou, fixNewCertificate},
	"cert.signature-md5":                    {PassForYou, fixReissue},
	"cert.signature-sha1":                   {PassForYou, fixReissue},
	"cert.serial-entropy":                   {PassForYou, fixReissue},
	"cert.leaf-is-ca":                       {PassForYou, fixReissue},
	"cert.key-usage-cert-sign":              {PassForYou, fixReissue},

	// The certificates the authority signs with.
	"chain.expired":                          {Breaks, fixChain},
	"chain.expiring-soon":                    {Breaks, fixChain},
	"chain.not-yet-valid":                    {Breaks, fixChain},
	"chain.critical-extension-unrecognised":  {Breaks, fixChain},
	"chain.key-algorithm-unrecognised":       {Breaks, fixChain},
	"chain.signature-algorithm-unrecognised": {Breaks, fixChain},
	"chain.rsa-key-too-small":                {PassForYou, fixChain},
	"chain.ec-key-too-small":                 {PassForYou, fixChain},
	"chain.roca":                             {PassForYou, fixChain},
	"chain.signature-md5":                    {PassForYou, fixChain},
	"chain.signature-sha1":                   {PassForYou, fixChain},

	// Reaching the site over HTTPS, and staying there.
	"reach.plaintext-served":         {InTransit, fixRedirect},
	"reach.plaintext-not-redirected": {InTransit, fixRedirect},
	"reach.redirect-via-plaintext":   {InTransit, fixRedirect},
	"reach.never-reaches-tls":        {InTransit, fixRedirect},
	"reach.downgrades-to-plaintext":  {InTransit, fixRedirect},
	"hsts.absent":                    {InTransit, fixHSTS},
	"hsts.disabled":                  {InTransit, fixHSTS},
	"hsts.short-max-age":             {InTransit, fixHSTS},
	"hsts.unparseable":               {InTransit, fixHSTS},
	"hsts.plaintext-only":            {InTransit, fixHSTS},
	"hsts.preload-ineffective": {InTransit, &Fix{
		Steps: "Either meet every preload requirement, a max-age of at least a year with includeSubDomains and preload, sent from the bare domain after a redirect to HTTPS, or remove the word preload.",
		Examples: []Example{
			{"nginx", "add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;"},
		},
	}},
	"cookie.no-secure-over-tls":           {InTransit, fixCookies},
	"cookie.host-prefix-broken":           {InTransit, fixCookies},
	"cookie.secure-prefix-broken":         {InTransit, fixCookies},
	"cookie.samesite-none-without-secure": {InTransit, fixCookies},
	"content.mixed-blocked":               {InTransit, fixPlaintextContent},
	"content.form-posts-in-the-clear":     {InTransit, fixPlaintextContent},
	"content.script-from-polyfill-io": {OpenToStrangers, &Fix{
		Steps: "Take the script out of the page. Current browsers have what it added. If the site has to serve browsers that do not, put the one file it needs on your own host and load it from there.",
	}},
	"headers.cors-trusts-any-origin":         {OpenToStrangers, fixCORS},
	"headers.cors-wildcard-with-credentials": {OpenToStrangers, fixCORS},

	// Files that should not be public. Left out of this table from v0.38.0,
	// when it was written, to the report redesign: the test that holds every
	// rule to an entry read rules by a list of prefixes, and web was not in
	// it, so these four counted under no question and carried no fix.
	"web.exposed-source": {OpenToStrangers, &Fix{
		Steps:    "Deploy the site without the repository's own folder, or have the server refuse every path that begins with a dot, apart from /.well-known/. The history can hold passwords committed and removed long ago: change any that were ever in it.",
		Examples: servedDotFiles,
	}},
	"web.exposed-secrets": {OpenToStrangers, &Fix{
		Steps: "Take the file out of the web root, and have the server refuse paths that begin with a dot, apart from /.well-known/, and backup copies. Treat every password and key the file held as known to whoever fetched it, and change them.",
		Examples: append(slices.Clip(servedDotFiles),
			Example{"nginx, backup copies", "location ~ \\.(bak|old|orig|swp)$ {\n    deny all;\n}"},
			Example{"Spring Boot", "management.endpoints.web.exposure.include=health"},
		),
	}},
	"web.exposed-diagnostics": {OpenToStrangers, &Fix{
		Steps: "Turn the page off, or answer it only to the machine itself: nothing a visitor needs is on it. A PHP file that calls phpinfo() is for one look while setting up, and is deleted after.",
		Examples: []Example{
			{"Apache", "<Location \"/server-status\">\n    Require local\n</Location>"},
			{"nginx", "location = /phpinfo.php {\n    deny all;\n}"},
		},
	}},
	"web.exposed-listing": {OpenToStrangers, &Fix{
		Steps:    "Delete the file from the web root, and have the server refuse every path that begins with a dot, apart from /.well-known/. A Mac's Finder writes one into each folder it opens, so it comes back with every copy made from one.",
		Examples: servedDotFiles,
	}},

	// What answers that should not.
	"exposure.service-open": {OpenToStrangers, &Fix{
		Steps: "Close the port to the internet: bind the service to localhost or a private network, and drop the port in the firewall. Reach it over a VPN or an SSH tunnel instead.",
		Examples: []Example{
			{"nftables", "nft insert rule inet filter input tcp dport 3306 drop"},
			{"MySQL", "[mysqld]\nbind-address = 127.0.0.1"},
		},
	}},

	// Mail: who may send as the domain.
	"mail.spf-allows-everybody": {SendAsYou, fixSPFOne},
	"mail.spf-duplicate":        {SendAsYou, fixSPFOne},
	"mail.spf-lookup-limit": {Breaks, &Fix{
		Steps: "Bring the SPF record under ten DNS lookups: remove include: entries for services you no longer send through, and replace a nested include with the addresses it names where they do not change. Above ten, receivers treat the whole record as an error and your own mail fails it.",
	}},
	"mail.spf-void-lookups": {Breaks, &Fix{
		Steps: "Remove the include: and a: entries that name nothing any more. With more than two names that answer nothing, receivers treat the whole record as an error.",
	}},
	"mail.dmarc-absent":        {SendAsYou, fixDMARC},
	"mail.dmarc-no-policy":     {SendAsYou, fixDMARC},
	"mail.dmarc-not-enforcing": {SendAsYou, fixDMARC},
	"mail.dmarc-duplicate":     {SendAsYou, fixDMARC},
	"mail.dmarc-reports-unauthorised": {Breaks, &Fix{
		Steps: "Send reports to an address under this domain, or have the other domain publish the record that agrees to receive them. Until then receivers send no reports there.",
		Examples: []Example{
			{"DNS record (at the other domain)", "{domain}._report._dmarc.reports.example.  3600  IN  TXT  \"v=DMARC1\""},
		},
	}},
	"mail.dkim-weak-key": {SendAsYou, &Fix{
		Steps: "Make a new DKIM key of 2048 bits, publish it under a new selector, sign with it, and remove the old selector's record once nothing signs with it.",
		Examples: []Example{
			{"OpenDKIM", "opendkim-genkey -b 2048 -s s2026 -d {domain}"},
		},
	}},

	// Mail: how it travels, and whether senders can deliver it.
	"mail.exchanger-no-starttls":          {InTransit, fixMailTLS},
	"mail.exchanger-legacy-tls":           {InTransit, fixMailTLS},
	"mail.client-port-no-encryption":      {InTransit, fixClientPorts},
	"mail.client-port-only-legacy-tls":    {InTransit, fixClientPorts},
	"mail.client-port-certificate":        {InTransit, fixClientPorts},
	"mail.client-port-password-in-clear":  {InTransit, fixClientPorts},
	"mail.exchanger-only-legacy-tls":      {InTransit, fixMailTLS},
	"mail.mta-sts-policy-invalid":         {Breaks, fixMTASTS},
	"mail.mta-sts-uncovered-exchanger":    {Breaks, fixMTASTS},
	"mail.mta-sts-exchanger-fails-policy": {Breaks, fixMTASTS},
	"mail.dane-exchanger-fails-binding": {Breaks, &Fix{
		Steps: "Senders that check DANE will not deliver until this matches. Publish TLSA records for the certificate the exchanger serves now, before you change the certificate, and remove the old ones afterwards.",
		Examples: []Example{
			{"DNS record", "_25._tcp.mail.{domain}.  3600  IN  TLSA  3 1 1 <SHA-256 of the public key>"},
		},
	}},
	"mail.exchanger-is-an-alias": {Breaks, &Fix{
		Steps: "Point the MX record at the exchanger's own name, the one with the A or AAAA record, not at an alias of it.",
	}},
	"mail.exchanger-auth-in-clear": {InTransit, &Fix{
		Steps: "Offer sign-in only after STARTTLS, or not on port 25 at all: your users submit mail on 587 or 465, and servers that deliver to you do not sign in.",
		Examples: []Example{
			{"Postfix", "smtpd_tls_auth_only = yes"},
			{"Exim", "# in each plaintext authenticator (PLAIN, LOGIN)\nserver_advertise_condition = ${if def:tls_in_cipher}"},
			{"Exchange", "Set-ReceiveConnector -Identity \"<server>\\Default <server>\" -AuthMechanism Tls,BasicAuth,BasicAuthRequireTLS"},
		},
	}},
	"mail.open-relay": {OpenToStrangers, &Fix{
		Steps: "Accept mail for other domains only from your own users after they sign in. An open relay is found within hours and used to send spam in your name.",
		Examples: []Example{
			{"Postfix", "smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination"},
		},
	}},

	// DNS: whether the name answers, and whether its answers can be forged.
	"dns.unsigned":                 {PassForYou, fixDNSSEC},
	"dns.dnssec-weak-algorithm":    {PassForYou, fixDNSSEC},
	"dns.dnssec-retired-algorithm": {PassForYou, fixDNSSEC},
	"dns.dnssec-sha1-digest":       {PassForYou, fixDNSSEC},
	"dns.registration-expired": {PassForYou, &Fix{
		Steps: "Renew the domain at your registrar today, and turn on automatic renewal. Once it is released, anybody can register it and receive your mail and visitors.",
	}},
	"dns.dnssec-chain-broken":      {Breaks, fixDNSSECBroken},
	"dns.dnssec-no-keys":           {Breaks, fixDNSSECBroken},
	"dns.dnssec-signature-invalid": {Breaks, fixDNSSECBroken},
	"dns.signature-expired": {Breaks, &Fix{
		Steps: "Re-sign the zone now, and find out why signing stopped: a zone signed by hand, or by a signer that has stopped, runs out again.",
	}},
	"dns.nsec3-iterations": {Breaks, &Fix{
		Steps: "Set NSEC3 iterations to 0 and use no salt, as RFC 9276 asks. Resolvers may refuse to validate answers above a small number.",
	}},
	"dns.one-name-server":               {Breaks, fixNameServers},
	"dns.name-servers-one-network":      {Breaks, fixNameServers},
	"dns.name-server-not-authoritative": {Breaks, fixNameServers},
	"dns.name-server-without-address":   {Breaks, fixNameServers},
	"dns.name-server-is-an-alias":       {Breaks, fixNameServers},
	"dns.parent-and-zone-disagree":      {Breaks, fixNameServers},
	"dns.glue-does-not-match": {Breaks, &Fix{
		Steps: "Make the name server addresses held at your registrar the same as the A and AAAA records the zone publishes for those servers.",
	}},
	"dns.alias-at-zone-apex": {Breaks, &Fix{
		Steps: "Replace the CNAME at the top of the zone with A and AAAA records, or with your DNS host's ALIAS or flattening record. A CNAME there hides the MX, TXT and every other record beside it.",
	}},
	"dns.name-server-offers-recursion": {OpenToStrangers, &Fix{
		Steps: "Answer only for your own zones. A name server that resolves other domains for anyone can be used to flood a third party with answers.",
		Examples: []Example{
			{"BIND", "options {\n    recursion no;\n    allow-query-cache { none; };\n};"},
		},
	}},

	// SSH. Every OpenSSH example removes names with a leading "-" rather than
	// listing what to keep: sshd refuses to start over a list naming a method
	// it does not know, and a removal list may name one (both checked with
	// sshd -t on OpenSSH 9.6). An operator who copies a list of their own
	// from somewhere and reloads is one typo from locking themselves out, so
	// each fix also says to test the file and keep a session open.
	"ssh.no-authentication": {OpenToStrangers, &Fix{
		Steps: "Find out what this server is before anything else: OpenSSH does not do this unless an account has an empty password and PermitEmptyPasswords yes. Close port 22 to the internet, give every account a key or lock it, and treat what the server holds as read.",
		Examples: []Example{
			{"sshd_config", "PermitEmptyPasswords no\nPasswordAuthentication no"},
		},
	}},
	"ssh.kex-disallowed": {InTransit, fixSSHKex},
	"ssh.kex-deprecated": {InTransit, fixSSHKex},
	"ssh.cipher-none": {InTransit, &Fix{
		Steps: "Stop accepting the cipher called none. Stock OpenSSH has never offered it; the HPN patches do, behind a setting. " + sshTestFirst,
		Examples: []Example{
			{"HPN-SSH, /etc/ssh/sshd_config", "NoneEnabled no"},
		},
	}},
	"ssh.mac-none": {InTransit, &Fix{
		Steps: "Stop accepting the MAC called none, in the server's MAC setting. Stock OpenSSH has never offered it. " + sshTestFirst,
	}},
	"ssh.cipher-rc4":  {InTransit, fixSSHCiphers},
	"ssh.cipher-3des": {InTransit, fixSSHCiphers},
	"ssh.cipher-des":  {InTransit, fixSSHCiphers},
	"ssh.cipher-cbc":  {InTransit, fixSSHCiphers},
	"ssh.terrapin": {InTransit, &Fix{
		Steps: "Update the SSH server: OpenSSH 9.6 and later, and current releases of the others, offer strict key exchange, which closes this. Until then, stop offering ChaCha20-Poly1305 and the CBC ciphers. " + sshTestFirst,
		Examples: []Example{
			{"OpenSSH, /etc/ssh/sshd_config", "Ciphers -chacha20-poly1305@openssh.com,*-cbc"},
		},
	}},
	"ssh.hostkey-sha1": {PassForYou, &Fix{
		Steps: "Stop signing with ssh-rsa. The same RSA key goes on signing with rsa-sha2-256 and rsa-sha2-512, which every client released since 2018 speaks; OpenSSH stopped offering ssh-rsa in 8.8. " + sshTestFirst,
		Examples: []Example{
			{"OpenSSH, /etc/ssh/sshd_config", "HostKeyAlgorithms -ssh-rsa"},
		},
	}},
	"ssh.hostkey-dsa": {PassForYou, &Fix{
		Steps: "Remove the DSA host key: delete its HostKey line and stop offering ssh-dss. Clients that already know the server go on using its other keys. " + sshTestFirst,
		Examples: []Example{
			{"OpenSSH, /etc/ssh/sshd_config", "# delete: HostKey /etc/ssh/ssh_host_dsa_key\nHostKeyAlgorithms -ssh-dss"},
		},
	}},
	"ssh.hostkey-short-rsa": {PassForYou, &Fix{
		Steps: "Give the server an Ed25519 host key and take the short RSA key out of service. Clients that knew the old key will warn once; tell them the new fingerprint, or publish it in DNS with an SSHFP record. " + sshTestFirst,
		Examples: []Example{
			{"OpenSSH", "sudo ssh-keygen -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key\n# then in /etc/ssh/sshd_config:\nHostKey /etc/ssh/ssh_host_ed25519_key"},
		},
	}},
	"ssh.sshfp-mismatch": {PassForYou, &Fix{
		Steps: "Publish the fingerprints of the keys the server holds now, and remove the old records. Run the command below on the SSH server; it prints one record per key and digest, ready for the zone.",
		Examples: []Example{
			{"OpenSSH, on the server", "ssh-keygen -r {domain}"},
		},
	}},
}

// sshTestFirst ends every SSH fix: a wrong line in sshd_config stops the
// server from starting, and the session the change was made in is then the
// only one left.
const sshTestFirst = "Check the file with sudo sshd -t before reloading, and keep the session you are working in open until a new one connects."

// Fixes shared by the SSH rules.
var (
	fixSSHKex = &Fix{
		Steps: "Stop offering the key exchanges RFC 9142 deprecates. Current OpenSSH offers none of them; on an older one, remove them from the list. " + sshTestFirst,
		Examples: []Example{
			{"OpenSSH, /etc/ssh/sshd_config", "KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1"},
		},
	}
	fixSSHCiphers = &Fix{
		Steps: "Stop offering RC4, DES, triple DES and every CBC cipher; the CTR modes, AES-GCM and ChaCha20-Poly1305 remain, and every client in use speaks them. " + sshTestFirst,
		Examples: []Example{
			{"OpenSSH, /etc/ssh/sshd_config", "Ciphers -*-cbc,arcfour*"},
		},
	}
)
