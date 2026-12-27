package policy

import "slices"

// Where a report shows what settles a finding.
//
// A finding says what is wrong, and the report draws what was measured; until
// the report redesign's second phase nothing tied the two, and a reader told
// "the policy lapses in less than six months" had to find for themselves the
// row that said max-age=86400. Each rule names those rows here, by the labels
// the report draws them under: a row's label, or a section's title where the
// evidence is a whole table. The finding carries them in its JSON, the page
// links each to its row in the check's card, and the command line prints the
// same words (R16).
//
// One table beside advised, for the same reason: a rule added without rows
// fails TestEveryRuleSaysWhereItWasSeen, and a label no check draws fails
// TestEveryRowAFindingNamesIsOneItsCheckDraws (internal/web).
var seenIn = map[string][]string{
	// The transport.
	"version.ssl3":       {"Protocol versions"},
	"version.deprecated": {"Protocol versions"},
	"version.unknown":    {"Protocol versions"},
	"version.no-tls13":   {"Protocol versions"},

	// The families the ordinary handshakes cannot offer are asked for in
	// hellos of their own, and what those find joins the same rules.
	"cipher.null":                 {"Cipher suites accepted", "Obsolete suites, asked for directly"},
	"cipher.no-encryption":        {"Cipher suites accepted", "Obsolete suites, asked for directly"},
	"cipher.anonymous":            {"Cipher suites accepted", "Obsolete suites, asked for directly"},
	"cipher.export":               {"Cipher suites accepted", "Obsolete suites, asked for directly"},
	"cipher.ffdhe":                {"Cipher suites accepted", "Obsolete suites, asked for directly"},
	"cipher.rc4":                  {"Cipher suites accepted"},
	"cipher.3des":                 {"Cipher suites accepted"},
	"cipher.des":                  {"Cipher suites accepted"},
	"cipher.md5":                  {"Cipher suites accepted"},
	"cipher.no-forward-secrecy":   {"Cipher suites accepted"},
	"cipher.cbc":                  {"Cipher suites accepted"},
	"cipher.unrecognised":         {"Cipher suites accepted"},
	"cipher.not-current-practice": {"Cipher suites accepted"},

	"cert.expired":           {"Valid"},
	"cert.expiring-soon":     {"Valid"},
	"cert.not-yet-valid":     {"Valid"},
	"cert.validity-too-long": {"Lifetime"},
	"cert.hostname-mismatch": {"Name match", "Names"},
	"cert.no-san":            {"Names"},
	"cert.cn-not-in-san":     {"Subject", "Names"},
	"cert.wildcard-shape":    {"Names"},
	"cert.chain-incomplete":  {"Chain"},
	"cert.chain-untrusted":   {"Chain"},
	"cert.self-signed":       {"Issuer", "Chain"},
	"cert.serial-entropy":    {"Serial"},

	"cert.key-algorithm-unrecognised": {"Key"},
	"cert.rsa-key-too-small":          {"Key"},
	"cert.ec-key-too-small":           {"Key"},
	"cert.roca":                       {"Key"},

	"cert.signature-algorithm-unrecognised": {"Signature"},
	"cert.signature-md5":                    {"Signature"},
	"cert.signature-sha1":                   {"Signature"},

	// What the extensions say has no row of its own: the certificate is the
	// evidence.
	"cert.no-server-auth":                  {"Certificate"},
	"cert.no-digital-signature":            {"Certificate"},
	"cert.critical-extension-unrecognised": {"Certificate"},
	"cert.leaf-is-ca":                      {"Certificate"},
	"cert.key-usage-cert-sign":             {"Certificate"},

	"cert.revoked":                 {"Revocation"},
	"cert.revocation-unknown":      {"Revocation"},
	"cert.must-staple-not-stapled": {"Revocation"},
	"cert.staple-unverifiable":     {"Revocation"},

	"chain.expired":                          {"Chain"},
	"chain.expiring-soon":                    {"Chain"},
	"chain.not-yet-valid":                    {"Chain"},
	"chain.critical-extension-unrecognised":  {"Chain"},
	"chain.key-algorithm-unrecognised":       {"Chain"},
	"chain.signature-algorithm-unrecognised": {"Chain"},
	"chain.rsa-key-too-small":                {"Chain"},
	"chain.ec-key-too-small":                 {"Chain"},
	"chain.roca":                             {"Chain"},
	"chain.signature-md5":                    {"Chain"},
	"chain.signature-sha1":                   {"Chain"},

	"exposure.service-open": {"Exposed services"},

	// The website.
	"reach.plaintext-served":         {"Reached over plaintext"},
	"reach.plaintext-not-redirected": {"Reached over plaintext"},
	"reach.redirect-via-plaintext":   {"Reached over plaintext"},
	"reach.never-reaches-tls":        {"Reached over plaintext"},
	"reach.downgrades-to-plaintext":  {"Reached over HTTPS"},

	"hsts.absent":              {"Strict-Transport-Security"},
	"hsts.disabled":            {"Strict-Transport-Security"},
	"hsts.short-max-age":       {"Strict-Transport-Security"},
	"hsts.unparseable":         {"Strict-Transport-Security"},
	"hsts.plaintext-only":      {"Strict-Transport-Security"},
	"hsts.preload-ineffective": {"Strict-Transport-Security", PreloadLabel},

	"cookie.no-secure-over-tls":           {"Cookies"},
	"cookie.host-prefix-broken":           {"Cookies"},
	"cookie.secure-prefix-broken":         {"Cookies"},
	"cookie.samesite-none-without-secure": {"Cookies"},

	"content.mixed-blocked":           {"The page"},
	"content.form-posts-in-the-clear": {"The page"},
	"content.script-from-polyfill-io": {ElsewhereLabel},

	// One is the page's own answer, the other what it said when asked as
	// though from a site it cannot know.
	"headers.cors-wildcard-with-credentials": {"Access-Control-Allow-Origin"},
	"headers.cors-trusts-any-origin":         {"Asked from another site"},

	"web.exposed-source":      {LeaksLabel},
	"web.exposed-secrets":     {LeaksLabel},
	"web.exposed-diagnostics": {LeaksLabel},
	"web.exposed-listing":     {LeaksLabel},

	// Mail. A row for an exchanger is drawn once for each, and the finding
	// names the exchanger.
	"mail.spf-allows-everybody": {"SPF"},
	"mail.spf-duplicate":        {"SPF"},
	"mail.spf-lookup-limit":     {"Lookups"},
	"mail.spf-void-lookups":     {"Void lookups"},

	"mail.dmarc-absent":               {"DMARC"},
	"mail.dmarc-no-policy":            {"DMARC"},
	"mail.dmarc-not-enforcing":        {"DMARC"},
	"mail.dmarc-duplicate":            {"DMARC"},
	"mail.dmarc-reports-unauthorised": {"Reports to"},

	"mail.dkim-weak-key": {"DKIM"},

	"mail.exchanger-no-starttls":     {"STARTTLS"},
	"mail.exchanger-legacy-tls":      {"LEGACY"},
	"mail.exchanger-only-legacy-tls": {"STARTTLS", "LEGACY"},
	"mail.exchanger-auth-in-clear":   {"AUTH"},

	"mail.client-port-no-encryption":     {ClientPortsLabel},
	"mail.client-port-only-legacy-tls":   {ClientPortsLabel},
	"mail.client-port-certificate":       {ClientPortsLabel},
	"mail.client-port-password-in-clear": {ClientPortsLabel},
	"mail.exchanger-is-an-alias":         {"MX alias"},
	"mail.open-relay":                    {"RELAY"},

	"mail.mta-sts-policy-invalid":         {"MTA-STS"},
	"mail.mta-sts-uncovered-exchanger":    {"MTA-STS"},
	"mail.mta-sts-exchanger-fails-policy": {"MTA-STS"},
	"mail.dane-exchanger-fails-binding":   {"DANE"},

	// DNS.
	"dns.unsigned":                 {"DNSSEC (DS)"},
	"dns.dnssec-no-keys":           {"DNSSEC (DS)"},
	"dns.dnssec-chain-broken":      {"DNSSEC (DS)", "Keys (DNSKEY)"},
	"dns.dnssec-weak-algorithm":    {"Keys (DNSKEY)"},
	"dns.dnssec-retired-algorithm": {"Keys (DNSKEY)"},
	"dns.dnssec-sha1-digest":       {"Digests (DS)"},
	"dns.dnssec-signature-invalid": {"Signature (RRSIG)"},
	"dns.signature-expired":        {"Signature (RRSIG)"},
	"dns.nsec3-iterations":         {"Absent names (NSEC3)"},
	"dns.registration-expired":     {"Registration"},
	"dns.alias-at-zone-apex":       {"Alias (CNAME)"},

	// The servers that answer for the zone are one table, a server a line.
	"dns.one-name-server":               {"Where the zone is answered"},
	"dns.name-servers-one-network":      {"Where the zone is answered"},
	"dns.name-server-not-authoritative": {"Where the zone is answered"},
	"dns.name-server-without-address":   {"Where the zone is answered"},
	"dns.name-server-is-an-alias":       {"Where the zone is answered"},
	"dns.parent-and-zone-disagree":      {"Where the zone is answered"},
	"dns.glue-does-not-match":           {"Where the zone is answered"},
	"dns.name-server-offers-recursion":  {"Where the zone is answered"},

	// SSH, in the rows SSHRows writes.
	"ssh.no-authentication": {"Signing in"},
	"ssh.kex-disallowed":    {"Key exchanges"},
	"ssh.kex-deprecated":    {"Key exchanges"},
	"ssh.cipher-none":       {"Ciphers"},
	"ssh.cipher-rc4":        {"Ciphers"},
	"ssh.cipher-3des":       {"Ciphers"},
	"ssh.cipher-des":        {"Ciphers"},
	"ssh.cipher-cbc":        {"Ciphers"},
	"ssh.mac-none":          {"MACs"},
	"ssh.terrapin":          {"Ciphers", "MACs", "Key exchanges"},
	"ssh.hostkey-sha1":      {"Host key types"},
	"ssh.hostkey-dsa":       {"Host key types"},
	"ssh.hostkey-short-rsa": {"Host key"},
	"ssh.sshfp-mismatch":    {"Fingerprint (SSHFP)"},
}

// SeenIn is the rows of the report that settle this finding, by the labels
// they are drawn under; none for a rule nothing here speaks for.
func (f Finding) SeenIn() []string {
	return slices.Clone(seenIn[f.RuleID])
}

// SeenInRows is every rule's rows, a copy, for the tests outside this
// package that hold each label to a row its check draws.
func SeenInRows() map[string][]string {
	out := make(map[string][]string, len(seenIn))
	for id, rows := range seenIn {
		out[id] = slices.Clone(rows)
	}
	return out
}
