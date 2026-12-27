package policy

import "slices"

// Which requirements of the standards an auditor works from a finding
// touches.
//
// This is this project's own reading, and it says less than it may seem to. A
// finding that touches a requirement is something an assessor looking at that
// requirement would want to know. It is not a statement that the requirement is
// not met, since whether it applies, and what else meets it, is settled by a
// scope this program cannot see; and a requirement no finding touches is not a
// requirement that is met. So it grades nothing (R21), and it is printed where
// it is asked for: in the report an installation signs for an auditor
// (internal/audit).
//
// The words here are ours. PCI DSS and ISO/IEC 27001 are sold or licensed
// texts, and are named by number, with what the number is about in a line of
// our own; the number is what a reader looks up.

// Standard is one of the documents requirements are taken from.
type Standard struct {
	// ID names it in this file and in a report's data.
	ID string `json:"id"`

	// Name is what it is called, with the edition that was read.
	Name string `json:"name"`

	// Scope says whom it binds and to what, which decides whether any of its
	// requirements apply at all.
	Scope string `json:"scope"`
}

// Standards are the three, in the order they are printed.
var Standards = []Standard{
	{"pci-dss", "PCI DSS v4.0.1", "Applies to systems that store, process or transmit payment card data, and to those connected to them."},
	{"iso-27001", "ISO/IEC 27001:2022, Annex A", "A control applies where the organisation's own Statement of Applicability says it does."},
	{"nis2", "NIS2, Implementing Regulation (EU) 2024/2690, Annex", "Binds the providers its first article names, such as DNS, cloud, data centre, managed service and trust service providers. For anybody else under NIS2, Article 21 of Directive (EU) 2022/2555 sets the measures and this Annex shows what they are read to mean."},
}

// RequirementsRead is the day the numbers below were last checked. Against
// published lists of the requirements, their numbers and what each asks for,
// and not against the documents themselves: two of the three are sold or
// licensed, and the third could not be fetched where this was written. A
// report says so.
const RequirementsRead = "2026-12-27"

// Requirement is one numbered requirement of one standard.
type Requirement struct {
	Standard string `json:"standard"`
	Number   string `json:"number"`

	// About is what it is about, in our words.
	About string `json:"about"`
}

// The requirements named, each once.
var (
	pciServices  = Requirement{"pci-dss", "2.2.4", "Only the services, protocols and functions that are needed are enabled"}
	pciMisuse    = Requirement{"pci-dss", "2.2.6", "Security settings are set so that a system cannot be misused"}
	pciAdmin     = Requirement{"pci-dss", "2.2.7", "Administration over the network is encrypted with strong cryptography"}
	pciTransit   = Requirement{"pci-dss", "4.2.1", "Card numbers sent over open networks are protected by strong cryptography and valid certificates"}
	pciMessages  = Requirement{"pci-dss", "4.2.2", "Card numbers sent by e-mail and other messaging are protected by strong cryptography"}
	pciPhishing  = Requirement{"pci-dss", "5.4.1", "People are protected against phishing by automated means"}
	pciSoftware  = Requirement{"pci-dss", "6.2.4", "Your own software is written to withstand common attacks"}
	pciScripts   = Requirement{"pci-dss", "6.4.3", "Every script a payment page loads is authorised and its integrity assured"}
	pciPasswords = Requirement{"pci-dss", "8.3.2", "Passwords and other factors cannot be read on the way or where they are kept"}

	isoTransfer   = Requirement{"iso-27001", "A.5.14", "Information transfer"}
	isoSupply     = Requirement{"iso-27001", "A.5.21", "Security in the ICT supply chain"}
	isoRestrict   = Requirement{"iso-27001", "A.8.3", "Restricting access to information"}
	isoSource     = Requirement{"iso-27001", "A.8.4", "Access to source code"}
	isoAuth       = Requirement{"iso-27001", "A.8.5", "Secure authentication"}
	isoFlaws      = Requirement{"iso-27001", "A.8.8", "Management of technical vulnerabilities"}
	isoConfig     = Requirement{"iso-27001", "A.8.9", "Configuration management"}
	isoLeakage    = Requirement{"iso-27001", "A.8.12", "Prevention of data leakage"}
	isoRedundancy = Requirement{"iso-27001", "A.8.14", "Redundancy of information processing facilities"}
	isoNetworks   = Requirement{"iso-27001", "A.8.20", "Security of networks"}
	isoServices   = Requirement{"iso-27001", "A.8.21", "Security of network services"}
	isoCrypto     = Requirement{"iso-27001", "A.8.24", "Use of cryptography"}
	isoSoftware   = Requirement{"iso-27001", "A.8.26", "Security requirements of applications"}

	nisConfig      = Requirement{"nis2", "6.3.1", "Security settings of systems, services and networks are set down, applied and monitored"}
	nisPatches     = Requirement{"nis2", "6.6.1(a)", "Security patches are applied within a reasonable time"}
	nisNetwork     = Requirement{"nis2", "6.7.2(b)", "Internal networks are protected from access that is not authorised"}
	nisMail        = Requirement{"nis2", "6.7.2(k)", "Modern standards that secure e-mail are brought in by a plan"}
	nisDNS         = Requirement{"nis2", "6.7.2(l)", "Best practice for the security of the DNS is applied"}
	nisSoftware    = Requirement{"nis2", "6.9.2", "Malicious and unauthorised software is detected or prevented"}
	nisCrypto      = Requirement{"nis2", "9.2(a)", "The type and strength of cryptography fits what it protects, on the way and at rest"}
	nisCertificate = Requirement{"nis2", "9.2(c)(ii)", "Public key certificates are issued and obtained by a set method"}
	nisAdmin       = Requirement{"nis2", "11.4.2(c)", "Access to the systems of administration is authenticated and encrypted"}
	nisAuth        = Requirement{"nis2", "11.6.1", "Authentication is done by secure procedures and technologies"}
)

// What rules that say the same kind of thing touch.
var (
	touchEncryption  = []Requirement{pciTransit, isoCrypto, nisCrypto}
	touchCertificate = []Requirement{pciTransit, isoCrypto, nisCertificate}
	touchCookies     = []Requirement{pciSoftware, isoSoftware, nisConfig}
	touchOrigins     = []Requirement{pciSoftware, isoRestrict, isoSoftware, nisConfig}
	touchExposed     = []Requirement{pciMisuse, isoRestrict, isoLeakage, nisConfig}
	touchForgedMail  = []Requirement{pciPhishing, isoTransfer, nisMail}
	touchMailOnWay   = []Requirement{pciMessages, isoTransfer, isoCrypto, nisMail}
	touchPasswords   = []Requirement{pciPasswords, isoAuth, isoCrypto, nisAuth}
	touchDNS         = []Requirement{isoServices, nisDNS}
	touchDNSCrypto   = []Requirement{isoServices, isoCrypto, nisDNS}
	touchDNSStands   = []Requirement{isoRedundancy, isoServices, nisDNS}
	touchSSH         = []Requirement{pciAdmin, isoCrypto, nisCrypto, nisAdmin}
)

// touches is what each rule touches. A rule with no entry fails a test
// (TestEveryRuleSaysWhichRequirementsItTouches).
var touches = map[string][]Requirement{
	"version.ssl3":       touchEncryption,
	"version.deprecated": touchEncryption,
	"version.unknown":    touchEncryption,
	"version.no-tls13":   touchEncryption,

	"cipher.null":                 touchEncryption,
	"cipher.no-encryption":        touchEncryption,
	"cipher.anonymous":            touchEncryption,
	"cipher.export":               touchEncryption,
	"cipher.rc4":                  touchEncryption,
	"cipher.3des":                 touchEncryption,
	"cipher.des":                  touchEncryption,
	"cipher.md5":                  touchEncryption,
	"cipher.ffdhe":                touchEncryption,
	"cipher.no-forward-secrecy":   touchEncryption,
	"cipher.cbc":                  touchEncryption,
	"cipher.unrecognised":         touchEncryption,
	"cipher.not-current-practice": touchEncryption,

	"cert.expired":                          touchCertificate,
	"cert.expiring-soon":                    touchCertificate,
	"cert.not-yet-valid":                    touchCertificate,
	"cert.hostname-mismatch":                touchCertificate,
	"cert.chain-incomplete":                 touchCertificate,
	"cert.chain-untrusted":                  touchCertificate,
	"cert.self-signed":                      touchCertificate,
	"cert.no-san":                           touchCertificate,
	"cert.cn-not-in-san":                    touchCertificate,
	"cert.no-server-auth":                   touchCertificate,
	"cert.no-digital-signature":             touchCertificate,
	"cert.critical-extension-unrecognised":  touchCertificate,
	"cert.key-algorithm-unrecognised":       touchCertificate,
	"cert.signature-algorithm-unrecognised": touchCertificate,
	"cert.validity-too-long":                touchCertificate,
	"cert.wildcard-shape":                   touchCertificate,
	"cert.revoked":                          touchCertificate,
	"cert.revocation-unknown":               touchCertificate,
	"cert.must-staple-not-stapled":          touchCertificate,
	"cert.staple-unverifiable":              touchCertificate,
	"cert.leaf-is-ca":                       touchCertificate,
	"cert.key-usage-cert-sign":              touchCertificate,
	"cert.rsa-key-too-small":                touchEncryption,
	"cert.ec-key-too-small":                 touchEncryption,
	"cert.roca":                             {pciTransit, isoFlaws, isoCrypto, nisPatches, nisCrypto},
	"cert.signature-md5":                    touchEncryption,
	"cert.signature-sha1":                   touchEncryption,
	"cert.serial-entropy":                   touchCertificate,

	"chain.expired":                          touchCertificate,
	"chain.expiring-soon":                    touchCertificate,
	"chain.not-yet-valid":                    touchCertificate,
	"chain.critical-extension-unrecognised":  touchCertificate,
	"chain.key-algorithm-unrecognised":       touchCertificate,
	"chain.signature-algorithm-unrecognised": touchCertificate,
	"chain.rsa-key-too-small":                touchEncryption,
	"chain.ec-key-too-small":                 touchEncryption,
	"chain.roca":                             {pciTransit, isoFlaws, isoCrypto, nisPatches, nisCrypto},
	"chain.signature-md5":                    touchEncryption,
	"chain.signature-sha1":                   touchEncryption,

	"reach.plaintext-served":         touchEncryption,
	"reach.plaintext-not-redirected": touchEncryption,
	"reach.redirect-via-plaintext":   touchEncryption,
	"reach.never-reaches-tls":        touchEncryption,
	"reach.downgrades-to-plaintext":  touchEncryption,

	"hsts.absent":              touchEncryption,
	"hsts.disabled":            touchEncryption,
	"hsts.short-max-age":       touchEncryption,
	"hsts.unparseable":         touchEncryption,
	"hsts.plaintext-only":      touchEncryption,
	"hsts.preload-ineffective": touchEncryption,

	"cookie.no-secure-over-tls":           touchCookies,
	"cookie.host-prefix-broken":           touchCookies,
	"cookie.secure-prefix-broken":         touchCookies,
	"cookie.samesite-none-without-secure": touchCookies,

	"content.mixed-blocked":                  touchEncryption,
	"content.form-posts-in-the-clear":        touchEncryption,
	"content.script-from-polyfill-io":        {pciScripts, isoSupply, nisSoftware},
	"headers.cors-trusts-any-origin":         touchOrigins,
	"headers.cors-wildcard-with-credentials": touchOrigins,

	"web.exposed-source":      {pciMisuse, isoSource, isoLeakage, nisConfig},
	"web.exposed-secrets":     touchExposed,
	"web.exposed-diagnostics": touchExposed,
	"web.exposed-listing":     touchExposed,
	"exposure.service-open":   {pciServices, isoNetworks, nisNetwork},

	"mail.spf-allows-everybody":       touchForgedMail,
	"mail.spf-duplicate":              touchForgedMail,
	"mail.spf-lookup-limit":           touchForgedMail,
	"mail.spf-void-lookups":           touchForgedMail,
	"mail.dmarc-absent":               touchForgedMail,
	"mail.dmarc-no-policy":            touchForgedMail,
	"mail.dmarc-not-enforcing":        touchForgedMail,
	"mail.dmarc-duplicate":            touchForgedMail,
	"mail.dmarc-reports-unauthorised": touchForgedMail,
	"mail.dkim-weak-key":              {pciPhishing, isoTransfer, isoCrypto, nisMail},

	"mail.exchanger-no-starttls":          touchMailOnWay,
	"mail.exchanger-legacy-tls":           touchMailOnWay,
	"mail.exchanger-only-legacy-tls":      touchMailOnWay,
	"mail.mta-sts-policy-invalid":         touchMailOnWay,
	"mail.mta-sts-uncovered-exchanger":    touchMailOnWay,
	"mail.mta-sts-exchanger-fails-policy": touchMailOnWay,
	"mail.dane-exchanger-fails-binding":   touchMailOnWay,
	"mail.exchanger-is-an-alias":          {isoConfig, nisConfig, nisDNS},
	"mail.exchanger-auth-in-clear":        touchPasswords,
	"mail.open-relay":                     {pciMisuse, isoServices, nisConfig, nisMail},

	"mail.client-port-no-encryption":     touchPasswords,
	"mail.client-port-only-legacy-tls":   touchPasswords,
	"mail.client-port-certificate":       touchPasswords,
	"mail.client-port-password-in-clear": touchPasswords,

	"dns.unsigned":                      touchDNSCrypto,
	"dns.dnssec-weak-algorithm":         touchDNSCrypto,
	"dns.dnssec-retired-algorithm":      touchDNSCrypto,
	"dns.dnssec-sha1-digest":            touchDNSCrypto,
	"dns.dnssec-chain-broken":           touchDNSCrypto,
	"dns.dnssec-no-keys":                touchDNSCrypto,
	"dns.dnssec-signature-invalid":      touchDNSCrypto,
	"dns.signature-expired":             touchDNSCrypto,
	"dns.nsec3-iterations":              touchDNSCrypto,
	"dns.registration-expired":          touchDNS,
	"dns.one-name-server":               touchDNSStands,
	"dns.name-servers-one-network":      touchDNSStands,
	"dns.name-server-not-authoritative": touchDNS,
	"dns.name-server-without-address":   touchDNS,
	"dns.name-server-is-an-alias":       touchDNS,
	"dns.parent-and-zone-disagree":      touchDNS,
	"dns.glue-does-not-match":           touchDNS,
	"dns.alias-at-zone-apex":            touchDNS,
	"dns.name-server-offers-recursion":  {pciServices, isoServices, nisDNS},

	"ssh.no-authentication": {pciAdmin, isoAuth, nisAdmin, nisAuth},
	"ssh.kex-disallowed":    touchSSH,
	"ssh.kex-deprecated":    touchSSH,
	"ssh.cipher-none":       touchSSH,
	"ssh.mac-none":          touchSSH,
	"ssh.cipher-rc4":        touchSSH,
	"ssh.cipher-3des":       touchSSH,
	"ssh.cipher-des":        touchSSH,
	"ssh.cipher-cbc":        touchSSH,
	"ssh.terrapin":          {pciAdmin, isoFlaws, isoCrypto, nisPatches, nisAdmin},
	"ssh.hostkey-sha1":      touchSSH,
	"ssh.hostkey-dsa":       touchSSH,
	"ssh.hostkey-short-rsa": touchSSH,
	"ssh.sshfp-mismatch":    {pciAdmin, isoServices, nisDNS, nisAdmin},
}

// Touches is what a rule touches, in the order of Standards, or nothing for a
// rule this build does not know: a kept report may carry one that was renamed
// since, and nothing is guessed for it.
func Touches(ruleID string) []Requirement { return slices.Clone(touches[ruleID]) }

// Requirements are all that any rule touches, by standard in the order of
// Standards, each once and by number.
func Requirements() []Requirement { return slices.Clone(named) }

// named is every requirement above, in order.
var named = []Requirement{
	pciServices, pciMisuse, pciAdmin, pciTransit, pciMessages, pciPhishing, pciSoftware, pciScripts, pciPasswords,
	isoTransfer, isoSupply, isoRestrict, isoSource, isoAuth, isoFlaws, isoConfig, isoLeakage, isoRedundancy,
	isoNetworks, isoServices, isoCrypto, isoSoftware,
	nisConfig, nisPatches, nisNetwork, nisMail, nisDNS, nisSoftware, nisCrypto, nisCertificate, nisAdmin, nisAuth,
}
