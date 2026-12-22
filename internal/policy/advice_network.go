package policy

// How to fix a finding on the operator's own network.
//
// The advice beside this file was written for a site on the internet: get a
// certificate from a public authority, with certbot. For a host on somebody's
// own network that is wrong twice over. A public authority cannot sign for a
// name that exists only there, and for a name it can sign, the certificate
// goes into the public transparency logs, so following the advice would
// publish the one thing a check from the network takes care never to let out.
// Until v0.49.2 a report from the network gave it all the same.
//
// So a finding made from the network is marked as one, and where the public
// fix names a public authority, or asks for something public, this table has
// the fix for the network in its place. A rule not in it has one fix that is
// right in both. Transport and Reach mark their findings; SSH does not, since
// none of its fixes differ, and a rule of its own added here needs it to.

// FromYourNetwork marks findings as made from the operator's own network, so
// that each carries the fix for a host there. In place, since a report's
// findings are its own.
func FromYourNetwork(findings []Finding) {
	for i := range findings {
		findings[i].network = true
	}
}

// ownAuthorityRequest is the one example every fix that needs a certificate
// signed gives: a key made on the host, and a request for the authority to
// sign. It names no product, because the authority is the operator's.
var ownAuthorityRequest = []Example{
	{"OpenSSL, on the host", "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\\n" +
		"  -keyout server.key -out server.csr \\\n" +
		"  -subj \"/CN={domain}\" -addext \"subjectAltName=DNS:{domain}\""},
}

const (
	// ownAuthorityOnly says why the usual answer is not given.
	ownAuthorityOnly = " A public authority is not the answer here: it cannot sign for a name that exists only " +
		"on your network, and the names it does sign for are published in the transparency logs."

	// ownAuthoritySigns says what to do with the request the example makes.
	ownAuthoritySigns = " Make the key and the request on the host, as below, and give the authority the request " +
		"alone: the key never has to leave. For a host known by its address, write IP: in place of DNS:."
)

// Fixes for the network shared by several rules.
var (
	fixNetworkNew = &Fix{
		Steps: "Get a new certificate from your own certificate authority, with a fresh key: ECDSA P-256, or RSA " +
			"of at least 2048 bits. Install it with the certificates between it and your authority, and take the " +
			"old one out of service." + ownAuthoritySigns + ownAuthorityOnly,
		Examples: ownAuthorityRequest,
	}
	fixNetworkReissue = &Fix{
		Steps: "Have the authority that issued this certificate issue another without the fault above. Where the " +
			"authority is your own, correct the profile or template it issues from as well, or the next " +
			"certificate will carry the same fault." + ownAuthoritySigns,
		Examples: ownAuthorityRequest,
	}
	fixNetworkRenew = &Fix{
		Steps: "Renew the certificate now with the authority that issued it, then find out why it was not renewed " +
			"on its own: an automated renewal that has stopped will stop again, and one done by hand is " +
			"forgotten again.",
	}
	fixNetworkRevoked = &Fix{
		Steps: "Replace the certificate now with a new one and a new key, from the authority that issued it, and " +
			"ask why it no longer vouches for this one: a certificate is revoked when its key may have been " +
			"exposed." + ownAuthoritySigns,
		Examples: ownAuthorityRequest,
	}
	fixNetworkChain = &Fix{
		Steps: "The problem is in a certificate the authority signs with, not in the host's own. Where the " +
			"authority is yours, make its signing certificate again with a current key and signature, issue the " +
			"hosts' certificates under it, and give the new one to your clients and to Porch. Otherwise install " +
			"the chain the authority publishes today.",
	}
)

// advisedFromNetwork is the fix a rule has on the operator's own network,
// where it is not the one advised gives.
var advisedFromNetwork = map[string]*Fix{
	"cert.chain-untrusted": {
		Steps: "If your own authority issued this certificate, give Porch that authority's certificate, under " +
			"This installation, Checks from your network, and check again. If Porch has it already, make sure " +
			"it is the one that signed, and that the host sends every certificate between the two. If " +
			"somebody else issued it, get one for this host from your authority." + ownAuthoritySigns + ownAuthorityOnly,
		Examples: ownAuthorityRequest,
	},
	"cert.self-signed": {
		Steps: "Get a certificate for this host from your own certificate authority, and have the machines on your " +
			"network trust that authority: one decision, in place of one for every host on every machine." +
			ownAuthoritySigns + ownAuthorityOnly,
		Examples: ownAuthorityRequest,
	},
	"cert.hostname-mismatch": {
		Steps: "Serve a certificate that names this host as people reach it: each name, and each address where they " +
			"use one, has to be in the certificate, or covered by a wildcard one level down." + ownAuthoritySigns,
		Examples: ownAuthorityRequest,
	},
	"cert.chain-incomplete": {
		Steps: "Serve the certificate together with every certificate between it and your authority, in one file, " +
			"the host's own first. The authority's own certificate is not sent: clients are given it.",
		Examples: []Example{
			{"nginx", "ssl_certificate     /etc/ssl/{domain}/fullchain.pem;\nssl_certificate_key /etc/ssl/{domain}/server.key;"},
			{"Apache", "SSLCertificateFile    /etc/ssl/{domain}/fullchain.pem\nSSLCertificateKeyFile /etc/ssl/{domain}/server.key"},
		},
	},

	"cert.expired":       fixNetworkRenew,
	"cert.expiring-soon": fixNetworkRenew,

	"cert.key-algorithm-unrecognised": fixNetworkNew,
	"cert.rsa-key-too-small":          fixNetworkNew,
	"cert.ec-key-too-small":           fixNetworkNew,
	"cert.roca":                       fixNetworkNew,

	"cert.no-san":                           fixNetworkReissue,
	"cert.cn-not-in-san":                    fixNetworkReissue,
	"cert.no-server-auth":                   fixNetworkReissue,
	"cert.no-digital-signature":             fixNetworkReissue,
	"cert.critical-extension-unrecognised":  fixNetworkReissue,
	"cert.signature-algorithm-unrecognised": fixNetworkReissue,
	"cert.validity-too-long":                fixNetworkReissue,
	"cert.wildcard-shape":                   fixNetworkReissue,
	"cert.signature-md5":                    fixNetworkReissue,
	"cert.signature-sha1":                   fixNetworkReissue,
	"cert.serial-entropy":                   fixNetworkReissue,
	"cert.leaf-is-ca":                       fixNetworkReissue,
	"cert.key-usage-cert-sign":              fixNetworkReissue,

	"cert.revoked":            fixNetworkRevoked,
	"cert.revocation-unknown": fixNetworkRevoked,

	"chain.expired":                          fixNetworkChain,
	"chain.expiring-soon":                    fixNetworkChain,
	"chain.not-yet-valid":                    fixNetworkChain,
	"chain.critical-extension-unrecognised":  fixNetworkChain,
	"chain.key-algorithm-unrecognised":       fixNetworkChain,
	"chain.signature-algorithm-unrecognised": fixNetworkChain,
	"chain.rsa-key-too-small":                fixNetworkChain,
	"chain.ec-key-too-small":                 fixNetworkChain,
	"chain.roca":                             fixNetworkChain,
	"chain.signature-md5":                    fixNetworkChain,
	"chain.signature-sha1":                   fixNetworkChain,

	// The list is public and compiled into browsers, so meeting its
	// requirements is a step towards publishing the domain.
	"hsts.preload-ineffective": {
		Steps: "Remove the word preload from the header. It asks for the domain to be put in a public list built " +
			"into browsers, and a host on your own network needs only the header itself.",
		Examples: []Example{
			{"nginx", "add_header Strict-Transport-Security \"max-age=63072000\" always;"},
			{"Apache", "Header always set Strict-Transport-Security \"max-age=63072000\""},
			{"Caddy", "header Strict-Transport-Security \"max-age=63072000\""},
		},
	},
}
