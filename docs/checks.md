# How the checks work

Porch has five graded checks, an inventory of your names, and a look for names
that pass for yours. Each reads what a server already
shows to anyone. Nothing is guessed, no exploit is sent, no password is tried, and
private, loopback, link-local and reserved addresses are refused, except a host
on an installation's own network that internal mode admits
([From your network](#from-your-network)). Loopback and link-local addresses
are always refused.

Where an answer is held somewhere else, Porch asks the source that holds it,
directly from the machine it runs on, and only about a domain it was shown
control of: Cert Spotter for logged certificates, a certificate's own
authority for revocation. No service in between learns what is checked.

## Reading a report

- **Five questions** follow what to fix on a report of more than one check: can someone send
  mail as you, can someone pass for you, is anything broken or about to
  break, is what travels to and from you protected, and can strangers reach
  what they should not. Every rule answers one of them; the answer is the
  worst finding among its answers. A question no chosen check reads says
  *Not checked*, and one its checks could not measure *Not established*,
  never *No*. A check that measured part of what it reads answers what it
  measured: a mail check that cannot reach port 25 still says whether
  someone can send mail as you. On an installation, **Overview** answers
  them for every proven domain, from the newest reports it kept.
- **How to fix** is under every finding: what to do, and configuration for
  the servers and records it applies to, with your domain in it. The page
  never writes it to your clipboard: select it and copy it yourself.
- **Fix first** is the findings, graded, worst first, straight under the
  report's head, with a link to the first. Each names a rule and the standard
  behind it, and says where it was seen: the rows of the report that settle
  it, each a link to its row, in the same words the command line prints. The
  worst finding sets the verdict.
- **Check again**, under a finding on a report the page just made, runs the
  check that finding came from again, and only that check, for the same name,
  then says whether the finding is still there. A rule cannot be asked on its
  own, so the button names the check it runs. It sends what that check always
  sends, and spends from the same budget; on an installation the new report
  is kept, as any is. A kept report, in History or on the Overview, has no
  such button: the check's own page runs it again.
- **Observed** facts are not graded, because no standard sets a line.
- **Not established** is what this scan could not settle. It never means
  "nothing was there".
- A host that answered nothing is *ungraded*, not *weak*. *Strong* needs a
  complete scan.
- **Limits** below are true of every scan of a check, so reports link here
  instead of repeating them.

## TLS

**Sends:** TLS handshakes at each version and for each accepted cipher suite,
each closed when the handshake ends, and one more at TLS 1.3 that offers only
the four post-quantum groups ([post-quantum.md](post-quantum.md)). On port 443,
where the name's HTTPS record carries an ECH key, one more: the TLS 1.3
handshake a browser makes with that key (RFC 9849). Where the server declines
it, one more again, naming the key's public name, as a browser's outer hello
does. No HTTP request.

On port 443, also one QUIC handshake over UDP, at the first address TLS over TCP
answered at: the way a browser that has been told of HTTP/3 comes in (RFC 9114,
RFC 9001). Up to three copies of the hello are sent where nothing comes back. The
handshake is finished and the connection closed, with no request and no stream.
What the server chose as a key exchange, and whether it presented the certificate
it presents over TCP, is reported. A certificate met only there is graded by every
rule that grades the others, since a browser is given it. HTTP/3 itself is not
graded, and no answer is said as no answer from here: a network that drops UDP and
a server that does not offer HTTP/3 look the same. A server that chooses ChaCha20
for the handshake is said to answer and not read: Go's standard library keeps that
cipher to itself.

**Connects to:** twenty-one ports of services that should never face the
internet — FTP, Telnet, NetBIOS, SMB, rsync, Microsoft SQL Server, Oracle,
NFS, the Docker API, etcd, MySQL, Remote Desktop, PostgreSQL, VNC, CouchDB,
WinRM, Redis, Elasticsearch, the Kubernetes kubelet, Memcached and MongoDB — at
the first IPv4 and first IPv6 address the handshakes reached. One connection
each, closed as soon as it opens; nothing is sent. Each port is listed in the
report with what came back. One that refuses or stays silent is listed as *no
answer from here*, never as closed: a firewall that drops is doing its job,
and a network between here and the host may have dropped it instead. A host's
own intrusion detection may notice twenty-one connections in two seconds.

**Also asks:** the certificate authority for its revocation list, and its
responder whether this certificate was revoked where the certificate names
one; and Cert Spotter which certificates are logged for the name. A list is
believed only where the certificate that issued this one signed it and is
certified to sign lists (RFC 10007); where it is not, the list is not fetched
and revocation is not established. Set
`CERTSPOTTER_TOKEN` to an SSLMate API key for more than the anonymous rate.

**And asks the authority when to renew:** a certificate from Let's Encrypt or
Google Trust Services is asked about at the authority's own ACME service
(RFC 9773), by its issuer's key and its serial, as an ACME client asks. The
answer is a few days: ahead, due now, or gone by. An authority that is about to
revoke certificates moves theirs into the past first, so this is where that
shows while the certificate still works; it is also where a renewal that has
stopped working shows weeks before the certificate runs out. Reported and not
graded, and Watch counts one that has gone by. The certificates of other
authorities are reported as not asked about, and an expired one is not asked
about at all.

**Grades:** protocol versions, cipher suites, the certificate and its chain,
revocation, and certificate transparency. A server that declines TLS 1.3 is
weak; one whose TLS 1.3 handshake did not finish is not graded strong. Any of
the services above that answers is weak, unless every port on the list
answers at that address: something there completes every connection, and
which services are behind it is not established, so none is graded.

**Reports, not graded:**

- whether the server accepts a post-quantum key exchange, and which group it
  took;
- on port 443, the name's HTTPS record (RFC 9460), read through the resolver:
  the protocols it names, its port, and whether it carries an ECH key;
- whether the server takes that key, which hides the name a visitor asks for
  from whoever is on the path (RFC 9849).

A declined key is said for what it costs. Declined with a key of the
server's own, every browser that uses ECH makes a second handshake. Declined
with none, the name travels in the clear. Declined behind a certificate that
does not name the key's public name, a browser that uses ECH cannot connect
at all (RFC 9848 §4); that is said only of a certificate that was read, and
where the second handshake did not complete, the line says so instead. A key
published for another host or port is not followed: a browser goes there,
and a handshake here would answer for a server the record does not name. No
document the rules follow requires either the record or the key.

### Obsolete suites

Go cannot offer these, so each family is offered in a hello Porch writes
itself. *Refused* means the server accepted none of them.

- **Export-grade:** 40- and 56-bit keys from 1990s export rules (FREAK, Logjam).
- **NULL, no encryption:** the server is authenticated, nothing is encrypted.
- **Finite-field DHE:** classic Diffie-Hellman; RFC 10015 prohibits these in
  TLS 1.2.
- **Anonymous, no certificate:** anyone on the path can pose as the server.
- **Downgrade signal:** a hello with `TLS_FALLBACK_SCSV` (RFC 7507).
  *Honoured* means the server refused to be pushed to an older version.

SSL 3.0 is asked the same way and shown in the version table.

### Limits

- **Only the first hop was measured.** The endpoint that answered was measured; behind a CDN, proxy or load balancer, the server behind it is not visible. A name with several addresses was measured at one, with one handshake to each other from the internet and none from your own network.
- **Only the suites this client can offer were offered.** Suites were enumerated among those Go's TLS stack implements. SSL 3.0 and the export-grade, NULL, finite-field DHE and anonymous families were asked with a hand-written hello, which shows whether any suite of a family is accepted, not every one. SSLv2 is not covered, and a refused version may only share no suite with this client.
- **TLS 1.3 suites are asked from the registry.** Each TLS 1.3 suite in the IANA registry is asked with a hand-written hello, because Go cannot choose among them; suites outside the registry are not asked. Where that hello is answered differently, only the negotiated suite is listed and the report says so.
- **The verdict rests on one root store.** Trust is checked against one root store, and the verdict rests on that store: on Linux and other unix systems, the store of the machine that ran this scan; on Windows and macOS, the copy of Microsoft's or Apple's store this build carries. Mozilla, Chrome, Microsoft and Apple are compared from dated copies of their stores: which roots they include and Mozilla's distrust dates are applied, and other conditions are named, not applied.
- **Revocation is what the authority publishes.** A stapled response is read, the authority's revocation list is fetched, and its responder is asked where the certificate names one. A certificate that names neither a list nor a responder cannot be checked for revocation by anyone.
- **Transparency receipts are checked against one browser's log list.** Receipts are checked against Chrome's log list as of the date in the report, and counted as Chrome's policy counts them. A receipt from a log the list does not name cannot be checked, and other browsers count by rules of their own.

## Web

Every request carries the user agent `porch/1 (+https://porch.denyfirst.dev/privacy#stopping)`.

**Sends:**

- `GET /` over HTTPS and over HTTP, following up to five redirects your server
  names. A redirect to another scheme, or to a host the copy may not reach, is
  not followed.
- The last page reached over HTTPS once more, with
  `Origin: https://porch-cors-check.invalid` and nothing else changed, to see
  whether it trusts a site it cannot know (CORS). Its answer is not followed and
  its body is not read.
- `GET /.well-known/security.txt` (RFC 9116), read only where it comes back as
  `text/plain`, as the RFC requires: a page that answers there is not the file.
- `GET /` on the other form of the name, with or without `www.`. Its answer is
  not followed.
- One TLS handshake to the site's IPv6 address, if it publishes one, with no
  request over it.

Ports 80 and 443 only. No other path or name is tried.

**Also asks for** eleven files that should never be served, each one GET over
HTTPS with no redirect followed and at most 4 KB read: `/.git/HEAD`,
`/.git/config`, `/.svn/wc.db`, `/.env`, `/.aws/credentials`,
`/wp-config.php.bak`, `/.htpasswd`, `/server-status`, `/phpinfo.php`,
`/actuator/env` and `/.DS_Store`. A file counts as served only if what comes
back is what that file looks like, so a site that answers every path with a
page of its own has nothing exposed. What a file held is never kept: the
report names the path and what it is.

**Also asks:** hstspreload.org whether the host is on the HSTS preload list
that Chrome keeps and other browsers build from. Reported, not graded.

**Reads the page** only of a domain proven to the copy asking (or for its own
operator), once, up to one megabyte. From it, only whether a content policy is
declared in the head, what that policy allows for scripts, and the host names of
anything loaded over HTTP or from another host are kept; the policy's own text
is read and not kept. In the page's own scripts only an address at a service on
a list Porch carries is looked for (`internal/services`), and only that host is
kept. Only graded headers are kept. Cookies are kept by name and
attributes, never by value. From `Server`, `X-Powered-By`, `X-AspNet-Version`
and `X-AspNetMvc-Version`, only the software's name and whether a version came
with it are kept, never the version; reported, not graded.

**Grades:** how the site is reached over HTTPS, redirects, HSTS, cookies, mixed
content, a script from polyfill.io, a few headers, a page that trusts any origin
with credentials, and any of the files above that is served. The HSTS policy graded is the one from the last
HTTPS hop; one lasting less than six months is weak, the minimum in Mozilla's
web security guidelines.

**Reports, not graded: who else is on the page.** Every host other than the
page's own that its markup loads from, each with what the page gets there, a
script, a stylesheet, a frame, a font, an image, a form that posts to it or a
connection opened ahead, and what that lets it do. A script from another host
runs with the page's own authority, and every one of them learns each visitor's
IP address. Where the host belongs to a service on Porch's list, the report
names it and what it is for; the list is in the binary and nobody is asked. A
service that the page's own script names in an address is listed too, as one
that can be loaded: most tags are put on a page that way, and only a browser can
tell whether one is. A script whose `type` keeps a browser from running it, as
tools that wait for consent write it, is not on the page. A name under the same
domain is another host. The hosts with code in the page are compared with every
kept report by [Watch](self-host.md#watch), and between two reports in History.

**Also reported:** what the Content-Security-Policy leaves open for
scripts, as a browser applies it (CSP Level 3). Every enforced policy counts,
from each header and each `<meta>` in the page's head, and a script runs only
where all of them allow it. The report says whether any inline script runs
(`'unsafe-inline'` with no nonce, hash or `'strict-dynamic'` beside it, which
browsers would otherwise ignore), whether a script from any address loads
(`*`, `https:`, `http:`, `data:` or a host of `*`, unless `'strict-dynamic'` is
set), whether `eval` is allowed, and whether scripts held by nonce have no
`base-uri` to stop an injected `<base>` moving them. Open is said only where
every policy that applies was read; where the page was not read, the line says
it reads the headers alone. A policy with a control character in it counts as
not read, because browsers do not agree on what is left of one. Not graded,
because a site that sends no policy is not graded either, and a grade would
mark a site worse for adding one. Whether a listed host serves something an
attacker can steer is not established, and not guessed at; `object-src` is not
read, since current browsers run no plugins.

### Limits

- **Only the root was asked.** Only the root of the site was requested. Another page may send different headers and load different things.
- **No browser ran here.** Nothing was executed: what a page loads was read from its markup, so anything a script fetches later was not seen, and whether a declared policy is enforced only a browser can tell.
- **One answer, from one machine, at one moment.** A name served by several machines can answer the next visitor differently. This is what one address said once.

## Mail

**Reads, through the resolver:** SPF and everything it includes, DMARC, MX,
MTA-STS, TLS-RPT, DANE for each mail server, and DKIM keys. A DKIM key lives at
`<selector>._domainkey`, and DNS cannot list what is under a name, so only the
selectors you name and those common providers document are read. Your selector
is the `s=` tag in the `DKIM-Signature` header of any mail you sent. Up to
sixteen. And whether each mail server (up to eight) has an IPv6 address, which
is reported and not graded.

**Connects to:** the MTA-STS policy file, if announced, and each mail server
(up to eight) on port 25, asked whether it offers STARTTLS. A server that
negotiates TLS 1.2 or 1.3 is asked once more, in a second short conversation,
whether it still accepts TLS 1.1 or older: one hello offering nothing newer,
the first record of the answer read, no handshake completed. Only for a domain
proven to the copy asking, or where only its operator can use it. From each
greeting, only which mail server it names, from a fixed list, and whether a
version came with it are kept; the greeting itself is not. The group each
encrypted connection's key was agreed over is kept too: the conversation offers
the hybrid post-quantum groups first, as a modern sender does, so it shows
whether the server takes one. Reported, not graded
([post-quantum.md](post-quantum.md)). From the reply to EHLO, which comes
before encryption, which sign-in mechanisms the server offers at that point:
nothing more is asked for it, and no sign-in is ever attempted.

**Also connects to** the six ports people's mail programs use, at the domain's
own mail servers: 465 and 587 to send, 993 and 143 for IMAP, 995 and 110 for
POP3. One connection each. On 465, 993 and 995 a TLS handshake, the greeting and
a goodbye. On 587, 143 and 110 the greeting, the question what the server offers
(EHLO, CAPABILITY, CAPA), encryption where it is offered, and a goodbye. No user
name, no password and no sign-in is sent. Its own servers are the exchangers and
the hosts its service records name (RFC 6186; six more lookups), and of those
only up to four that are inside the domain and not behind an alias: the rest are
a provider's, are not asked, and are named as not asked. No name is guessed, and
no other port is tried.

Dovecot logs each as `Aborted login by logging out (no auth attempts)`, and
Postfix as a connect and a disconnect. fail2ban's `dovecot` filter does not count
them in its default mode; its `aggressive` mode counts connections with no
sign-in.

**Grades** what a standard calls an error or a published guide says to do:
two SPF records, more than ten SPF lookups, `+all`, two DMARC records, no DMARC
record covering the domain, `p=none` (weak: it asks receivers for nothing; a
record with no `p=` is read as `p=none`, as RFC 9989 reads it, and so is one
whose `p=` names no policy but whose `rua=` names an address reports can go to), an
unusable MTA-STS policy, a mail server that offers no STARTTLS (weak), and a
mail server still speaking TLS 1.0 or 1.1, which RFC 8996 retired (weak where it
also speaks TLS 1.2 or 1.3, because a sender refused there falls back to plain
text; insecure where it speaks nothing newer), and a mail server that offers a
password sign-in before encryption (weak: PLAIN or LOGIN, or XOAUTH2 or
OAUTHBEARER, which carry a token, offered with AUTH before STARTTLS; RFC 4954
says a server should not permit a plaintext password mechanism on a connection
not protected from snooping). On the ports mail programs use, by RFC 8314: no
encryption, or nothing newer than TLS 1.1 (insecure); a certificate that does not
verify or does not name the server, or a password taken before encryption (weak).
Which of those ports are open is not graded. A name with no DMARC record of
its own is read under the nearest one above it, up to the top-level domain, as
receivers read it; so is a name with more than one, whose records receivers
discard (RFC 9989), and the duplicates are still graded. A domain
whose mail servers were not all reached is not graded strong. `~all` and the
choice of MTA-STS or DANE are observed, not graded, and so are the other
mechanisms a server offers before encryption, such as CRAM-MD5 or SCRAM, which
send no password as written.

**Offers, for a domain that sends no mail,** the three records that say so: a
null MX (RFC 7505), an SPF record that lets nobody send and a DMARC policy of
`p=reject`, each marked as there or missing, and the missing ones ready to
publish. Without them a name nobody uses can be put on anybody's mail. They
refuse all mail in the domain's name, so they are offered only where nothing
published says it uses any: no mail server, no server SPF lets send, no signing
key at the selectors asked, and an answer to each of those questions. Whether the
domain sends mail is not something DNS says, and the report says so. Not graded:
what is missing is graded by the rules above.

A mail server allows itself what it allows nobody else: Postfix forwards what
comes from its own address, and Dovecot takes a password there in the clear. So
where Porch runs on the mail server itself, whether it relays and whether it
takes a password before encryption are not established, and the report says so.

Many mail servers refuse an address with no reverse DNS name. Give yours one
and pass it with `-helo`. A blocked outbound port 25 is reported as such.

### Limits

- **No message was sent.** No message was sent: there is no DATA, so nothing is delivered or queued. An exchanger inside the domain is asked whether it would relay for a domain it does not serve, with an address that cannot exist (RFC 2606), and reset before any message; an exchanger run by somebody else is never asked. DANE is checked only against presented certificates, DNSSEC is the resolver's word, and DKIM is read only under the selectors given.

## DNS

**Reads, through the resolver:** `A`, `AAAA`, `CNAME`, `NS` and their
addresses, `SOA`, `TXT`, `DS` and `DNSKEY`. Whether the name and its name
servers have IPv6 addresses is said in one line, and not graded: RFC 3901 asks
only that a zone stay reachable over IPv4.

**Grades** only what stops a resolver: fewer than two name servers or all on
one network, a name server that resolves to nothing, a parent that hands out
different servers or stale glue, a broken DNSSEC chain, a signature at the
top of the zone that does not verify with the zone's own keys or has expired,
an alias at the top of a zone, an unsigned zone (weak: nothing lets a
resolver tell its answers from forged ones), and a signing algorithm RFC 9904
says must not be used (insecure) or does not recommend: RSASHA1,
RSASHA1-NSEC3-SHA1 and RSASHA512 (weak). Serial, timers, an open zone
transfer and the software a name server says it runs are reported, not graded.
A zone whose
delegation or signing could not be read is not graded strong.

If the name is an alias whose target no longer exists, whoever claims the
target next can answer for your name. This is reported, not graded.

**Also asks:** the registry that holds the domain, over RDAP (RFC 9083), for
its registration: the registrar, when it runs out, and whether it is locked
against transfer. Which registry that is comes from IANA's list, read whole,
so IANA learns no domain. The registry is asked about the registered domain
first and a longer name only if it holds no shorter one. Reported, and graded
only once the registration has run out (insecure: anybody can register the
name once the grace periods end).

**And asks** RIPEstat, run by RIPE NCC, whether the routes to the name's
addresses and its name servers' are signed with RPKI (RFC 6811): valid,
invalid, or not signed. Up to eight addresses. Reported, not graded: the
route is the hosting provider's to sign.

### Limits

- **Everything here came from one resolver.** Most answers came from this installation's resolver. Five questions go directly to name servers over TCP port 53: whether each answers for the zone, whether each allows a zone transfer, which servers a parent server hands out, and, of a server inside the domain and never a provider's, whether it answers for other domains and which software it runs. The transfer is closed before any record is read. The software is asked for as version.bind, and the report keeps the product and whether a version came with it, never the version. The DNSSEC chain is checked by comparing key digests with the parent's, and the signatures over the zone's keys and over the record at the top of the zone are verified here with those keys; signatures on other records are the resolver's word. Where the resolver fails those three questions, they are asked once more with checking disabled, so what is wrong can be said. Where it passes the keys and that record on without their signatures, one of the zone's own servers is asked for both.

## SSH

**Connects to:** port 22 of the name you give, at the first address that
answers, through the same guard as every other connection: one connection.
On it Porch sends its identification line,
`SSH-2.0-porch_1 +https://porch.denyfirst.dev/privacy#stopping`. Once the
server has sent its own lists, it sends a list naming one key exchange and
one host key type it can check, and its half of that exchange. The server's
reply carries its host key, signed over the exchange. Porch checks the
signature and leaves with a disconnect. No user name, no authentication
request and nothing encrypted is sent, unless you choose the question below. Where the server offers nothing Porch
can run, no list is sent, so the server logs no failed negotiation.

OpenSSH logs three lines for it: the connection, a disconnect with code 11,
and `Disconnected from … [preauth]`. fail2ban's `sshd` filter counts none of
them in its default mode. In its `ddos` and `aggressive` modes the last line
counts once, as it does for every connection that does not log in,
`ssh-keyscan`'s included.

**Also asks:** the resolver, for the name's SSHFP records (RFC 4255), which
are compared with the key read.

**Asks only where you choose it, for that check:** which ways of signing in the
server takes. On the page it is a switch that is off each time the page opens,
on the command line `-ssh-sign-in`, and Watch never does it. On the same
connection Porch then goes on to encrypt, with AES from Go's standard library,
and sends one request to sign in as the user `porch-check` with the method
`none` (RFC 4252, section 5.2): no password and no key. The server answers with
the ways it takes, and Porch leaves. The user is a name no server has, so no
account is asked about; the ways are the server's own configuration and are the
same for a user that exists, unless `sshd_config` sets them per user.

OpenSSH then also logs `Invalid user porch-check`, and fail2ban's `sshd` filter
counts it once in every mode. If the server lets that request in, that is graded
insecure, and nothing is opened over the connection. Otherwise the ways are
reported and not graded. A server that offers none of AES-GCM, or AES-CTR with an
HMAC of SHA-2, is not asked, and the report says so.

**Grades** what the server offers, by each document's own word.

- **Insecure:** `rsa1024-sha1` (RFC 9142 says MUST NOT), RC4 (RFC 8758),
  triple DES and single DES, `ssh-dss`, the cipher or MAC called `none`, and
  an RSA host key shorter than 2048 bits.
- **Weak:** `diffie-hellman-group1-sha1` and the SHA-1 group exchanges (RFC
  9142 says SHOULD NOT), CBC ciphers, `ssh-rsa` signatures (RFC 8332),
  Terrapin, and an SSHFP record for the key's own type that does not match
  it. Terrapin means ChaCha20-Poly1305, or CBC beside an encrypt-then-MAC
  MAC, without strict key exchange.

A server is not graded strong in three cases: its host key was not read, the
key's signature was not checked, or the SSHFP question was not answered. From
your network, a host given by its address has no such question
([below](#from-your-network)).

**Reports, not graded:**

- the product the server names, never its version;
- `diffie-hellman-group14-sha1`, which RFC 9142 keeps for old clients;
- MACs built on MD5;
- whether it offers strict key exchange;
- whether it offers a post-quantum key exchange (RFC 9941, RFC 10042), which
  no document these rules follow requires yet.

Each fix removes methods with a leading `-` in `sshd_config`, which sshd
accepts even for a name it does not know. Run `sudo sshd -t` before reloading,
and keep your session open until a new one connects.

**Runs** only on an installation. The demonstration does not offer it,
because its SSH server is the machine it runs on. Watch runs it where that
was chosen for the name, apart from the other checks, and says when the server
shows a host key no earlier report did ([self-host.md](self-host.md#watch)).

### Limits

- **Only port 22 was asked.** The SSH server was looked for on port 22 at the first address of the name that answered. A server on another port, or only at another address, was not asked.
- **One host key was read.** A server can hold several host keys. The one a client preferring Ed25519, then ECDSA, then RSA receives was read, and its signature over the exchange checked; the others are listed by type and not read.
- **No password and no key was tried.** Nobody is signed in and no account is asked about. Unless you choose the question about signing in, the connection is closed once the key exchange has been answered, and which ways of signing in the server takes is not known.

## From your network

On an installation with internal mode on, SSH, TLS (Transport) and Web
(Reach) can check one host on the operator's own network
([self-host.md](self-host.md#checks-from-your-network)). Each makes the
connections it makes from the internet, to that one host at the one address
internal mode located, with the same rule sets, and nothing else. What that
leaves out:

- **SSH** asks the operator's DNS server, the one that gave a named host's
  address, for its SSHFP records, and compares them as from the internet. A
  host given by its address has no name a record could be published under,
  so the question does not arise and the server is graded on the rest.
- **TLS** asks port 443 alone: not the twenty-one service ports, the
  certificate transparency logs, the revocation lists and responders, the
  certificate's authority about renewing it, CAA, the HTTPS record or HTTP/3. A certificate the operator's own authority vouches for is
  reported as trusted by it, never by a public root, and the rules that bind
  a public authority, random serial numbers, the limit on a certificate's
  lifetime and the browsers' logging policy, are not applied to it; a lifetime
  past that limit is reported. A certificate the server presents to older
  clients is read the same way as the one it presents to current ones. A leaf it signed itself is a complete chain: the
  server is not expected to send the authority, any more than a root. Two of
  [the limits](#limits) are then not on the report: that the verdict rests on
  one root store, where the operator's authority decided it, and that the
  authority's revocation list and responder are asked.
- **Web** reads a site by its name, on 443 and 80. It follows a redirect
  only on the same name, and does not read the other form of the name, its
  IPv6 addresses or the HSTS preload list. It trusts the public roots and the
  operator's authority together, as a browser in the organisation does.
- **Mail and DNS** do not check from the network yet: both reach other
  parties' servers, and come after research of their own.

A name is asked of the operator's own DNS server alone. A report from the
network says so and names the range that admitted the connection; it is
compared only with a report from the network. The fix under a finding is the
one for a host on a network: a certificate comes from the operator's own
authority, since a public one cannot sign for a name that exists only there
and publishes the names it does sign for.

## Names

Lists the names under a domain and where each was found. Nothing is graded.

**Sources:** public certificates (Cert Spotter), the domain's MX, SPF and
NS records, and, if configured, a passive DNS register, the hosts' own
certificates, the reverse DNS of address ranges you name (up to a /20 or /116,
4,096 addresses in total), and names you already have (up to 1,000).

An inventory is made only for a domain proven to the copy asking.

**What each name is doing:** each name is looked up, and its address is sent
one connection on 443 and one on 80, closed as it opens, with nothing sent. A
name that is an alias to GitHub Pages, Amazon S3, Pantheon or Surge, and
answers on 80, is asked `GET /` once over plain HTTP, nothing followed and at
most 16 KB read, to see whether the service answers with the 404 it gives a
name nobody has claimed there. Nothing it says is kept. Such a name, and an
alias to a name that does not exist, is listed under Findings: whoever claims
that name at the service may answer for yours. Plain HTTP because the service
has no certificate for a name it does not know; certificate checks are never
turned off.

It cannot show hosts with no public certificate, hosts behind a wildcard
certificate (unless a register was read), or hosts your DNS has no reason to
name.

## Lookalikes

Looks for names that pass for your domain, and says which of them somebody
holds and which can take mail. Nothing is graded, and nothing is kept. Not on the
demonstration, and only for a domain proven to the copy asking.

**Why:** mail from `examp1e.com` is not mail from `example.com`, and your SPF,
DKIM and DMARC say nothing about it: they protect your name, and that is another
one, whose holder writes its own. Such a name also takes the mail of whoever
mistypes yours.

**The names** are made by fixed rules from the registered domain the name you
give is under, up to 600 of them:

- letters and digits that pass for each other: `1` for `l`, `0` for `o`, `rn` for
  `m`, `vv` for `w`;
- a Latin letter with a small mark, and the whole name in Cyrillic letters drawn
  as Latin ones, where every letter has one. Registries refuse a name that mixes
  the two;
- typing mistakes: a letter left out, two that changed places, one typed twice,
  or the key beside it;
- a hyphen put in or left out, and the dot after `www` left out;
- a word put beside it: `login`, `secure`, `support`, `pay` and ten more;
- 33 other endings, and for a country's, that country's other one.

**Asks** the resolver this copy uses, and nobody else: which servers each name is
delegated to, and for one that has some, its `MX` record and, where it has none,
its address. A name with no `MX` takes mail at its address (RFC 5321), and one
that publishes a null `MX` takes none (RFC 7505). To answer that, the resolver
asks the name's own servers. Whoever holds the name can see that a resolver asked,
and not who asked it, unless the resolver runs on this machine. Nothing connects
to any of the names: no page is opened and no mail server is greeted.

A name delegated to exactly your own name servers is said to be, and is probably
yours. A name the resolver did not answer for is listed as not answered for, never
as free.

### Limits

- A name made another way is not found, and one that is registered and given no
  name servers does not show in DNS.
- A domain already in another alphabet (`xn--…`) is looked for under other endings
  alone.
- Most of what is found is somebody's ordinary name. Nothing in DNS says what a
  name is for.
