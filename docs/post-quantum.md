# Post-quantum key exchange

Every encrypted connection starts by agreeing a key. Today that agreement is
almost always X25519 or P-256, and a quantum computer large enough would break
both. Nobody has built one. But a connection recorded today can be kept, and
opened on the day somebody does: **harvest now, decrypt later**. Forward
secrecy does not prevent it. It protects against a key stolen afterwards, not
against the key agreement itself being broken.

A post-quantum group agrees the key with ML-KEM, standardised by NIST as FIPS
203, which has no known quantum attack. A *hybrid* group runs ML-KEM beside a
classical group, X25519 for example, so that recovering the key means breaking
both. A connection agreed this way stays sealed whatever is built later.

This is about the key exchange alone. The certificate's signature proves who
the server is at the moment of the connection; breaking it later opens no
recording, so it is not part of harvest now, decrypt later.

## What Porch measures

**Transport**, at the website: one extra TLS 1.3 handshake that offers these
four groups and nothing else.

| Group | What it pairs |
|---|---|
| `X25519MLKEM768` | X25519 with ML-KEM-768. What browsers send. |
| `SecP256r1MLKEM768` | P-256 with ML-KEM-768 |
| `SecP384r1MLKEM1024` | P-384 with ML-KEM-1024 |
| `MLKEM1024` | ML-KEM-1024 alone, with no classical group beside it |

The server takes one, and the report names it, or it declines all four. A
server that speaks no TLS 1.3 is not asked: the groups exist in TLS 1.3 alone.
That is three answers, and the third, *not measured*, is never drawn as a
refusal.

**Mail**, at each mail server: no extra connection. The STARTTLS conversation
offers what a modern sender offers, the hybrid groups first and X25519 beside
them, and the report keeps the group each server chose. Porch sets that list
itself rather than taking Go's default, so a Go release does not change what
it offers: Go 1.27.5's default would have sent P-384 where browsers and mail
servers send X25519. A server that
negotiates TLS 1.2 chose none. A server that was not reached, or did not
encrypt, is not measured, and is counted apart.

**SSH**, on an installation: no extra connection. The server's key exchange
list, read in the one connection the SSH check makes, is asked whether it names
one of RFC 9941's or RFC 10042's methods, such as `mlkem768x25519-sha256` or
`sntrup761x25519-sha512`, and the report names those it does. A server whose
list was not read is not measured.

## Where it shows

- **In every report** that ran Transport, Mail or SSH, a band under the five
  questions: *Yes*, *Partly*, *No* or *Not measured* for each, with the
  sentence the check wrote.
- **In Transport**, the *Key exchange* row. **In Mail**, the *PQ* row, and the
  group beside each server's *STARTTLS* row.
- **On the Overview**, under each name: *Post-quantum*, *Post-quantum in part*
  or *Not post-quantum*. Nothing, where no report measured it. Under the table,
  **Post-quantum readiness** gives each name a column for each place: Transport,
  Mail and SSH, in the band's words, from the same newest reports, and *Not
  checked* where no report is kept. Nothing is asked to draw it.
- **In History and on the Overview**, a comparison says when the answer moved
  between two reports that both measured it.
- **Watch** counts a key exchange that resists a quantum computer less than it
  did as one thing to look at. No rule grades it, so no finding would say so.

## Not graded

No document the rule sets follow requires a post-quantum key exchange yet. A
verdict invented here would be this project grading against its own opinion,
which is what it says other tools do. It is reported, in its own colour, which
nothing graded uses. When a document the rules follow requires it, the rule
set's version moves and [policy-changes.md](policy-changes.md) says so.

## Limits

- **The first hop.** Behind a CDN, proxy or load balancer, the machine that
  answered was measured. The connection from it to your server is a second
  connection that Porch does not see.
- **These groups only.** A server whose only post-quantum group is another one
  reads as declining. The mail check offers the three hybrids and not ML-KEM-1024
  alone.

## Turning it on

- **Go 1.24 or newer** offers and accepts `X25519MLKEM768` by default, and Go
  1.26 adds `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. A program built with
  it has them unless it sets its own `CurvePreferences` without them, or runs
  with `GODEBUG=tlsmlkem=0`.
- **OpenSSL 3.5 or newer** puts the hybrid groups in its default list. A server
  linked against it, such as nginx, Apache httpd or Postfix, has them unless
  its configuration names a list of its own without them. Where it does, put
  `X25519MLKEM768` first:
  - nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
  - Apache httpd: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`
  - Postfix chooses from `tls_eecdh_auto_curves`. Run `postconf
    tls_eecdh_auto_curves` to see its list, and check your version's
    documentation for whether it accepts the hybrid's name there.
- **Behind a CDN**, the CDN's own setting decides what Porch sees.

Then run the checks again. Or, with OpenSSL 3.5 or newer, ask yourself:

```
openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null
openssl s_client -starttls smtp -connect mx.example.com:25 -groups X25519MLKEM768 </dev/null
```

A handshake that completes means the group was accepted. One that ends in a
handshake failure means it was not.
