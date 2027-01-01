<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/porch-dark.svg">
    <img alt="porch." src="docs/assets/porch-light.svg" width="220">
  </picture>
</h1>

**Porch** checks what your servers show the outside world — TLS, the website,
mail, DNS and SSH — and grades it against published standards. It is open source,
runs on your own server, and keeps nothing it was not told to keep. It checks
the hosts inside your own network too, where you turn that on.

Made by [denyfirst](https://denyfirst.dev), an independent security and
privacy team. Try it on our own domain at
[porch.denyfirst.dev](https://porch.denyfirst.dev).

## What it checks

| Check | What it reads |
|---|---|
| TLS | every protocol version, the cipher suites actually accepted, the certificate chain, revocation, certificate transparency, CAA |
| Web | HTTPS redirects, HSTS, cookies, security headers, mixed content, whose code runs in the page |
| Mail | SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DANE, STARTTLS on the mail servers, the ports mail programs use |
| DNS | name servers, delegation, DNSSEC, zone transfers |
| SSH | key exchanges, host key, ciphers and MACs, SSHFP, before any login |
| Names | the names under a domain, from certificate logs and DNS |
| Lookalikes | names that pass for yours, who holds them, and which can take mail |

Every finding links the RFC or guideline it rests on, and every report says
what it could not measure. [`docs/checks.md`](docs/checks.md) lists every
connection a scan makes, and [`docs/features.md`](docs/features.md) every page,
API path and flag, held to the code by a test.

## Principles

- **Your data stays with you.** There is no log of who checked what. The
  service keeps results only encrypted under your password; the command line
  keeps none. Nothing reports back: the one thing a copy asks about itself,
  whether a newer signed release exists, it asks GitHub when you tell it to.
- **Only your own domains.** A copy checks a domain only after the domain
  publishes a TXT record proving control. Inside your own network, an
  installation checks one host you name at a time, only within the ranges
  you list with your password and a code ([internal
  mode](docs/self-host.md#checks-from-your-network)).
- **Nothing intrusive.** No exploits, no malformed packets, no port sweeps,
  no range walks, and no private address outside the ranges you list. The
  one port check is a fixed list of services that should never face the
  internet, one connection each, nothing sent.
- **Nothing to trust blindly.** Go's standard library only, no third-party
  code. Releases are signed and can be rebuilt byte for byte.

## Get started

- **The service**, with Docker: [`docs/self-host.md`](docs/self-host.md).
- **The command line**, for Linux, macOS and Windows: download `porch-scan`
  from the [releases](https://github.com/denyfirst/porch/releases),
  [verify it](docs/verify.md), then:

```sh
porch-scan -verification-token example.com   # the TXT record to publish, once
porch-scan example.com
```

The exit status is the worst verdict found, so it can gate a pipeline: `0`
strong, `1` weak, `2` insecure, `3` when the scan could not be completed.

Or build both from source, with nothing but Go:

```sh
git clone https://github.com/denyfirst/porch
cd porch
go build -o . ./cmd/porch-scan ./cmd/porchd
```

## Documentation

- [`docs/`](docs/README.md) — every document, in one list
- [`SECURITY.md`](SECURITY.md) — reporting a vulnerability
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how the code is laid out, and the checks a change must pass

## Licence

AGPL-3.0. See [`LICENSE`](LICENSE). What Porch is built from, and under which
licences: [`docs/third-party`](docs/third-party/README.md).
