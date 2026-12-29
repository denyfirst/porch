# What Porch is built from

Porch's own code is free software under the GNU Affero General Public License,
version 3 ([`LICENSE`](../../LICENSE)). Its source is at
https://github.com/denyfirst/porch, each release under its tag. It has no
third-party dependency. This is what its programs carry besides, under which
licence, and that licence's text:

| What | Licence | Text |
|---|---|---|
| Go, its runtime and standard library | BSD-3-Clause | [go-LICENSE.txt](go-LICENSE.txt) |
| QR Code generator, by Project Nayuki, whose steps internal/qrcode follows | MIT | [nayuki-qrcodegen-LICENSE.txt](nayuki-qrcodegen-LICENSE.txt) |
| CCADB, where Mozilla, Microsoft and Apple publish the roots they trust | CDLA-Permissive-2.0 | [ccadb-LICENSE.txt](ccadb-LICENSE.txt) |
| Chromium, the roots it trusts and its list of certificate transparency logs | BSD-3-Clause | [chromium-LICENSE.txt](chromium-LICENSE.txt) |
| Schibsted Grotesk, the typeface of the pages | OFL-1.1 | [schibsted-grotesk-OFL.txt](../../internal/web/assets/schibsted-grotesk-OFL.txt) |

Each program of a release carries all of these texts and Porch's own, and
prints them: `porchd -licences` and `porch-scan -licences`. On a server of your
own, in Porch's directory:

```sh
sudo docker compose exec porch /porchd -licences
```

`licences_test.go` holds this table to what the programs are built from and to
what they print. Go's text is the one that came with the version in use, so a
licence that changes is read by a person first.
