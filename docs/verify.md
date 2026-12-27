# Verifying a release

Two questions are worth asking about a binary you are about to run, and they
are different questions.

**Did this come from the maintainer?** Answered by the signature.

**Does it correspond to the source you can read?** Answered by rebuilding it,
or by trusting the workflow in this repository that rebuilds every release on
a machine the maintainer does not control.

Neither question is answered by downloading over HTTPS. TLS tells you the file
came from GitHub, and GitHub is not the party you need to trust.

---

## Check the signature

Every release carries `SHA256SUMS`, listing the SHA-256 of each binary, and
`SHA256SUMS.sig`, an OpenSSH signature over that list. Only the list is
signed: one verification then covers every file, and the list itself is the
record of what was released.

`ssh-keygen` ships with OpenSSH, so nothing needs installing.

```sh
# The release you are checking, as its tag. Every command below reads it.
V=vX.Y.Z

# The public key that signs releases, written out rather than fetched: a key
# fetched from GitHub comes from the same place as the release.
echo 'releases@denyfirst.dev namespaces="porch-release@denyfirst.dev" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers

# The list and its signature, from the release.
curl -fsSLO "https://github.com/denyfirst/porch/releases/download/${V}/SHA256SUMS"
curl -fsSLO "https://github.com/denyfirst/porch/releases/download/${V}/SHA256SUMS.sig"

ssh-keygen -Y verify \
  -f allowed_signers \
  -I releases@denyfirst.dev \
  -n porch-release@denyfirst.dev \
  -s SHA256SUMS.sig \
  < SHA256SUMS
```

A pass prints:

```
Good "porch-release@denyfirst.dev" signature for releases@denyfirst.dev with ED25519 key SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y
```

Anything else means stop. A missing signature, a key that does not match, or a
modified list are all the same answer.

**Releases from v0.46.0 on are signed in `porch-release@denyfirst.dev`.** The
same key signs every denyfirst product's list, and until v0.45.0 all of them
were signed in the namespace `file`, so a good signature said only that
denyfirst had signed *some* list. A namespace of Porch's own says the list is
Porch's, and `.allowed_signers` trusts the key for that namespace alone: with
it, a signature in any other namespace does not verify. No release is signed
in both.

Porch's own update check knows this from v0.45.0. An installation running
v0.44.1 or earlier checks every release in `file`, so it says v0.46.0 and
later do not verify, and the commands its New check shows stop. That is the
namespace, not a changed release: check it by hand as above before believing
either answer. Then update with the lines under
[Upgrading in self-host.md](self-host.md#upgrading), with `V` set to the
release you checked: they check in Porch's namespace, change nothing unless
the release verifies, and leave an installation that knows the namespace, so
the warning does not come back. Never take the key from the release itself,
and never install what did not verify.

### Releases before v0.46.0

They are signed in `file`, which the line above does not trust the key for.
Write the same key out for that namespace, and check in it:

```sh
echo 'releases@denyfirst.dev namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers

ssh-keygen -Y verify \
  -f allowed_signers \
  -I releases@denyfirst.dev \
  -n file \
  -s SHA256SUMS.sig \
  < SHA256SUMS
```

A pass prints `Good "file" signature`, with the same fingerprint.

**Releases before v0.25.1 carry their list and no binaries.** Every one of
them checked names nobody had proven, so on 2026-10-01 their binaries were
withdrawn and each was titled as withdrawn (N9). Each keeps its tag,
`SHA256SUMS`, the signature and `BUILD`, so a copy somebody already has is
checked exactly as above, and rebuilt from its tag as below. None is offered
for download. v0.1.0 alone has no signature there, so nothing says whose list it
is: rebuilding is the one check of it, below.

### About the key

The same key is in `.allowed_signers` in this repository, on
[the Porch page](https://porch.denyfirst.dev/) and compiled into every
installation, which checks a newer release with it. Compare the fingerprint
printed above with one that did not come from where the release did.

The signing key is not the key used to push to GitHub. They are separate so
that losing one does not cost the other, and so that compromising the GitHub
account does not yield the ability to sign a release.

That separation is the reason this signature is worth checking. If the key
lived in GitHub's secrets, anyone who took the account could sign whatever
they liked, and the signature would confirm only that the attacker had access.

---

## Check the binary against the list

```sh
curl -fsSLO "https://github.com/denyfirst/porch/releases/download/${V}/porch-scan_${V}_linux_amd64"

awk -v f="porch-scan_${V}_linux_amd64" 'NF == 2 && $2 == f && length($1) == 64 && $1 !~ /[^0-9a-f]/ { n++ } END { exit n != 1 }' SHA256SUMS && echo "the list names porch-scan_${V}_linux_amd64 once"
sha256sum --ignore-missing -c SHA256SUMS
```

The first line checks that the list names this release's binary exactly once,
as a whole line, and prints so. The same key signs every denyfirst product's
list, and `sha256sum --ignore-missing` passes over any file a list does not
name, so without it a signed list of another product's would pass beside a
binary it does not mention.

On macOS, `shasum -a 256 --ignore-missing -c SHA256SUMS`.

From v0.26.0 the list also names `docker-compose.yml`, which names the
release's container image by its digest, and `porch-image_<version>.tar`, the
image itself. The same command checks them: every file it prints must say
`OK`, and a file it does not print was not downloaded. (v0.25.1 listed a
`Dockerfile` and `Dockerfile.dockerignore` instead, and built the image on the
server.)

The compose file is the only file a server has to check. Docker fetches the
image it names from `ghcr.io/denyfirst/porch` by that digest, and a digest is
the image's own SHA-256: Docker refuses any bytes that do not hash to it, so a
registry cannot hand over anything else under that name. The image archive in
the release is the same image, for a machine that should not reach a
registry: `docker load -i porch-image_<version>.tar` puts it where the compose
file finds it by digest. The reproduction workflow rebuilds the archive from
the tagged source, compares it, and then reads the image back from `ghcr.io`
anonymously and fails unless every byte is the one the release signed.

On Windows:

```powershell
$V = "vX.Y.Z"
(Get-FileHash -Algorithm SHA256 ".\porch-scan_${V}_windows_amd64.exe").Hash.ToLower()
```

and compare that line against `SHA256SUMS` by eye.

---

## Rebuild it yourself

The signature says the maintainer produced the file. Rebuilding says the file
is what the source produces, which is the question that matters if you are
worried about the maintainer's account rather than about a download being
tampered with in transit.

Builds are reproducible. `-trimpath` removes local paths, `CGO_ENABLED=0`
removes the host C toolchain, and `-buildvcs=false` keeps the embedded version
stamp from varying with how the tree was fetched.

**Run the release's own build script rather than a command copied off this
page.** The flags are part of what the hash covers, and a second copy of them
in a document is free to drift away from the one that made the release. This
page carried such a copy until 2026-08-20, and it had drifted: it named
`-X main.version=v0.1.0` at a time when this program defined no such symbol.
Go accepts the flag silently, folds the whole link command into the build ID,
and writes that into the binary — so the recipe printed here produced a
different hash from the release, on the correct source, with the correct
compiler, for everyone who followed it. A verification step that fails for
honest reasons does not fail safe. It teaches the reader that mismatches here
are normal, which is the one lesson that must never be taught about this check.

The symbol exists now, and the script sets it, which does not make the old
recipe right — it makes the point sharper. The flags are whatever
`scripts/build.sh` says they are on the day of the release, and no document
can promise to keep up. Pass the tag exactly as it is written on the release:
the version is linked into the binary, so building `v0.2.0` as `v0.2.0.1` or
as `0.2.0` produces different bytes, correctly.

There is now one copy of the build command, in `scripts/build.sh`, used by the
release workflow, by the reproduction workflow, by the signing script and by
the instructions below. CI fails if a second one appears.

**v0.1.0 is the exception.** It was cut before the script existed. Read *If the
tag predates the build record* instead of following these steps against it.
Every later release has both.

```sh
git clone https://github.com/denyfirst/porch
cd porch
git checkout "${V}"

# BUILD, from the release, records what produced it: the Go version and the
# SHA-256 of the build script that ran. A different compiler produces
# different bytes from identical source, and so does a different script.
# Check both before concluding anything from a mismatch.
cat /path/to/downloaded/BUILD

go version                      # must match the toolchain line
sha256sum scripts/build.sh      # must match the buildscript line

# Through bash rather than as a program: the file is committed without an
# execute bit and the workflow sets one at build time.
# Builds every artifact in the release, which is what the workflow does.
bash scripts/build.sh "${V}" dist

sha256sum "dist/porch-scan_${V}_linux_amd64"
```

The hash should match the line in `SHA256SUMS`. If it does not, and both the
toolchain and the script hash match, that is worth reporting through the
process in `SECURITY.md`.

On Windows, use the bash that ships with Git for Windows. Note that its
installer puts `cmd\` on PATH and not `bin\`, so `bash` is usually not on PATH
even when it is installed; it is at `C:\Program Files\Git\bin\bash.exe`. Do
not translate the script into PowerShell — a translation is a second copy of
the command, which is the thing that just went wrong.

### If the tag predates the build record

v0.1.0 was cut before `scripts/build.sh` existed, so there is no script to run
or to compare, and `reproduce.yml` stops rather than guess. Its `BUILD` names
the Go version and, on the `flags` line, every flag, which is enough to check
it by hand. The two programs were called `denyfirst-scan` and `denyfirstd`
then:

```sh
git checkout v0.1.0

# The Go version and the flags. BUILD proves nothing itself, and is not on
# v0.1.0's list either: what counts is the hash at the end.
cat /path/to/downloaded/BUILD

export CGO_ENABLED=0 GOWORK=off GOOS=linux GOARCH=amd64 GOTOOLCHAIN=go1.25.13
go build FLAGS -o denyfirst-scan ./cmd/denyfirst-scan   # FLAGS: BUILD's line, as it stands
sha256sum denyfirst-scan
```

The hash is the one v0.1.0's `SHA256SUMS` has. Checked on 2026-12-22
for `denyfirst-scan` on linux/amd64 and `denyfirstd` on linux/arm64. Until
then this page said no such check was possible, and gave commands that did not
run on that tag.

Every tag since carries its own script and its own `buildscript` line, and for
those the reproduction is decisive.

`BUILD` is itself listed inside `SHA256SUMS`, so the signature checked above
covers it. That ordering is deliberate. While the provenance record sat outside
the signed list, anyone able to replace a release asset could also write the
explanation for why it no longer matched.

The `Reproduce` workflow in this repository does this automatically after every
release, on a GitHub runner. Its result is public, so the check exists whether
or not anyone runs it by hand.

---

## Ask a binary what it is

```sh
./porch-scan -version
```

```
porch-scan v0.30.0
policy porch-tls-v12
policy porch-web-v7
policy porch-mail-v9
policy porch-dns-v7
policy porch-ssh-v3
scans only domains this user has shown control of, from this machine
```

The release and the rule sets are whatever the binary in front of you was built
with; the shape is the part to check.

Three kinds of line, because they answer three questions. The first is the
release, linked in at build time from the tag; each `policy` line is the rule
set one check grades by, and a verdict from one policy version is not
comparable with a verdict from another, so a report carries its own too. The
last says which hosts the binary will connect to at all.

A binary that prints `(unknown: not built by scripts/build.sh)` was built some
other way — most likely by `go build` from a checkout, which is a perfectly
good thing to be, and is not a release.

`porchd -version` answers the same way.

The version is linked into the binary rather than read from the filename, so
it is covered by the hash in `SHA256SUMS`. Renaming the file does not change
what it says about itself.

---

## Build from source and skip releases entirely

The most direct option, and the one that needs the least trust.

```sh
git clone https://github.com/denyfirst/porch
cd porch
go build ./cmd/porch-scan
```

There are no third-party dependencies. `go.mod` has no `require` block, so
`go build` fetches nothing beyond the standard library, and there is no
supply chain here to audit beyond Go itself.

---

## What none of this covers

Verification says the release is the maintainer's. It cannot say the
maintainer's own machine was theirs that day. Whoever controls it while the
release key is used can sign what they like, and the source of it would still
be public and still rebuild, so reading that source is what is left.

Verification confirms the file matches the source. It does not confirm the
source is correct: a signed, reproducible build of subtly wrong grading rules
is still wrong. The rules are in `internal/policy`, each with the document it
rests on, and `docs/invariants.md` states what the project guarantees and
which test protects each guarantee. Those are the parts worth reading if you
intend to rely on the output.