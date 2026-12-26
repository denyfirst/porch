# Cutting a release

The maintainer's procedure. Two parties make a release: a workflow builds from
the tagged source on a machine the maintainer does not control, in a public
log, and cannot sign; the maintainer signs on their own machine and does not
build. Do not collapse the two because one is inconvenient.

Taking over the workflow is not enough to make a release. The maintainer's
machine is the one to keep. It holds the key that signs commits and tags, a
login that can administer this repository, and the release key behind its
passphrase, so whoever controls it while the passphrase is typed can release
what they like. The source would still be public and would rebuild to the same
bytes, so it could be seen. Nothing here would stop it.

Every step below is here because skipping it has already gone wrong once.

---

## Landing a change

**Act inside the branch check, not after printing it.** A failed
`git switch -c` leaves you on `main`:

```powershell
$branch = 'topic/thing-2026-01-01'
git switch -c $branch main

if ((git branch --show-current) -eq $branch) {
  git apply "$env:USERPROFILE\Downloads\thing.patch"
} else {
  Write-Host 'STOP: not on the branch, nothing applied' -ForegroundColor Red
}
```

```powershell
if ((git branch --show-current) -eq $branch) {
  git commit -S -m "scope: what changed" -m "why"
} else {
  Write-Host 'STOP: not on the branch, nothing committed' -ForegroundColor Red
}
```

**Stage by name, and read the index before and after.** `git add -A` has
swept logs and a patch file into commits on `main`.

```powershell
git status --short
git add docs/releasing.md internal/policy/note.go
git status --short
```

**A commit message carries the reason for the change, and nothing else.** No
attribution trailers, no session, tool or account identifiers, no link a
reader of this repository cannot follow. A message is public and permanent.

**So are a branch's name and a pull request's description.** Name the branch
for the change and its date, as `$branch` above; the name is written into the
merge commit for ever. A description carries no session link and no link a
reader cannot follow. Forty-six merges before 2026-10-21 name a tool's working
branch, and 38 commits from 2026-10-02 to 2026-10-07 carry attribution
trailers. They are in signed releases, so they stay.

**Write diagnostic output outside the repository:**

```powershell
gh run view $id --log | Out-File -Encoding utf8 "$env:TEMP\run.log"
```

**Merge as soon as the checks are green.** Auto-merge is off on purpose.

```powershell
gh pr checks --watch
gh pr merge --merge
```

Straight after `gh pr create`, `gh pr checks --watch` reports that
no checks exist and exits, because none is queued yet. Wait a few seconds.

---

## Before the first time

- **A signing key**, separate from the key that pushes to GitHub, at
  `%USERPROFILE%\.ssh\id_ed25519_denyfirst_release` or wherever `-SigningKey`
  points. Its public half is in `.allowed_signers`. It is never a GitHub
  secret. It has a passphrase, and it is never added to `ssh-agent`: any
  program that runs as the same user can sign with a key loaded there.
- **`gh`**, signed in as somebody who can edit releases.
- **The image's package, public.** The workflow pushes
  `ghcr.io/denyfirst/porch` by digest and reads it back anonymously; if GitHub
  created the package private, make it public, link it to this repository,
  and run the workflow again for the same tag.
- **`bash`**: the script checks the tag and the list, and rebuilds, with it.
  Git for Windows ships one.
- **A way to run the script.** Windows refuses script files by default. Run it
  in a child process instead of changing the machine's policy:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.2.0
```

---

## The dry run

Once, on a tag you are not releasing, before the first release and after any
change to `release.ps1`, `build.sh`, the `check-release-*.sh` scripts or the
two release workflows. The step that runs `govulncheck` is not one: CI runs the
same line on every pull request, and a test holds the two equal.

```powershell
git checkout main
git pull
git tag -s v0.2.0-rc1 -m "Dry run of the release procedure. Not a release."
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/porch(\.git)?$') {
Write-Host "STOP: this is not porch's repository; nothing was pushed. Take the tag away here: git tag -d v0.2.0-rc1"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.2.0-rc1^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.2.0-rc1 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.2.0-rc1"
} else { git push origin v0.2.0-rc1 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.2.0-rc1 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
git worktree add --detach ..\porch-release v0.2.0-rc1
Set-Location ..\porch-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.2.0-rc1
```

Stop there: do not upload or publish. Tags cannot be deleted or moved, so the
`-rc1` tag stays for ever; that is the rule working. Delete the draft, without
`--cleanup-tag`, and the folder:

```powershell
Set-Location ..\porch
gh release delete v0.2.0-rc1 --yes
git worktree remove ..\porch-release
```

---

## The release

```powershell
git checkout main
git pull

# The scheduled checks, now rather than on their own day. One that finds
# something is red, and the tag below is not made: a known vulnerability is
# fixed first, and a list or a root store that has moved is brought up to date.
gh workflow run security-watch.yml
gh workflow run ct-log-list.yml
gh workflow run root-stores.yml
gh workflow run fuzz.yml
gh run list --event workflow_dispatch --limit 4

# Nothing may be waiting. Any output here is a stop: a release has three times
# been cut one merge early. The build workflow refuses such a tag as well, but
# by then the tag exists for ever and the cure is the next number.
gh pr list --state open

git log --oneline -1              # the commit this will release

# If the rule set moved, the newest section of docs/policy-changes.md has to
# name the tag about to be cut. Any output here is a stop.
Select-String -Path docs\policy-changes.md -Pattern 'Unreleased' -CaseSensitive

# No tag while a check on this commit is not green: CI and CodeQL after the
# merge, and the four started above. It waits for the ones still running, up to
# forty minutes, and says which is red.
if ("$(git -c 'alias.checks=!sh scripts/main-checks.sh' checks HEAD)" -ceq 'green') {
git tag -s v0.2.0 -m "porch v0.2.0"
} else { Write-Host 'STOP: a check on main is not green, or gave no answer; no tag was made' }

# Pushed only to this repository, and only on the commit GitHub's main is on
# at that moment.
# An existing tag means either that this version is already released or that
# something older than you think is about to be published. Both are a stop:
# cut the next number.
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/porch(\.git)?$') {
Write-Host "STOP: this is not porch's repository; nothing was pushed. Take the tag away here: git tag -d v0.2.0"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.2.0^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.2.0 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.2.0"
} else { git push origin v0.2.0 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.2.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

The tag looks at the checks itself. A pull request is merged on its own green
checks, and what runs on `main` afterwards nobody waits for: v0.49.4 was
released on 2026-12-22 while a fuzz target had been red for four nights. After
that `STOP`, open what it names. A fault is fixed first. A run that failed for a
reason that is not this code, such as a download that never came, is run again,
and then the statement is pasted again: the newest answer is the one that
counts. `Known vulnerabilities in the newest release` never stops a tag, because
the release about to be cut is its cure, and neither does `Pinned versions`,
which says that a tool CI runs is behind. Git runs the script with a shell of
its own, so `bash` need not be on the PATH.

A log list or a root store that has moved is red as well. Until 2026-12-24 it
was an issue on a green run, which the statement does not read, and v0.50.0 was
tagged ten minutes after one. No verdict was wrong for it: the log it named had
taken no certificate still in date.

The push looks at the repository and the commit itself: a line to read is
easily passed over, and a pushed tag stays for ever. On 2026-12-22 a candidate
for Porch became one of porch-action's, because the window was in that
folder. It names GitHub, and reads every address the remote has, because a
push goes to each. It asks GitHub for `main` and not this folder: a commit made
on the `main` here by mistake is on no branch of GitHub, and `git pull` does
not say so. After a `STOP`, end the wait for a build with
Ctrl+C. The quotes around `"$(...)"` stay: without them a folder with no
address gives PowerShell nothing to compare, and the push goes on. The `` `t ``
is the tab `git ls-remote` prints between a commit and its name. CI runs both
statements (`scripts/test-tag-push.sh`).

Always give `gh run watch` the run's id; without one it opens a menu. A run
that lists its job and no steps is waiting in GitHub's queue for a machine,
sometimes for minutes. Leave it: a tag pushed again changes nothing, and a
run cancelled has to be started again by hand.

The workflow first checks the tag, in a job that holds no token: signed by a
key in `main`'s `.github/commit-signers`, carrying its own name, and on
`main`. Then it builds every artifact, runs `go vet`, `go test` and
`govulncheck` against the tagged source, writes `SHA256SUMS` and `BUILD`, and
leaves a **draft** release nobody else can see. To rebuild after a failure:

```powershell
gh workflow run build-release.yml -f tag=v0.2.0
```

A build started by hand skips one check only, that no pull request is open
against `main`. So where that check stopped the build, read which pull request
it names. One this release needs is merged, and the next number is cut: the
tag holds none of it. One it does not need, such as somebody's from a fork
opened after you looked, is no reason to leave the tag unbuilt.

Check that the gate steps ran:

```powershell
$id = gh run list --workflow=build-release.yml --limit 1 --branch v0.2.0 --json databaseId --jq '.[].databaseId'
gh run view $id --log | Select-String "Refuse to stage"
```

### Sign

In a folder of its own, beside the one you work in:

```powershell
git worktree add --detach ..\porch-release v0.2.0
Set-Location ..\porch-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.2.0
```

It needs the tag checked out with nothing changed and nothing added, and it
looks for the files `.gitignore` hides too, because the build reads them. A
folder somebody works in gathers such files: old builds, logs, a tool's
settings. The new one holds the tag and nothing else, so there is nothing to
move aside. What the release itself leaves there is allowed, and two editors'
folders: `dist`, `dist-local`, `NOTES.md`, `.vscode` and `.idea`. `!!` in what
it prints marks a hidden file. Then, every time and in this order:

1. it checks the tag, with the tag's own copy of
   `scripts/check-release-tag.sh`. `main`'s signers and history are read as
   data, and nothing of `main` runs on the machine that holds the key;
2. it downloads the draft and reads `SHA256SUMS` line by line against it:
   every file listed once with its hash, the release's own files named, and
   nothing in the draft off the list;
3. it rebuilds every artifact from the tag and compares.

The comparison was once an option, `-Compare`. The word is still accepted and
changes nothing. **Expect every artifact to match, on Windows too.** CI builds
the release on both for every change and fails if one file differs, and the
build ignores the machine's own Go settings, from its shell or from
`go env -w`. If the Go on your PATH is the version `go.mod` names, the build
uses the installed `GOROOT`; read the `goroot` line in `BUILD` before treating
a difference as anything else.

Any difference refuses the signature, and so does anything else the script
does not accept. It says why and signs nothing. Do not work around it.

### Publish

The notes go on before the release is published, or the draft's "not signed
yet" text goes public. Still in `..\porch-release`, write them to `NOTES.md`,
then:

```powershell
$dir = 'dist\v0.2.0'; $sig = 'dist\v0.2.0\SHA256SUMS.sig'; $got = Join-Path $env:TEMP ('release-' + [guid]::NewGuid())
if (-not (Test-Path NOTES.md)) { Write-Host 'STOP: NOTES.md does not exist; nothing was uploaded' } elseif (Test-Path $sig) {
gh release upload v0.2.0 dist\v0.2.0\SHA256SUMS.sig --clobber
gh release edit v0.2.0 --notes-file NOTES.md
$body = (gh release view v0.2.0 --json body --jq .body) -join "`n"
$noted = ($body.Length -gt 0) -and ($body -notmatch 'no signature yet')
gh release download v0.2.0 --dir $got
$mine = @(Get-ChildItem -Force -File $dir | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$theirs = @(Get-ChildItem -Force -File $got -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$ok = ($mine -match 'SHA256SUMS\.sig ') -and ($theirs -ceq $mine)
Remove-Item -Recurse -Force $got -ErrorAction SilentlyContinue
if ($ok -and $noted) {
gh release edit v0.2.0 --draft=false
Remove-Item NOTES.md
} elseif (-not $noted) { Write-Host 'STOP: the notes are not on the release; it stays a draft' } else { Write-Host 'STOP: the draft does not hold exactly the files release.ps1 checked and signed; it stays a draft' }
} else { Write-Host "STOP: $sig does not exist, so release.ps1 signed nothing; nothing was uploaded" }
```

The signature comes from the directory named for the tag, which only
`release.ps1` writes, so a signature made for another tag cannot be uploaded.

The release is published only once everything downloaded back from it is, by
name and hash, exactly what `release.ps1` left in `dist\v0.2.0`: the files it
checked and rebuilt, and the signature it made, with nothing missing and
nothing added. Until it is published a draft can still change: the build
workflow run again, or anybody who can write to the repository, can replace a
file on it. Until 2026-12-22 the signature alone was compared.

The block is one statement. PowerShell reads it to the last brace before it
runs any of it, so no step that fails can be followed by the publish. On
2026-10-16 these were four lines: `release.ps1` had signed nothing, the upload
failed, and the next lines published v0.29.1 unsigned. `reproduce.yml` failed
within minutes, and the release went back to draft until it was signed.

It stays one statement only while every `elseif` and `else` sits on the line
its brace closes: pasted into a PowerShell window, an `if` runs as soon as its
brace closes at the end of a line, and an `elseif` on the next line is a
command of its own that does not exist. On 2026-10-23 the block for v0.30.1
stopped there, having uploaded nothing.

It is published only once the notes read back from it are not the draft's
either. On 2026-10-21 `NOTES.md` had not been written, `gh release edit` said
so, and the block went on to publish v0.30.0, signed, under "This draft has no
signature yet". The notes went on afterwards.

Publication starts `reproduce.yml`: it checks the tag as the build did, holds
every published file to the list, verifies the signature, checks the tag and
the default branch trust the same keys, rebuilds on a runner and compares.
Watch the run for this tag, not the newest run:

```powershell
do { Start-Sleep 5; $id = gh run list --workflow=reproduce.yml --limit 1 --branch v0.2.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

Runs are found by `--branch` and the tag, never by a `jq` filter with quotes
in it, which Windows PowerShell 5.1 strips. `.[].databaseId`, not
`.[0].databaseId`, which prints `null` before the run exists.

### Afterwards

Check the release from outside, as somebody who trusts none of this would.
Download every published file into an empty folder and follow
[verify.md](verify.md): the signature, every hash, the tag's signature and
commit against `BUILD`, and the image's digest. Read the notes on the page
too. Then delete that folder, and the one the release was signed in:

```powershell
Set-Location ..\porch
git worktree remove ..\porch-release
```

Release notes say what an upgrader has to be told, and link
`docs/policy-changes.md` when a rule set moved. `--notes-file` is read from the
current directory; check the published page, not that the command ran.

### The namespace

Every release before v0.46.0 is signed in `file`; v0.46.0 and every release
after it in `porch-release@denyfirst.dev` (`internal/updates.FirstNamespaced`).
`release.ps1` signs in it, `reproduce.yml` checks in it, and `.allowed_signers`
trusts the key for it alone. v0.45.0 taught installations the change: its
update check and the commands its New check shows verify each release in its
version's namespace. No release is signed in both, and none from v0.46.0 on in
`file`. `TestEveryCheckOfThisReleaseNamesPorchsNamespace` holds each place
that signs or checks a release to it.

---

## Deploying

A deploy is the separate claim that those exact bytes now answer at
denyfirst.dev and porch.denyfirst.dev. The commands live in the maintainers'
private notes, because a public map of a server's paths and accounts helps
only an attacker. What every deploy does is public:

- **Nothing is deployed that was not reproduced.** `reproduce.yml` has passed
  for the tag.
- **The server checks the signature itself**, with the commands
  `docs/verify.md` gives a stranger and the key from this repository.
- **Only the demonstration build runs there** (N6), and the file has to say so
  before it is installed.
- **The previous binary is kept, named for the release that replaced it**, so
  going back is one rename.
- **The running process is checked, not the file**, and the binary carries no
  file capability.

---

## What each step is for

| Step | What it establishes |
|---|---|
| Signed tag | Which commit is being released, and by whom |
| Public build | The binaries correspond to that commit, in a log anyone can read |
| Gates in the workflow | That commit passes its own tests and carries no known reachable vulnerability |
| `release.ps1` checks | The tag is the maintainer's and on `main`; the build record names it, its commit and its build script; the list holds every file and no other; the maintainer's own rebuild is the same bytes |
| The signature | The list of hashes came from the key in `.allowed_signers` |
| The publish block | What is published is what was checked and signed, and nothing else |
| `reproduce.yml` | A machine that is not the maintainer's rebuilds the same bytes, and the release is signed and holds only what its list names |

No one of these is enough alone.

---

## Repository settings this depends on

- **Merge commits only.** Squash and rebase merging are disabled: a rebase
  cannot keep a commit signature, and GitHub does not re-sign.
- **Tags cannot be deleted or moved**, and nobody can bypass that. Otherwise a
  signature over a tag says nothing about what was released.
- **Only an administrator can create a `v*` tag.** This is a ruleset of its
  own, because it needs a bypass and the one above must have none: in one
  ruleset, whoever may create a tag could move it too.
- **Releases are immutable.** Once a release is published its files cannot be
  added to, replaced or removed, and its tag cannot be moved.
- **`main` is protected**, for everybody: every change through a pull request,
  no force-push, signed commits only, and the CI jobs required. A job that is
  renamed or added is not required until the ruleset names it.
