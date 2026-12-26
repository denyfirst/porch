<#
.SYNOPSIS
    Checks and signs a release that was built in public.

.DESCRIPTION
    The binaries are not built here. A workflow builds them from the tagged
    source on a machine nobody controls, in a log anyone can read, and this
    downloads that result, checks it and signs the checksums. Publishing is a
    step of its own, the block in docs/releasing.md.

    The reason is the one that matters most about a release. A signature says
    the artifacts came from whoever holds the key; it says nothing about
    whether they correspond to the source. Building on the same machine that
    signs means one compromise produces both a malicious binary and a valid
    signature for it, and nothing in the chain notices.

    Splitting it means two separate parties are involved: a workflow that
    builds but cannot sign, and this machine, which signs but does not build.
    Taking over the workflow alone yields nothing, and the build is visible to
    everyone while it happens. This machine is the one to keep: it holds the
    key that signs commits and tags, a login that can administer the
    repository, and the release key behind its passphrase (docs/releasing.md).

    Before it signs, it checks the tag (signed by a key in the default
    branch's .github/commit-signers, on the default branch, named as it was
    made), reads the list line by line against the draft's files, and
    rebuilds every file from the tag here and compares. Each of these always
    runs. Until 2026-12-22 the comparison was an option, the tag was taken as
    it stood, and the list was read loosely: a line the script could not read
    was skipped and a file in the draft off the list was never seen, so a
    signature could vouch for bytes nobody here had rebuilt, or cover a
    release that held a file no signature named. Rootwell's review of the
    procedure it had copied from here found them, and this is its answer.

    It runs nothing but the tag's own files: its tag check, its list check
    and its build script come from the checkout, and the default branch is
    read only as data, for its signers and its history. This machine holds
    the key, and a commit landed after the tag is not code that was read for
    this release.

    It needs the tag checked out, with nothing changed or added, and bash
    (Git for Windows has one).

.PARAMETER Tag
    The version being released, such as v0.1.0.

.PARAMETER SigningKey
    Path to the private key used for the signature. Separate from the GitHub
    key on purpose: one being lost must not cost the other.

.PARAMETER Compare
    Accepted and ignored: the comparison always runs. Older notes and muscle
    memory still type it, and refusing the word would only stop an honest run.

    The comparison rebuilds every file here and compares it with what the
    workflow produced. This used to say it only meant something on Linux, because a
    cross-compile from Windows puts a different GOROOT into the runtime
    package and -trimpath does not reach it. Measured on 2026-08-23, from
    Windows, against v0.3.0: ten artifacts, ten identical. The reason is in
    the release's own BUILD record — the toolchain came from the module cache
    rather than from an installed GOROOT, and -trimpath does normalise module
    cache paths.

    So it holds wherever the toolchain is the fetched one, which is whenever
    the go directive in go.mod names a version other than the Go on PATH. When
    they are the same version, the build uses the installed GOROOT and the
    bytes will differ by that path. BUILD records the goroot for exactly this
    comparison; check it before concluding anything from a mismatch.

    Runs scripts/build.sh — the one the release's BUILD record names — so it
    needs bash. Found on PATH, or in the usual Git for Windows locations, which
    is where it actually lives: the installer adds cmd\ to PATH but not bin\.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.2.0

    On a default Windows installation PowerShell refuses to run any script
    file, so `.\scripts\release.ps1` fails before this script starts. The
    child process above is allowed to and changes nothing outside itself.

    This example used to be the bare path, which is an instruction that does
    not work on the one kind of machine it is written for. Do not relax the
    machine's policy instead: the execution policy is not a security boundary
    -- -ExecutionPolicy Bypass is a documented flag, not a trick -- so making
    it permanent buys no safety and loses the accident it does prevent. What
    protects this step is that the script is in this repository and has been
    read.

.NOTES
    The whole procedure, including the dry run that has to happen before a
    first release and after any change to this script, is docs/releasing.md.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    # A release, or a candidate for one. Nothing else is a tag this signs.
    [ValidatePattern('^v\d+\.\d+\.\d+(-rc\d+)?$')]
    [string]$Tag,

    [string]$SigningKey = "$env:USERPROFILE\.ssh\id_ed25519_denyfirst_release",

    [string]$Identity = 'releases@denyfirst.dev',

    [switch]$Compare
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The namespace Porch's releases are signed in from v0.46.0, and the only one
# .allowed_signers trusts the key for. Not a parameter: a release signed in
# another namespace is one no installation from v0.45.0 on accepts.
$Namespace = 'porch-release@denyfirst.dev'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    # Cleared before anything can stop this script, and kept per tag.
    #
    # On 2026-10-01 v0.26.0 was published carrying the signature from the
    # v0.26.0-rc1 dry run. This script had not run for v0.26.0 -- it cleared
    # its directory as it started, so had it run, the old file could not have
    # survived -- and the upload that followed sent whatever
    # dist\SHA256SUMS.sig held. reproduce.yml said so in public within the
    # minute, and every installation that checked the signature refused, but
    # the release went out with nothing that verified it.
    #
    # So the directory is named for the tag and the upload names it too: a
    # signature this script did not make for this tag is not at the path the
    # upload reads. And everything under dist goes before the first check
    # that can stop the script, so a run that stops early leaves nothing to
    # upload rather than whatever the last run left.
    $distRoot = Join-Path $repoRoot 'dist'
    if (Test-Path $distRoot) { Remove-Item -Recurse -Force $distRoot }
    $dist = Join-Path $distRoot $Tag

    if (-not (Test-Path $SigningKey)) {
        throw "No signing key at $SigningKey."
    }

    # for-each-ref says nothing where there is none. rev-list writes an error,
    # and in Windows PowerShell 'Stop' ends the script on that, with git's words
    # and not these (found by Borte, 26 December 2026).
    if (-not (git for-each-ref "refs/tags/$Tag")) {
        throw "There is no tag $Tag here. docs/releasing.md says how one is made and pushed. Nothing was signed."
    }
    $tagged = "$(git rev-list -n 1 "refs/tags/$Tag")".Trim()

    # ── The checkout, bash and the tag, before anything is downloaded ──────
    #
    # The comparison further down rebuilds from this checkout, and the checks
    # below are scripts in it, so it has to be the tag with nothing changed.
    # This was checked only when -Compare was given, so a run without it
    # read its checks from whatever happened to be checked out.
    #
    # Nothing added either. `git diff` sees only files git tracks, and the
    # build compiles a file nobody committed as readily as one somebody did.
    # Nor one that .gitignore hides, which git status leaves out unless asked:
    # a .go file is compiled and a file among the page's assets embedded all
    # the same. Allowed by name are what this script and the publishing step
    # write, and two editors' folders, which no build reads.
    # Asked again just before the rebuild, after every check has run from
    # this checkout.
    #
    # Asked with an index made for the question, out of the commit. The
    # checkout's own index can say that a file is not to be looked at
    # (git update-index --assume-unchanged, --skip-worktree): git status then
    # said nothing of a changed check-release-tag.sh, and this script ran it
    # (found by Keybash and Rootwell, tried here on 25 December 2026). A new
    # index holds no such mark, and git has read no file for it yet, so it
    # reads every one.
    function Assert-TagCheckout([string]$when) {
        $index = Join-Path ([System.IO.Path]::GetTempPath()) "denyfirst-index-$([System.IO.Path]::GetRandomFileName())"
        $env:GIT_INDEX_FILE = $index
        try {
            git read-tree HEAD
            if ($LASTEXITCODE -ne 0) { throw "git could not list the files of $Tag $($when). Nothing was signed." }
            $changes = @(git -c core.fsmonitor=false status --porcelain --untracked-files=all --ignored=matching)
            if ($LASTEXITCODE -ne 0) { throw "git status could not read the checkout $($when). Nothing was signed." }
        }
        finally {
            Remove-Item Env:GIT_INDEX_FILE
            Remove-Item -Force $index -ErrorAction SilentlyContinue
        }
        $changes = @($changes | Where-Object { $_ -cnotmatch '^!! (dist/|dist-local/|NOTES\.md|\.vscode/|\.idea/)$' })
        if ($changes.Count -gt 0) {
            throw "The checkout of $Tag has changes $($when):`n  $($changes -join "`n  ")`nThe checks and the build this script runs are read from it, so it has to hold the tag and nothing else. Move these aside; !! marks one that .gitignore hides. Nothing was signed."
        }
    }
    $head = (git rev-parse HEAD).Trim()
    if ($head -ne $tagged) {
        throw "HEAD is $head but $Tag points at $tagged. Check out the tag first:`n  git checkout $Tag`nNothing was signed."
    }
    Assert-TagCheckout 'before anything runs'

    # Git for Windows ships bash, and puts only its cmd\ directory on PATH.
    # So `bash` is absent from an ordinary PowerShell session on a machine
    # that has a perfectly good one, and the first version of this threw
    # there — on the maintainer's own machine, which is the one machine it
    # exists to run on. Measured 2026-08-20: Get-Command found nothing
    # while C:\Program Files\Git\bin\bash.exe existed and built all ten
    # artifacts. A check that cannot start is a check that never runs.
    #
    # Interpolated rather than joined: an unset variable yields a path that
    # Test-Path simply calls false, which is the answer wanted here.
    $bash = Get-Command bash -ErrorAction SilentlyContinue
    if (-not $bash) {
        foreach ($candidate in @(
                "$env:ProgramFiles\Git\bin\bash.exe",
                "${env:ProgramFiles(x86)}\Git\bin\bash.exe",
                "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe")) {
            if (Test-Path $candidate) {
                $bash = Get-Command $candidate
                Write-Host "  bash is not on PATH; using $candidate" -ForegroundColor DarkGray
                break
            }
        }
    }
    if (-not $bash) {
        throw @"
This script needs bash, to check the tag and the list and to run
scripts/build.sh, and none was found.

Looked on PATH and in the places Git for Windows installs one. Install Git for
Windows, or run this step on Linux. Rebuilding by hand is not a substitute — a
second copy of the build command is the thing the comparison exists to avoid.
Nothing was signed.
"@
    }

    # Signed by a key in the default branch's .github/commit-signers, named
    # as it was made, and on the default branch: a tag on a side branch, or a
    # signed tag pushed again under another name, is not signed for. Until
    # 2026-12-22 nothing here asked who had made the tag.
    #
    # The tag's own copy of the check, from this checkout, though it means a
    # tag brings the script that decides whether it is trusted. On this
    # machine the other way buys nothing and costs the most: this script and
    # the build are the tag's already, and the default branch's copy is code a
    # commit landed after the tag could change, run where the key is, before
    # anything was compared. The default branch is fetched for its signers and
    # its history, which the check reads as data. The release workflows run
    # the default branch's copy, in a job of its own that holds no token and
    # hands the build only its answer.
    Write-Host "Checking the tag" -ForegroundColor Cyan
    git fetch --quiet --no-tags origin main
    if ($LASTEXITCODE -ne 0) { throw "Could not fetch the default branch to check $Tag against. Nothing was signed." }
    & $bash.Source scripts/check-release-tag.sh $Tag refs/remotes/origin/main
    if ($LASTEXITCODE -ne 0) { throw "$Tag is not a tag this script signs for, as said above. Nothing was signed." }

    # ── Fetch what the workflow built ──────────────────────────────────────
    #
    # The workflow leaves a draft release. A draft is invisible to anyone but
    # the maintainer, so the binaries sit there unsigned without anybody being
    # able to download them, which is the property that makes this safe to do
    # in two steps.

    Write-Host "Downloading the draft release for $Tag" -ForegroundColor Cyan

    New-Item -ItemType Directory -Path $dist -Force | Out-Null
    gh release download $Tag --dir $dist --clobber
    if ($LASTEXITCODE -ne 0) {
        # A download can fail with the release right there: on the v0.17.0
        # evening a dropped connection was reported as no release at all, and
        # the advice to push the tag again pointed at the one step that had
        # worked. Ask whether the release exists before saying it does not.
        # try/catch because stderr from a native command under 'Stop' throws.
        $exists = $false
        try {
            $null = gh release view $Tag --json tagName 2>$null
            $exists = ($LASTEXITCODE -eq 0)
        } catch {
            $exists = $false
        }
        if ($exists) {
            throw "The release for $Tag is there, but downloading it failed, usually a dropped connection. Run this script again."
        }
        throw "No release found for $Tag. Push the tag and wait for build-release.yml, or start it with:`n  gh workflow run build-release.yml -f tag=$Tag"
    }

    $published = Join-Path $dist 'SHA256SUMS.sig'
    if (Test-Path $published) {
        Write-Warning "This release already carries a signature. Signing again replaces it."
        # Removed now rather than overwritten at the end, so the only
        # signature this directory can hold is one this run made. A run that
        # stops before signing would otherwise leave the downloaded one at
        # the path the upload reads.
        Remove-Item -Force $published
    }

    $checksums = Join-Path $dist 'SHA256SUMS'
    $buildInfo = Join-Path $dist 'BUILD'
    if (-not (Test-Path $checksums)) { throw "The artifact has no SHA256SUMS." }
    if (-not (Test-Path $buildInfo)) { throw "The artifact has no BUILD record." }

    # ── Check what is about to be signed ───────────────────────────────────
    #
    # A signature over a file nobody read is a signature over whatever was in
    # it. The commit is checked against the tag, and every listed file has to
    # be present with the hash the list claims.

    Write-Host "`nBuild record" -ForegroundColor Cyan
    Get-Content $buildInfo | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }

    function Read-BuildField([string]$name) {
        # Matched explicitly rather than by chaining onto Select-String's
        # result, which under StrictMode throws a message about a null
        # property when what actually happened is that the record is missing
        # a field. Failing closed is right; failing closed with an
        # unreadable reason is how a check gets skipped next time.
        $match = Select-String -Path $buildInfo -Pattern "^$name\s+(\S+)"
        if (-not $match) {
            throw "The build record has no '$name' field. Nothing was signed."
        }
        return $match.Matches.Groups[1].Value
    }

    $recordedCommit = Read-BuildField 'commit'
    if ($recordedCommit -ne $tagged) {
        throw "The build records commit $recordedCommit but $Tag points at $tagged."
    }

    $recordedTag = Read-BuildField 'tag'
    if ($recordedTag -ne $Tag) {
        throw "The build records tag $recordedTag rather than $Tag."
    }

    # ── The procedure, not only the source ─────────────────────────────────
    #
    # The commit check above says the workflow built the right source. It says
    # nothing about how, and the how is a file: scripts/build.sh decides the
    # flags, and therefore the bytes. It used to be fetched from the default
    # branch at build time, so somebody able to move that branch could change
    # what a tagged, honest commit compiled into — and reproduce.yml read the
    # same mutable file, so the reproduction agreed.
    #
    # This is the half of that fix which lives on the machine holding the key.
    # A signature is a statement about bytes; this is what lets the statement
    # mean "built by the procedure in this repository" rather than "built
    # somehow".
    $recordedScript = Read-BuildField 'buildscript'

    function Get-BlobSha256([string]$rev) {
        # Through a file rather than a pipeline: PowerShell decodes and
        # re-encodes text, which would change the bytes being hashed. The same
        # reason the signature check at the bottom uses cmd's redirection.
        $temporary = [System.IO.Path]::GetTempFileName()
        try {
            cmd /c "git show `"$rev`" > `"$temporary`" 2>nul" | Out-Null
            if ($LASTEXITCODE -ne 0) { return $null }
            if ((Get-Item $temporary).Length -eq 0) { return $null }
            return (Get-FileHash -Algorithm SHA256 $temporary).Hash.ToLower()
        }
        finally {
            Remove-Item $temporary -ErrorAction SilentlyContinue
        }
    }

    # The tag's own script, and only that. This accepted origin/main's too
    # until 2026-12-22, for v0.1.0, which was cut before its script existed.
    # Every tag since carries one, and a second accepted source is a second
    # answer to what built the release.
    $scriptRev = "${Tag}:scripts/build.sh"
    $tagScript = Get-BlobSha256 $scriptRev
    if (-not $tagScript -or $tagScript -ne $recordedScript) {
        throw @"
The release was not built by $Tag's own scripts/build.sh.

  recorded in BUILD: $recordedScript
  the tag's script:  $(if ($tagScript) { $tagScript } else { 'absent' })

scripts/build.sh decides the build flags and therefore the bytes, so a
procedure other than the tag's is a binary nobody can account for. Nothing
was signed.
"@
    }
    Write-Host "  build script matches the tag's" -ForegroundColor DarkGray

    # Line by line, as sha256sum writes it, against every file in the draft:
    # nothing skipped or trimmed, nothing listed twice, nothing in the draft
    # off the list, every file there with its hash, and the release's own
    # files named. The loop this replaces skipped a line it could not read,
    # trimmed the names, and never looked at the draft for a file the list
    # left out. reproduce.yml runs the same script on what was published.
    Write-Host "`nChecking the list against the draft's files" -ForegroundColor Cyan
    & $bash.Source scripts/check-release-list.sh "dist/$Tag" $Tag
    if ($LASTEXITCODE -ne 0) { throw "The draft's list does not say exactly what the draft holds, as said above. Nothing was signed." }

    # ── Rebuild and compare, always ────────────────────────────────────────
    #
    # Was optional, behind -Compare, and off by default until 2026-12-22: a
    # signature made without it vouched for bytes nobody here had rebuilt.
    # -Compare is still accepted and changes nothing.

    Assert-TagCheckout 'after the checks, before the rebuild'

    Write-Host "`nRebuilding locally to compare" -ForegroundColor Cyan
    Write-Host "  (identical bytes are expected wherever the toolchain came from the module cache;" -ForegroundColor DarkGray
    Write-Host "   compare the goroot line in BUILD before reading a difference as tampering)" -ForegroundColor DarkGray

    $local = Join-Path $repoRoot 'dist-local'
    if (Test-Path $local) { Remove-Item -Recurse -Force $local }
    New-Item -ItemType Directory -Path $local | Out-Null

    $buildScript = Join-Path ([System.IO.Path]::GetTempPath()) "denyfirst-build-$([System.IO.Path]::GetRandomFileName()).sh"
    try {
        cmd /c "git show `"$scriptRev`" > `"$buildScript`" 2>nul" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not read $scriptRev. Nothing was signed." }

        # Extracted, then hashed again. The first check said a matching
        # blob exists in the history; this one says the bytes about to be
        # executed are that blob.
        $extracted = (Get-FileHash -Algorithm SHA256 $buildScript).Hash.ToLower()
        if ($extracted -ne $recordedScript) {
            throw "The extracted build script hashes $extracted, not the $recordedScript in BUILD. Nothing was signed."
        }

        & $bash.Source $buildScript $Tag 'dist-local'
        if ($LASTEXITCODE -ne 0) { throw 'The local rebuild failed. Nothing was signed.' }
    }
    finally {
        Remove-Item $buildScript -ErrorAction SilentlyContinue
    }

    # Named, not only counted. "3 different" out of ten is a number an
    # operator cannot act on; the three names say at once whether this is
    # one platform's toolchain or something that needs stopping for.
    $same = 0; $different = @()
    Get-ChildItem $local -File | ForEach-Object {
        $theirs = Join-Path $dist $_.Name
        if (-not (Test-Path $theirs)) { $different += "$($_.Name) (not in the release)"; return }
        $mine = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
        if ($mine -eq (Get-FileHash -Algorithm SHA256 $theirs).Hash.ToLower()) { $same++ }
        else { $different += $_.Name }
    }

    # And the other way round: everything the list names was rebuilt
    # here. BUILD aside, which is a record rather than a build and is read
    # field by field above. A file only the workflow produced is one the
    # signature would vouch for with nothing to compare it against.
    $rebuilt = @(Get-ChildItem $local -File | ForEach-Object { $_.Name })
    foreach ($line in Get-Content $checksums) {
        # Read as check-release-list.sh has already required: two spaces, a
        # plain name, nothing to trim.
        if ($line -notmatch '^[0-9a-f]{64}  (.+)$') { throw "SHA256SUMS changed while this script read it. Nothing was signed." }
        $name = $Matches[1]
        if ($name -ne 'BUILD' -and $rebuilt -notcontains $name) { $different += "$name (not rebuilt here)" }
    }

    Write-Host "  $same identical, $($different.Count) different" -ForegroundColor DarkGray
    foreach ($name in $different) { Write-Host "    differs: $name" -ForegroundColor Yellow }
    Remove-Item -Recurse -Force $local

    # A refusal, not a line to read. The passphrase prompt comes next,
    # and until 2026-10-01 it came after a difference count too: the
    # count was printed, and the signature over the files it counted was
    # one keystroke away. The image's digest in particular is trusted
    # because this comparison holds it (S17), so a difference is never
    # signed past. If it is the toolchain -- BUILD's goroot line against
    # `go env GOROOT` here -- that is fixed here, and this run again.
    if ($different.Count -gt 0) {
        throw "$($different.Count) file(s) built here are not the release's. Compare the goroot line in BUILD with go env GOROOT before reading this as tampering. Nothing was signed."
    }

    # ── Sign ───────────────────────────────────────────────────────────────
    #
    # Only SHA256SUMS is signed. Signing every file would produce a signature
    # nobody checks in full; signing the list means one verification covers
    # every artifact, and the list itself is the record of what was released.

    Write-Host "`nSigning SHA256SUMS" -ForegroundColor Cyan
    ssh-keygen -Y sign -f $SigningKey -n $Namespace $checksums
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw 'Signing failed.'
    }

    $allowed = Join-Path $repoRoot '.allowed_signers'
    if (Test-Path $allowed) {
        Write-Host 'Verifying the signature as a user would' -ForegroundColor Cyan

        # cmd's redirection rather than a PowerShell pipeline: Get-Content
        # decodes and re-encodes, which turns the LF endings into CRLF and
        # changes the bytes the signature covers. The check would then fail on
        # a perfectly good file, which is worse than not checking — it teaches
        # whoever sees it to ignore the result.
        # Every interpolated value is quoted. $Tag is constrained by
        # ValidatePattern and $Identity is not, so an identity containing a
        # quote would otherwise end the argument and hand the rest to cmd as
        # commands. It is an operator-supplied parameter rather than anything
        # a stranger sends, which makes this cheap rather than urgent — and
        # cheap is not a reason to leave it.
        cmd /c "ssh-keygen -Y verify -f `"$allowed`" -I `"$Identity`" -n `"$Namespace`" -s `"$checksums.sig`" < `"$checksums`""
        if ($LASTEXITCODE -ne 0) {
            # Removed, so that a signature nobody could verify is not there
            # for the upload to find.
            Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
            throw 'The signature did not verify against .allowed_signers. It was removed, so there is nothing to upload.'
        }
    }
    else {
        # A stop, not a warning: the tag is checked out unchanged, so the
        # file is missing from the tag itself, and a signature nobody can
        # check the way a user would is not one to upload.
        Remove-Item -Force "$checksums.sig" -ErrorAction SilentlyContinue
        throw '.allowed_signers is missing from the tag, so the signature could not be checked the way a user would. It was removed. Nothing was signed.'
    }

    Write-Host "`nSigned." -ForegroundColor Green
    Write-Host "Publish with the block in docs/releasing.md, Publish: it uploads the" -ForegroundColor Green
    Write-Host "signature and the notes, and publishes only if the draft still holds" -ForegroundColor Green
    Write-Host "exactly the files in dist\$Tag, the ones checked and signed here." -ForegroundColor Green
}
finally {
    Pop-Location
}