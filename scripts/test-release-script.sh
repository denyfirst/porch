#!/bin/sh
# Runs scripts/release.ps1 in a throwaway repository, with throwaway keys and
# a stand-in for gh, and checks what it runs and what it refuses before it
# signs. It runs once per release, on the machine that holds the key, which is
# not where to find a mistake in it:
#
#   - it checks the tag with the tag's own check, and runs nothing the
#     default branch holds, not even a copy of the check that would pass;
#   - a file changed or added in the checkout stops it before anything runs,
#     one that .gitignore hides or git was told not to look at as well, and one
#     added while it runs stops it before the rebuild; what the release itself
#     leaves there does not;
#   - a draft whose list leaves a file out, or that the tag does not build,
#     is not signed, with or without -Compare;
#   - neither is one whose record or list is missing or not the tag's, or one of
#     a tag that does not build here or names no release key;
#   - without a key, the tag, the tag's commit checked out, an answer from git
#     or GitHub, or a signer the default branch still trusts, it stops before it
#     goes any further, and says which;
#   - a signature by another key is removed;
#   - a draft that matches is rebuilt, compared and signed for Porch's
#     releases, and the signature verifies there and nowhere else.
#
#   sh scripts/test-release-script.sh
#
# Each of the 26 stops of release.ps1 was taken out once, on 27 December 2026,
# to see that a case here fails without it. Five have none. Four are for what
# cannot be brought about from outside: a machine without bash, a tag whose build
# script git gives once and not again, and a build script or a list that changes
# while release.ps1 works with it. The fifth is a git that cannot list the tag's
# files, where the question after it stops as well.
#
# A release is signed on Windows, where release.ps1 reads git's bytes and
# checks its signature through cmd. Elsewhere a stand-in for cmd does the same
# two things with sh, so every case runs on both. PWSH names the PowerShell to
# use where it is not pwsh. Git runs with no global or system configuration, so
# no key or setting of the machine's own is used; every key is made here and
# removed after.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
windows=no
if command -v cygpath >/dev/null 2>&1; then
	windows=yes
	# Git for Windows takes C:/ paths, and rewrites rev:path arguments
	# unless told not to.
	tmp=$(cygpath -m "${tmp}")
	MSYS_NO_PATHCONV=1
	export MSYS_NO_PATHCONV
fi
: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
tag=v9.9.9
namespace=porch-release@denyfirst.dev

for k in maintainer release; do ssh-keygen -q -t ed25519 -N '' -C "${k}" -f "${tmp}/${k}"; done

# The release: the tag's own scripts, a stand-in build, and the keys it is
# checked and signed against.
origin="${tmp}/origin.git"
repo="${tmp}/repo"
git init -q --bare "${origin}"
git init -q "${repo}"
cd "${repo}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config gpg.format ssh
git checkout -q -b main
mkdir scripts .github
cp "${here}/scripts/release.ps1" "${here}/scripts/check-release-tag.sh" \
	"${here}/scripts/check-release-list.sh" scripts/
cat >scripts/build.sh <<'EOF'
#!/bin/bash
# A stand-in for the release build: the files a release lists, made from
# the tag the same way every time.
set -eu
tag=$1 out=$2
mkdir -p "${out}"
for name in docker-compose.yml "porch-image_${tag}.tar" \
	"porchd_${tag}_linux_amd64" "porchd_${tag}_linux_arm64" \
	"porchd-demonstration_${tag}_linux_amd64" "porch-scan_${tag}_linux_amd64"; do
	printf '%s of %s\n' "${name}" "${tag}" >"${out}/${name}"
done
EOF
printf 'maintainer@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/maintainer.pub")" >.github/commit-signers
printf 'releases@denyfirst.dev namespaces="%s" %s\n' "${namespace}" "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.allowed_signers
printf '/dist/\n/dist-local/\n/NOTES.md\n.vscode/\n*_rsa\n*.log\n/scratch/\n' >.gitignore
git add scripts .github .allowed_signers .gitignore
git commit -q -m 'the release'
git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"

# The default branch moves on, with a copy of the check that passes the tag
# as the tag's does and leaves a mark when it runs.
{
	head -n 1 scripts/check-release-tag.sh
	printf ': >"%s"\n' "${tmp}/main-ran"
	tail -n +2 scripts/check-release-tag.sh
} >"${tmp}/check"
cp "${tmp}/check" scripts/check-release-tag.sh
git add scripts/check-release-tag.sh
git commit -q -m 'the default branch moves on'
git remote add origin "${origin}"
git push -q origin main "refs/tags/${tag}"

# The release is signed in a folder of its own, as docs/releasing.md has it,
# beside one that holds the stray files a maintainer's folder gathers.
mkdir .tool
: >.tool/settings
: >page.log
git worktree add -q --detach "${tmp}/release-folder" "${tag}"
repo="${tmp}/release-folder"
cd "${repo}"

# The draft the release workflow would leave: the build's files, its record
# and its list. And two it must not sign: one that holds a file its list does
# not name, and one whose list is right about a file the tag does not build.
drafted() { # $1 folder; writes its BUILD and its list
	{
		printf 'commit %s\n' "$(git rev-parse "${tag}^{commit}")"
		printf 'tag %s\n' "${tag}"
		printf 'buildscript %s\n' "$(git show "${tag}:scripts/build.sh" | sha256sum | cut -c1-64)"
	} >"$1/BUILD"
	(cd "$1" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/SHA256SUMS"
	mv "${tmp}/SHA256SUMS" "$1/SHA256SUMS"
}
draft="${tmp}/draft"
for d in good unlisted different; do bash scripts/build.sh "${tag}" "${draft}/${d}"; done
drafted "${draft}/good"
drafted "${draft}/unlisted"
printf 'a file nobody listed\n' >"${draft}/unlisted/porchd_${tag}_linux_riscv64"
printf 'and something else\n' >>"${draft}/different/porchd_${tag}_linux_arm64"
drafted "${draft}/different"

# Stands in for gh. A release download gives the draft GH_STUB names, or
# nothing for none, and for dropped, where there is one all the same; with dirty it gives the good one and also adds a file to
# the checkout, as anything running beside the script could.
cat >"${tmp}/gh-stub.sh" <<'EOF'
case "$1 $2" in
'release download') ;;
'release view') [ "${GH_STUB}" = dropped ] || exit 1; exit 0 ;;
*) exit 2 ;;
esac
case "${GH_STUB}" in none | dropped) exit 1 ;; esac
dir=
while [ "$#" -gt 0 ]; do
	[ "$1" = --dir ] && dir=$2
	shift
done
if command -v cygpath >/dev/null 2>&1; then dir=$(cygpath -u "${dir}"); fi
from=${GH_STUB}
[ "${from}" != dirty ] || from=good
mkdir -p "${dir}" && cp "${GH_DRAFT}/${from}"/* "${dir}/"
[ "${GH_STUB}" != dirty ] || : >"${GH_DIRTY}"
EOF
mkdir "${tmp}/bin"
if [ "${windows}" = yes ]; then
	printf '@"%s" "%s" %%*\r\n@exit /b %%ERRORLEVEL%%\r\n' "$(cygpath -w "$(command -v sh)")" \
		"${tmp}/gh-stub.sh" >"${tmp}/bin/gh.cmd"
	stubs=$(cygpath -u "${tmp}/bin")
else
	printf '#!/bin/sh\nexec sh "%s" "$@"\n' "${tmp}/gh-stub.sh" >"${tmp}/bin/gh"
	# cmd /c "a command line": the ones release.ps1 writes are the same in sh,
	# but for where the errors go.
	cat >"${tmp}/bin/cmd" <<'EOF'
#!/bin/sh
[ "$#" = 2 ] && [ "$1" = /c ] || exit 2
exec sh -c "$(printf '%s' "$2" | sed 's,2>nul$,2>/dev/null,')"
EOF
	chmod +x "${tmp}/bin/gh" "${tmp}/bin/cmd"
	stubs="${tmp}/bin"
fi

key="${tmp}/release"
run() { # $1 the draft gh gives, [$2 -Compare]; the output goes to ${tmp}/out
	rm -f "${tmp}/main-ran"
	status=0
	if [ "${windows}" = yes ]; then
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${draft}" GH_DIRTY="${repo}/stray.go" \
			powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w scripts/release.ps1)" \
			-Tag "${tag}" -SigningKey "$(cygpath -w "${key}")" ${2+"$2"} >"${tmp}/out" 2>&1 || status=$?
	else
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${draft}" GH_DIRTY="${repo}/stray.go" \
			"${PWSH:-pwsh}" -NoProfile -File scripts/release.ps1 -Tag "${tag}" -SigningKey "${key}" ${2+"$2"} \
			>"${tmp}/out" 2>&1 || status=$?
	fi
}
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
# What the output says, whatever the width it was written at: PowerShell
# colours an error and breaks it into lines wherever its window would end.
esc=$(printf '\033')
has() {
	sed "s/${esc}\[[0-9;]*m//g; s/^ *| //" "${tmp}/out" | tr -d ' \r\n' |
		grep -qF -- "$(printf '%s' "$1" | tr -d ' ')"
}
ran_main() { [ -e "${tmp}/main-ran" ]; }
signature="${repo}/dist/${tag}/SHA256SUMS.sig"

# The mark is real: the default branch's copy passes the tag and leaves it.
sh "${tmp}/check" "${tag}" refs/remotes/origin/main >"${tmp}/out" 2>&1 || wrong "the default branch's copy did not pass the tag"
ran_main || wrong "the default branch's copy left no mark"
git fetch -q origin main

# Each stop below prints its words, so a run that went on past it would have
# them too. What it must not have said yet is what comes next.
stops() { # $1 what, $2 the draft, $3 what it has to say, $4 what it must not have said yet
	run "$2"
	if [ "${status}" = 0 ] || ! has "$3" || has "$4" || [ -e "${signature}" ]; then
		wrong "$1 did not stop it where it should"
	else
		echo "ok    it stops: $1"
	fi
}

key="${tmp}/nowhere"
stops 'no key to sign with' none 'No signing key at' 'Checking the tag'
key="${tmp}/release"
tag=v9.9.8
stops 'no such tag here' none 'There is no tag v9.9.8 here' 'points at'
tag=v9.9.9
git checkout -q --detach main
stops 'another commit checked out' none "HEAD is $(git rev-parse HEAD) but ${tag} points at" 'Checking the tag'
git checkout -q --detach "${tag}"
# A setting git reads for status alone, so that git cannot answer.
git config status.branch neither
stops 'git cannot say what changed' none 'git status could not read the checkout before anything runs' 'Checking the tag'
git config --unset status.branch

# The signers are the ones the default branch has now, not the ones it had when
# this folder last asked.
trusting=$(git rev-parse refs/remotes/origin/main)
git checkout -q --detach "${trusting}"
printf 'other@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.github/commit-signers
git commit -q -m 'the signer goes' .github/commit-signers
git push -q origin HEAD:refs/heads/main
git update-ref refs/remotes/origin/main "${trusting}"
git checkout -q --detach "${tag}"
stops 'a tag by a signer the default branch trusts no more' none "${tag} is not a tag this script signs for" 'Downloading the draft release'
git push -q --force origin "${trusting}:refs/heads/main"
git remote set-url origin "${tmp}/gone.git"
stops 'the default branch cannot be asked' none 'Could not fetch the default branch' "release tag ${tag}: annotated"
git remote set-url origin "${origin}"
stops 'no release on GitHub' none "No release found for ${tag}" 'The artifact has no'
stops 'a release that did not come down' dropped "The release for ${tag} is there, but downloading it failed" 'No release found'

: >stray.go
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has 'stray.go' || has 'Checking the tag'; then
	wrong 'a file added to the checkout did not stop it before anything ran'
else
	echo 'ok    a file added to the checkout stops it before anything runs'
fi
rm stray.go

# git status says nothing of a file .gitignore hides, or one a machine's own
# exclude list does. The build reads both.
printf '*_extra.go\n' >>"$(git rev-parse --git-path info/exclude)"
for hidden in page.log cmd_extra.go scratch/note web/dist/x.log; do
	mkdir -p "$(dirname "${hidden}")"
	: >"${hidden}"
	if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
		wrong "git status lists ${hidden}, so this shows nothing"
	fi
	run none
	if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has "!! ${hidden%%/*}" || has 'Checking the tag'; then
		wrong "${hidden}, which git hides, did not stop it before anything ran"
	else
		echo "ok    a file git hides stops it before anything runs: ${hidden}"
	fi
	rm -r "${hidden%%/*}"
done

printf '# changed\n' >>.gitignore
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || has 'Checking the tag'; then
	wrong 'a changed file did not stop it before anything ran'
else
	echo 'ok    a changed file stops it before anything runs'
fi
git checkout -q -- .gitignore

# The tag's own check, changed so that it leaves a mark, and git told not to
# look at it.
for unseen in assume-unchanged skip-worktree; do
	git update-index "--${unseen}" scripts/check-release-tag.sh
	printf ': >"%s"\n' "${tmp}/changed-ran" >>scripts/check-release-tag.sh
	[ -z "$(git status --porcelain)" ] || wrong "git status sees the change despite --${unseen}, so this shows nothing"
	run none
	if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has 'M scripts/check-release-tag.sh' ||
		has 'Checking the tag' || [ -e "${tmp}/changed-ran" ]; then
		wrong "a changed file under git update-index --${unseen} did not stop it before anything ran"
	else
		echo "ok    a changed file under git update-index --${unseen} stops it before anything runs"
	fi
	rm -f "${tmp}/changed-ran"
	git update-index "--no-${unseen}" scripts/check-release-tag.sh
	git checkout -q -- scripts/check-release-tag.sh
done

run none
if [ "${status}" = 0 ] || ! has "release tag ${tag}: annotated, named ${tag}" || ! has "No release found for ${tag}"; then
	wrong "the tag's own check did not run, or the missing draft did not stop it"
elif ran_main; then
	wrong "it ran the default branch's copy of the check"
else
	echo "ok    the tag's own check runs, and nothing of the default branch's"
fi

run dirty
if [ "${status}" = 0 ] || ! has 'has changes after the checks, before the rebuild' || ! has 'stray.go' ||
	has 'Rebuilding locally' || [ -e "${signature}" ]; then
	wrong 'a file added while it ran did not stop it before the rebuild'
elif ran_main; then
	wrong "it ran the default branch's copy of the check"
else
	echo 'ok    a file added while it runs stops it before the rebuild, and nothing is signed'
fi
rm -f stray.go

run unlisted
if [ "${status}" = 0 ] || ! has 'is in the release but not on the list' || has 'Rebuilding locally' || [ -e "${signature}" ]; then
	wrong 'a draft with a file its list does not name was not refused before the rebuild'
else
	echo 'ok    a draft with a file its list does not name is refused, and nothing is signed'
fi

# Without -Compare, which once meant without the comparison, and with it.
for compare in without with; do
	if [ "${compare}" = with ]; then run different -Compare; else run different; fi
	if [ "${status}" = 0 ] || ! has "differs: porchd_${tag}_linux_arm64" || has 'Signing SHA256SUMS' || [ -e "${signature}" ]; then
		wrong "a draft the tag does not build was not refused, ${compare} -Compare"
	else
		echo "ok    a draft the tag does not build is refused, ${compare} -Compare, and nothing is signed"
	fi
done

# Drafts whose record or list is not the tag's. Each list agrees with its
# draft, unless the list is what is wrong.
other="${draft}/other"
listed() { # writes the list of the draft in ${other}
	rm -f "${other}/SHA256SUMS"
	(cd "${other}" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/SHA256SUMS"
	mv "${tmp}/SHA256SUMS" "${other}/SHA256SUMS"
}
fresh() {
	rm -rf "${other}"
	cp -R "${draft}/good" "${other}"
}
fresh && rm "${other}/SHA256SUMS"
stops 'a draft without a list' other 'The artifact has no SHA256SUMS' 'Build record'
fresh && rm "${other}/BUILD"
stops 'a draft without a record' other 'The artifact has no BUILD record' 'Build record'
fresh && sed '/^commit /d' "${draft}/good/BUILD" >"${other}/BUILD" && listed
stops 'a record that names no commit' other "The build record has no 'commit' field" 'cannot be found on this object'
fresh && sed 's/^commit ......../commit 00000000/' "${draft}/good/BUILD" >"${other}/BUILD" && listed
stops 'a draft of another commit' other 'The build records commit 00000000' 'Checking the list'
fresh && sed 's/^tag .*/tag v9.9.8/' "${draft}/good/BUILD" >"${other}/BUILD" && listed
stops 'a draft of another tag' other "The build records tag v9.9.8 rather than ${tag}" 'Checking the list'
fresh && sed 's/^buildscript ......../buildscript 00000000/' "${draft}/good/BUILD" >"${other}/BUILD" && listed
stops 'a draft another script built' other "was not built by ${tag}'s own scripts/build.sh" "build script matches the tag's"

# Tags that are wrong themselves, each with the draft a good one would have.
release=${tag}
cp scripts/build.sh "${tmp}/build.sh"
candidate() { # $1 its number; what is wrong with it is changed in the checkout
	tag="${release}-rc$1" signature="${repo}/dist/${release}-rc$1/SHA256SUMS.sig"
	git commit -q -a -m "${tag}"
	git push -q --force origin HEAD:refs/heads/main
	git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"
	rm -rf "${other}"
	bash "${tmp}/build.sh" "${tag}" "${other}"
	drafted "${other}"
}
git checkout -q --detach "${trusting}"
echo 'exit 1' >>scripts/build.sh
candidate 1
stops 'a tag that does not build here' other 'The local rebuild failed' '0 different'
git checkout -q --detach "${trusting}"
git rm -q .allowed_signers
candidate 2
stops 'a tag that names no release key' other '.allowed_signers is missing from the tag' 'Signed.'
git push -q --force origin "${trusting}:refs/heads/main"
tag=${release} signature="${repo}/dist/${release}/SHA256SUMS.sig"
git checkout -q --detach "${tag}"
rm -rf "${other}"

# What somebody's own check would refuse is not left there to upload.
key="${tmp}/maintainer"
stops 'a signature by another key' good 'did not verify against .allowed_signers. It was removed' 'Signed.'
key="${tmp}/gitconfig"
stops 'a key that is none' good 'Signing failed.' 'Verifying the signature'
key="${tmp}/release"

verifies() { # $1 the namespace
	ssh-keygen -Y verify -f "${tmp}/any" -I releases@denyfirst.dev -n "$1" \
		-s "${signature}" <"${repo}/dist/${tag}/SHA256SUMS" >"${tmp}/out" 2>&1
}
printf 'releases@denyfirst.dev %s\n' "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >"${tmp}/any"
# What an earlier run, the publishing step and an editor leave is no change.
mkdir -p dist/v0.0.1 dist-local .vscode
: >dist/v0.0.1/left
: >dist-local/left
: >.vscode/settings.json
printf 'What changed\n' >NOTES.md
run good
if [ "${status}" != 0 ] || ! has '6 identical, 0 different' || ! has 'Signed.' || [ ! -f "${signature}" ]; then
	wrong 'a draft that matches was not rebuilt, compared and signed'
elif [ ! -f NOTES.md ]; then
	wrong "it removed the maintainer's notes"
elif ran_main; then
	wrong "it ran the default branch's copy of the check"
elif ! verifies "${namespace}"; then
	wrong "the signature does not verify for Porch's releases"
elif verifies file; then
	wrong 'the signature verifies in the namespace every product once shared'
else
	echo 'ok    a draft that matches is rebuilt, compared and signed, for Porch alone'
fi

# And goes away with one command, which the folder beside it does not notice.
cd "${tmp}/repo"
if git worktree remove "${repo}" >"${tmp}/out" 2>&1 && [ ! -e "${repo}" ] && [ -f page.log ] && [ -f .tool/settings ]; then
	echo 'ok    the folder it was signed in is removed, and nothing beside it'
else
	wrong 'the folder it was signed in was not removed as docs/releasing.md says'
fi

[ "${failed}" -eq 0 ] || {
	echo 'release.ps1 did something wrong' >&2
	exit 1
}
echo "release.ps1 ran only the tag's own files and refused what it must."
