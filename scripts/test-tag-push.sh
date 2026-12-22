#!/bin/sh
# Runs the two statements of docs/releasing.md that push a release tag, the
# dry run's and the release's, as they are written there. A pushed tag stays
# for ever, so each pushes only from this repository, by the address a push
# goes to, and only a tag on the commit main is on. Anywhere else it says STOP
# and pushes nothing:
#
#   - from another product's folder, from one with a name like this one's, and
#     from one with no address at all;
#   - where only the address a push goes to is another;
#   - a tag that was there already, on an older commit, and one never made.
#
#   sh scripts/test-tag-push.sh
#
# PowerShell gets each statement on its input, a line at a time, as its window
# does: Windows PowerShell on Windows, where a release is tagged, and pwsh, or
# what PWSH names, elsewhere. The addresses are folders of this test, so
# nothing reaches a network. The statement is the same in every denyfirst
# product, and was Rootwell's first.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
shell=${PWSH:-pwsh}
if command -v cygpath >/dev/null 2>&1; then
	tmp=$(cygpath -m "${tmp}")
	shell=powershell.exe
fi

# No setting of the person who runs this, their signing key least of all.
: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM

# Each statement, whole, from its first line to its last.
awk -v out="${tmp}/push" '/^if \("\$\(git remote get-url/ { on = 1; n++ }
	on { print >(out n) }
	/^} else { git push/ { on = 0 }' "${here}/docs/releasing.md"
tag_of() { sed -n 's/^} else { git push origin \(v[0-9.]*\(-rc[0-9]*\)\{0,1\}\) }$/\1/p' "${tmp}/$1" 2>/dev/null || true; }
dry=$(tag_of push1)
release=$(tag_of push2)
if [ "${dry}" != "${release}-rc1" ] || [ -z "${release}" ] || [ -e "${tmp}/push3" ] ||
	[ "$(grep -c 'git push' "${here}/docs/releasing.md")" != 2 ]; then
	echo 'docs/releasing.md pushes a tag in another way than the two statements this runs' >&2
	exit 1
fi

for name in denyfirst/porch denyfirst/site denyfirst/porch-action evildenyfirst/porch someone/porch; do
	git init -q --bare "${tmp}/${name}.git"
done
ours="${tmp}/denyfirst/porch.git"
work="${tmp}/work"
git init -q -b main "${work}"
cd "${work}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config tag.gpgsign false
git commit -q --allow-empty -m 'the release'
git remote add origin "${ours}"

failed=0
try() { # $1 the statement, $2 its tag, $3 what, [$4 what it says when it stops]
	{ cat "${tmp}/$1" && echo; } | "${shell}" -NoProfile -NonInteractive -Command - >"${tmp}/out" 2>&1 || true
	there=$(for r in "${tmp}"/*/*.git; do git -C "${r}" tag; done)
	good=no
	if [ -n "${4-}" ]; then
		if [ -z "${there}" ] && grep -qF -- "STOP: $4" "${tmp}/out"; then good=yes; fi
	elif [ "${there}" = "$2" ] && [ "$(git -C "${ours}" tag)" = "$2" ] && ! grep -q STOP "${tmp}/out"; then
		good=yes
	fi
	if [ "${good}" = yes ]; then
		echo "ok    $3"
	else
		echo "WRONG: $3"
		sed 's/^/      /' "${tmp}/out"
		failed=1
	fi
	for r in "${tmp}"/*/*.git; do git -C "${r}" tag -d "$2" >/dev/null 2>&1 || true; done
}
elsewhere="this is not porch's repository"
another='is not on the commit main is on'

git tag -a -m dry "${dry}"
git tag -a -m release "${release}"
try push1 "${dry}" 'the dry run pushes its tag from this repository'
try push2 "${release}" 'the release pushes its tag from this repository'
for other in denyfirst/site denyfirst/porch-action evildenyfirst/porch someone/porch; do
	git remote set-url origin "${tmp}/${other}.git"
	try push2 "${release}" "no release tag goes to ${other}" "${elsewhere}"
done
try push1 "${dry}" "nor does the dry run's" "${elsewhere}"
git remote set-url origin "${ours}"
git remote set-url --push origin "${tmp}/denyfirst/site.git"
try push2 "${release}" 'nor to another address that only a push takes' "${elsewhere}"
git remote remove origin
try push2 "${release}" 'nor from a folder with no address' "${elsewhere}"
git remote add origin "${ours}"

git commit -q --allow-empty -m 'main moves on'
try push2 "${release}" 'a tag that was there already, on an older commit, stays here' "${release} ${another}"
try push1 "${dry}" "and so does the dry run's" "${dry} ${another}"
git tag -d "${release}" >/dev/null
try push2 "${release}" 'and nothing is pushed where the tag was not made' "${release} ${another}"

[ "${failed}" -eq 0 ] || {
	echo 'a release tag can be pushed where it must not be' >&2
	exit 1
}
echo 'A release tag goes only to its own repository, on the commit main is on.'
