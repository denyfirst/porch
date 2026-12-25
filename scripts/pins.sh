#!/bin/sh
# Says which of the tools the workflows pin have fallen behind.
#
# A workflow runs a tool at one written version, so that what checks this
# repository changes when somebody changes it. Then nobody hears of the next
# one: on 2026-12-25 every tool pinned here was behind, the security linter
# since August, and an old one does not know what to look for.
#
#   sh scripts/pins.sh
#
# It prints a line for each and ends with 0, or with 1 when one is behind, or
# with 2 when a pin or an answer could not be read, which is never "current".
#
# A version counts once it has been out for fourteen days. What CI runs is
# somebody else's code, and a bad release is mostly found in its first days, by
# others. One its author has withdrawn is not offered by the go command, and a
# pin on one is behind at once. A new major version has another module path, and
# is not seen here.
set -eu
cd "$(dirname "$0")/.."
wait=14
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

unreadable() {
	echo "$1" >&2
	exit 2
}

# Every "go install", "go get" and "go run" of a module by version, and the
# release of Porch a workflow checks with, which is a module too.
cat .github/workflows/*.yml | tr -d '\r' | sed '/^[[:space:]]*#/d' >"${tmp}/text"
grep -E '(^|[^a-z])go (install|get|run) .*@' "${tmp}/text" | tr ' ' '\n' | grep '@' >"${tmp}/named" || true
sed -n 's#^ *porch-version: *#github.com/denyfirst/porch@#p' "${tmp}/text" >>"${tmp}/named"
sed 's#/cmd/[^@]*@#@#' "${tmp}/named" | sort -u >"${tmp}/pins"
if grep -vE '^[a-z0-9.-]+(/[A-Za-z0-9._-]+)+@v[0-9]+\.[0-9]+\.[0-9]+$' "${tmp}/pins" >"${tmp}/odd"; then
	unreadable "A workflow names a tool without a version this reads: $(head -n 1 "${tmp}/odd")"
fi
[ -s "${tmp}/pins" ] || unreadable 'The workflows pin no tool this can see, so nothing was compared.'

now=$(date -u +%s)
status=0
while IFS=@ read -r module pinned; do
	GOFLAGS='' GOWORK=off go list -m -versions -f '{{range .Versions}}{{println .}}{{end}}' "${module}" </dev/null >"${tmp}/versions" ||
		unreadable "The versions of ${module} could not be read."
	grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' "${tmp}/versions" >"${tmp}/released" ||
		unreadable "The list of versions of ${module} is empty."
	if grep -qxF "${pinned}" "${tmp}/released"; then
		awk -v pinned="${pinned}" 'after; $0 == pinned { after = 1 }' "${tmp}/released" >"${tmp}/newer"
		gone=
	else
		cp "${tmp}/released" "${tmp}/newer"
		gone=' (withdrawn)'
	fi

	due=
	soon=
	while read -r version; do
		out=$(GOFLAGS='' GOWORK=off go list -m -f '{{.Time.Unix}} {{.Time.Format "2006-01-02"}}' "${module}@${version}" </dev/null) ||
			unreadable "When ${module} ${version} came out could not be read."
		if [ $(((now - ${out% *}) / 86400)) -ge "${wait}" ]; then
			due="${version}, out since ${out#* }"
		else
			soon="${version} is out since ${out#* } and counts after ${wait} days"
		fi
	done <"${tmp}/newer"

	if [ -n "${due}${gone}" ]; then
		echo "BEHIND  ${module} ${pinned}${gone}: ${due:-${soon}}"
		status=1
	else
		echo "ok      ${module} ${pinned}${soon:+; ${soon}}"
	fi
done <"${tmp}/pins"

if [ "${status}" -ne 0 ]; then
	echo 'Move it in a pull request: every check on that one runs on the new version.'
fi
exit "${status}"
