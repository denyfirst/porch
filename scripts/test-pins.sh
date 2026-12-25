#!/bin/sh
# Runs scripts/pins.sh against workflows made here and a stand-in for the go
# command that answers from a table:
#
#   - behind is said once a newer version has been out for fourteen days, of the
#     newest that has, and not of a younger one or of a release candidate;
#   - a pin its author has withdrawn is behind at once;
#   - a pin or an answer it cannot read is an error, and never "current";
#   - every version this repository's own workflows name is one it compares.
#
#   sh scripts/test-pins.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
mkdir -p "${tmp}/bin" "${tmp}/work/scripts" "${tmp}/work/.github/workflows"
cp "${here}/scripts/pins.sh" "${tmp}/work/scripts/"
HUB="${tmp}/table"
export HUB

# A line of the table is a module, a version and the days it has been out, "-"
# for a time that is not told. A module in ${HUB}.gone is answered for in part.
cat >"${tmp}/bin/go" <<'EOF'
#!/bin/sh
set -eu
[ "$1 $2" = 'list -m' ] || exit 2
shift 2
versions=
while [ $# -gt 1 ]; do
	case "$1" in -versions) versions=yes && shift ;; -f) shift 2 ;; *) exit 2 ;; esac
done
module=${1%@*}
if [ -n "${versions}" ]; then
	awk -v m="${module}" '$1 == m { print $2 }' "${HUB}"
	echo
	if grep -qxF "${module}" "${HUB}.gone"; then exit 1; fi
	exit 0
fi
days=$(awk -v m="${module}" -v v="${1#*@}" '$1 == m && $2 == v { print $3 }' "${HUB}")
[ "${days}" != - ] || exit 1
echo "$(($(date -u +%s) - days * 86400 - 60)) day-${days}"
EOF
chmod +x "${tmp}/bin/go"
real=${PATH}
PATH="${tmp}/bin:${PATH}"
export PATH

failed=0
says() { # $1 what, $2 how it ends, $3 the lines about pins, $4 the workflow, $5 the table, [$6 a module whose answer breaks off]
	printf '%b' "$4" >"${tmp}/work/.github/workflows/a.yml"
	printf '%b' "$5" >"${HUB}"
	printf '%s\n' "${6-}" >"${HUB}.gone"
	status=0
	sh "${tmp}/work/scripts/pins.sh" >"${tmp}/out" 2>"${tmp}/err" || status=$?
	if [ "${status}" = "$2" ] && [ "$(grep -E '^(ok|BEHIND) ' "${tmp}/out")" = "$3" ]; then echo "ok    $1"; else
		echo "WRONG: $1 (${status})"
		sed 's/^/      /' "${tmp}/out" "${tmp}/err"
		failed=1
	fi
}

tool='          go install example.org/tool/cmd/check@v1.2.0\n'
old='example.org/tool v1.1.0 400\nexample.org/tool v1.2.0 90\n'
says 'the newest is pinned' 0 'ok      example.org/tool v1.2.0' "${tool}" "${old}"
says 'a newer one is out for fourteen days' 1 'BEHIND  example.org/tool v1.2.0: v1.3.0, out since day-14' "${tool}" "${old}example.org/tool v1.3.0 14\n"
says 'and for thirteen' 0 'ok      example.org/tool v1.2.0; v1.3.0 is out since day-13 and counts after 14 days' "${tool}" "${old}example.org/tool v1.3.0 13\n"
says 'of two newer, the one that is old enough is named' 1 'BEHIND  example.org/tool v1.2.0: v1.10.0, out since day-20' "${tool}" "${old}example.org/tool v1.3.0 60\nexample.org/tool v1.10.0 20\nexample.org/tool v1.11.0 2\n"
says 'a release candidate is none' 0 'ok      example.org/tool v1.2.0' "${tool}" "${old}example.org/tool v1.3.0-rc.1 60\n"
says 'the pinned one is withdrawn' 1 'BEHIND  example.org/tool v1.2.0 (withdrawn): v1.1.0, out since day-400' "${tool}" 'example.org/tool v1.1.0 400\n'
says 'a longer version is not the pinned one' 1 'BEHIND  example.org/tool v1.2.1 (withdrawn): v1.2.10, out since day-30' \
	'          go install example.org/tool/cmd/check@v1.2.1\n' 'example.org/tool v1.2.10 30\n'
says 'two on one line, and Windows line ends' 1 'BEHIND  example.org/one v1.0.0: v1.1.0, out since day-50
ok      example.org/two/v2 v2.0.0' '          go get example.org/one/cmd/x@v1.0.0 example.org/two/v2@v2.0.0\r\n' \
	'example.org/one v1.0.0 90\nexample.org/one v1.1.0 50\nexample.org/two/v2 v2.0.0 90\n'
says 'the release of Porch a workflow checks with' 1 'BEHIND  github.com/denyfirst/porch v0.50.1: v0.51.0, out since day-15' \
	'          porch-version: v0.50.1\n' 'github.com/denyfirst/porch v0.50.1 40\ngithub.com/denyfirst/porch v0.51.0 15\n'
says 'a comment pins nothing' 0 'ok      example.org/tool v1.2.0' "  # go install example.org/old/cmd/x@v0.0.1\n${tool}" "${old}"
says 'a tool without a version' 2 '' "${tool}          go install example.org/other/cmd/x@latest\n" "${old}example.org/other v1.0.0 90\n"
says 'no tool at all' 2 '' '          go build ./...\n' "${old}"
says 'an answer that breaks off' 2 '' "${tool}" "${old}" example.org/tool
says 'an answer with no version in it' 2 '' "${tool}" 'example.org/another v1.0.0 1\n'
says 'a version whose time is not told' 2 '' "${tool}" "${old}example.org/tool v1.3.0 -\n"

# This repository's own workflows: whatever the table says, each version they
# name is one the script compared.
rm "${tmp}/work/.github/workflows/a.yml"
cp "${here}"/.github/workflows/*.yml "${tmp}/work/.github/workflows/"
sed '/^[[:space:]]*#/d' "${here}"/.github/workflows/*.yml | tr -d '\r' |
	grep -oE '(@|porch-version: )v[0-9]+\.[0-9]+\.[0-9]+' | sed 's/.*v/v/' | sort -u >"${tmp}/named"
cat >"${tmp}/bin/go" <<'EOF'
#!/bin/sh
if [ "$3" = -versions ]; then echo v0.0.1; else echo '0 day-0'; fi
EOF
sh "${tmp}/work/scripts/pins.sh" >"${tmp}/out" 2>"${tmp}/err" || true
awk '/^(ok|BEHIND) / { print $3 }' "${tmp}/out" | sort -u >"${tmp}/compared"
if [ -s "${tmp}/named" ] && cmp -s "${tmp}/named" "${tmp}/compared"; then echo 'ok    every version the workflows here name is compared'; else
	echo 'WRONG: the workflows here name versions the script does not compare'
	diff "${tmp}/named" "${tmp}/compared" | sed 's/^/      /' || true
	failed=1
fi
PATH=${real}
exit "${failed}"
