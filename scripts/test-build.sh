#!/bin/sh
# Builds the release twice with scripts/build.sh, the second time with a
# machine's own Go settings in the way, and requires the same bytes.
#
#   sh scripts/test-build.sh OUTPUT_FILE
#
# Each setting below changes the files or breaks the build when it is let
# through. A maintainer's shell can carry one, and so can what `go env -w`
# once stored. release.ps1 would then refuse an honest release, and somebody
# reproducing one would read their own settings as tampering.
#
# Some settings change no file: they let in a toolchain that nobody checked. A
# stand-in for go, in front of the real one, writes down what it is given.
#
# The list of what was built goes to OUTPUT_FILE. CI runs this on Linux and on
# Windows and compares the two: a release is built on the one and rebuilt
# before it is signed on the other.
set -eu
out=${1:?usage: test-build.sh OUTPUT_FILE}
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
tag=v0.0.0
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi; }
list() { (cd "${tmp}/$1" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/$1.sums"; }

cd "${here}"
bash scripts/build.sh "${tag}" "${tmp}/plain" >"${tmp}/log" 2>&1 || {
	cat "${tmp}/log" >&2
	echo 'the release does not build' >&2
	exit 1
}
list plain
[ "$(wc -l <"${tmp}/plain.sums" | tr -d ' ')" = 13 ] || {
	cat "${tmp}/plain.sums" >&2
	echo 'the build did not make the 13 files a release lists' >&2
	exit 1
}

printf 'GOARM64=v9.0\nGOFIPS140=latest\nGOFLAGS=-tags=demo\n' >"${tmp}/stored"
printf 'go 1.0\n' >"${tmp}/go.work"
failed=0
tried() { # $1 what is set; the rest are the settings, as env takes them
	name=$1
	shift
	rm -rf "${tmp}/set"
	if ! env "$@" bash scripts/build.sh "${tag}" "${tmp}/set" >"${tmp}/log" 2>&1; then
		tail -n 5 "${tmp}/log" | sed 's/^/      /'
		echo "WRONG: ${name} broke the build"
		failed=1
		return
	fi
	list set
	if cmp -s "${tmp}/plain.sums" "${tmp}/set.sums"; then
		echo "ok    the same files, whatever ${name} says"
	else
		echo "WRONG: ${name} changed the release"
		failed=1
	fi
}
tried 'go env -w' GOENV="$(native "${tmp}/stored")"
tried 'the shell' GOAMD64=v3 GOARM64=v9.0 GOFLAGS=-tags=demo GOFIPS140=latest CGO_ENABLED=1 CC=nosuch \
	GOOS=plan9 GOARCH=s390x GOTOOLCHAIN=go1.21.0 GOROOT="$(native "${tmp}/none")" \
	GOWORK="$(native "${tmp}/go.work")" GO111MODULE=off GOEXPERIMENT=nosuch \
	GO_EXTLINK_ENABLED=1 GODEBUG=http2client=0,tls10server=1

mkdir "${tmp}/bin"
cat >"${tmp}/bin/go" <<'STAND'
#!/bin/sh
{ env | grep -E '^GO(SUMDB|NOSUMDB|PRIVATE|NOPROXY|INSECURE)=' | LC_ALL=C sort | tr '\n' ' '; echo; } >>"${GO_ASKED}"
exec "${GO_REAL}" "$@"
STAND
chmod +x "${tmp}/bin/go"
: >"${tmp}/asked"
tried 'the checksum database' GO_REAL="$(command -v go)" GO_ASKED="${tmp}/asked" PATH="${tmp}/bin:${PATH}" \
	GOSUMDB=off GONOSUMDB='*' GOPRIVATE='*' GONOPROXY='*' GOINSECURE='*'
if [ "$(sort -u "${tmp}/asked")" = 'GOINSECURE= GONOPROXY= GONOSUMDB= GOPRIVATE= GOSUMDB=sum.golang.org ' ]; then
	echo 'ok    whatever go fetches is checked against its public checksum database'
else
	sort -u "${tmp}/asked" | sed 's/^/      /'
	echo 'WRONG: a setting of the machine switches off the check of what go fetches'
	failed=1
fi

[ "${failed}" -eq 0 ] || {
	echo "the machine's own settings reach the release" >&2
	exit 1
}
cp "${tmp}/plain.sums" "${out}"
echo 'The release is the same whatever the machine is set to.'
