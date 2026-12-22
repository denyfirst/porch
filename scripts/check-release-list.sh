#!/bin/sh
# Checks a release's files against its list, SHA256SUMS, before anything
# vouches for them. A signature over the list is a statement about every file
# it names and about nothing else, so the list has to say exactly what the
# release holds:
#
#   - every line is sha256sum's own form: 64 lowercase hex digits, two
#     spaces, and a plain name, with nothing trimmed or skipped;
#   - no name is listed twice;
#   - it names docker-compose.yml, BUILD, the release's image, porchd for both
#     of a server's architectures, the demonstration build and porch-scan, and
#     every other name it holds carries this release's version;
#   - every file in the folder is on it, except the list and its signature;
#   - every file on it is there, with the hash it claims.
#
#   sh scripts/check-release-list.sh DIR TAG
#
# Used by release.ps1 on the draft before it rebuilds and signs, and by
# reproduce.yml on the published release.
set -eu

refuse() {
	printf 'release list refused: %s\n' "$1" >&2
	exit 1
}
[ "$#" = 2 ] || {
	echo "usage: $0 DIR TAG" >&2
	exit 2
}
dir=$1 tag=$2
case "${tag}" in
'' | *[!A-Za-z0-9.-]*) refuse 'give the tag as vX.Y.Z or vX.Y.Z-rcN' ;;
esac
printf '%s\n' "${tag}" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?' ||
	refuse "${tag} is neither vX.Y.Z nor vX.Y.Z-rcN"
[ -d "${dir}" ] || refuse "${dir} is not a folder"
list="${dir}/SHA256SUMS"
[ -f "${list}" ] && [ ! -L "${list}" ] || refuse "${dir} holds no SHA256SUMS"
[ -s "${list}" ] || refuse 'SHA256SUMS is empty'

# The form, line by line. A carriage return is refused by name, because a
# line that ends in one still looks right when printed. Counted with tr:
# Git for Windows' grep drops one at the end of a line before matching.
if [ "$(LC_ALL=C tr -cd '\r' <"${list}" | wc -c | tr -d ' ')" != 0 ]; then
	refuse 'SHA256SUMS has carriage returns: it is not the file the workflow wrote'
fi
odd=$(LC_ALL=C grep -cvxE '[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._-]*' "${list}" || true)
[ "${odd}" = 0 ] ||
	refuse "SHA256SUMS has ${odd} line(s) that are not a hash, two spaces and a plain name"

names=$(cut -c67- "${list}")
twice=$(printf '%s\n' "${names}" | LC_ALL=C sort | uniq -d)
[ -z "${twice}" ] || refuse "SHA256SUMS lists $(printf '%s' "${twice}" | tr '\n' ' ')more than once"

for required in docker-compose.yml BUILD "porch-image_${tag}.tar" \
	"porchd_${tag}_linux_amd64" "porchd_${tag}_linux_arm64" \
	"porchd-demonstration_${tag}_linux_amd64" "porch-scan_${tag}_linux_amd64"; do
	printf '%s\n' "${names}" | grep -qxF -- "${required}" ||
		refuse "SHA256SUMS does not list ${required}"
done
# Names hold only the characters checked above: splitting them is safe.
set -f
for name in ${names}; do
	case "${name}" in
	docker-compose.yml | BUILD) ;;
	*_"${tag}"_* | *_"${tag}".tar) ;;
	*) refuse "SHA256SUMS lists ${name}, which is not a file of ${tag}" ;;
	esac
done
set +f

# Nothing in the folder that the list does not name.
for path in "${dir}"/* "${dir}"/.[!.]* "${dir}"/..?*; do
	[ -e "${path}" ] || [ -L "${path}" ] || continue
	name=${path##*/}
	case "${name}" in
	SHA256SUMS | SHA256SUMS.sig) continue ;;
	esac
	[ -f "${path}" ] && [ ! -L "${path}" ] || refuse "${name} is not a plain file"
	printf '%s\n' "${names}" | grep -qxF -- "${name}" ||
		refuse "${name} is in the release but not on the list, so no signature would cover it"
done

# And every file on it, present and with its hash. --strict refuses a line
# sha256sum would otherwise pass over.
if ! (cd "${dir}" && sha256sum --strict --quiet -c SHA256SUMS) >&2; then
	refuse 'a file on the list is missing or does not match its hash'
fi
printf 'release list for %s: %s files, each listed once, each matching, nothing unlisted\n' \
	"${tag}" "$(printf '%s\n' "${names}" | wc -l | tr -d ' ')"
