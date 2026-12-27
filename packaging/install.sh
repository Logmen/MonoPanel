#!/bin/sh
# MonoPanel bootstrap: installs the latest release package for this system.
#
#   curl -fsSL https://monopanel.app/install.sh | sh
#
# monopanel.app/install.sh redirects here, to this file on the main branch.
#
# Set MONOPANEL_VERSION to pin a version (0.6.0), MONOPANEL_REPO to install
# from a fork, and MONOPANEL_TOKEN to read a private repository.
#
# The package is checked against the SHA256SUMS published with the release, and
# the list itself against its ed25519 signature (SHA256SUMS.sig) with the key
# below — the same key the installed panel checks every later update against.
# The signature check needs openssl 1.1.1+; without it only the checksums are
# checked, which proves the download arrived intact from GitHub but not who
# built it. A fork with its own key sets MONOPANEL_RELEASE_KEY.
set -eu

REPO="${MONOPANEL_REPO:-Logmen/MonoPanel}"
RELEASE_KEY="eoGfJciXIG9upyFNJQR7rIsXtSs506DkiXT5kiBUyhg="
RELEASE_KEY="${MONOPANEL_RELEASE_KEY:-$RELEASE_KEY}"
API="${MONOPANEL_API:-https://api.github.com}"
TOKEN="${MONOPANEL_TOKEN:-}"

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }

case "$(uname -m)" in
x86_64) ARCH=amd64; RPMARCH=x86_64 ;;
aarch64 | arm64) ARCH=arm64; RPMARCH=aarch64 ;;
*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

. /etc/os-release
case "${ID_LIKE:-} ${ID:-}" in
*debian* | *ubuntu*) KIND=deb ;;
*rhel* | *fedora* | *centos*) KIND=rpm ;;
*) echo "unsupported distribution: ${PRETTY_NAME:-unknown}" >&2; exit 1 ;;
esac

# A bearer token is letters, digits and -._~+/= (RFC 6750); anything else
# would not survive the curl config line below either.
case "$TOKEN" in
*[!A-Za-z0-9._~+/=-]*) echo "MONOPANEL_TOKEN is not a bearer token" >&2; exit 1 ;;
esac

# fetch <url> <output-file|-> [accept]. A variable assignment in front of a
# function call persists in POSIX sh, so the accept header is an argument.
# The token reaches curl as a config line on its stdin (-K -): on curl's
# command line every local user could read it in ps. printf is a shell
# builtin, so no other process gets it on a command line either.
fetch() {
	accept="${3:-application/vnd.github+json}"
	if [ "$2" = "-" ]; then
		if [ -n "$TOKEN" ]; then
			printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl -fsSL -K - -H "Accept: $accept" "$1"
		else
			curl -fsSL -H "Accept: $accept" "$1"
		fi
	elif [ -n "$TOKEN" ]; then
		printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl -fsSL -K - -H "Accept: $accept" -o "$2" "$1"
	else
		curl -fsSL -H "Accept: $accept" -o "$2" "$1"
	fi
}

# A public repository needs no API call at all: GitHub redirects
# /releases/latest to the tag page, and every asset has a plain download URL.
# The API allows 60 anonymous requests an hour per address — easily used up
# behind a shared NAT — so it is only used with a token, to read a private
# repository.
json=""
if [ -n "$TOKEN" ]; then
	release_url="$API/repos/$REPO/releases/latest"
	[ "${MONOPANEL_VERSION:-latest}" = "latest" ] || release_url="$API/repos/$REPO/releases/tags/v${MONOPANEL_VERSION#v}"
	json=$(fetch "$release_url" -) || { echo "cannot read releases of $REPO with the token" >&2; exit 1; }
	tag=$(printf '%s' "$json" | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4)
elif [ "${MONOPANEL_VERSION:-latest}" = "latest" ]; then
	# A repository without releases redirects to /releases instead of a tag.
	tag=$(curl -fsSI -o /dev/null -w '%{redirect_url}' "https://github.com/$REPO/releases/latest") || tag=""
	tag="${tag##*/}"
	case "$tag" in
	v[0-9]*) ;;
	*) echo "no release found in $REPO (private repository? set MONOPANEL_TOKEN)" >&2; exit 1 ;;
	esac
else
	tag="v${MONOPANEL_VERSION#v}"
fi
[ -n "$tag" ] || { echo "no release found in $REPO" >&2; exit 1; }
# A version with a suffix (1.0.0-rc.1) is a prerelease, whatever GitHub calls
# it: only somebody who names it gets one.
case "${MONOPANEL_VERSION:-latest} $tag" in
"latest "*-*)
	echo "the latest release of $REPO is a prerelease, $tag: set MONOPANEL_VERSION=${tag#v} to install it, or the version you want" >&2
	exit 1
	;;
esac
version="${tag#v}"

if [ "$KIND" = deb ]; then
	package="monopanel_${version}_${ARCH}.deb"
else
	package="monopanel-${version}.${RPMARCH}.rpm"
fi

# A private repository serves assets only through the API, by id; a public one
# has a plain download URL (which also answers 404 for a pinned version that
# does not exist — curl reports it).
asset_url() { # asset_url <file name>
	if [ -n "$TOKEN" ]; then
		# In GitHub's JSON an asset's "id" comes a few lines before its
		# "name", so remember the last id seen and print it at the match.
		id=$(printf '%s' "$json" | awk -v want="\"$1\"" '
			/"id": *[0-9]+,?$/ { n = $NF; gsub(/[^0-9]/, "", n); last = n }
			/"name": / && index($0, want) { print last; exit }')
		[ -n "$id" ] || { echo "release $tag has no $1" >&2; exit 1; }
		echo "$API/repos/$REPO/releases/assets/$id"
	else
		echo "https://github.com/$REPO/releases/download/$tag/$1"
	fi
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "MonoPanel $version ($package)"
fetch "$(asset_url "$package")" "$tmp/$package" application/octet-stream ||
	{ echo "cannot download $package of release $tag from $REPO" >&2; exit 1; }
fetch "$(asset_url SHA256SUMS)" "$tmp/SHA256SUMS" application/octet-stream ||
	{ echo "release $tag of $REPO has no SHA256SUMS" >&2; exit 1; }
(cd "$tmp" && sha256sum -c --ignore-missing SHA256SUMS >/dev/null) ||
	{ echo "checksum mismatch: refusing to install $package" >&2; exit 1; }

# The signature is base64 of the raw ed25519 signature; openssl wants the key
# as SubjectPublicKeyInfo, which for ed25519 is a fixed 12-byte DER prefix in
# front of the raw key — base64 of the prefix is exactly 16 characters, so the
# two base64 strings can simply be joined.
if [ "$RELEASE_KEY" = none ]; then
	echo "signature check skipped (MONOPANEL_RELEASE_KEY=none)" >&2
elif ! command -v openssl >/dev/null || ! openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
	echo "openssl 1.1.1+ not found: release signature not checked, checksums only" >&2
else
	fetch "$(asset_url SHA256SUMS.sig)" "$tmp/SHA256SUMS.sig" application/octet-stream ||
		{ echo "release $tag of $REPO has no SHA256SUMS.sig: refusing to install an unsigned release" >&2; exit 1; }
	printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$RELEASE_KEY" > "$tmp/release.pem"
	tr -d ' \n' < "$tmp/SHA256SUMS.sig" | base64 -d > "$tmp/SHA256SUMS.sig.bin"
	openssl pkeyutl -verify -pubin -inkey "$tmp/release.pem" -rawin -in "$tmp/SHA256SUMS" -sigfile "$tmp/SHA256SUMS.sig.bin" >/dev/null 2>&1 ||
		{ echo "release signature does not match the key: refusing to install $package" >&2; exit 1; }
	echo "release signature ok"
fi

# mid_sync_retry <check> <command…> runs the command, and again after a pause
# (20 s, 60 s, 120 s) while it failed only because a repository's mirror was
# caught in the middle of a sync, as <check> reads its output — as the panel's
# agent runs its own index updates and installs. A mirror holding the new
# Release file or repomd.xml and still the old index (or the other way round)
# fails every fetch for a few minutes, and neither apt (Acquire::Retries is
# for network failures) nor dnf (librepo tries again at once) waits that out.
# Any other failure ends the install at once, with its own words. The output
# shows as it comes and stays in $tmp/pm.out. The testbed's scripts run these
# three functions as well (scripts/testbed/testbed.sh mid_sync_funcs): their
# variables have a prefix of their own, as sh has no local ones.
mid_sync_retry() {
	ms_check=$1
	shift
	for ms_pause in 20 60 120 -; do
		{ if "$@" </dev/null 2>&1; then ms_status=0; else ms_status=$?; fi; echo "$ms_status" >"$tmp/pm.status"; } | tee "$tmp/pm.out"
		ms_status=$(cat "$tmp/pm.status")
		[ "$ms_status" -ne 0 ] || return 0
		{ [ "$ms_pause" != - ] && "$ms_check" "$tmp/pm.out"; } || return "$ms_status"
		echo "a repository's mirror is in the middle of a sync: trying again in ${ms_pause}s" >&2
		sleep "$ms_pause"
	done
}

# apt_mid_sync <output>: every error apt-get update printed is a fetch of an
# index file that does not match the Release file apt had just fetched (or
# the line that sums those up), and there is one — the rule of the agent's
# (internal/osprofile/debian.go IndexMidSync). A key apt lacks, a repository
# that is gone or a 404 of an index lasts.
apt_mid_sync() {
	grep '^E: ' "$1" | grep -v '^E: Some index files failed to download\.' >"$tmp/pm.errors" || return 1
	! grep -Ev '^E: Failed to fetch [^ ]+ .*(Hash Sum mismatch|File has unexpected size|Mirror sync in progress\?)' "$tmp/pm.errors" >/dev/null
}

# dnf_mid_sync <output>: every error dnf printed is a repository's metadata
# that did not come, and of it only files of repodata/ that repomd.xml names,
# each one "Cannot download, all mirrors were already tried without success"
# — the rule of the agent's (internal/osprofile/rhel.go IndexMidSync). No
# network, a name that does not resolve and a repository that is gone fail on
# repomd.xml itself, which lasts, and so does a file that failed otherwise.
dnf_mid_sync() {
	grep '^[[:space:]]*Error: ' "$1" >"$tmp/pm.errors" || return 1
	awk -v pre="Failed to download metadata for repo '" -v cut="': " -v files="Yum repo downloading error: Downloading error(s): " \
		-v failed=" - Cannot download, all mirrors were already tried without success" '
	{
		sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, "")
		rest = substr($0, length("Error: ") + 1)
		if (index(rest, pre) != 1) exit 1
		rest = substr(rest, length(pre) + 1)
		i = index(rest, cut)
		if (i <= 1) exit 1
		rest = substr(rest, i + length(cut))
		if (index(rest, files) != 1) exit 1
		rest = substr(rest, length(files) + 1)
		sub(/;$/, "", rest)
		n = split(rest, f, "; ")
		if (n == 0) exit 1
		for (k = 1; k <= n; k++) {
			name = f[k]
			sub(/^[ \t]+/, "", name); sub(/[ \t]+$/, "", name)
			e = length(name) - length(failed)
			if (e < 0 || substr(name, e + 1) != failed) exit 1
			name = substr(name, 1, e)
			if (index(name, "repodata/") != 1 || name == "repodata/repomd.xml") exit 1
		}
	}' "$tmp/pm.errors"
}

# apt and dnf speak English for the words the checks look for.
if [ "$KIND" = deb ]; then
	mid_sync_retry apt_mid_sync env LC_ALL=C.UTF-8 LANGUAGE= apt-get -q update
	# As the panel runs apt: Ubuntu's needrestart only lists the services
	# left on old libraries, which noninteractive apt would have it restart.
	DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -q -y install "$tmp/$package"
else
	# dnf fetches what expired of the metadata before it installs anything.
	mid_sync_retry dnf_mid_sync env LC_ALL=C.UTF-8 LANGUAGE= dnf -q -y install "$tmp/$package"
fi

echo
echo "Installed. Next:"
echo "  mp setup     # administrator, directories, services"
echo "  mp update    # updates: releases of $REPO (the build knows its repository; to change it: mp update settings --repo owner/name)"
