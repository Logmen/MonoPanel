#!/usr/bin/env bash
# Compare the versions this repository pins by hand with what their authors
# publish: Go, Roundcube, phpMyAdmin. No package manager looks after them, so
# a security release upstream goes unnoticed until somebody compares.
# Run it before every release (make pinned); .github/workflows/security.yml
# does so once a week.
#
# Usage: scripts/pinned-versions.sh
# Exits 1 when a newer version is out, 2 when an author's page did not answer.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

fetch() { curl -fsSL --retry 3 --max-time 30 "$@"; }

# const <name> = "<version>" of a Go file
pinned() { sed -nE "s/^[[:space:]]*(const )?$1[[:space:]]*=[[:space:]]*\"([^\"]+)\".*/\2/p" "$2" | head -1; }

rc=0
compare() { # <name> <pinned> <latest>
	if [ -z "$2" ]; then
		echo "$1: the pinned version was not found in the sources" >&2
		rc=2
	elif [ -z "$3" ]; then
		echo "$1: pinned $2, the latest version could not be read" >&2
		rc=2
	elif [ "$2" = "$3" ]; then
		echo "$1: $2, the latest"
	elif [ "$(printf '%s\n%s\n' "$2" "$3" | sort -V | tail -1)" = "$2" ]; then
		echo "$1: $2, newer than the published $3"
	else
		echo "$1: pinned $2, $3 is out" >&2
		[ "$rc" = 2 ] || rc=1
	fi
}

go=$(sed -nE 's/^go ([0-9.]+)$/\1/p' go.mod)
# The newest release of the same branch: go1.27.x for go 1.27.5.
compare Go "$go" "$(fetch 'https://go.dev/dl/?mode=json&include=all' | grep -oE '"version": "go[0-9]+\.[0-9]+(\.[0-9]+)?"' | grep -oE '[0-9][0-9.]*' | grep -E "^${go%.*}(\.|$)" | sort -uV | tail -1)"

compare Roundcube "$(pinned roundcubeVersion internal/api/ops_mail_webmail.go)" \
	"$(fetch -o /dev/null -w '%{url_effective}' https://github.com/roundcube/roundcubemail/releases/latest | sed -nE 's#.*/tag/v?([0-9.]+)$#\1#p')"

compare phpMyAdmin "$(pinned Version internal/phpmyadmin/phpmyadmin.go)" \
	"$(fetch https://www.phpmyadmin.net/home_page/version.json | sed -nE 's/^[[:space:]]*"version": "([0-9.]+)",?$/\1/p' | head -1)"

echo "Sphinx 3: $(pinned sphinx3Version internal/api/ops_tools.go), sphinxsearch.com has no feed to compare with: look there by hand"
exit $rc
