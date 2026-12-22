#!/usr/bin/env bash
# bootstrap.sh <package|binary> <panel address>
#
# Runs on a fresh testbed VM as root: installs MonoPanel from a .deb / .rpm or
# a bare binary, runs `mp setup`, installs the web stack through the panel the
# way a user would, and finishes with `mp doctor`. Idempotent: on a second run
# the package is upgraded and installed components are left alone.
#
#   TB_PHP      PHP branch to install (default 8.4)
#   TB_DB       database engine: percona (default), mysql or none
#   TB_EXTRA    extra components, space-separated: apache fail2ban firewall mail
#   TB_CF_TOKEN Cloudflare API token: registered as DNS provider "cf" for DNS-01
#               certificates (the VMs are on a private network, HTTP-01 cannot
#               reach them); the token is not echoed anywhere
set -euo pipefail

pkg=${1:?package or binary}
addr=${2:?panel address (ip or hostname)}
: "${TB_PHP:=8.4}"
: "${TB_DB:=percona}"
: "${TB_EXTRA:=}"

log() { printf '\033[35m[%s %s]\033[0m %s\n' "$(hostname)" "$(date +%H:%M:%S)" "$*" >&2; }
export DEBIAN_FRONTEND=noninteractive

command -v cloud-init >/dev/null && cloud-init status --wait >/dev/null 2>&1 || true
. /etc/os-release
log "$PRETTY_NAME, kernel $(uname -r)"

# A repository's mirror caught in the middle of a sync (packages.sury.org's
# CDN, Remi, EPEL, nginx.org) fails apt-get update and dnf's fetch of the
# metadata for a few minutes — a redeploy of a VM that has Sury's source
# stopped here, before mp setup. Those runs go again after a pause as the
# installer and the panel's agent run them, with packaging/install.sh's own
# mid_sync_retry, apt_mid_sync and dnf_mid_sync, which testbed.sh puts next
# to this script (tb-midsync.sh). Without them (the script run by hand) a run
# is a run. Their output stays in $tmp/pm.out.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -r "$(dirname "$0")/tb-midsync.sh" ]; then
	# shellcheck disable=SC1091
	. "$(dirname "$0")/tb-midsync.sh"
else
	mid_sync_retry() { shift; "$@" </dev/null 2>&1 | tee "$tmp/pm.out"; }
fi
# pm_failed <what>: the end of a package manager's output that failed, and out.
pm_failed() {
	echo "--- $1 failed ---" >&2
	tail -20 "$tmp/pm.out" >&2
	exit 1
}

# ------------------------------------------------------------- install ----
case "$pkg" in
*.deb)
	log "installing $(basename "$pkg")"
	# A VM an older panel set up may still have ppa:ondrej/php (the new
	# panel moves it to packages.sury.org at its start), and the PPA changed
	# its Label ("PPA for PHP (deprecated)"): apt refuses such a change
	# until it is accepted.
	mid_sync_retry apt_mid_sync env LC_ALL=C.UTF-8 LANGUAGE= apt-get -q -o Acquire::AllowReleaseInfoChange::Label=true update >/dev/null ||
		pm_failed "apt-get update"
	# A development build (0.7.0~3-g…) sorts below the release it follows;
	# on a test VM any direction is fine.
	apt-get -q -y --allow-downgrades install "$pkg" >/dev/null
	;;
*.rpm)
	log "installing $(basename "$pkg")"
	# dnf fetches what expired of the metadata before anything else: here,
	# once, where a mirror's sync is waited out; the install finds it fresh.
	mid_sync_retry dnf_mid_sync env LC_ALL=C.UTF-8 LANGUAGE= dnf -q -y makecache >/dev/null ||
		pm_failed "dnf makecache"
	# The same version cannot be installed twice, a lower one is a downgrade:
	# take whichever dnf accepts.
	rpm -q monopanel >/dev/null 2>&1 && dnf -q -y reinstall "$pkg" >/dev/null 2>&1 ||
		dnf -q -y install "$pkg" >/dev/null 2>&1 || dnf -q -y downgrade "$pkg" >/dev/null
	;;
*)
	log "installing binary"
	install -m 0755 "$pkg" /usr/bin/monopanel
	ln -sf /usr/bin/monopanel /usr/bin/mp
	;;
esac
mp version

# --------------------------------------------------------------- setup ----
log "mp setup --hostname $addr"
out=$(mp setup --hostname "$addr" --json)
if grep -q '"admin_created": *true' <<<"$out"; then
	# Shown once, never written anywhere: the tests use tokens from the root socket.
	echo "admin password: $(sed -n 's/.*"admin_password": *"\([^"]*\)".*/\1/p' <<<"$out")"
fi
grep -o 'https://[^"]*' <<<"$out" | head -1 | sed 's/^/panel: /'

# The JSON is pretty-printed, so the newlines go before matching one object.
installed() { mp stack list --json 2>/dev/null | tr -d ' \n' | grep -q "\"name\":\"$1\"[^}]*\"installed\":true"; }
php_installed() { mp php list --json 2>/dev/null | tr -d ' \n' | grep -q "\"version\":\"$1\"[^}]*\"status\":\"installed\""; }

# --------------------------------------------------------------- stack ----
step() { # step <label> <command...>
	local label=$1; shift
	log "$label"
	if ! "$@" >/dev/null 2>"/tmp/bootstrap-$$.err"; then
		echo "--- $label failed ---" >&2
		tail -40 "/tmp/bootstrap-$$.err" >&2
		exit 1
	fi
}
installed nginx || step "mp stack install nginx" mp stack install nginx
# The wanted branch may not exist on this OS (an Ubuntu release that
# packages.sury.org does not publish yet has only Ubuntu's own branch): then
# take the newest branch the panel calls available.
if ! php_installed "$TB_PHP"; then
	if ! mp php install "$TB_PHP" >/dev/null 2>"/tmp/bootstrap-$$.err"; then
		if grep -q "is not available on this OS" "/tmp/bootstrap-$$.err"; then
			log "PHP $TB_PHP: $(grep -o 'is not available on this OS.*' "/tmp/bootstrap-$$.err" | head -1 | cut -c1-140)"
			TB_PHP=$(mp php list --available --json | tr -d ' \n' | grep -o '"version":"[0-9.]*","support":"[a-z]*","available":true' | sed 's/"version":"\([0-9.]*\)".*/\1/' | sort -V | tail -1)
			[ -n "$TB_PHP" ] || { echo "no PHP branch is available here" >&2; exit 1; }
			php_installed "$TB_PHP" || step "mp php install $TB_PHP (newest available)" mp php install "$TB_PHP"
		else
			echo "--- mp php install $TB_PHP failed ---" >&2; tail -40 "/tmp/bootstrap-$$.err" >&2; exit 1
		fi
	fi
fi
if [ "$TB_DB" != none ]; then
	installed "$TB_DB" || step "mp stack install $TB_DB" mp stack install "$TB_DB"
fi
for x in $TB_EXTRA; do
	case "$x" in
	apache | fail2ban) installed "$x" || step "mp stack install $x" mp stack install "$x" ;;
	firewall) step "mp firewall enable" mp firewall enable ;;
	mail) ;; # below, after the panel's certificate
	*) echo "unknown extra: $x" >&2; exit 2 ;;
	esac
done

# ---------------------------------------------------------- dns-01 ----
if [ -n "${TB_CF_TOKEN:-}" ]; then
	if ! mp dns-provider list --json 2>/dev/null | tr -d ' \n' | grep -q '"name":"cf"'; then
		log "mp dns-provider add cf (cloudflare)"
		# on stdin, as testbed.sh handed it over: a command line is readable
		# by every local user (printf is a builtin, no process of its own)
		printf 'CLOUDFLARE_DNS_API_TOKEN=%s\n' "$TB_CF_TOKEN" | mp dns-provider add cf --type cloudflare --cred-stdin >/dev/null
	fi
	# A panel with a public name gets a real certificate, so the browser and
	# the migration tests talk to it without --insecure. Not fatal: the panel
	# works on its self-signed one, and Let's Encrypt has rate limits.
	case "$addr" in
	*[a-z]*.*)
		if [ -n "${TB_PANEL_CERT:-}" ] && [ -s "$TB_PANEL_CERT.crt" ]; then
			log "mp ssl panel import (the certificate kept from an earlier run)"
			mp ssl panel import --cert "$TB_PANEL_CERT.crt" --key "$TB_PANEL_CERT.key" >/dev/null && rm -f "$TB_PANEL_CERT.crt" "$TB_PANEL_CERT.key" || log "panel certificate: import failed, the self-signed one stays"
		else
			log "mp ssl panel issue --dns cf ($addr)"
			mp ssl panel issue --dns cf || log "panel certificate: failed, the self-signed one stays"
		fi
		;;
	esac
fi

# ---------------------------------------------------------------- mail ----
# After the certificate: the mail server takes the panel's one, which covers
# its name. Without one it would order its own over HTTP, and the VMs cannot
# be reached from the Internet. The machine's own name is a short one, which
# mail does not take.
case " $TB_EXTRA " in
*" mail "*)
	mailname=()
	case "$addr" in *[a-z]*.*) mailname=(--hostname "$addr") ;; esac
	step "mp mail install" mp mail install "${mailname[@]}"
	;;
esac

# -------------------------------------------------------------- report ----
log "mp doctor"
mp doctor || true
mp stack list
mp php list
