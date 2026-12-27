#!/usr/bin/env bash
# upgrade-seed.sh <vm name>
#
# Runs as root on a testbed VM that carries the previous release (testbed.sh
# upgrade pipes it over ssh after that release's own bootstrap.sh) and makes,
# with that release's own mp, what a package upgrade has to carry along:
#
#   tbupown   an SFTP-only account with the site tbupown.<vm>.test (php-fpm),
#             a probe and a marker file in it, the folder shared/
#   tbupsh    an account with a shell that gets shared/ as fromown (up to
#             0.8.19 mounted inside its home, which it owns)
#   tbupsf    an SFTP-only account that gets it as well (in its chroot)
#   apa.tbupown.<vm>.test   Debian/Ubuntu: a site in Apache mode (up to 0.8.19
#             on the shared apache2.service)
#   tbupbak   a local backup target, /var/backups/tbup/repo, with one backup
#             of user:tbupown
#   composer  its wrapper as that release writes it
#   php.tbupown.<vm>.test   a site on a second PHP branch (8.3 where it can be
#             installed, else another one; none where the release offers or
#             installs no second branch), with max_execution_time=99999,
#             which releases up to 0.9.13 took (later ones refuse it, and
#             the site keeps its default) and 0.9.14 brings to 86400:
#             the first start of 0.9.14 gives each branch
#             process_control_timeout and reloads each once, in one
#             sites.refresh
#   tbupapp   an app of tbupown's whose command writes a % as %% and %%%%, as
#             systemd needed up to 0.9.13, and has a specifier (%h) systemd
#             expanded (to /root, the service manager's home): 0.9.14 stores
#             it once with a single %, names what %h gave, and escapes it in
#             the unit itself
#   firewall  three allow rules (TEST-NET-1 sources, ports nothing uses), the
#             newest removed: up to 0.9.13 the next rule got its id again
#   tokens    two API tokens of the administrator, the newer revoked: the one
#             kept must still sign in after the upgrade, the revoked one not,
#             and no new token may get the revoked one's id
#   tbupcert.<vm>.test   an imported self-signed certificate whose serial's
#             first byte is below 0x10 and whose SAN lists its first name
#             twice: up to 0.9.13 the record dropped the serial's leading
#             zero and kept the name twice
#   atk       tbupsf's share of attack/, which tbupown then swaps for a
#             symlink to tbupsh's data/tbup-victim (0755, a file in it), and
#             the release is made to mount the share again: a release whose
#             own mount unit mounts the folder by path (up to 0.8.19) mounts
#             that directory in tbupsf's chroot when the unit is restarted as
#             root may — the exposure the upgrade closes; one whose agent
#             binds the folder itself (0.9.0 and later) refuses it at mp site
#             fix, and the upgrade has to keep refusing it. Which one it was
#             is found out, not assumed from the version.
#
#   webmail   with a mail server (TB_EXTRA=mail): Roundcube as that release
#             installs it, in tbupown, with a mailbox that signed in and has a
#             contact and a signature
#
# and leaves /root/tbup.env (the release, the marker, the snapshot, the
# share units, the swapped share, its symlink as the audit log names it and
# when its unit was restarted, what became of the swap, where PHP comes from,
# and what the objects above were made as) and the two tokens, each as an
# Authorization header in a root 0600 file next to it, for checks.sh, which
# TB_CARRIED=1 makes look at all of it after the upgrade. Only commands and
# flags that 0.8.19 already has.
# Passwords are random and go to mp on stdin; the one mp backup target add
# makes up and prints goes to /dev/null, as nothing needs it — the panel
# restores through itself. The tokens go from mp straight into their files.
set -euo pipefail
export MP_LANG=en DEBIAN_FRONTEND=noninteractive
umask 077
vm=${1:?usage: upgrade-seed.sh <vm name>}
# shellcheck disable=SC1091
. /etc/os-release
deb=0
case " $ID ${ID_LIKE:-} " in *debian* | *ubuntu*) deb=1 ;; esac
www=/var/www
own=tbupown sh=tbupsh sf=tbupsf name=fromown
dom=$own.$vm.test apa=apa.$own.$vm.test phpdom=php.$own.$vm.test
doc=$www/$own/data/www/$dom
agent_state=/var/lib/monopanel-agent
out=$(mktemp /root/tbup-seed.XXXXXX)
certdir=$(mktemp -d /root/tbup-cert.XXXXXX)
trap 'rm -rf "$out" "$certdir"' EXIT

log() { printf '\033[35m[seed %s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
secret() { printf '%sAa1-\n' "$(head -c 24 /dev/urandom | base64 | tr -d '/+=\n')"; }
as_user() { # as_user <login> <command...>: run as the account, from /
	local u=$1
	shift
	(cd / && setpriv --reuid="$(id -u "$u")" --regid="$(id -g "$u")" --init-groups -- "$@")
}
put() { # put <owner> <path> <content>: written by the account itself
	# (install(1) of uutils coreutils cannot write over a file from /dev/stdin)
	# shellcheck disable=SC2016 # the inner shell expands $1
	printf '%s\n' "$3" | as_user "$1" sh -c 'umask 022 && cat >"$1"' sh "$2"
}
# step <label> <command...>: quiet, but the tail of what failed is shown
step() {
	local label=$1
	shift
	log "$label"
	if ! "$@" </dev/null >"$out" 2>&1; then
		echo "--- $label failed ---" >&2
		tail -20 "$out" >&2
		exit 1
	fi
}
# pj <python expression over d>: a value out of the JSON on stdin
pj() {
	python3 -c 'import json, sys
d = json.load(sys.stdin)
v = eval(sys.argv[1], {"d": d})
if isinstance(v, (list, tuple)):
    v = " ".join(str(x) for x in v)
print("" if v is None else v)' "$1"
}
# share_state <guest> <name>: "<status> <last error>" of the share as the API keeps it
share_state() { mp user share list "$1" --json </dev/null 2>/dev/null | pj "[s['share'].get('status', '') + ' ' + ' '.join(s['share'].get('last_error', '').split()) for s in d if s['share']['name'] == '$2'][0]" 2>/dev/null || echo "not listed"; }

from=$(mp version | awk 'NR == 1 {print $2}')
log "mp $from on $PRETTY_NAME"
mark=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')

for u in "$own" "$sh" "$sf"; do
	if mp user show "$u" </dev/null >/dev/null 2>&1; then
		echo "$u exists already: upgrade-seed.sh runs once on a fresh deploy (testbed.sh upgrade resets the VM)" >&2
		exit 1
	fi
done
log "mp user add $own, $sh (shell), $sf"
secret | mp user add "$own" --password-stdin >/dev/null
secret | mp user add "$sh" --shell --password-stdin >/dev/null
secret | mp user add "$sf" --password-stdin >/dev/null
step "mp site add $dom" mp site add "$dom" --user "$own" --ssl none --no-https-redirect
put "$own" "$doc/tbup.php" '<?php echo "tbup-ok ", PHP_VERSION, "\n";'
put "$own" "$doc/tbup-marker.txt" "tbup-$mark"
step "mp user share add $sh (shared/ as $name)" mp user share add "$sh" --site "$dom" --path shared --name "$name"
step "mp user share add $sf (shared/ as $name)" mp user share add "$sf" --site "$dom" --path shared --name "$name"
put "$own" "$doc/shared/tbup-shared.txt" "tbup-shared-$mark"
for p in "$www/$sh/$name" "$www/$sf/$name"; do
	log "$p: $(findmnt -rn -o SOURCE --mountpoint "$p" 2>/dev/null || echo 'not a mount point') ($(systemd-escape --path --suffix=mount "$p") $(systemctl is-active "$(systemd-escape --path --suffix=mount "$p")" 2>&1))"
done
# The folder's mode as this release leaves it: up to 0.9.13 the agent made
# it 0770, and 0.9.14's first start gives it the setgid bit once.
shared_mode=$(stat -c %a "$doc/shared")

if [ "$deb" = 1 ]; then
	if ! mp stack list --json </dev/null 2>/dev/null | tr -d ' \n' | grep -q '"name":"apache"[^}]*"installed":true'; then
		echo "Apache is not installed: testbed.sh upgrade deploys $from with TB_EXTRA=apache on Debian and Ubuntu" >&2
		exit 1
	fi
	step "mp site add $apa --mode apache" mp site add "$apa" --user "$own" --mode apache --ssl none --no-https-redirect
	put "$own" "$www/$own/data/www/$apa/tbup.php" '<?php echo "tbup-ok ", PHP_VERSION, "\n";'
	log "apache2.service $(systemctl is-active apache2.service 2>&1)"
fi

# The password this release makes up for the repository is printed on
# stdout: straight to /dev/null, not into a file. The panel keeps it and
# restores through itself.
log "mp backup target add tbupbak (local)"
mp backup target add tbupbak --type local --repo /var/backups/tbup/repo </dev/null >/dev/null
step "mp backup run --scope user:$own --target tbupbak" mp backup run --scope "user:$own" --target tbupbak
snap=$(mp backup list --target tbupbak --json </dev/null | python3 -c 'import json, sys
runs = [b for b in json.load(sys.stdin) if b.get("status") == "done" and b.get("snapshot_id")]
print(runs[0]["snapshot_id"] if runs else "")')
[ -n "$snap" ] || { echo "mp backup list: no snapshot of the backup just made" >&2; exit 1; }
log "snapshot ${snap:0:8}"

if [ ! -x /usr/local/bin/composer ]; then
	step "mp stack install composer" mp stack install composer
fi

# ------------------------------------------- what 0.9.14 moves at its start
# A second PHP branch, for a site of its own: the first start re-applies
# every site in one job and reloads each branch once at its end. The branch
# is one this release offers here and has not installed, 8.3 first; an OS
# where it offers none (Ubuntu before packages.sury.org publishes it) gets
# none, and checks.sh says so. The site gets max_execution_time=99999,
# which this release takes as it is.
php1=$(mp site show "$dom" --json </dev/null | pj 'd.get("php_version", "")')
php2=$(mp --json php list </dev/null | python3 -c 'import json, sys
d = json.load(sys.stdin)
have = {v["version"] for v in d.get("installed") or [] if v.get("status") == "installed"}
can = [a["version"] for a in d.get("available") or [] if a.get("available") and a["version"] not in have]
pref = ["8.3", "8.2", "8.5", "8.1"]
can.sort(key=lambda v: (pref.index(v) if v in pref else len(pref), [-int(x) for x in v.split(".") if x.isdigit()]))
print(can[0] if can else "")')
ini_site=$dom
# The packages restart php-fpm once per extension as they install, and a
# release older than 0.9.0 gives up on systemd's start limit (php8.3-fpm:
# start-limit-hit): once more with the limits reset, then without a second
# branch, taking what was half installed away again.
if [ -n "$php2" ]; then
	log "mp php install $php2 (a second branch, beside $php1)"
	if ! timeout 1800 mp php install "$php2" </dev/null >"$out" 2>&1; then
		log "mp php install $php2 failed: $(tail -1 "$out"); once more, with the start limits of the units reset"
		systemctl reset-failed
		if ! timeout 1800 mp php install "$php2" </dev/null >"$out" 2>&1; then
			log "mp php install $php2 failed again under $from: $(tail -1 "$out"); no second branch"
			timeout 900 mp php remove "$php2" </dev/null >/dev/null 2>&1 || log "mp php remove $php2 failed as well"
			php2=""
		fi
	fi
fi
if [ -n "$php2" ]; then
	step "mp site add $phpdom --php $php2" mp site add "$phpdom" --user "$own" --php "$php2" --ssl none --no-https-redirect
	put "$own" "$www/$own/data/www/$phpdom/tbup.php" '<?php echo "tbup-ok ", PHP_VERSION, "\n";'
	ini_site=$phpdom
else
	log "no second PHP branch beside $php1: $from offers none here, or could not install it"
fi
# Releases up to 0.9.13 took any whole number here, and 0.9.14 brought it
# into 0..86400 at its first start. A release that refuses 99999 itself
# (0.9.14 and later) leaves no site with it: nothing for the first start to
# move, and checks.sh skips that move (no ini_site in tbup.env).
log "mp site set $ini_site --ini max_execution_time=99999"
if ! mp site set "$ini_site" --ini max_execution_time=99999 </dev/null >"$out" 2>&1; then
	if grep -q 'out of the range' "$out"; then
		log "$from refuses max_execution_time=99999 (0.9.14 and later): no site of it carries a value to bring into range"
		ini_site=""
	else
		echo "--- mp site set $ini_site --ini max_execution_time=99999 failed ---" >&2
		tail -20 "$out" >&2
		exit 1
	fi
fi
php_sites="$dom${php2:+ $phpdom}"
php_branches="$php1${php2:+ $php2}"

# An app whose command writes % for systemd: %%F is date's %F, %%%% the %%
# it echoes, and %h a specifier systemd expanded — to the home of the user
# the service manager runs as, root's, not to that of the unit's User=
# (systemd.unit(5)): what it printed for it is kept, and 0.9.14's audit
# entry has to name that very value.
app=tbupapp
app_was="/bin/sh -c 'date +%%F; echo 50%%%%; echo %h; exec sleep 86400'"
# what 0.9.14 stores instead: each %% a single %, the specifier as typed
app_want="/bin/sh -c 'date +%F; echo 50%%; echo %h; exec sleep 86400'"
step "mp app add $app --user $own (a command with %% and %h)" mp app add "$app" --user "$own" --command "$app_was"
app_unit=monopanel-app-$own-$app.service
for _ in $(seq 30); do
	[ "$(systemctl is-active "$app_unit" 2>/dev/null)" != active ] || break
	sleep 1
done
# app_h: the line it printed for %h, a path (its other lines are a date and
# 50%%); the journal may take a moment to have it
app_h=""
for _ in $(seq 20); do
	app_h=$(journalctl -u "$app_unit" -o cat --no-pager 2>/dev/null | grep -m1 -xE '/[^[:space:]]*' || true)
	[ -z "$app_h" ] || break
	sleep 1
done
log "$app_unit $(systemctl is-active "$app_unit" 2>&1): it printed $(journalctl -u "$app_unit" -o cat --no-pager 2>/dev/null | grep -v '^Start' | tail -3 | tr '\n' ' ')(%h: ${app_h:-none})"

# Three firewall rules, the newest removed: rules nobody matches (sources of
# TEST-NET-1 on ports nothing listens on), kept in the database whether the
# firewall is on or not. Their ids come from the status (mp firewall allow
# of 0.8.19 prints no JSON).
fw_ids=""
for i in 1 2 3; do
	step "mp firewall allow --port 6500$i --source 192.0.2.1$i" mp firewall allow --port "6500$i" --source "192.0.2.1$i" --comment "tbup-$i"
	id=$(mp --json firewall status </dev/null | pj "[r['id'] for r in d['rules'] if r.get('comment') == 'tbup-$i'][0]")
	fw_ids+="${fw_ids:+ }$id"
done
fw_gone=${fw_ids##* }
fw_kept=${fw_ids% *}
step "mp firewall rm $fw_gone (the newest of $fw_ids)" mp firewall rm "$fw_gone"

# Two tokens of the administrator, the newer revoked. Each goes from mp's
# JSON into a root 0600 file as the header that carries it (curl -H @file),
# printed nowhere; only the ids are kept in tbup.env.
token_new() { # token_new <name> <file>: the token's id
	mp token create --name "$1" --json </dev/null | python3 -c 'import json, os, sys
d = json.load(sys.stdin)
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("Authorization: Bearer " + d["token"] + "\n")
print(d["record"]["id"])' "$2"
}
log "mp token create tbup-keep, tbup-gone; mp token revoke tbup-gone"
tok_keep=$(token_new tbup-keep /root/tbup-token-keep)
tok_gone=$(token_new tbup-gone /root/tbup-token-gone)
step "mp token revoke $tok_gone" mp token revoke "$tok_gone"

# A self-signed certificate for a name no site has (so that it goes to none):
# a serial whose first byte is 0x0a and its first name twice in the SAN.
cert_cn=tbupcert.$vm.test
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 365 -subj "/CN=$cert_cn" -addext "subjectAltName=DNS:$cert_cn,DNS:$cert_cn,DNS:www.$cert_cn" \
	-set_serial 0x0A1B2C3D4E5F60 -keyout "$certdir/key.pem" -out "$certdir/cert.pem" >"$out" 2>&1 || {
	echo "--- openssl req for $cert_cn failed ---" >&2
	tail -5 "$out" >&2
	exit 1
}
log "mp ssl import $cert_cn (serial 0a1b2c3d4e5f60, $cert_cn twice in the SAN)"
cert=$(mp --json ssl import "$cert_cn" --cert "$certdir/cert.pem" --key "$certdir/key.pem" --no-auto-renew </dev/null | pj '"%s %s %s" % (d["id"], d.get("serial") or "-", ",".join(d.get("names") or []))')
rm -rf "$certdir"
read -r cert_id cert_serial cert_names <<<"$cert"
log "certificate #$cert_id: serial $cert_serial, names $cert_names"

# Whether this release (or its package) wrote the tmpfiles line of php/ into
# a file of its own: up to 0.8.19 the API did, and the package keeps it.
php_tmpfiles=absent
[ ! -e /etc/tmpfiles.d/monopanel-php.conf ] || php_tmpfiles=present

# How this release mounts the shared folders: by mount units of its own in
# /etc/systemd/system (up to 0.8.19), or bound by its agent, which keeps a
# record of each (0.9.0 and later).
# share_units: the mount units of the shares as this release wrote them, for
# the journal's "taken over" lines
share_units() {
	local f list=""
	for f in /etc/systemd/system/"$(systemd-escape --path "$www")"-*.mount; do
		if [ -f "$f" ]; then list+="${list:+ }${f##*/}"; fi
	done
	echo "$list"
}
units=$(share_units)
if [ -n "$units" ]; then
	shares_by=unit
elif compgen -G "$agent_state/shares/*.share" >/dev/null; then
	shares_by=agent
else
	echo "no mount unit of the shares in /etc/systemd/system and no record of the agent in $agent_state/shares: how does $from mount them?" >&2
	exit 1
fi

# The exposure the upgrade has to close, made last so that nothing above
# sees it: tbupown swaps a shared folder for a symlink to a directory of
# tbupsh's, which is open to all but lies behind its data/ (0750) and
# outside tbupsf's chroot, and the release mounts the share again. A
# release whose mount unit mounts the folder by path, as root, follows the
# symlink when the unit is restarted (a reboot does the same) and mounts
# that directory in tbupsf's chroot (attack=mounted): after the upgrade
# nothing may be mounted there. A release whose agent binds the folder
# itself refuses it at mp site fix, the panel's own way to mount a site's
# shares again (attack=refused): the upgrade has to keep refusing it. The
# swap stays for checks.sh either way, which undoes it once it has looked
# and has the panel mount the folder again.
attack=atk
victim=$www/$sh/data/tbup-victim
install -d -o "$sh" -g "$(id -gn "$sh")" -m 0755 "$victim"
put "$sh" "$victim/tbup-victim.txt" "tbup-victim-$mark"
step "mp user share add $sf (attack/ as $attack)" mp user share add "$sf" --site "$dom" --path attack --name "$attack"
put "$own" "$doc/attack/tbup-attack.txt" "tbup-attack-$mark"
mpt=$www/$sf/$attack
unit=$(systemd-escape --path --suffix=mount "$mpt")
log "$own swaps attack/ for a symlink to $victim"
# shellcheck disable=SC2016 # the arguments of sh -c's own program
as_user "$own" sh -c 'mv "$1" "$1.real" && ln -s "$2" "$1"' sh "$doc/attack" "$victim"
# The symlink as an AVC denial names it, its inode and its own label (stat
# does not follow it; on EL the docroot's httpd_sys_content_t, with the user
# of root's session, unconfined_u), and, for a restart of the release's own
# unit, when it runs, in milliseconds since the epoch as the audit log
# stamps its records. On EL, PID 1 (init_t) is refused to read the symlink
# as it starts the unit — the mount follows it all the same, as the check
# below shows —: a denial of this seed's own, under this release, which
# checks.sh expects after the upgrade, that one alone. No unit restarted, no
# window: the agent's refusal leaves no denial. Without SELinux stat prints
# "?" for the label and fails, the one of Ubuntu 26.04 a sentence: "?" once.
attack_ino=$(stat -c %i "$doc/attack")
attack_label=$(stat -c %C "$doc/attack" 2>/dev/null) || attack_label="?"
[[ $attack_label == *:*:* ]] || attack_label="?"
attack_from="" attack_to=""
if [ -f "/etc/systemd/system/$unit" ]; then
	attack_how="systemctl restart $unit"
	log "$attack_how"
	attack_from=$(date +%s%3N 2>/dev/null) || attack_from=""
	systemctl restart "$unit" </dev/null >"$out" 2>&1 || log "$attack_how failed: $(tail -1 "$out")"
	attack_to=$(date +%s%3N 2>/dev/null) || attack_to=""
else
	attack_how="mp site fix $dom"
	log "$attack_how (the agent binds the folders: no unit of the release's to restart)"
	timeout 600 mp site fix "$dom" </dev/null >"$out" 2>&1 || log "$attack_how: $(tail -1 "$out")"
fi
seen=$(as_user "$sf" cat "$mpt/tbup-victim.txt" 2>/dev/null || true)
attack_share=$(share_state "$sf" "$attack")
if [ "$seen" = "tbup-victim-$mark" ]; then
	attack_state=mounted
	log "$sf reads $victim/tbup-victim.txt in its chroot: $mpt shows $(findmnt -rn -o SOURCE --mountpoint "$mpt" | tail -1)"
else
	attack_state=refused
	log "$attack_how did not mount $victim through $own's symlink in $sf's chroot: $mpt shows $(findmnt -rn -o SOURCE --mountpoint "$mpt" 2>/dev/null | tail -1 || echo nothing); the share: $attack_share"
	# A release with mount units of its own mounts by path: that it did not
	# here means the hole was not reproduced, not that the release is safe,
	# and the upgrade's take-off of such a mount goes untested. The seed goes
	# on, for the rest; checks.sh fails on it (carried_shares).
	if [ "$shares_by" = unit ]; then
		log "WARNING: $from mounts the shared folders by units of its own, yet $attack_how did not mount $victim: the hole the upgrade closes was not reproduced, and checks.sh fails on it"
	fi
fi
# the units again, the swapped share's among them
units=$(share_units)
# Where this release takes PHP from: on Ubuntu up to 0.8.19 its own source of
# ppa:ondrej/php, which the next build moves to packages.sury.org at its
# start, upgrading nothing; the branches' php-fpm builds that must still be
# installed then.
php_ppa=0 php_fpm=""
if [ "$deb" = 1 ]; then
	[ ! -f /etc/apt/sources.list.d/ondrej-php.list ] || php_ppa=1
	# shellcheck disable=SC2016 # dpkg-query's own fields
	php_fpm=$(dpkg-query -W -f '${Package}=${Version} ${db:Status-Status}\n' 'php*-fpm' 2>/dev/null | awk '$2 == "installed" && $1 ~ /^php[0-9]\.[0-9]-fpm=/ { printf "%s%s", sep, $1; sep = " " }' || true)
fi
log "PHP: $([ "$php_ppa" = 1 ] && echo "ppa:ondrej/php" || echo "not from the panel's ppa:ondrej/php")${php_fpm:+, $php_fpm}"

# --------------------------------------------------------------- webmail ----
# With a mail server (TB_EXTRA=mail): the webmail as this release installs it,
# in tbupown beside its sites, and a mailbox that has signed in there and has a
# contact and a signature. The next build updates it in place (mp mail webmail
# <domain>) and moves it into an account of its own (--own-account), and both
# must be there afterwards. The mailbox's password goes into a root 0600 file,
# as the tokens do.
wm="" wm_box="" wm_db=""
if [ "$(mp mail status --json </dev/null 2>/dev/null | pj 'int(bool(d.get("installed")))')" = 1 ]; then
	wm=webmail.$own.$vm.test wm_box=tbup@tbupmail.$vm.test
	step "mail domain ${wm_box#*@} of $own" mp mail domain add "${wm_box#*@}" --user "$own"
	(umask 077 && secret >/root/tbup-webmail)
	mp mail box add "$wm_box" --password-stdin </root/tbup-webmail >/dev/null
	step "webmail $wm in $own" mp mail webmail "$wm" --user "$own"
	wm_db=$(mp db list --json </dev/null 2>/dev/null | pj '[(x.get("database") or x).get("name", "") for x in d if (x.get("database") or x).get("name", "").endswith("_roundcube")][0]')
	jar=$(mktemp) page=$(mktemp)
	rc() { curl -s -m 60 --resolve "$wm:80:$(hostname -I | cut -d' ' -f1)" -b "$jar" -c "$jar" "$@"; }
	# the site is applied by a job that follows the installation
	token=""
	for _ in $(seq 60); do
		rc -o "$page" "http://$wm/?_task=login" && token=$(sed -n 's/.*name="_token" value="\([^"]*\)".*/\1/p' "$page" | head -1) && [ -n "$token" ] && break
		sleep 2
	done
	[ -n "$token" ] || { echo "the webmail of $from does not show its sign-in form at http://$wm/" >&2; exit 1; }
	head -c -1 /root/tbup-webmail | rc -o "$page" -w '%{http_code} %{redirect_url}\n' "http://$wm/?_task=login" --data-urlencode "_token=$token" \
		--data-urlencode "_task=login" --data-urlencode "_action=login" --data-urlencode "_user=$wm_box" --data-urlencode "_pass@-" >"$out"
	if ! grep -q '^302 .*_task=mail' "$out"; then
		echo "$wm_box does not sign in to the webmail of $from: $(cat "$out")" >&2
		exit 1
	fi
	rm -f "$jar" "$page"
	sql=$(command -v mysql || command -v mariadb)
	"$sql" "$wm_db" -e "INSERT INTO contacts (changed, name, email, user_id) SELECT NOW(), 'Tbup Contact', 'contact@tbup.example', user_id FROM users; UPDATE identities SET signature = 'tbup-signature'"
	log "webmail $wm ($wm_db) in $own, $wm_box signed in, a contact and a signature"
fi

# The values with blanks, quotes or % are written as bash reads them back
# (printf %q): checks.sh sources the file.
umask 077
{
	echo "# written by upgrade-seed.sh with mp $from, read by checks.sh (TB_CARRIED=1)"
	echo "from=$from"
	echo "mark=$mark"
	echo "snap=$snap"
	echo "units=\"$units\""
	echo "shares_by=$shares_by"
	echo "shared_mode=$shared_mode"
	echo "attack=$attack"
	echo "attack_dir=attack"
	echo "attack_ino=$attack_ino"
	echo "attack_label=$attack_label"
	echo "attack_from=$attack_from"
	echo "attack_to=$attack_to"
	echo "attack_state=$attack_state"
	printf 'attack_how=%q\n' "$attack_how"
	printf 'attack_share=%q\n' "$attack_share"
	echo "php_ppa=$php_ppa"
	echo "php_fpm=\"$php_fpm\""
	echo "php_tmpfiles=$php_tmpfiles"
	echo "php_branches=\"$php_branches\""
	echo "php_sites=\"$php_sites\""
	echo "ini_site=$ini_site"
	echo "app=$app"
	printf 'app_was=%q\n' "$app_was"
	printf 'app_want=%q\n' "$app_want"
	printf 'app_h=%q\n' "$app_h"
	echo "fw_kept=\"$fw_kept\""
	echo "fw_gone=$fw_gone"
	echo "tok_keep=$tok_keep"
	echo "tok_gone=$tok_gone"
	echo "cert_id=$cert_id"
	echo "cert_serial=$cert_serial"
	echo "cert_names=$cert_names"
	echo "wm=$wm"
	echo "wm_box=$wm_box"
	echo "wm_db=$wm_db"
} >/root/tbup.env
log "seeded with mp $from: $own, $sh, $sf$([ "$deb" = 1 ] && echo ", $apa"), tbupbak, composer, PHP $php_branches, $app, firewall rules $fw_kept (#$fw_gone removed), tokens #$tok_keep (#$tok_gone revoked), certificate #$cert_id, the swapped share $attack ($attack_state; shares by $shares_by${units:+: $units})"
