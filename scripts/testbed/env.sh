# shellcheck shell=bash disable=SC2034 # the settings are read by the scripts that source this
# Which testbed a script works with, and that testbed's settings. Sourced by
# testbed.sh, full-run.sh, sources.sh and migrate.sh, which set $root first.
#
# There are two, with the same machines, commands and checks:
#
#   - the Proxmox host (pve.sh), settings in .dev/testbed.env, machines
#     mp-<name>;
#   - this computer, in KVM (kvm.sh), with TB_LOCAL=1 (make testbed-… LOCAL=1),
#     machines mpl-<name>: for a release made while that host is out of reach.
#     It needs no settings of its own: the ssh key, the zone with its
#     Cloudflare token and the image mirrors come from .dev/testbed.env when
#     that is there, the network from libvirt. .dev/testbed-local.env
#     (git-ignored too) changes any of it:
#
#       TB_JOBS=3           # machines at work at a time (by the free memory, 4 at most)
#       TB_MEMORY=3072      # MiB per machine;  TB_CORES=2;  TB_DISK=32G
#       TB_NET=default      # the libvirt network
#       TB_IP_BASE=60       # machine n gets the network's address (60+n): keep it outside the DHCP range
#       TB_DNS_LABEL=tbl    # machine n is <name>.tbl.<zone>
#       TB_ZONE=            # empty: no names and no Let's Encrypt, panels on their addresses
#       TB_POOL=monopanel-testbed  TB_POOL_DIR=/var/cache/monopanel-testbed   # where the disks are (kvm.sh)
#       TB_PIN="203.0.113.5 repo.percona.com"   # another server for a name whose own is slow from here: lines for the machines' /etc/hosts
#
# Sets, besides the settings: TB_BACKEND (pve, kvm), TB_HOST_PREFIX (mp-,
# mpl-), TB_DIR (logs and kept certificates), TB_NOTES (panels.txt, cms.txt,
# sources.txt: passwords, git-ignored) and TB_JOBS (0: no limit).

: "${root:?the script that sources env.sh sets it}"
env_file="$root/.dev/testbed.env"
if [ -n "${TB_LOCAL:-}" ]; then
	export TB_LOCAL
	TB_BACKEND=kvm
	TB_HOST_PREFIX=mpl-
	TB_DIR="$root/.dev/testbed-local"
	TB_NOTES=$TB_DIR
	if [ -f "$env_file" ]; then
		# Only what both testbeds share: the rest describes the Proxmox host's network.
		# shellcheck disable=SC1090
		eval "$(
			. "$env_file" >/dev/null
			for v in TB_SSH_KEY_FILE TB_ZONE TB_CF_TOKEN $(compgen -v TB_IMAGE_URL_ || true); do
				[ -z "${!v:-}" ] || printf '%s=%q\n' "$v" "${!v}"
			done
		)"
	fi
	env_file="$root/.dev/testbed-local.env"
	# shellcheck disable=SC1090
	[ ! -f "$env_file" ] || . "$env_file"
	: "${TB_NET:=default}" "${TB_IP_BASE:=60}" "${TB_DNS_LABEL:=tbl}" "${TB_MEMORY:=3072}"
	for v in virsh xorriso qemu-img; do
		command -v "$v" >/dev/null || { echo "testbed: LOCAL=1 runs the machines in KVM and wants libvirt, qemu and xorriso ($v is missing)" >&2; exit 2; }
	done
	TB_GATEWAY=$(LC_ALL=C virsh -c "${TB_URI:=qemu:///system}" net-dumpxml "$TB_NET" 2>/dev/null | sed -n "s/.*<ip address='\([0-9.]*\)'.*/\1/p" | head -1) || true
	[ -n "$TB_GATEWAY" ] || { echo "testbed: no libvirt network $TB_NET with an IPv4 address (virsh -c $TB_URI net-list --all; the user belongs in the group libvirt)" >&2; exit 2; }
	TB_PREFIX=${TB_GATEWAY%.*}
	# As many machines at a time as the free memory takes, four at most: a
	# machine has two vCPUs, and the computer has its desktop to run as well.
	[ -n "${TB_JOBS:-}" ] || TB_JOBS=$(awk -v vm="$TB_MEMORY" '/^MemAvailable:/ {n = int(($2 / 1024 - 4096) / (vm + 256)); print (n < 1 ? 1 : n > 4 ? 4 : n)}' /proc/meminfo)
else
	TB_BACKEND=pve
	TB_HOST_PREFIX=mp-
	TB_DIR="$root/.dev/testbed"
	TB_NOTES="$root/.dev"
	: "${TB_JOBS:=0}"
	[ -f "$env_file" ] || { echo "testbed: create $env_file first (see the header of scripts/testbed/testbed.sh), or run it on this computer: LOCAL=1" >&2; exit 2; }
	# shellcheck disable=SC1090
	. "$env_file"
	: "${PVE_HOST:?PVE_HOST in $env_file}"
	: "${TB_PREFIX:?TB_PREFIX in $env_file}"
fi

# slot waits until fewer than TB_JOBS of the shell's background runs are left.
slot() {
	[ "$TB_JOBS" = 0 ] || while [ "$(jobs -rp | wc -l)" -ge "$TB_JOBS" ]; do sleep 2; done
}

# wake <name...> boots the machines a step is about to work on, rest shuts them
# down after it: on this computer a machine is only up while it is needed. On
# the Proxmox host they are always up, and neither does anything.
wake() { [ "$TB_BACKEND" != kvm ] || [ -z "${1:-}" ] || bash "$root/scripts/testbed/testbed.sh" start "$@"; }
rest() { [ "$TB_BACKEND" != kvm ] || [ -z "${1:-}" ] || bash "$root/scripts/testbed/testbed.sh" stop "$@"; }

# stay_awake <script> <args...>: a long run on this computer goes on under
# systemd-inhibit, so that an idle laptop does not fall asleep in the middle
# of it (closing the lid is another matter). Call it with "$0" "$@" first thing.
stay_awake() {
	[ "$TB_BACKEND" = kvm ] && [ -z "${TB_AWAKE:-}" ] || return 0
	systemd-inhibit --what=sleep:idle true 2>/dev/null || return 0
	TB_AWAKE=1 exec systemd-inhibit --what=sleep:idle --who="MonoPanel testbed" --why="${1##*/} ${*:2}" bash "$@"
}
