#!/usr/bin/env bash
# The MonoPanel testbed on this computer: the machines pve.sh keeps on a
# Proxmox host, in KVM through libvirt, for a release made while that host is
# out of reach. testbed.sh runs it when TB_LOCAL=1 (make testbed-… LOCAL=1);
# root is not needed, the user belongs in the group libvirt.
#
#   kvm.sh up [name...]       create the machines that are missing and boot them
#   kvm.sh snapshot [name...] the first boot is through (the wrapper tells, over
#                             ssh): shut down, and what is on the disk is clean
#   kvm.sh made <name>        whether it is there and clean was taken
#   kvm.sh reset [name...]    back to clean; the machine stays off
#   kvm.sh start <name...>    boot what is off
#   kvm.sh stop <name...>     shut down; the disks stay as they are
#   kvm.sh down [name...]     remove the machines and their disks (images stay)
#   kvm.sh purge              all of it off this computer: machines, images, pool
#   kvm.sh status             name, ip, state, snapshot, what the disks take
#   kvm.sh list               "name machine ip" per machine, for the ssh config
#   kvm.sh names              the distribution names
#   kvm.sh running            the names of those that are up
#
# A machine's disk is a chain of qcow2 files in one libvirt pool: the
# distribution's image, <machine>-clean.qcow2 over it, written by the first
# boot and never again, and <machine>.qcow2 over that, which the machine runs
# on. A reset is a new empty one: a second, and no copy of anything.
#
# The computer has other things to do: a machine is only up while something
# works on it (testbed.sh starts and stops them, TB_JOBS at a time), and none
# starts with the computer.
#
# Settings (environment, from env.sh): TB_PREFIX, TB_GATEWAY, TB_SSH_KEY,
# TB_NET, TB_IP_BASE, TB_CORES, TB_MEMORY, TB_DISK, TB_DNS, TB_ZONE,
# TB_DNS_LABEL, TB_IMAGE_URL_<name> and
#   TB_POOL       the libvirt pool, monopanel-testbed
#   TB_POOL_DIR   its directory, /var/cache/monopanel-testbed: the disks can
#                 be made anew at any time, and /var/cache is commonly left out
#                 of the system's snapshots, which would keep every old
#                 version of them (btrfs with snapper: the subvolume @cache)
set -euo pipefail
# shellcheck disable=SC2034 # what machines.sh calls this script in its messages
TB_SCRIPT=kvm.sh
# shellcheck source=machines.sh
. "$(dirname "$0")/machines.sh"

: "${TB_PREFIX:?run it through testbed.sh with TB_LOCAL=1}"
: "${TB_GATEWAY:?}" "${TB_SSH_KEY:?}"
: "${TB_DNS:=$TB_GATEWAY}"
: "${TB_NET:=default}" "${TB_IP_BASE:=60}"
: "${TB_CORES:=2}" "${TB_MEMORY:=3072}" "${TB_DISK:=32G}"
: "${TB_URI:=qemu:///system}"
: "${TB_POOL:=monopanel-testbed}" "${TB_POOL_DIR:=/var/cache/monopanel-testbed}"
downloads="${XDG_CACHE_HOME:-$HOME/.cache}/monopanel/testbed"

v() { LC_ALL=C virsh -q -c "$TB_URI" "$@"; }
state() { v domstate "$(host "$1")" 2>/dev/null || echo absent; }
exists() { [ "$(state "$1")" != absent ]; }
off() { case "$(state "$1")" in "shut off" | crashed | absent) return 0 ;; *) return 1 ;; esac; }
has_vol() { v vol-info --pool "$TB_POOL" "$1" >/dev/null 2>&1; }
rm_vol() { ! has_vol "$1" || v vol-delete --pool "$TB_POOL" "$1" >/dev/null; }

# ---------------------------------------------------------------- disks -----

ensure_pool() (
	mkdir -p "$downloads"
	exec 9>"$downloads/.lock-pool"
	flock 9 # several machines are made at a time
	if ! v pool-info "$TB_POOL" >/dev/null 2>&1; then
		log "libvirt pool $TB_POOL in $TB_POOL_DIR"
		v pool-define-as "$TB_POOL" dir --target "$TB_POOL_DIR" >/dev/null
		v pool-build "$TB_POOL" >/dev/null
		v pool-autostart "$TB_POOL" >/dev/null
	fi
	[ "$(v pool-info "$TB_POOL" | awk '/^State:/ {print $2}')" = running ] || v pool-start "$TB_POOL" >/dev/null
)

# verify <name> <file>: the image against the checksums published next to it:
# by its distribution, wherever the image itself came from, or else by the
# place TB_IMAGE_URL_<name> names (a mirror that is behind, an older build).
# The lists are "<sum>  <file>" or "SHA256 (<file>) = <sum>"; Oracle has its
# sums on the page of its templates only.
verify() {
	local from list sums want got listed="" oracle=https://yum.oracle.com/oracle-linux-templates.html
	for from in "$(url "$1")" "$(image_url "$1")"; do
		for list in SHA256SUMS SHA512SUMS CHECKSUM sha256sum.txt; do
			sums=$(curl -fsSL --retry 2 "${from%/*}/$list" 2>/dev/null) || continue
			want=$(awk -v f="${from##*/}" '$2 == f || $2 == "*" f {print $1; exit} $2 == "(" f ")" {print $4; exit}' <<<"$sums")
			case ${#want} in
			64) got=$(sha256sum "$2") ;;
			128) got=$(sha512sum "$2") ;;
			*) continue ;;
			esac
			listed=1
			[ "${got%% *}" != "$want" ] || {
				log "$1: the image matches ${from%/*}/$list"
				return
			}
		done
	done
	from=$(url "$1")
	if [[ $from == https://yum.oracle.com/* ]] && sums=$(curl -fsSL --retry 2 "$oracle" 2>/dev/null) && grep -qF "${from##*/}" <<<"$sums"; then
		got=$(sha256sum "$2")
		listed=1
		! grep -qF "${got%% *}" <<<"$sums" || {
			log "$1: the image matches its checksum on $oracle"
			return
		}
	fi
	[ -z "$listed" ] || die "$1: $2 is not the image the published checksums name; delete it to download it again"
	log "$1: no checksum is published next to the image; its size is right"
}

# based <volume>: whether a machine is made from that image: its disks are
# over the volume, which must not change under them.
based() {
	local n
	for n in $(all_names); do
		[ "$(basename "$(image_url "$n")")" != "$1" ] || ! exists "$n" || return 0
	done
	return 1
}

# image <name>: the volume with the distribution's image. Machines of the
# same image share it. The download is deleted once the volume has it: one
# that is still there means that the upload did not get through.
image() {
	local vol file
	vol=$(basename "$(image_url "$1")")
	file="$downloads/$vol"
	mkdir -p "$downloads"
	exec 9>"$downloads/.lock-$vol"
	flock 9
	if ! has_vol "$vol" || { [ -s "$file" ] && ! based "$vol"; }; then
		fetch_image "$1" "$file"
		verify "$1" "$file"
		rm_vol "$vol"
		v vol-create-as "$TB_POOL" "$vol" "$(stat -c %s "$file")" --format qcow2 >/dev/null
		v vol-upload --pool "$TB_POOL" "$vol" "$file" >/dev/null
		rm -f "$file"
	fi
	exec 9>&-
	echo "$vol"
}

# over <volume> <base volume> <size>: an empty disk over another one.
over() { v vol-create-as "$TB_POOL" "$1" "$3" --format qcow2 --backing-vol "$2" --backing-vol-format qcow2 >/dev/null; }

# capacity <volume>: how big the disk in it is, in bytes.
capacity() { v vol-info --bytes --pool "$TB_POOL" "$1" | awk '/^Capacity:/ {print $2}'; }

# disk_size <image volume>: how big a machine's disk gets: TB_DISK, or as the
# image is where that is more (Oracle's are 37 GiB): a disk that ends before
# its last partition shows the system no partitions at all.
disk_size() {
	local own want
	own=$(capacity "$1")
	want=$(numfmt --from=iec "$TB_DISK")
	echo "$((own > want ? own : want))"
}

# fresh <name>: the machine's own disk anew, over the clean one and of its size.
fresh() {
	local h
	h=$(host "$1")
	rm_vol "$h.qcow2"
	over "$h.qcow2" "$h-clean.qcow2" "$(capacity "$h-clean.qcow2")"
}

# ------------------------------------------------------------- machines -----

mac() { printf '52:54:00:74:62:%02x' "$(num "$1")"; }

# testbed_hosts: the testbed's names as lines of /etc/hosts. The machines
# find each other and their own sites by them wherever the laptop is: many
# routers drop public DNS answers that name a private address.
testbed_hosts() {
	local n f sub line
	for n in $(all_names); do
		f="$n.$TB_DNS_LABEL.$TB_ZONE"
		line="$(ip "$n") $f"
		for sub in wp joomla opencart bitrix main app alias; do line+=" $sub.$f"; done
		echo "$line"
	done
}

# cidata <name>: the cloud-init drive. The network is what Proxmox writes for
# a machine there, so the interface is eth0 here as well.
cidata() {
	local h tmp hosts=""
	h=$(host "$1")
	tmp=$(mktemp -d)
	[ -z "${TB_ZONE:-}" ] || hosts=$(testbed_hosts)
	TB_HOSTS=$hosts user_data "$1" >"$tmp/user-data"
	printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$h" "$(date +%s)" "$h" >"$tmp/meta-data"
	cat >"$tmp/network-config" <<YAML
version: 1
config:
  - type: physical
    name: eth0
    mac_address: '$(mac "$1")'
    subnets:
      - type: static
        address: '$(ip "$1")'
        netmask: '255.255.255.0'
        gateway: '$TB_GATEWAY'
  - type: nameserver
    address:
$(for a in $TB_DNS; do echo "      - '$a'"; done)
    search:
      - '$TB_DOMAIN'
YAML
	xorriso -as mkisofs -quiet -o "$tmp/cidata.iso" -V cidata -J -r "$tmp/user-data" "$tmp/meta-data" "$tmp/network-config" 2>/dev/null
	rm_vol "$h-cidata.iso"
	v vol-create-as "$TB_POOL" "$h-cidata.iso" "$(stat -c %s "$tmp/cidata.iso")" --format raw >/dev/null
	v vol-upload --pool "$TB_POOL" "$h-cidata.iso" "$tmp/cidata.iso" >/dev/null
	rm -rf "$tmp"
}

# define <name> <volume>: the machine on that disk; run again, it moves the
# machine to another one. The hardware is that of the Proxmox testbed: q35,
# UEFI without Secure Boot keys, the host's CPU, virtio-scsi with the
# cloud-init drive on it, a serial console and the guest agent's channel.
#
# cache=unsafe: the guest's flushes are not waited for. A crash of this
# computer may cost a machine its disk, which the next reset makes anew, and
# package installs and databases run a good deal faster. The clean disk is
# written with them. freePageReporting gives back memory the guest frees.
define() {
	local h efi=" firmware='efi'" secure="<firmware><feature enabled='no' name='secure-boot'/></firmware>" cache=unsafe
	h=$(host "$1")
	[ "$(opt "$1" bios)" != seabios ] || efi="" secure=""
	[[ $2 != *-clean.qcow2 ]] || cache=writeback
	v define /dev/stdin >/dev/null <<XML
<domain type='kvm'>
  <name>$h</name>
  <uuid>6d706c2d-7462-4000-8000-$(printf '%012x' "$(num "$1")")</uuid>
  <title>MonoPanel testbed: $1</title>
  <description>Made by scripts/testbed/kvm.sh; make testbed-down LOCAL=1 removes it</description>
  <memory unit='MiB'>$TB_MEMORY</memory>
  <vcpu>$TB_CORES</vcpu>
  <os$efi><type arch='x86_64' machine='q35'>hvm</type>$secure<boot dev='hd'/></os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'/>
  <clock offset='utc'><timer name='rtc' tickpolicy='catchup'/><timer name='pit' tickpolicy='delay'/><timer name='hpet' present='no'/></clock>
  <on_reboot>restart</on_reboot>
  <devices>
    <controller type='scsi' model='virtio-scsi'/>
    <disk type='volume' device='disk'>
      <driver name='qemu' type='qcow2' cache='$cache' discard='unmap'/>
      <source pool='$TB_POOL' volume='$2'/>
      <target dev='sda' bus='scsi'/>
    </disk>
    <disk type='volume' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source pool='$TB_POOL' volume='$h-cidata.iso'/>
      <target dev='sdb' bus='scsi'/>
      <readonly/>
    </disk>
    <interface type='network'>
      <mac address='$(mac "$1")'/>
      <source network='$TB_NET'/>
      <model type='virtio'/>
    </interface>
    <console type='pty'/>
    <channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>
    <memballoon model='virtio' freePageReporting='on'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
  </devices>
</domain>
XML
}

create() {
	local name=$1 h img
	h=$(host "$name")
	if exists "$name"; then
		log "$name: $h exists, skipping creation"
		return
	fi
	! ping -c 1 -W 1 "$(ip "$name")" >/dev/null 2>&1 || die "$name: $(ip "$name") is taken: some machine in the network $TB_NET answers there (TB_IP_BASE)"
	img=$(image "$name")
	log "$name: creating $h ($(ip "$name"), $TB_CORES vCPUs, $TB_MEMORY MiB)"
	rm_vol "$h.qcow2"
	rm_vol "$h-clean.qcow2"
	over "$h-clean.qcow2" "$img" "$(disk_size "$img")"
	cidata "$name"
	define "$name" "$h-clean.qcow2"
}

up() {
	local n
	ensure_pool
	for n in "$@"; do create "$n"; done
	start "$@"
}

# made <name>: whether the machine is there and past its first boot: it has a
# disk of its own over the clean one.
made() { exists "$1" && has_vol "$(host "$1").qcow2"; }

# snapshot keeps what the first boot left.
snapshot() {
	local n h
	for n in "$@"; do
		h=$(host "$n")
		! made "$n" || continue
		stop "$n"
		fresh "$n"
		define "$n" "$h.qcow2"
		log "$n: clean"
	done
}

need() { exists "$1" || die "$1: no such machine on this computer (make testbed-up LOCAL=1 VM=$1)"; }

reset() {
	local n
	ensure_pool
	for n in "$@"; do
		need "$n"
		made "$n" || die "$n: its first boot never got through (make testbed-up LOCAL=1 VM=$n)"
		log "$n: back to clean"
		off "$n" || v destroy "$(host "$n")" >/dev/null
		fresh "$n"
	done
}

# room <name>: wait until the machine fits into the free memory, with a
# gigabyte to spare: in a long run others are about to finish.
room() {
	local free i
	for i in $(seq 0 120); do
		free=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo)
		[ "$free" -lt $((TB_MEMORY + 1024)) ] || return 0
		[ "$i" != 0 ] || log "$1: takes $TB_MEMORY MiB and $free MiB is free: waiting for more, up to ten minutes"
		sleep 5
	done
	die "$1: only $free MiB of memory is free (running: $(running | xargs)); make testbed-stop LOCAL=1 shuts the machines down"
}

start() {
	local n
	ensure_pool
	[ "$(v net-info "$TB_NET" | awk '/^Active:/ {print $2}')" = yes ] || v net-start "$TB_NET" >/dev/null
	for n in "$@"; do
		need "$n"
		case "$(state "$n")" in
		running) continue ;;
		paused) v resume "$(host "$n")" >/dev/null; continue ;;
		esac
		room "$n"
		log "$n: starting"
		v start "$(host "$n")" >/dev/null
	done
}

running() { local n; for n in $(all_names); do off "$n" || echo "$n"; done; }

stop() {
	local n
	for n in "$@"; do
		off "$n" || v shutdown "$(host "$n")" >/dev/null
	done
	for n in "$@"; do
		for _ in $(seq 1 90); do
			off "$n" && continue 2
			sleep 1
		done
		log "$n: still up after a minute and a half, powering it off"
		v destroy "$(host "$n")" >/dev/null
	done
}

down() {
	local n h
	for n in "$@"; do
		exists "$n" || continue
		h=$(host "$n")
		log "$n: removing $h"
		off "$n" || v destroy "$h" >/dev/null
		v undefine "$h" --nvram >/dev/null
		rm_vol "$h.qcow2"
		rm_vol "$h-clean.qcow2"
		rm_vol "$h-cidata.iso"
	done
}

# purge takes away what up and image made, and the pool's directory only when
# that leaves it empty.
purge() {
	local n
	# shellcheck disable=SC2046 # the names are single words
	down $(all_names)
	v pool-info "$TB_POOL" >/dev/null 2>&1 || return 0
	ensure_pool
	for n in $(all_names); do rm_vol "$(basename "$(image_url "$n")")"; done
	log "removing the libvirt pool $TB_POOL with $TB_POOL_DIR"
	v pool-destroy "$TB_POOL" >/dev/null
	v pool-delete "$TB_POOL" >/dev/null
	v pool-undefine "$TB_POOL" >/dev/null
}

status() {
	local n h snap disk
	printf '%-16s %-16s %-9s %-9s %s\n' NAME IP STATE SNAPSHOT DISK
	for n in $(all_names); do
		h=$(host "$n") snap=- disk=-
		if exists "$n"; then
			! made "$n" || snap=clean
			disk=$({ v vol-info --bytes --pool "$TB_POOL" "$h.qcow2"; v vol-info --bytes --pool "$TB_POOL" "$h-clean.qcow2"; } 2>/dev/null | awk '/^Allocation:/ {s += $2} END {printf "%.1fG", s / 1073741824}')
		fi
		printf '%-16s %-16s %-9s %-9s %s\n' "$h" "$(ip "$n")" "$(state "$n" | tr -d ' ')" "$snap" "$disk"
	done
}

list() { local n; for n in $(all_names); do echo "$n $(host "$n") $(ip "$n")"; done; }

# ----------------------------------------------------------------- main -----

cmd=${1:-status}; shift || true
case "$cmd" in
up | snapshot | made | reset | start | stop | down)
	# shellcheck disable=SC2046 # the names are single words
	[ $# -gt 0 ] || [ "$cmd" = stop ] || set -- $(names)
	for n in "$@"; do row "$n" >/dev/null; done
	"$cmd" "$@"
	;;
purge | status | list | names | running) "$cmd" ;;
*) die "usage: kvm.sh up|snapshot|reset|start|stop|down [name...] | purge | status | list | names | running" ;;
esac
