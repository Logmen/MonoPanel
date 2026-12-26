#!/usr/bin/env bash
# MonoPanel testbed on a Proxmox VE host: one VM per supported distribution,
# built from the official cloud images with cloud-init. Every VM gets a `clean`
# snapshot right after its first boot, so a test run can always start from a
# fresh OS: `reset` rolls back to it in seconds.
#
# This script runs ON the Proxmox host as root. The local wrapper
# (scripts/testbed/testbed.sh) pipes it over ssh, behind machines.sh (the
# distributions, their images and first boot), with the settings from
# .dev/testbed.env, so nothing site-specific lives in the repository.
#
#   pve.sh up [name...]      create the VMs that are missing and boot them
#   pve.sh snapshot [name...] take the clean snapshot (the wrapper calls it once
#                            cloud-init is through, which only ssh can tell)
#   pve.sh reset [name...]   roll back to the clean snapshot and boot
#   pve.sh down [name...]    destroy the VMs (and their images stay cached)
#   pve.sh status            vmid, name, ip, state, snapshot, uptime
#   pve.sh list              "name vmid ip" per VM, for the local ssh config
#   pve.sh names             the distribution names
#
# Settings (environment):
#   TB_PREFIX     first three octets of the LAN, e.g. 192.0.2      (required)
#   TB_SSH_KEY    public key that becomes root's authorized key    (required)
#   TB_GATEWAY    default $TB_PREFIX.1;  TB_DNS defaults to the gateway
#   TB_IP_BASE    VM number n gets $TB_PREFIX.$((TB_IP_BASE + n)); default 200
#   TB_VMID_BASE  VM number n gets vmid TB_VMID_BASE + n; default 900
#   TB_BRIDGE     vmbr0;  TB_STORAGE local-lvm;  TB_CORES 2;  TB_MEMORY 3072 (MiB);  TB_DISK 32G
#   TB_IMAGE_URL_<name>  image URL override for one distribution (a nearby mirror)
set -euo pipefail
# shellcheck disable=SC2034 # what machines.sh calls this script in its messages
TB_SCRIPT=pve.sh
# shellcheck source=machines.sh
[ -n "${DISTROS+set}" ] || . "$(dirname "$0")/machines.sh"

: "${TB_PREFIX:?first three octets of the network, e.g. 192.0.2}"
: "${TB_SSH_KEY:?public ssh key for root}"
: "${TB_CIDR:=24}"
: "${TB_GATEWAY:=$TB_PREFIX.1}"
: "${TB_DNS:=$TB_GATEWAY}"
: "${TB_IP_BASE:=200}"
: "${TB_VMID_BASE:=900}"
: "${TB_BRIDGE:=vmbr0}"
: "${TB_STORAGE:=local-lvm}"
: "${TB_CORES:=2}"
: "${TB_MEMORY:=3072}"
: "${TB_DISK:=32G}"
: "${TB_IMAGES:=/var/lib/vz/import}"
: "${TB_SNIPPETS:=/var/lib/vz/snippets}"

vmid() { echo $((TB_VMID_BASE + $(num "$1"))); }
exists() { qm status "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------- images ----

# image <name>: the distribution's cloud image on this host, downloaded once.
image() {
	local file
	file="$TB_IMAGES/mp-$1-$(basename "$(image_url "$1")")"
	fetch_image "$1" "$file"
	echo "$file"
}

# Proxmox reads cloud-init snippets only from a storage that allows them.
ensure_snippets() {
	local content
	content=$(awk '/^dir: local$/{f=1} f&&/content/{print $2; exit}' /etc/pve/storage.cfg)
	case ",$content," in
	*,snippets,*) ;;
	*) log "enabling snippets on storage local"; pvesm set local --content "$content,snippets" ;;
	esac
	mkdir -p "$TB_SNIPPETS"
}

# The cloud-init drive sits on virtio-scsi (scsi1), not ide2: the Debian cloud
# kernel has no AHCI driver, so on q35 an ide2 drive is invisible to it. The
# user-data is machines.sh's; the network comes from Proxmox (--ipconfig0),
# which is kept when only `user` is custom.
write_snippet() { user_data "$1" >"$TB_SNIPPETS/$(host "$1").yaml"; }

# ------------------------------------------------------------------- vms ----

create() {
	local name=$1 id h image
	id=$(vmid "$name"); h=$(host "$name")
	if exists "$id"; then
		log "$name: vm $id exists, skipping creation"
		return
	fi
	image=$(image "$name")
	write_snippet "$name"
	local bios
	bios=$(opt "$name" bios); bios=${bios:-ovmf}
	log "$name: creating vm $id ($h, $(ip "$name"), $bios)"
	qm create "$id" --name "$h" --ostype l26 --machine q35 --bios "$bios" \
		--cpu host --cores "$TB_CORES" --memory "$TB_MEMORY" \
		--scsihw virtio-scsi-single --net0 "virtio,bridge=$TB_BRIDGE" \
		--serial0 socket --vga serial0 --agent enabled=1,fstrim_cloned_disks=1 \
		--onboot 1 --tags monopanel-testbed >/dev/null
	[ "$bios" = seabios ] || qm set "$id" --efidisk0 "$TB_STORAGE:1,efitype=4m,pre-enrolled-keys=0" >/dev/null
	if ! qm set "$id" --scsi0 "$TB_STORAGE:0,import-from=$image,discard=on,ssd=1,iothread=1" >/dev/null; then
		# A half-made VM would be skipped by the next run; remove it.
		qm destroy "$id" --purge >/dev/null 2>&1 || true
		die "$name: importing $image failed"
	fi
	qm disk resize "$id" scsi0 "$TB_DISK" >/dev/null
	qm set "$id" --boot order=scsi0 --scsi1 "$TB_STORAGE:cloudinit" \
		--cicustom "user=local:snippets/$h.yaml" \
		--ipconfig0 "ip=$(ip "$name")/$TB_CIDR,gw=$TB_GATEWAY" \
		--nameserver "$TB_DNS" --searchdomain "$TB_DOMAIN" >/dev/null
}

# wait_ready blocks until the guest agent answers. That is all the host can
# see: guest-exec is blocked by the agent's filter on EL and by SELinux even
# when unblocked, and Oracle's images ship the agent running before cloud-init
# is through. Whether cloud-init finished is checked over ssh by the wrapper.
wait_ready() {
	local name=$1 id
	id=$(vmid "$name")
	for _ in $(seq 1 120); do
		qm agent "$id" ping >/dev/null 2>&1 && { log "$name: guest agent answers"; return; }
		sleep 5
	done
	die "$name: guest agent did not come up in 10 minutes"
}

snapshot_clean() {
	local name=$1 id
	id=$(vmid "$name")
	if qm listsnapshot "$id" | grep -q '^ *`->  *clean '; then
		return
	fi
	log "$name: shutting down for the clean snapshot"
	qm shutdown "$id" --timeout 180 >/dev/null
	qm snapshot "$id" clean --description "fresh cloud image, first boot done, guest agent installed" >/dev/null
	qm start "$id" >/dev/null
}

up() {
	local n
	ensure_snippets
	for n in "$@"; do create "$n"; done
	for n in "$@"; do
		[ "$(qm status "$(vmid "$n")" | awk '{print $2}')" = running ] || { log "$n: starting"; qm start "$(vmid "$n")" >/dev/null; }
	done
	for n in "$@"; do wait_ready "$n"; done
}

snapshot() {
	local n
	for n in "$@"; do snapshot_clean "$n"; done
	for n in "$@"; do wait_ready "$n"; done
	log "clean: $*"
}

reset() {
	local n id
	for n in "$@"; do
		id=$(vmid "$n")
		exists "$id" || die "$n: vm $id does not exist"
		log "$n: rolling back to clean"
		[ "$(qm status "$id" | awk '{print $2}')" = stopped ] || qm stop "$id" >/dev/null
		qm rollback "$id" clean >/dev/null
		qm start "$id" >/dev/null
	done
	for n in "$@"; do wait_ready "$n"; done
}

down() {
	local n id
	for n in "$@"; do
		id=$(vmid "$n")
		exists "$id" || continue
		log "$n: destroying vm $id"
		[ "$(qm status "$id" | awk '{print $2}')" = stopped ] || qm stop "$id" >/dev/null
		qm destroy "$id" --purge >/dev/null
		rm -f "$TB_SNIPPETS/$(host "$n").yaml"
	done
}

status() {
	local n id st snap
	printf '%-5s %-14s %-16s %-8s %s\n' VMID NAME IP STATE SNAPSHOT
	for n in $(all_names); do
		id=$(vmid "$n")
		if exists "$id"; then
			st=$(qm status "$id" | awk '{print $2}')
			snap=$(qm listsnapshot "$id" | grep -q '^ *`->  *clean ' && echo clean || echo -)
		else
			st=absent; snap=-
		fi
		printf '%-5s %-14s %-16s %-8s %s\n' "$id" "$(host "$n")" "$(ip "$n")" "$st" "$snap"
	done
}

list() { local n; for n in $(all_names); do echo "$n $(vmid "$n") $(ip "$n")"; done; }

# ------------------------------------------------------------------ main ----

cmd=${1:-status}; shift || true
case "$cmd" in
up | snapshot | reset | down)
	# shellcheck disable=SC2046 # the names are single words
	[ $# -gt 0 ] || set -- $(names)
	for n in "$@"; do row "$n" >/dev/null; done
	"$cmd" "$@"
	;;
status | list | names) "$cmd" ;;
*) die "usage: pve.sh up|snapshot|reset|down [name...] | status | list | names" ;;
esac
