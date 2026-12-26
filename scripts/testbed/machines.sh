# shellcheck shell=bash disable=SC2034 # the tables are read by the scripts that source this
# The testbed's machines, whatever runs them: the distributions with their
# numbers, names and cloud images, and what a machine does on its first
# boot. Two scripts run them: pve.sh on a Proxmox host (testbed.sh pipes
# this file there ahead of it) and kvm.sh on this computer. Tables and
# functions only: nothing here does anything by itself.

# The platform matrix from docs/02-platform-matrix.md. Number, name, image.
# The number fixes the IP address (and the vmid on Proxmox), so keep it stable.
DISTROS=(
	"1 debian12   https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2"
	"2 debian13   https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
	"3 ubuntu2204 https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img"
	"4 ubuntu2404 https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
	"5 ubuntu2604 https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img"
	"6 alma9      https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2"
	"7 alma10     https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2"
	"8 rocky9     https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2"
	"9 rocky10    https://dl.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2"
	# Oracle names its images by update and build; check yum.oracle.com/oracle-linux-templates.html for newer ones.
	"10 ol9       https://yum.oracle.com/templates/OracleLinux/OL9/u8/x86_64/OL9U8_x86_64-kvm-b293.qcow2"
	"11 ol10      https://yum.oracle.com/templates/OracleLinux/OL10/u1/x86_64/OL10U1_x86_64-kvm-b291.qcow2"
)

# Sources for the foreign-panel migration tests (docs/07 §6): a machine per
# panel we import from. They are not part of the matrix, so `names` skips
# them; address them by name (testbed.sh up fastpanel bitrixvm).
# A fourth word holds options: bios=seabios for images without an EFI
# partition (the CentOS 7 cloud image).
SOURCES=(
	"12 fastpanel https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2"
	"13 bitrixvm  https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2"
	# EOL source: CentOS 7 with bitrix-env 7, the way old Bitrix servers still run.
	"14 bitrixvm7 https://cloud.centos.org/centos/7/images/CentOS-7-x86_64-GenericCloud-2211.qcow2 bios=seabios"
)

: "${TB_HOST_PREFIX:=mp-}" # the machines' names: mp-debian13 on Proxmox, mpl-debian13 on this computer
: "${TB_DOMAIN:=testbed}"
: "${TB_SCRIPT:=testbed}"

log() { printf '\033[36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { echo "$TB_SCRIPT: $*" >&2; exit 1; }

# row <name> -> "n name url"
row() {
	local r
	for r in "${DISTROS[@]}" "${SOURCES[@]}"; do
		[ "$(awk '{print $2}' <<<"$r")" = "$1" ] && { echo "$r"; return; }
	done
	die "unknown distribution: $1 (see: $TB_SCRIPT names)"
}
num() { row "$1" | awk '{print $1}'; }
url() { row "$1" | awk '{print $3}'; }
opt() { row "$1" | awk '{print $4}' | tr ' ' '\n' | sed -n "s/^$2=//p"; }
ip() { echo "$TB_PREFIX.$((TB_IP_BASE + $(num "$1")))"; }
host() { echo "$TB_HOST_PREFIX$1"; }
names() { local r; for r in "${DISTROS[@]}"; do awk '{print $2}' <<<"$r"; done; }
# all_names adds the migration sources: for DNS and status, not for the matrix.
all_names() { local r; for r in "${DISTROS[@]}" "${SOURCES[@]}"; do awk '{print $2}' <<<"$r"; done; }

# fetch_image <name> <file>: download the distribution's image to that file,
# once. A per-distribution URL override (TB_IMAGE_URL_<name>, e.g. a nearby
# mirror) beats the table. The size is checked against Content-Length so a
# cut-off download is never imported.
image_url() { local override="TB_IMAGE_URL_$1"; echo "${!override:-$(url "$1")}"; }
fetch_image() {
	local name=$1 file=$2 u want got try
	u=$(image_url "$name")
	if [ ! -s "$file" ]; then
		log "$name: downloading $(basename "$u")"
		mkdir -p "$(dirname "$file")"
		rm -f "$file.part"
		# A transfer that breaks off goes on from there: these are large files.
		for try in 1 2 3 4 5; do
			! curl -fsSL --retry 3 --retry-delay 5 -C - -o "$file.part" "$u" || break
			[ "$try" != 5 ] || { rm -f "$file.part"; die "$name: download failed"; }
			sleep 5
		done
		want=$(curl -fsSIL "$u" | awk 'tolower($1)=="content-length:"{v=$2} END{gsub(/\r/,"",v); print v}')
		got=$(stat -c %s "$file.part")
		if [ -n "$want" ] && [ "$want" != "$got" ]; then
			rm -f "$file.part"
			die "$name: download is $got bytes, expected $want"
		fi
		mv "$file.part" "$file"
	fi
}

# user_data <name>: the cloud-init user-data: root with our key, the guest
# agent, nothing else. The network comes with the machine (--ipconfig0 on
# Proxmox, network-config in kvm.sh).
# The agent is (re)started last: some images (Oracle Linux) ship it running
# already, so a ping alone would not mean "runcmd is through". On EL the agent
# ships with guest-exec blocked (/etc/sysconfig/qemu-ga); the block is lifted
# by runcmd and the restart makes it take, but SELinux still refuses the exec
# itself — so on EL "Permission denied" from guest-exec is the ready signal,
# while "has been disabled" means the old agent is still running.
#
# TB_HOSTS, lines of /etc/hosts, gives the machines the testbed's names
# without DNS (kvm.sh). cloud-init writes /etc/hosts anew from its template on
# every boot, so the lines go into the template.
user_data() {
	local h dead=""
	h=$(host "$1")
	# On libvirt's own default network that address is the machines' name server, and a live one.
	case " $TB_DNS " in *" 192.168.122.1 "*) ;; *) dead=1 ;; esac
	cat <<YAML
#cloud-config
hostname: $h
fqdn: $h.$TB_DOMAIN
manage_etc_hosts: true
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $TB_SSH_KEY
bootcmd:
  # CentOS 7 is past its end of life: its mirrors are gone, the packages live on vault.centos.org.
  - '[ ! -f /etc/centos-release ] || ! grep -q " 7\." /etc/centos-release || sed -i "s|^mirrorlist=|#mirrorlist=|; s|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|" /etc/yum.repos.d/CentOS-*.repo'
YAML
	[ -z "$dead" ] || cat <<'YAML'
  # The CentOS 7 image leaves a dead libvirt nameserver first in resolv.conf; every lookup then waits 5 s and ssh logins take 40 s.
  - '[ ! -f /etc/centos-release ] || sed -i "/^nameserver 192.168.122.1/d" /etc/resolv.conf'
YAML
	[ -z "${TB_HOSTS:-}" ] || cat <<YAML
  - |
    for t in /etc/cloud/templates/hosts.*.tmpl; do
      grep -q '^# testbed names\$' "\$t" || cat >>"\$t" <<'NAMES'
    # testbed names
$(sed 's/^/    /' <<<"$TB_HOSTS")
    NAMES
    done
YAML
	cat <<YAML
package_update: true
packages:
  - qemu-guest-agent
write_files:
  - path: /etc/ssh/sshd_config.d/10-testbed.conf
    content: |
      PermitRootLogin prohibit-password
      PasswordAuthentication no
runcmd:
  - mkdir -p /root/.ssh && chmod 700 /root/.ssh
  - grep -qF "$TB_SSH_KEY" /root/.ssh/authorized_keys 2>/dev/null || echo "$TB_SSH_KEY" >> /root/.ssh/authorized_keys
  - chmod 600 /root/.ssh/authorized_keys
  - systemctl restart sshd || systemctl restart ssh
  - '[ ! -f /etc/sysconfig/qemu-ga ] || sed -i -E "s/^FILTER_RPC_ARGS=.*/FILTER_RPC_ARGS=\"\"/" /etc/sysconfig/qemu-ga'
  - systemctl enable qemu-guest-agent
  - systemctl restart qemu-guest-agent
YAML
}
