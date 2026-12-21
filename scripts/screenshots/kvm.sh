#!/usr/bin/env bash
# Локальная машина для скриншотов в KVM (libvirt): Ubuntu 24.04 из официального облачного
# образа на своей рабочей станции — когда нужны снимки и пошаговые инструкции, а площадка
# занята или недоступна. Наполняет её тот же seed.sh, снимает тот же capture.mjs; после
# наполнения остаётся снимок диска seeded, и к нему можно вернуться за полминуты.
#
#   kvm.sh up              скачать образ, создать машину, дождаться ssh, снимок clean
#   kvm.sh seed            наполнить (seed.sh), пароль администратора — в .dev/kvm-shots.txt,
#                          снимок seeded
#   kvm.sh reset [снимок]  вернуть снимок (seeded, если он есть, иначе clean) и запустить
#   kvm.sh snapshot <имя>  выключить, снять снимок диска, запустить
#   kvm.sh start | stop | status
#   kvm.sh browser [адрес] окно Chrome с панелью по имени panel.example.com (см. ниже)
#   kvm.sh down            удалить машину с диском и снимками
#
# Нужны libvirt с доступом к qemu:///system (группа libvirt), virt-install, xorriso, curl и
# ssh-ключ; root на рабочей станции не нужен: диск и образ cloud-init кладутся в пул
# через libvirt. Настройки — переменными окружения или в .dev/kvm.env (не в git):
#
#   KVM_NAME=mp-shots          имя машины и ssh-алиас
#   KVM_IP=192.168.122.88      адрес в сети KVM_NET, вне её диапазона DHCP
#   KVM_NET=default  KVM_POOL=images  KVM_RAM=4096  KVM_CPUS=4  KVM_DISK=32G
#   KVM_KEY=~/.ssh/id_ed25519  закрытый ключ; его .pub получает root машины
#   KVM_TZ=Europe/Berlin       часовой пояс машины (без него — UTC образа)
#
# Съёмка — как с площадки, по ssh-алиасу:
#   node scripts/screenshots/capture.mjs --ssh mp-shots
#   node scripts/screenshots/capture.mjs --out /куда/сложить --lang ru --ssh mp-shots sites
#
# browser открывает панель в отдельном профиле Chrome через ssh-туннель с самой машины:
# панель видит посетителя с 203.0.113.10, как и при съёмке, имена example.com и
# example.org ведут на машину, а её сертификаты от «Example Corp» окно принимает.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck disable=SC1091
[ ! -f "$root/.dev/kvm.env" ] || . "$root/.dev/kvm.env"
: "${KVM_URI:=qemu:///system}"
: "${KVM_NAME:=mp-shots}"
: "${KVM_NET:=default}"
: "${KVM_POOL:=images}"
: "${KVM_IP:=192.168.122.88}"
: "${KVM_RAM:=4096}"
: "${KVM_CPUS:=4}"
: "${KVM_DISK:=32G}"
: "${KVM_KEY:=$HOME/.ssh/id_ed25519}"
: "${KVM_TZ:=}"
: "${KVM_IMAGE_URL:=https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"
: "${CHROME:=google-chrome-stable}"
KVM_KEY=${KVM_KEY/#\~/$HOME}

cache="${XDG_CACHE_HOME:-$HOME/.cache}/monopanel/kvm"
ssh_cfg="$HOME/.ssh/config.d/monopanel-kvm"
known="$HOME/.ssh/known_hosts.monopanel-kvm"
secret="$root/.dev/kvm-shots.txt"
disk="$KVM_NAME.qcow2"
cidata="$KVM_NAME-cidata.iso"

log() { printf '\033[36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { echo "kvm.sh: $*" >&2; exit 1; }
v() { virsh -c "$KVM_URI" "$@"; }
exists() { v dominfo "$KVM_NAME" >/dev/null 2>&1; }
running() { [ "$(LC_ALL=C v domstate "$KVM_NAME" 2>/dev/null)" = running ]; }
has_snapshot() { grep -qx -- "$1" <<<"$(v snapshot-list "$KVM_NAME" --name 2>/dev/null)"; }
need() { exists || die "машины $KVM_NAME нет: сначала kvm.sh up"; }
vm() { ssh -o BatchMode=yes "$KVM_NAME" "$@"; }

# ssh-алиас машины — отдельным файлом, как у площадки; ~/.ssh/config получает одну
# строку Include, если её ещё нет.
ssh_config() {
	mkdir -p "$(dirname "$ssh_cfg")"
	cat >"$ssh_cfg" <<-CFG
		# MonoPanel: локальная машина для скриншотов, создан scripts/screenshots/kvm.sh
		Host $KVM_NAME
		    HostName $KVM_IP
		    User root
		    IdentityFile $KVM_KEY
		    IdentitiesOnly yes
		    StrictHostKeyChecking accept-new
		    UserKnownHostsFile $known
		    LogLevel ERROR
	CFG
	if ! grep -qs "^Include ~/.ssh/config.d/monopanel-kvm" "$HOME/.ssh/config"; then
		{ echo "Include ~/.ssh/config.d/monopanel-kvm"; cat "$HOME/.ssh/config" 2>/dev/null; } >"$HOME/.ssh/config.new"
		chmod 600 "$HOME/.ssh/config.new"
		mv "$HOME/.ssh/config.new" "$HOME/.ssh/config"
	fi
}

wait_ssh() {
	for _ in $(seq 1 90); do
		ssh -o BatchMode=yes -o ConnectTimeout=3 "$KVM_NAME" true 2>/dev/null && return 0
		sleep 2
	done
	die "ssh до $KVM_NAME ($KVM_IP) не поднялся за три минуты; консоль: virsh -c $KVM_URI console $KVM_NAME"
}

start() {
	need
	running || v start "$KVM_NAME" >/dev/null
	wait_ssh
}

stop() {
	need
	running || return 0
	v shutdown "$KVM_NAME" >/dev/null
	for _ in $(seq 1 60); do
		running || return 0
		sleep 2
	done
	die "$KVM_NAME не выключилась за две минуты"
}

# Снимок — внутренний снимок qcow2 выключенной машины: возврат к нему — это чистая
# загрузка с верными часами, а не размороженная память.
snapshot() {
	local name=$1
	stop
	! has_snapshot "$name" || v snapshot-delete "$KVM_NAME" "$name" >/dev/null
	v snapshot-create-as "$KVM_NAME" "$name" >/dev/null
	log "снимок $name"
	start
}

# Образ скачивается один раз и сверяется с SHA256SUMS с того же сервера; новый
# current там появляется каждые несколько дней — тогда образ скачивается заново.
fetch_image() {
	local img="$cache/${KVM_IMAGE_URL##*/}" sums want
	mkdir -p "$cache"
	sums=$(curl -fsSL "${KVM_IMAGE_URL%/*}/SHA256SUMS") || die "не скачать SHA256SUMS образа"
	want=$(awk -v f="${KVM_IMAGE_URL##*/}" '$2 == "*" f || $2 == f {print $1}' <<<"$sums")
	[ -n "$want" ] || die "в SHA256SUMS нет ${KVM_IMAGE_URL##*/}"
	if [ ! -f "$img" ] || [ "$(sha256sum "$img" | cut -d' ' -f1)" != "$want" ]; then
		log "скачиваю $KVM_IMAGE_URL"
		curl -fL --progress-bar -o "$img.part" "$KVM_IMAGE_URL"
		[ "$(sha256sum "$img.part" | cut -d' ' -f1)" = "$want" ] || die "сумма скачанного образа не совпала с SHA256SUMS"
		mv "$img.part" "$img"
	fi
	echo "$img"
}

# upload <том> <файл> <формат>: том пула с содержимым файла.
upload() {
	v vol-create-as "$KVM_POOL" "$1" "$(stat -c %s "$2")" --format "$3" >/dev/null
	v vol-upload --pool "$KVM_POOL" "$1" "$2" >/dev/null
}

up() {
	exists && die "машина $KVM_NAME уже есть (kvm.sh status, kvm.sh down)"
	[ -f "$KVM_KEY.pub" ] || die "нет $KVM_KEY.pub (KVM_KEY)"
	local gw img tmp
	gw=$(v net-dumpxml "$KVM_NET" | sed -n "s/.*<ip address='\([0-9.]*\)'.*/\1/p" | head -1)
	[ -n "$gw" ] || die "у сети $KVM_NET нет IPv4-адреса"
	[ "${gw%.*}" = "${KVM_IP%.*}" ] || die "KVM_IP=$KVM_IP не из сети $KVM_NET ($gw/24)"
	img=$(fetch_image)

	# cloud-init: root с нашим ключом и постоянный адрес — ничего больше. Адрес задан в
	# самой машине, вне диапазона DHCP сети: описание сети libvirt не меняется.
	tmp=$(mktemp -d "$cache/cidata.XXXXXX")
	cat >"$tmp/user-data" <<-CI
		#cloud-config
		hostname: $KVM_NAME
		disable_root: false
		ssh_pwauth: false
		users:
		  - name: root
		    ssh_authorized_keys:
		      - $(cat "$KVM_KEY.pub")
		${KVM_TZ:+timezone: $KVM_TZ}
	CI
	printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$KVM_NAME" "$(date +%s)" "$KVM_NAME" >"$tmp/meta-data"
	cat >"$tmp/network-config" <<-CI
		version: 2
		ethernets:
		  lan:
		    match:
		      name: "en*"
		    addresses: [$KVM_IP/24]
		    routes:
		      - to: default
		        via: $gw
		    nameservers:
		      addresses: [$gw]
	CI
	xorriso -as mkisofs -quiet -o "$tmp/cidata.iso" -V cidata -J -r "$tmp/user-data" "$tmp/meta-data" "$tmp/network-config" 2>/dev/null

	log "диск $disk ($KVM_DISK) в пуле $KVM_POOL"
	upload "$disk" "$img" qcow2
	v vol-resize --pool "$KVM_POOL" "$disk" "$KVM_DISK" >/dev/null
	upload "$cidata" "$tmp/cidata.iso" raw
	rm -rf "$tmp"

	log "машина $KVM_NAME: $KVM_CPUS vCPU, $KVM_RAM МБ, $KVM_IP"
	virt-install --connect "$KVM_URI" --name "$KVM_NAME" --osinfo ubuntu24.04 \
		--machine q35 --cpu host-passthrough --vcpus "$KVM_CPUS" --memory "$KVM_RAM" \
		--import --boot hd \
		--disk "vol=$KVM_POOL/$disk,bus=virtio" \
		--disk "vol=$KVM_POOL/$cidata,device=cdrom,bus=sata" \
		--network "network=$KVM_NET,model=virtio" \
		--graphics none --console pty,target.type=serial --rng /dev/urandom \
		--noautoconsole >/dev/null

	rm -f "$known"
	ssh_config
	wait_ssh
	vm 'cloud-init status --wait >/dev/null 2>&1 || true'
	# Образ cloud-init нужен одной первой загрузке: без него у машины один диск, и
	# снимок — это снимок его одного.
	stop
	v detach-disk "$KVM_NAME" sda --config >/dev/null
	v vol-delete --pool "$KVM_POOL" "$cidata" >/dev/null
	snapshot clean
	log "готово: ssh $KVM_NAME; дальше — kvm.sh seed"
}

seed() {
	start
	mkdir -p "$cache"
	log "seed.sh на $KVM_NAME (журнал — $cache/seed.log)"
	vm sh -s <"$root/scripts/screenshots/seed.sh" >"$cache/seed.log" 2>&1 || { tail -20 "$cache/seed.log" >&2; die "seed.sh не прошёл; повторный kvm.sh seed доделает недостающее"; }
	# Пароль администратора — для входа в окне browser; съёмке он не нужен, она идёт
	# по токенам. Печатается панелью один раз и уходит сразу в файл.
	mkdir -p "$(dirname "$secret")"
	(umask 077 && vm mp user set admin --generate >"$secret")
	snapshot seeded
	log "готово: kvm.sh browser, node scripts/screenshots/capture.mjs --ssh $KVM_NAME"
}

reset() {
	need
	local name=${1:-}
	[ -n "$name" ] || { has_snapshot seeded && name=seeded || name=clean; }
	has_snapshot "$name" || die "снимка $name нет: $(v snapshot-list "$KVM_NAME" --name | xargs)"
	! running || v destroy "$KVM_NAME" >/dev/null
	v snapshot-revert "$KVM_NAME" "$name" >/dev/null
	log "снимок $name возвращён"
	start
}

down() {
	exists || return 0
	! running || v destroy "$KVM_NAME" >/dev/null
	v undefine "$KVM_NAME" --snapshots-metadata --remove-all-storage >/dev/null
	rm -f "$known" "$ssh_cfg" "$secret"
	log "машина $KVM_NAME удалена (скачанный образ остался в $cache)"
}

status() {
	exists || { echo "$KVM_NAME: нет (kvm.sh up)"; return 0; }
	echo "$KVM_NAME: $(v domstate "$KVM_NAME"), $KVM_IP, снимки: $(v snapshot-list "$KVM_NAME" --name | xargs)"
	! running || vm 'mp version 2>/dev/null | head -1' 2>/dev/null || true
}

# Окно Chrome с панелью. Сертификаты подписал центр «Example Corp» с самой машины:
# окно принимает цепочки с его промежуточным центром (по отпечатку ключа), а не
# любые ошибки сертификатов, и системное хранилище доверенных не трогается. Туннель —
# SOCKS4: с ним имена разрешает сам Chrome, и подмена example.com на адрес машины
# действует; с SOCKS5 имена разрешала бы машина, и example.com вёл бы в интернет.
browser() {
	start
	local port spki tunnel
	spki=$(vm 'openssl x509 -in /root/example-ca/tls-ca.crt -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64') ||
		die "на $KVM_NAME нет центра «Example Corp»: сначала kvm.sh seed"
	port=$((20000 + RANDOM % 20000))
	ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -N -D "127.0.0.1:$port" "$KVM_NAME" &
	tunnel=$!
	# shellcheck disable=SC2064
	trap "kill $tunnel 2>/dev/null || true" EXIT
	sleep 1
	kill -0 "$tunnel" 2>/dev/null || die "ssh-туннель не поднялся"
	[ ! -f "$secret" ] || log "пароль администратора: $secret"
	"$CHROME" --user-data-dir="$cache/chrome" --no-first-run --no-default-browser-check \
		--proxy-server="socks4://127.0.0.1:$port" \
		--host-resolver-rules="MAP example.com 203.0.113.10, MAP *.example.com 203.0.113.10, MAP example.org 203.0.113.10, MAP *.example.org 203.0.113.10" \
		--ignore-certificate-errors-spki-list="$spki" \
		--window-size=1440,1000 "${1:-https://panel.example.com:8443/}" >/dev/null 2>&1 || true
}

cmd=${1:-}
shift || true
case "$cmd" in
up) up ;;
seed) seed ;;
reset) reset "${1:-}" ;;
snapshot) [ -n "${1:-}" ] || die "kvm.sh snapshot <имя>"; need; snapshot "$1" ;;
start) start ;;
stop) stop ;;
status) status ;;
browser) browser "${1:-}" ;;
down) down ;;
*) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 2 ;;
esac
