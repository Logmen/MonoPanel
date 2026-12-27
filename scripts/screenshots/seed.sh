#!/bin/sh
# Примерный сервер для скриншотов документации: ставит последний релиз тем же
# способом, что и README, поднимает стек и заводит данные на example.com / example.org.
# Данные — на английском: с них снимаются и русские, и английские скриншоты.
# Запускается от root на чистой машине, например на площадке:
#   make testbed-reset VM=ubuntu2404
#   ssh mp-ubuntu2404 sh -s < scripts/screenshots/seed.sh
# Повторный запуск после сбоя доделывает недостающее: то, что уже есть, пропускается,
# и в журнал панели второй раз ничего не пишется.
# Пароли аккаунтов, ящиков и репозиториев нигде не печатаются и не сохраняются:
# скриншоты снимаются по токену, а входы для журнала делаются здесь же.
# shellcheck disable=SC2086 # $net — два флага адресов сайта
set -eu

step() { printf '\n== %s\n' "$*"; }
# has <шаблон> <команда mp…>: есть ли шаблон в её выводе --json — так шаги,
# сделанные в прошлый запуск, не повторяются.
has() {
	pat=$1
	shift
	mp "$@" --json 2>/dev/null | grep -q -- "$pat"
}
# on <строка> <команда mp…>: то же по выводу --json, сжатому в одну строку без
# пробелов, — для пары полей одного объекта (имя и флаг рядом с ним).
on() {
	pat=$1
	shift
	mp "$@" --json 2>/dev/null | tr -d ' \n' | grep -qF -- "$pat"
}
installed() { on "\"name\":\"$1\",\"installed\":true" stack list; }
secret() { openssl rand -base64 18 | tr -d '/+='; }

step "hostname"
hostnamectl set-hostname web-01

step "system updates"
# На свежей машине unattended-upgrades ставит обновления безопасности в первый час
# после загрузки, а needrestart перезапускает службы, которым они достались: посреди
# заполнения это лишние перезапуски юнитов панели в их журналах (снимок service) и
# перезапуск systemd-networkd. Поэтому обновления ставятся сразу, до панели: прогон
# запускается сам (или к уже идущему ставится в очередь), а следующий по таймеру будет
# только через сутки. Ждать его приходится по процессам: обновление systemd
# перезапускает PID 1, и systemctl start, ждущий по D-Bus, на этом обрывается.
systemctl start --no-block apt-daily.service apt-daily-upgrade.service
while pgrep -f /usr/lib/apt/apt.systemd.daily >/dev/null || systemctl list-jobs --no-legend 2>/dev/null | grep -q apt-daily; do
	sleep 5
done

step "addresses"
# Сайты — на адресах из диапазонов для документации (RFC 5737, RFC 3849), чтобы на
# скриншотах не было адресов площадки; наружу они не маршрутизируются, nginx просто
# их слушает. С 203.0.113.50 «посетитель» входит в панель — для журнала. Имя
# панели машина знает сама: capture.mjs ходит к ней через ssh-туннель с неё же, и
# панель видит его с 203.0.113.10, а не с адреса площадки.
dev=$(ip route show default | awk '{print $5; exit}')
ip addr add 203.0.113.10/32 dev "$dev" 2>/dev/null || true
ip addr add 203.0.113.50/32 dev "$dev" 2>/dev/null || true
ip -6 addr add 2001:db8::10/128 dev "$dev" nodad 2>/dev/null || true
# Перезапуск systemd-networkd (unattended-upgrades обновил systemd) снимает адреса,
# добавленные руками, — тогда сайты на них не применяются. Дополнение к его файлу сети
# возвращает их при каждом старте.
nf=$(networkctl status "$dev" --no-pager 2>/dev/null | awk '/Network File:/ {print $3}')
if [ -n "$nf" ] && [ "$nf" != n/a ]; then
	mkdir -p "/etc/systemd/network/${nf##*/}.d"
	printf '[Address]\nAddress=%s\n\n' 203.0.113.10/32 203.0.113.50/32 >"/etc/systemd/network/${nf##*/}.d/50-docs.conf"
	printf '[Address]\nAddress=2001:db8::10/128\nDuplicateAddressDetection=none\n' >>"/etc/systemd/network/${nf##*/}.d/50-docs.conf"
	networkctl reload
fi
grep -q ' panel\.example\.com$' /etc/hosts || echo '203.0.113.10 panel.example.com' >>/etc/hosts
net="--ip 203.0.113.10 --ipv6 2001:db8::10"

step "panel"
if ! command -v mp >/dev/null 2>&1; then
	curl -fsSL https://monopanel.app/install.sh | sh
fi
grep -q '^ *hostname: panel\.example\.com$' /etc/monopanel/config.yaml || mp setup --hostname panel.example.com

step "stack"
for c in nginx percona; do installed "$c" || mp stack install "$c"; done
[ -x /usr/sbin/php-fpm8.4 ] || mp php install 8.4
[ -x /usr/sbin/php-fpm7.4 ] || mp php install 7.4
on '"name":"redis","enabled":true' php ext list 8.4 || mp php ext enable 8.4 redis
for c in apache fail2ban memcached valkey composer git; do installed "$c" || mp stack install "$c"; done

step "certificates"
# Let's Encrypt для example.com не выпустить, поэтому сертификаты подписывает свой
# удостоверяющий центр «Example Corp»; он добавлен в доверенные на машине, чтобы
# панель и почта не считали их самоподписанными. Сроки разные — на странице SSL
# видно и долгий, и скоро истекающий.
ca=/root/example-ca
mkdir -p "$ca"
cd "$ca"
if [ ! -s tls-ca.crt ]; then
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 \
		-subj "/O=Example Corp/CN=Example Corp Root CA" -keyout ca.key -out ca.crt 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
		-subj "/O=Example Corp/CN=Example Corp TLS CA" -keyout tls-ca.key -out tls-ca.csr 2>/dev/null
	printf 'basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' >tls-ca.ext
	openssl x509 -req -in tls-ca.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile tls-ca.ext -out tls-ca.crt 2>/dev/null
	cp ca.crt /usr/local/share/ca-certificates/example-corp-root.crt
	update-ca-certificates >/dev/null 2>&1
fi
# leaf <файл> <дней> <имя>…: сертификат на имена от промежуточного центра.
leaf() {
	f=$1 days=$2
	shift 2
	[ -s "$f.crt" ] && return 0
	san=$(printf 'DNS:%s,' "$@")
	printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "${san%,}" >"$f.ext"
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=$1" -keyout "$f.key" -out "$f.csr" 2>/dev/null
	openssl x509 -req -in "$f.csr" -CA tls-ca.crt -CAkey tls-ca.key -CAcreateserial -days "$days" -extfile "$f.ext" -out "$f.crt" 2>/dev/null
}
leaf panel 397 panel.example.com
leaf example.com 365 example.com www.example.com
leaf shop 21 shop.example.com
leaf example.org 180 example.org '*.example.org'
leaf mail 300 mail.example.com
leaf webmail 90 webmail.example.com
cat panel.crt tls-ca.crt >panel-chain.crt
cd /
has '"kind": "custom"' ssl panel || mp ssl panel import --cert "$ca/panel-chain.crt" --key "$ca/panel.key"
# Сертификат почтового хоста — до установки почты: она возьмёт его сама.
has '"name": "mail.example.com"' ssl list || mp ssl import mail.example.com --cert "$ca/mail.crt" --chain "$ca/tls-ca.crt" --key "$ca/mail.key"
has '"name": "cloudflare"' dns-provider list ||
	mp dns-provider add cloudflare --type cloudflare --cred CLOUDFLARE_DNS_API_TOKEN=example-not-a-real-token

step "accounts"
for u in alex:alex@example.com shop:shop@example.com maria:maria@example.org; do
	login=${u%%:*}
	has "\"login\": \"$login\"" user list && continue
	shell=
	[ "$login" = alex ] && shell=--shell
	secret | mp user add "$login" --email "${u#*:}" --password-stdin $shell
done

step "sites"
# И IPv4, и IPv6 сайтов заданы явно: иначе панель взяла бы первые адреса машины.
has '"domain": "example.com"' site list || mp site add example.com --user alex --www --preset wordpress --ssl none $net
has '"cms": "wordpress"' site show example.com || mp cms install example.com wordpress --title "Example Blog"
has '"domain": "shop.example.com"' site list || mp site add shop.example.com --user shop --preset opencart --ssl none $net
has '"cms": "opencart"' site show shop.example.com || mp cms install shop.example.com opencart --title "Example Shop"
has '"domain": "old.example.com"' site list || mp site add old.example.com --user alex --php 7.4 --mode apache --ssl none $net
has '"name": "api"' app list --user maria || mp app add api --user maria --command "/usr/bin/python3 -m http.server 3000" --description "app.example.org backend"
has '"domain": "app.example.org"' site list || mp site add app.example.org --user maria --mode proxy --backend http://127.0.0.1:3000 --ssl none $net

step "site certificates"
# Импорт с --site включает сайту HTTPS и оставляет сертификат за ним: wildcard на
# example.org отдаётся app.example.org.
has '"name": "example.com"' ssl list || mp ssl import example.com --cert "$ca/example.com.crt" --chain "$ca/tls-ca.crt" --key "$ca/example.com.key" --site example.com
has '"name": "shop.example.com"' ssl list || mp ssl import shop.example.com --cert "$ca/shop.crt" --chain "$ca/tls-ca.crt" --key "$ca/shop.key" --site shop.example.com
has '"name": "example.org"' ssl list || mp ssl import example.org --cert "$ca/example.org.crt" --chain "$ca/tls-ca.crt" --key "$ca/example.org.key" --site app.example.org
has '"http3": true' site show example.com || mp site set example.com --http3 --default-tls --security-headers --rate-limit 20

step "valkey"
for v in cache sessions; do has "\"purpose\": \"$v\"" valkey list --user alex || mp valkey add "$v" --user alex; done
has '"session_store": "valkey"' site show example.com || mp site set example.com --sessions valkey

step "databases"
has '"name": "alex_analytics"' db list || mp db create analytics --user alex
has '"name": "shop_crm"' db list || mp db create crm --user shop
has '"installed": true' db phpmyadmin status || mp db phpmyadmin install

step "cron"
has 'WordPress cron' cron list --user alex || mp cron add --user alex --schedule "*/5 * * * *" --command "php ~/data/www/example.com/wp-cron.php" --comment "WordPress cron"
has 'tmp cleanup' cron list --user shop || mp cron add --user shop --schedule "@daily" --command "find ~/data/tmp -type f -mtime +7 -delete" --comment "tmp cleanup"

step "shared folders"
# Папка загрузок example.com (аккаунт alex) выдана maria, и её SFTP начинается в ней.
has '"name": "uploads"' user share list maria || mp user share add maria --site example.com --path wp-content/uploads --name uploads --no-php --entry

step "mail"
has '"installed": true' mail status || mp mail install --hostname mail.example.com
has '"name": "example.com"' mail domain list || mp mail domain add example.com --user alex
has '"name": "example.org"' mail domain list || mp mail domain add example.org --user maria
has 'ivan@example.com' mail box list || secret | mp mail box add ivan@example.com --name "Ivan Petrov" --quota 2048 --password-stdin
has 'info@example.com' mail box list || secret | mp mail box add info@example.com --name "Example" --quota 1024 --password-stdin
has 'hello@example.org' mail box list || secret | mp mail box add hello@example.org --name "Maria" --quota 512 --password-stdin
has 'sales@example.com' mail alias list || mp mail alias add sales@example.com ivan@example.com info@example.com
# Вебпочта — отдельный сайт в своём аккаунте; адреса у него, как у остальных, для документации.
has '"domain": "webmail.example.com"' site list || mp mail webmail webmail.example.com --port 2096
has '"ip": "203.0.113.10"' site show webmail.example.com || mp site set webmail.example.com $net
has '"name": "webmail.example.com"' ssl list || mp ssl import webmail.example.com --cert "$ca/webmail.crt" --chain "$ca/tls-ca.crt" --key "$ca/webmail.key" --site webmail.example.com

step "firewall"
on '{"enabled":true' firewall status || mp firewall enable
has 'MySQL for the office' firewall status || mp firewall allow --port 3306 --source 203.0.113.16/28 --comment "MySQL for the office"
on '"trusted":["203.0.113.16/28"' firewall status || mp firewall trust 203.0.113.16/28
has '"source": "203.0.113.45"' firewall status || mp firewall ban 203.0.113.45
# Баны самого fail2ban — как будто он поставил их за перебор паролей.
fail2ban-client set sshd banip 203.0.113.66 203.0.113.67 >/dev/null
fail2ban-client set nginx-http-auth banip 203.0.113.91 >/dev/null

step "tokens and webhooks"
# Токены и секрет webhook печатаются один раз — здесь они не нужны.
has '"name": "billing"' token list || mp token create --name billing --scopes billing --expires 365 >/dev/null
has '"name": "deploy"' token list --user alex || mp token create --user alex --name deploy --expires 90 >/dev/null
has 'hooks.example.com' webhook list || mp webhook add --url https://hooks.example.com/monopanel --events 'job.failed,backup.run.*' >/dev/null
has 'migrate:user:maria' token list || mp migrate grant user:maria --hours 48 >/dev/null

step "backups"
has '"name": "local"' backup target list || mp backup target add local --repo /var/backups/monopanel --schedule "daily 03:00" >/dev/null
has '"name": "sites"' backup target list ||
	mp backup target add sites --repo /var/backups/sites --schedule "weekly sun 04:30" --scope site:example.com --keep-daily 14 --keep-weekly 8 --keep-monthly 6 >/dev/null
has '"status": "done"' backup list --target local || mp backup run --target local
has '"status": "done"' backup list --target sites || mp backup run --target sites --scope site:example.com
has '"scope": "user:maria"' backup list --target local || mp backup run --target local --scope user:maria

step "visitors"
# Визиты на example.com с адресов «посетителей» — для вкладки «Логи» карточки сайта.
# Сертификат от «Example Corp» машина считает доверенным, поэтому curl без -k.
visit() { # visit <адрес посетителя> <адрес сайта> <браузер> <путь>…
	from=$1 to=$2 ua=$3
	shift 3
	for p in "$@"; do
		curl -s -o /dev/null --interface "$from" --resolve "example.com:443:$to" -A "$ua" "https://example.com$p" || true
		sleep 1
	done
}
if ! mp site logs example.com -n 200 2>/dev/null | grep -q '^203\.0\.113\.50 '; then
	visit 203.0.113.50 203.0.113.10 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36' \
		/ '/?p=1' /feed/ /wp-login.php /wp-admin/ '/?s=backup'
	visit 2001:db8::10 '[2001:db8::10]' 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15' \
		/ '/?page_id=2' '/?p=1' /favicon.ico
fi

step "sign-ins"
# Журнал показывает, кто и откуда входил: перебор паролей несуществующего root и
# администратора, ошибка в пароле и удачные входы аккаунтов — с адресов «посетителя»
# 203.0.113.50 и 2001:db8::10. Пароли аккаунтов задаются заново (прежние нигде не
# сохранились) и уходят в curl через stdin.
signin() { # signin <адрес посетителя> <адрес панели>, тело запроса — на stdin
	curl -sk -o /dev/null --interface "$1" --resolve "panel.example.com:8443:$2" \
		-H 'Content-Type: application/json' -d @- https://panel.example.com:8443/api/v1/auth/login
}
v4="203.0.113.50 203.0.113.10"
v6="2001:db8::10 [2001:db8::10]"
# Входы уже были (повторный запуск) — второй набор в журнале не нужен.
if ! has '"ip": "203.0.113.50"' audit --action auth.; then
	for u in root admin; do printf '{"login":"%s","password":"%s"}' "$u" "$(secret)" | signin $v4; done
	for u in alex shop maria; do
		pw=$(secret)
		printf '%s\n' "$pw" | mp user set "$u" --password-stdin >/dev/null
		if [ "$u" = maria ]; then
			printf '{"login":"%s","password":"%s"}' "$u" "$(secret)" | signin $v6
			printf '{"login":"%s","password":"%s"}' "$u" "$pw" | signin $v6
		else
			printf '{"login":"%s","password":"%s"}' "$u" "$pw" | signin $v4
		fi
	done
fi

step "sizes"
# Каталоги сайтов панель измеряет сама, но не чаще раза в час: без замера сейчас в
# списке остались бы размеры, снятые при создании сайтов, до установки CMS.
for d in example.com shop.example.com old.example.com app.example.org webmail.example.com; do
	mp site size "$d" >/dev/null
done

step "done"
mp status
