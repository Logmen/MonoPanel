# 04. CLI, TUI и REST API

## 1. Принцип

Один API. Web UI, CLI, TUI и внешние интеграции (биллинг, скрипты) ходят в одни и те же эндпоинты `/api/v1`. CLI и TUI — тонкие клиенты: Go-клиент `internal/client` с типами из `internal/apitypes`, из тех же типов `huma` генерирует описание OpenAPI 3.1; Web UI обращается к тем же эндпоинтам через небольшую обёртку над `fetch`. Функция реализуется один раз — в API — и поэтому доступна везде.

Три клиента умеют одно и то же. У каждой операции API есть команда `mp` и место в Web UI, каждую команду `mp` предлагает меню TUI, каждое поле запроса задаётся флагом или аргументом `mp` (а значит, и полем формы TUI) и есть в запросе, который собирает страница Web UI. Обычному аккаунту ни Web UI, ни TUI не предлагают действий и флагов администратора. Это проверяет `go test ./internal/parity/` — он входит в `make test` и CI: тест сравнивает OpenAPI-описание сервера, дерево команд `mp`, меню TUI для администратора и для обычного аккаунта и исходники `web/src` с манифестом `internal/parity/manifest_*.go` и называет, чего и где не хватает.

Исключения намеренные, и их немного (`internal/parity/exempt.go` и списки в самом тесте):

- вход и выход в браузере (`POST /auth/login`, `/auth/logout`) — только Web UI: `mp` и TUI авторизуют каждый запрос по uid процесса на сокете или API-токеном;
- консоль (`POST /system/console`) — только Web UI: она сама запускает `mp`, а в терминале есть `mp` и TUI;
- справочник API (`/api/v1/docs`, `openapi.json`, `/schemas`) — страницы, а не операции; `GET /health` — проба самих клиентов (экран входа, `mp setup`), версию показывают `mp status` и шапка TUI;
- серверная половина переезда (`GET /migrate/plan`, `state`, `files`, `dump`) — её вызывает задача принимающей панели по токену переезда, а не человек;
- `mp update trust` — только от root на сервере: ключ подписи релизов не проходит через процесс панели, Web UI показывает его состояние только для чтения; `mp config show|set --local` — путь восстановления от root, когда API не запускается, обычный путь идёт через API и есть в Web UI;
- установка и служебные роли бинарника (`mp setup`, `api`, `agent`, `helper`, `fsop`, `update-run`, `app-exec`, `sandbox-exec`, `demo`; `mail-policy` и `mail-guard` — службы почтовой политики; `local-guard` — таблица общих служб; `api-socket-sync` и `prune-unit-copies` — для скриптов пакета; `clean-private-tmp` — `ExecStopPost` юнита агента и запусков пакетного менеджера, она должна оставаться в каждом следующем бинарнике: запуск, начатый до обновления, и юнит агента вызывают уже новый) и удобства оболочки (`completion`, `help`, `version`);
- три чтения, которые API разрешает и обычному аккаунту, — `mp php list`, `mp web tls` и `mp dns-provider types` — в его меню TUI не входят: Web UI показывает их только администратору (ветки PHP обычный аккаунт видит как варианты в форме сайта).

Флагам `mp`, которые не задают поля запроса, — выводу (`--json`, `--no-wait`), передаче секретов (`--…-stdin`) и путям к локальным файлам (`--cert`, `--key`, `--chain`, `--set`, `mp files get|put`) — пара в Web UI не нужна: секреты и содержимое файлов он принимает своими полями, выбором файла и загрузкой.

## 2. CLI — `monopanel` (alias `mp`)

Подключение: локально — `/run/monopanel/api.sock` (авторизация по uid процесса: root — администратор, uid клиента — его аккаунт, так что клиент с SSH-доступом управляет своим хозяйством тем же `mp`; сокет открыт только root и группе `monopanel-cli`, куда панель добавляет аккаунты с shell, а запросы от сайтов и app-сервисов отклоняются — [01 §3.1](01-architecture.md#31-monopaneld-api--непривилегированный-процесс)); удалённо — `--server https://host:8443` или `MP_SERVER`, а токен — в переменной `MP_TOKEN`: её видят только сам пользователь и root. Флаг `--token` тоже действует, но виден в `ps` всем на этой машине, и `mp` предупреждает об этом в stderr. `--insecure` или `MP_INSECURE=1` — для самоподписанного сертификата. Адрес без TLS (`http://`) `mp` принимает только на этой же машине (`localhost`, `127.0.0.1`, `::1`) и по перенаправлению на такой адрес не идёт: токен и пароли ушли бы открытым текстом. Без API работают только `help`, `completion` и `version`, а от root на сервере — ещё `setup`, `config show|set --local` и `update trust`.

Глобальные флаги: `--json` (машинный вывод), `--no-wait` (не ждать задачу), `--server`, `--token`, `--insecure`, `--config` (путь к `config.yaml`, по умолчанию `/etc/monopanel/config.yaml` или `$MONOPANEL_CONFIG`), `--version`.

```
mp                                   # TUI-меню (в интерактивном терминале; иначе — справка)
mp setup [--hostname … [--shared-name]] [--listen …] [--admin-login …] [--admin-password …|--password-stdin]
         [--no-start] [--install-units] [--binary …]   # от root; повторный запуск создаёт только недостающее
                                     # --install-units: перезаписать юниты в /etc/systemd/system, кроме тех, что ставит пакет
mp status                            # панель, хост, сервисы, задачи
mp doctor                            # диагностика (в т.ч. песочница restic, общие папки, Apache аккаунтов и их секрет, сокет
                                     # порта панели, переезды обновления, ждущие обновления пакетов, модули ядра)
mp whoami                            # кто вы для панели: аккаунт, роль, способ входа, токен, 2FA
mp version
mp update                            # что стоит и что вышло; после отката — что версия уже числится в базе пакетов
mp update check | apply [--version v0.9.17] [--force-templates]   # apply ставит заново и версию, чья установка откатилась;
                                     # переопределение шаблона, которое к новой версии не подходит, останавливает установку
                                     # (её бинарник проверяет templates_dir до установки); --force-templates — поставить всё равно
mp update settings [--repo owner/name] [--channel stable|beta] [--check-hours 24] [--auto-apply] [--api …]
                   [--token …|--token-stdin|--clear-token]   # --repo "-" выключает обновления; токен остаётся у своего репозитория
                                     # и адреса API: при их смене он удаляется, а по http никуда, кроме самого сервера, не уходит
mp update trust [--key <ключ форка>] [--restart] | --clear | --off   # только root на сервере; без флагов — какой ключ проверяет подпись
mp config show [--local]             # имя, адрес HTTPS-порта, журнал, число задач, сроки хранения, каталоги, файл журнала аудита (log.audit_file:
                                     # тот, в который пишет работающий monopanel-api; с --local — из файла)
mp config set <ключ> <значение> [--restart] [--local]   # web.hostname, web.listen, log.level, log.format, jobs.workers;
                                     # jobs.keep_days и log.audit_keep_days — сколько дней хранить закончившиеся задачи и
                                     # журнал действий: 30–3650, 0 — бессрочно
                                      # web.hostname с именем сайта, алиаса или почтового домена обычного аккаунта — отказ;
                                     # --shared-name берёт его всё равно, --local записывает с предупреждением
mp config templates                  # встроенные шаблоны конфигураций, их переопределения и подходят ли те к этой версии (FIT)
mp config templates show <шаблон>    # встроенный шаблон этой версии; без API
mp config templates copy <шаблон> [--force]   # переопределение из встроенного, с первой строкой {{/* monopanel-base: … */ -}}
                                     # (# monopanel-base: … у файлов, которые панель пишет как есть: nginx/snippets/* …):
                                     # с какой версии снято; root на сервере, без API
mp config templates diff <шаблон>    # чем переопределение отличается от встроенного этой версии и с чего оно снято
mp config templates rm <шаблон>      # удалить переопределение (снова действует встроенный); root на сервере, без API

mp user add <login> [--password …|--password-stdin|--generate] [--email …] [--role user|admin] [--shell] [--quota МБ]   # квота пока только хранится
mp user set <login> [--password …|--password-stdin|--generate] [--current-password …|--current-password-stdin] [--email …] [--shell|--sftp-only] [--status active|suspended]   # свой пароль меняют с текущим (спрашивается в терминале)
                                     # создание сорвалось (аккаунт в статусе pending) — новый пароль, --shell, --sftp-only или --status active доделывают его;
                                     # не прошло переключение оболочки — та же команда повторяет его
mp user list | show <login> | totp-reset <login>
mp user rm <login> [--purge] [--yes]   # с сайтами, базами, почтовыми доменами (ящики и письма — и без --purge), cron, app-сервисами, Valkey;
                                     # --purge — и домашний каталог; без --purge дом и журналы сайтов остаются, но переходят к root (root:root, 0700):
                                     # mp user add <login> возвращает их, mp doctor называет такие дома (kept files)
mp user share list <login> | add <login> --site <домен> --path <папка> [--name …] [--no-php] [--entry] | entry <login> <name> [--off] | rm <login> <name>   # папка сайта другого аккаунта по SFTP; entry — сессия начинается в ней; IN HOME — путь в доме, --json — ещё mount_point, php_denied (запрещён ли PHP в nginx на деле) и статус (share.status: active, pending — ждёт применения сайта, failed; share.last_error: почему папка не смонтирована)
mp totp status | setup [--qr] | enable <код> | disable [--password …|--password-stdin]   # 2FA своего аккаунта; настроить заново — после disable;
                                                    # setup и disable спрашивают пароль аккаунта (setup на самом сервере — нет)

mp site add <domain> --user <login> [--php 8.4] [--mode fpm|apache|proxy] [--backend http://127.0.0.1:3000]
            [--alias www.<domain>] [--www] [--redirect-www none|to_www|to_root] [--preset wordpress|joomla|opencart|bitrix]
            [--ssl auto|none] [--no-https-redirect] [--http2=false] [--http3] [--ip …] [--ipv6 …|none] [--docroot public]
            [--ini key=value] [--allow CIDR] [--pm ondemand|dynamic|static] [--max-children 8] [--max-body 64m]
            [--static-by-nginx=false] [--allow-exec] [--security-headers] [--rate-limit 10]
mp site set <domain> [флаги site add, кроме --user и --no-https-redirect] [--rm-alias …] [--no-www]
            [--https-redirect=false] [--allow-all] [--sessions files|valkey]   # --docroot '' — корень, --preset '' — универсальный
            [--cert <id|имя>|auto]                                            # сертификат вручную (администратор); auto — выбирает панель
            [--default-tls[=false]]                                           # клиенты TLS без SNI на адресе сайта (обратный прокси по IP) получают его сертификат; один сайт на адрес (администратор)
mp site list | show <domain> | presets   # list: SIZE — каталог сайта и связанные с ним базы (последний замер; «-» — ещё не измерен,
                                     # «считается…» — размера ещё нет, а замер идёт: первый или после неудавшихся);
                                     # show и --json — files_bytes, files_measured_at, files_measuring, files_error, databases, total_bytes
mp site size <domain>                # измерить каталог сайта сейчас (фоном, с низшим приоритетом) и ждать замера — у большого сайта
                                     # минуты (--no-wait — не ждать); показывает файлы, связанные базы, журналы и всего (03 §2);
                                     # неудавшийся замер — код выхода 1, и с --json тоже
mp site apply | fix | suspend | unsuspend <domain>   # fix — владелец, права, ACL и метки SELinux файлов сайта
mp site rm <domain> [--purge]                     # --purge удаляет и каталог сайта, и его журналы (/var/log/monopanel/sites/<логин>/<домен>.*); без него журналы остаются, задача пишет где
mp site logs <domain> [--type access|error|php|slow|apache-access|apache-error] [-n 100]
mp site nginx <domain> [--set файл | --clear | --generated]   # свои директивы в server {}: проверка агентом, nginx -t и откат
mp site php <domain>                 # PHP-параметры, которые панель пишет в пул, и откуда каждый взялся
mp site tls <domain> [--ca <центр>] [--dns <провайдер>] [--staging] [--email …]   # сертификат на домен с алиасами, сайт переходит на HTTPS
mp site move-ip <новый-адрес> [--from <прежний>]   # после смены IP хоста: все сайты пропавших адресов разом; каждый сайт — под своей блокировкой: меняется только адрес, удалённые и удаляемые сайты пропускаются, блок вебпочты на порту переезжает вместе с её сайтом; задача заканчивается, когда сайты применены на новом адресе, и падает, называя сайты, чьё применение не прошло (у них нет server block до удачного mp site apply) — прежний адрес с интерфейса снимают после неё
mp selinux [enforcing|permissive] [--yes]
mp cms list
mp cms install <domain> wordpress|joomla|opencart|bitrix [--title …] [--admin-login …] [--admin-password …|--password-stdin]
               [--admin-email …] [--force]   # Битрикс: --edition start|standard|small_business|business, --solution clean|demo|<id>

mp php list [--available]            # PACKAGE — установленная сейчас версия пакета FPM, как в mp stack list
mp php install <версия> | remove <версия>
mp php ext list <версия> | enable <версия> <расширение> | disable <версия> <расширение>   # встроенные в PHP — opcache с 8.5, sodium
                                     # с 7.3 на Debian и Ubuntu (пакета phpX.Y-sodium там нет), sockets с 8.5 на EL — всегда
                                     # включены и не переключаются; enable неустановленного ставит его пакет — в Debian и Ubuntu
                                     # пакет не перезапускает работающий php-fpm ветки, — затем php-fpm ветки перезагружается;
                                     # установлено — когда есть модуль: ini, чей пакет удалён без purge, — «не установлено»
                                     # («включено, нет модуля», если включено), enable ставит пакет и проверяет модуль, без
                                     # пакета в репозиториях — отказ; mp doctor (php extensions) называет такие включённые;
                                     # apcu с веткой не ставится: enable ставит его и говорит, что кэш общий у всех аккаунтов
                                     # ветки (в API — shared_cache), mp doctor (php shared cache) называет ветки, где это важно
mp php ini [set key=value … | unset key …]   # PHP-параметры для всех сайтов

mp stack list                        # у apache — «запущено N из M»: по Apache на аккаунт с сайтами в этом режиме; UPDATE — что
                                     # предлагает репозиторий; STATE «на заменённом бинарнике» — служба работает на старом коде
                                     # до перезапуска (mp stack upgrade перезапустит её после проверки, даже когда ставить нечего;
                                     # php-fpm перезагрузит: на reload его мастер выполняет новый бинарник);
                                     # строка на заменённом бинарнике получает свой перезапуск: mp stack upgrade <компонент> у nginx,
                                     # PHP, Apache и сервера БД, systemctl restart <юнит> у остальных; при выключенном ежедневном
                                     # обновлении — «mp stack auto-upgrade --on»; пока переезд на Apache аккаунтов не закончен —
                                     # «сайтов в ожидании переезда: K · apache2.service <состояние>» (Apache аккаунтов без
                                     # переехавшего сайта не считаются), а остановленный общий Apache — подсказка
                                     # «systemctl start apache2.service»: ждущие сайты до тех пор отвечают 502
mp stack install nginx|apache|percona|mysql|fail2ban|memcached|valkey|jpegoptim|git|composer|sphinx
mp stack remove memcached|valkey|jpegoptim|git|composer|sphinx
mp stack memcached [--memory-mb 256] [--max-conn 2048] [--allow <логин>] [--deny <логин>]   # без флагов — показать; --allow и --deny —
                                     # какие аккаунты подключаются (0.9.18): служба общая и без пароля
mp stack sphinx [--allow <логин>] [--deny <логин>]   # то же для Sphinx
mp stack real-ip [--cloudflare|--no-cloudflare] [--from CIDR] [--clear-from]
mp stack upgrade [nginx|php|apache|db|all]   # обновить пакеты панели из их репозиториев (по умолчанию all = nginx, PHP, Apache;
                                     # сервер БД — только как db): сначала конфигурация nginx, PHP и сервера БД проверяется
                                     # работающей версией — если она уже не проходит, компонент не обновляется (его пакет
                                     # перезапустил бы службу и уронил её); после обновления — новой (nginx -t, php-fpm -t,
                                     # apache2 -t, mysqld --validate-config), затем службы перезагружаются или перезапускаются;
                                     # в Debian и Ubuntu пакеты обновляемых веток не останавливают и не перезапускают работающий
                                     # php-fpm (на время своего запуска apt агент ставит свой /usr/sbin/policy-rc.d, а файл
                                     # администратора возвращает после), и каждую такую ветку перезагружает, даже если обновилось
                                     # только расширение; php-fpm, который его пакет уже перезапустил во время обновления (Remi в
                                     # EL), второй раз не перезапускается, остальные перезагружаются (мастер переходит на новый
                                     # бинарник, дав запросам закончиться, — до process_control_timeout ветки), а
                                     # перезапускаются, только если reload уронил их или не перевёл туда за
                                     # process_control_timeout и ещё 10 с; при ожидании дольше 2 мин такой мастер не
                                     # перезапускается (может дорабатывать долгий запрос), задача предупреждает;
                                     # при ошибке проверки служба работает как была (если её пакет уже не уронил её своим
                                     # перезапуском: тогда она остаётся остановленной, задача это называет), ничего не откатывается;
                                     # если служба после reload или перезапуска не поднялась, задача называет, что сделала панель:
                                     # «<юнит> was reloaded and is failed now», «<юнит> was restarted but did not come up»,
                                     # «<юнит> was restarted after a failed reload …»; если ответ на запуск apt пропал (агент или API
                                     # перезапустились посреди него), удерживаемые ветки панель перезагружает, когда запуск закончился:
                                     # при старте API, раз в час или при следующем mp stack upgrade php;
                                     # пока не закончен переезд на Apache аккаунтов — ещё и
                                     # apache2ctl -t общего apache2.service до обновления (при ошибке Apache не обновляется) и
                                     # его перезапуск после (мягкий, если бинарник не заменён); с обновлением панели не идёт
                                     # одновременно (пришедшая второй задача ждёт в очереди)
mp stack auto-upgrade [--on|--off] [--hour 4]   # ежедневное обновление nginx, PHP и Apache (включено по умолчанию, 04:00 по
                                     # времени сервера), раз в сутки; без флагов — показать его, следующий и последний запуск
                                     # (ошибка — одной строкой, целиком — mp job show <id>)
mp valkey add cache|sessions [--user <login>] [--memory 128] [--force]   # экземпляр аккаунта: создать или сменить память (с перезапуском);
                                     # больше восьмой части памяти сервера — только администратор, с --force (0.9.18)
mp valkey list [--user <login>] | restart cache|sessions | rm cache|sessions [--force]   # restart опустошает кеш; rm не удаляет экземпляр, к которому подключены клиенты или в котором есть ключи (им может пользоваться приложение напрямую), без --force

mp db create <name> --user <login> [--password …|--password-stdin] [--legacy-auth] [--remote] [--site <домен>]   # база и пользователь <login>_<name>; пароль сгенерируется
                                     # (--site — связать базу с сайтом владельца: его размер учитывает базу)
                                     # (свой должен пройти validate_password — иначе 422 с тем, что требует политика);
                                     # для уже существующей базы владельца — не ошибка, а новый пароль её пользователям (у перенесённой базы их имена свои):
                                     # API отвечает 200 с rekeyed, mp пишет «уже была», старый пароль больше не работает;
                                     # базу или учётку с таким именем, о которых панель не знает, не забирает (409);
                                     # --remote отклоняется: MySQL слушает только localhost, учётки панели — @localhost
mp db list | passwd <name> [--password …|--password-stdin] | rm <name>   # list: «нет в MySQL» — база удалена мимо панели;
                                     # «?» у учётки — у неё есть права на базу, но записи в панели нет; SITE — связанный сайт
mp db set <name> --site <домен> | --no-site   # связать базу с сайтом того же аккаунта или развязать (--site "" — тоже): размер
                                     # сайта учитывает связанные базы; больше связь ничего не меняет — бэкап site: берёт все базы аккаунта
mp db adopt <name> <учётка@хост>     # записать такую учётку к базе (администратор; MySQL не меняется) — тогда её
                                     # затрагивают passwd, rm и удаление владельца; отказ, если у неё есть права на весь
                                     # сервер, роли, PROXY или права на базы других аккаунтов
mp db engine                         # сервер СУБД; tune — пересчитать настройки под память
mp db engine tune
mp db config [set key=value … | unset key …]   # параметры сервера MySQL; при неудачном запуске вернутся прежние
mp db phpmyadmin [status]                         # версия, порт, адрес phpMyAdmin
mp db phpmyadmin install [--port N] [--php V]     # поставить или перенести на другой порт/ветку PHP (по умолчанию 2083, новейшая подходящая PHP 7.4–8.5)
mp db phpmyadmin remove                           # убрать: временные учётки, пул, порт, файлы
mp db phpmyadmin open <name>                      # одноразовая ссылка (минута, один раз): база открывается с входом, временная учётка mp.pma.… только на неё; четвёртое открытие той же базы закрывает самый старый сеанс
# TUI: «Базы данных» → o — открыть базу в phpMyAdmin, m — экран phpMyAdmin (i — установить/перенести, d — удалить),
#      s — сайт базы (связать, развязать); «Сайты» → колонка «Размер», на странице сайта z — измерить сейчас.
# API: GET/POST/DELETE /api/v1/db/phpmyadmin, POST /api/v1/databases/{name}/phpmyadmin;
#      PATCH /api/v1/databases/{name} {"site": "<домен>"|""}, POST /api/v1/sites/{domain}/size.

mp ssl list | show <id|имя> | rm <id|имя>   # имя — имя записи (NAME), иначе имя среди имён сертификата; show без --json — карточка, с --json — запись
mp ssl renew <id|имя> | --all              # только ACME: импортированный — отказ с кодом 2; --all пропускает прочие и считает их
mp ssl issue <имя> [имя…] [--ca <центр>] [--dns <провайдер>] [--staging] [--key-type ec384|rsa3072|rsa4096] [--rsa] [--email …] [--no-auto-renew] [--directory URL]
                                     # ключ по умолчанию ECDSA P-384, --rsa — RSA-3072; ec256 и rsa2048 (в API) заказываются как ec384 и rsa3072
mp ssl import [имя] --cert f --key f [--chain f] [--no-auto-renew] [--site <домен>…]   # --site: сайт держит этот сертификат;
                                     # сертификат, который панель не продлит сама, с ключом слабее ECDSA P-384 / RSA-3072 — отказ (422);
                                     # имена в нём, которые не годятся ни в хосты, ни в IP-адреса, пропускаются (они — в журнале действий)
mp ssl panel                         # сертификат самой панели и запись за ним
mp ssl panel issue [--ca <центр>] [--dns …] [--staging] [--key-type …] [--rsa] [--email …] | import --cert f --key f | self-signed
mp ssl ca list                       # центры сертификации: letsencrypt и добавленные с ключами подписки (Sectigo и другие, ACME EAB; 03 §7)
mp ssl ca add <имя> --eab-kid <EAB MAC ID> --eab-hmac-key …|--eab-hmac-key-stdin [--directory <Server URL>] [--email …] [--default]
                                     # Server URL по умолчанию — https://acme.sectigo.com/v2/DV; ключи проверяются сразу, регистрацией в центре
mp ssl ca keys <имя> --eab-kid … --eab-hmac-key …|--eab-hmac-key-stdin   # заменить ключи
mp ssl ca default <имя|letsencrypt>  # где заказывать новые сертификаты; выпущенные продлеваются там же, где и раньше
mp ssl ca rm <имя>                   # отказ (409), пока в нём продлеваются сертификаты
mp ssl policy                        # постквантовый обмен ключами по службам (nginx, SMTP, IMAP, панель, SSH), минимум сертификатов
                                     # и сколько сертификатов ниже него (досрочно, в ближайшие 30 дней, импортированные)
mp ssl policy --pq on|off            # гибрид X25519MLKEM768 первым (по умолчанию on) — задача tls.apply: nginx -t и reload,
                                     # почта, sshd (reload, только если работает), порт панели — без перезапуска; on заодно повторяет отклонённое службой
mp ssl policy --early-renew on|off   # досрочное продление ACME-сертификатов ниже минимума (по умолчанию on, ≤3 за 11 часов)
mp web tls                           # какой сертификат панель отдаёт прямо сейчас
mp dns-provider types | list
mp dns-provider add <имя> --type cloudflare --cred CLOUDFLARE_DNS_API_TOKEN=…|--cred-stdin | rm <имя>   # только ключи этого типа, 03 §7

mp backup target add <имя> --type local|sftp|s3|b2|rest --repo … [--password …|--password-stdin] [--env KEY=…|--env-stdin]
                   [--schedule "daily 03:00"|"weekly sun 03:00"] [--scope server|user:<логин>|site:<домен>|db:<имя>] [--keep-daily 7] [--keep-weekly 4] [--keep-monthly 3]
                                     # имя — не одни цифры (число называет цель по её ID); локальный репозиторий — чистый абсолютный
                                     # путь без пробелов вне системных каталогов (/etc, /usr, /run, /root, …), веб-корня (и его самого),
                                     # /etc/monopanel и каталогов агента — по тем же правилам агент запускает restic, иное — отказ (422);
                                     # новую цель нельзя и в каталоге данных панели (/var/lib/monopanel: там кэш restic и промежуточные
                                     # дампы, которые панель чистит сама), а цель, заведённая там до 0.9.14, работает как прежде;
                                     # --env — по переменной на флаг (значение может содержать запятые); RESTIC_REPOSITORY, RESTIC_PASSWORD
                                     # и RESTIC_CACHE_DIR панель задаёт сама — в --env отказ (422): репозиторий — --repo, пароль — --password-stdin;
                                     # хранение 0/0/0 — отказ, как у set
mp backup target set <имя> [--schedule "daily ЧЧ:ММ"|"weekly <mon…sun> ЧЧ:ММ"|none] [--scope …] [--keep-daily N] [--keep-weekly N] [--keep-monthly N] [--env KEY=…|--env-stdin]
                                     # --env — новое значение переменной (ключ хранилища сменился, сертификат лежит в другом месте); KEY= удаляет её,
                                     # неназванные остаются, пароль репозитория тоже; значение, с которым агент restic не запустит, не сохраняется
                                     # --scope — что бэкапить по расписанию, как у mp backup run: весь сервер (по умолчанию), аккаунт, сайт или база
                                     # расписание — по времени сервера; daily без времени — 03:00; запуск вручную плановый не сдвигает,
                                     # пропущенный, пока сервер был выключен, выполняется, когда он поднялся; list показывает следующий запуск
                                     # хранение — после каждого запуска, по каждой области (сервер, аккаунт, сайт, база) отдельно и только для
                                     # снимков этого сервера: другой сервер в общем репозитории чистит свои, а снимки под прежним именем
                                     # хоста остаются (их убирает restic forget --host <имя>)
                                     # удалили аккаунт, сайт или базу, которые цель бэкапила по расписанию, — расписание выключается
                                     # (вручную, область остаётся), об этом пишут журнал аудита и лог задачи удаления; включить расписание
                                     # снова можно только с областью, которая в панели есть (422 иначе, и без --scope тоже)
mp backup target list | rm <имя>     # цель — по имени, а если цели с таким именем нет — по ID; rm забывает цель (данные репозитория
                                     # остаются) и удаляет локальный кэш restic этого репозитория, если его не использует другая цель;
                                     # кэш недоступного репозитория restic удаляет сам через 30 дней без использования;
                                     # пароль в адресе репозитория (rest:https://имя:пароль@…) показан как ***
mp backup run --target … [--scope server|user:<login>|site:<domain>|db:<name>]   # server — веб-корень, конфигурация панели, сертификаты и ACME, дампы баз, база панели и почтовые ящики (/var/mail/monopanel, если почта установлена); ключей DKIM в бэкапе нет
                                     # site: — каталог сайта и дампы всех баз его аккаунта (связь базы с сайтом, mp db set --site, на это пока не влияет)
                                     # репозиторий создаёт первый запуск; если запуски цели уже делали снимки, а restic репозитория
                                     # не находит (диск не смонтирован), запуск — ошибка, нового репозитория на его месте нет
mp backup list [--target …] [-n 50] | snapshots --target …   # статус: running, done, partial (снимок без части файлов или баз — каких, сказано рядом), failed;
                                     # WITHOUT в списке снимков — чего в снимке нет: что агент исключил, чтобы бэкап закончился, и
                                     # повреждённые таблицы баз (01, §7); в JSON — left_out;
                                     # у цели, которая ещё не запускалась, снимков нет (репозиторий создаёт первый запуск);
                                     # snapshots, ls и restore ставят restic, если его ещё нет (новый сервер и репозиторий старого);
                                     # HOST — сервер снимка: в общем репозитории у каждого свои
mp backup ls <snapshot> [каталог] --target …   # что лежит в каталоге снимка (без каталога — пути снимка, дампы с размером): тип, размер, время —
                                     # выбрать, что восстановить, вплоть до файла; пути, которого в снимке нет, — ошибка
mp backup restore <snapshot> --target … [--scope user:<логин>|site:<домен>|db:<имя>] [--in-place]   # по области: аккаунт — домашний каталог и его базы, сайт — файлы,
                                     # база — на месте дамп заливается обратно её же учётной записью (таблицы заменяются), рядом — файлом .sql;
                                     # пути и дампы панель находит в снимке сама; весь снимок — только рядом
                                     # <snapshot> — ID (от 8 знаков) или latest: самый новый снимок панели этого сервера (снимки другого
                                     # сервера в общем репозитории — только по ID), с --scope — самый новый из них, где эта область есть;
                                     # чего в снимке нет (WITHOUT), из него не восстановить (422); если нет части выбранного — задача
                                     # восстанавливает остальное и называет недостающее;
                                     # неизвестный снимок — отказ сразу (404), задача не ставится
mp backup restore <snapshot> --target … [--include путь…] [--in-place]   # снимок с файлами устройств, FIFO, сокетами или
                                     # setuid/setgid в выбранных путях задача отклоняет, называя первый, — выберите пути без них
                                     # --include — по пути на флаг (путь может содержать запятые; список «a,/b» в одном флаге — отказ, код 2);
                                     # дамп базы, выбранный на место по пути, заливается в свою базу и удаляется, как с --scope db:;
                                     # копия базы панели (panel.db) — только рядом
                                     # владельцы — по именам этого сервера, а не по номерам из снимка: файлы дома — аккаунта (кроме
                                     # файлов root и группы monopanel-web); дом, аккаунта которого здесь нет, закрыт за root до mp user add;
                                     # ACL пользователя или группы, которых снимок не называет или здесь нет, не возвращаются
                                     # --in-place в дом удаляемого аккаунта или дерево удаляемого сайта — отказ; mp user rm и
                                     # mp site rm отказывают (409), пока такое восстановление в очереди или идёт

mp cron list | add --schedule "*/5 * * * *" --command "…" [--comment …] [--disabled]   # команда и «  # комментарий» за ней — до
                                     # 998 байт (не символов: кириллица — по 2): больше cron Debian/Ubuntu не читает; так же
                                     # и у выключенного задания, иначе его не включить
mp cron set <id> [--schedule …] [--command …] [--comment …] [--enable|--disable] | enable <id> | disable <id> | rm <id>
mp app add <name> --command … [--workdir …] [--env KEY=…|--env-stdin] [--env-file …] [--restart always|on-failure|no]
           [--description …] [--disabled]
mp app set <name> [--command …] [--workdir …] [--env …|--env-stdin] [--env-file …] [--restart …] [--description …]
           [--enable|--disable]
mp app list | show | start | stop | restart | logs [-n 100] | rm <name>   # у cron, app и valkey: [--user <login>], без него — свой аккаунт
                                     # --env берёт значение целиком, с запятыми (--env ALLOWED_HOSTS=a.com,b.com — одна переменная;
                                     # несколько — флаг несколько раз). Команда выполняется как написана: % — просто знак (date +%F),
                                     # ${VAR} в слове и $VAR отдельным словом — переменные app-сервиса и его env-файла, $$ — знак $
                                     # (это правила systemd: $VAR делится на слова по пробелам, кроме кавычек; ${VAR:-по умолчанию}
                                     # и ${VAR:+…} systemd не трогает — их разворачивает shell, если команда — sh -c '…').
                                     # %% до 0.9.14 давал знак %: первый запуск 0.9.14 до того, как API начнёт отвечать, один раз
                                     # переписывает сохранённые команды с одним % (date +%%F → date +%F; в журнале аудита — app.update
                                     # от system), а %%, набранный после, доходит до программы как %%. Спецификаторы systemd (%h, %n…)
                                     # в команде больше не разворачиваются: команды, где они были, тот же запуск называет в логе и в
                                     # журнале аудита со значением, которое давал systemd (specifiers: «%h = /root»: юнит app —
                                     # системный, и %h, %u, %U, %g, %G — это root, от чьего имени работает systemd, а не User=
                                     # аккаунта; кто ждал дом аккаунта, пишет его путь). Так же переезжают app с MonoPanel 0.9.13 и
                                     # старше (mp migrate): журнал задачи и разбор называют такие команды.
                                     # add, set, start и restart смотрят на сервис ещё полторы секунды: если он сразу остановился
                                     # (команда не запускается, сразу выходит), состояние — failed с причиной, код выхода 1.
                                     # rm и user rm сбрасывают запись systemd об упавшем юните (reset-failed)
mp files ls|get|put|mkdir|touch|rm|mv|chmod|extract|size --user <login> <путь…>   # через helper от имени клиента; touch --force опустошает файл; chmod берёт и setuid/setgid/sticky (2770, 1777); size отсутствующего пути — ошибка
                                     # get и put идут потоком: get — без предела размера, put — до 10 ГБ; файл заменяется, когда пришёл целиком,
                                     # с прежними правами, ссылка остаётся ссылкой; оборвавшийся get — ошибка и половины файла не оставляет;
                                     # одновременно — четыре передачи на аккаунт (администратору — свои четыре), лишняя ждёт очереди и пишет об этом в stderr;
                                     # передача, которую минуту не двигают (get … - в less), обрывается

mp firewall status | enable | disable | apply   # status: открытые порты, в т.ч. почты, webmail, phpMyAdmin; выключен — что фильтрует (firewalld)
                                     # 0.9.18: и цела ли таблица в nft; apply вернёт пропавшую или изменённую, но выключенный firewall не включает;
                                     # disable запускает снова firewalld, который остановила панель
mp firewall allow|deny --port 8443 [--proto tcp] [--source CIDR] [--comment …]   # порт 1-65535 или N-M (N<=M); нужен --port, --source или оба;
                                     # без порта — любой протокол (--proto udp тогда не принимается), allow от 0.0.0.0/0 или ::/0 — только с портом
mp firewall rm <id> | ban <ip> | unban <ip> | trust <ip|cidr> | untrust <ip|cidr>   # ban (и deny с источником): не свой адрес, не адрес сервера, не loopback,
                                     # не сеть с доверенным адресом (0.9.18), не тот, что allow с источником пропускает целиком; часть — можно, status называет такой allow
                                     # начиная с 0.9.14 id правила не выдаётся повторно (и id правил, удалённых раньше, — по журналу аудита)

mp mail install [--hostname … [--shared-name]] [--no-pop3] [--listen public|local] | status | apply   # подробно — 06-mail.md
mp mail settings [--hostname … [--shared-name]] [--max-size МБ] [--pop3 true|false] [--port25 true|false] [--dkim true|false] [--block-direct-smtp true|false]   # --dkim true после установки без DKIM: затем ещё раз mp mail install (06 §12)
                 [--rbl …] [--webmail-port 2096] [--listen public|local]   # без флагов — показать настройки, ничего не отправляя
                 [--send-limit N]    # 0.9.17: получателей в час на аккаунт, 0 — без ограничения (06 §12)
                 [--webmail-cookies имя[,имя…]]   # 0.9.18: какие cookie вебпочта получает кроме своих — плагинам, добавленным вручную; пустое значение убирает их (06 §10)
                                     # --listen local — только 127.0.0.1 и ::1, когда все домены «только отправка» (06 §8)
mp mail domain list | add <домен> --user <login> [--send-only] [--lenient] [--no-dkim] | dkim <домен> | dns <домен> | rm <домен>
mp mail domain set <домен> [--active true|false] [--send-only true|false] [--lenient true|false]
                                     # обычному аккаунту add и set --send-only false сначала называют TXT-запись, которой он подтверждает домен (06 §7)
mp mail box list [--domain …] | add <ящик> [--password …|--password-stdin] [--name …] [--quota 1024] | rm <ящик> [--purge]
mp mail box set <ящик> [--password …|--password-stdin] [--name …] [--quota …] [--active true|false]   # без флагов — новый пароль; --quota 0 — без ограничения
mp mail alias list [--domain …] | add <алиас> <куда> [куда…] | rm <алиас>   # @example.com — catch-all
mp mail webmail <домен> [--user <login>] [--php …] [--port 2096]   # Roundcube отдельным сайтом; без --user (0.9.18) — в аккаунте,
                                                                   # который панель создаёт для неё одной; повторно — переустановка на месте
mp mail webmail <домен> --own-account   # 0.9.18: перенести установленную вебпочту в такой аккаунт, с контактами и настройками (06 §10)

mp migrate grant user:<login> [--hours 24] [--current-password …|--current-password-stdin]   # на источнике: токен на один аккаунт, только чтение; подробно — 07-migration.md
mp migrate plan | run --source https://old:8443 --token-stdin|--token … --scope user:<login> [--as <login>] [--insecure]
mp migrate plan | run --from fastpanel|bitrixvm --source root@old.example.com[:22] [--key …|--password-stdin] [--host-key SHA256:…]
                      [--scope user:<login>] [--domain …] [--as <login>]   # --domain — основной сайт BitrixVM
                                     # --host-key — отпечаток ssh-ключа старого сервера; с паролем обязателен: в терминале его
                                     # спросят, в скрипте без него — код выхода 2, и пароль не отправляется (07 §6)

mp service status [unit] | start | stop | reload | restart | reload-or-restart | enable | disable <unit>
                                     # экземпляры шаблонов (кроме monopanel-apache@<логин>
                                     # и monopanel-php<X.Y>-fpm@<логин>), цели, юниты оболочек/питания и
                                     # systemd-tmpfiles-* — только status; php-fpm, nginx, Apache: отказ, пока
                                     # /var/log/monopanel/sites не только root'а или не вычищен, php-fpm — и пока /run/monopanel/php
                                     # не только root'а (установка, обновление и удаление пакетов — тот же отказ, что у php-fpm);
                                     # monopanel-update и monopanel-pkg-* (запуски самой панели) — только status; mount-юниты ниже
                                     # веб-корня не запускаются, не перечитываются и не включаются (управляйте ими через systemctl);
                                     # reload php-fpm ветки, мастер которой ещё не подхватил process_control_timeout панели,
                                     # сначала ждёт до 30 с, пока пулы закончат запросы (03 §5)
mp service status|stop|start monopanel-apache@<логин>   # Apache аккаунта
mp service status|stop|start monopanel-php8.4-fpm@<логин>   # php-fpm его сайтов в режиме apache; остановка и
                                     # перезапуск php8.4-fpm действуют и на него (03 §5)
                                     # status <unit> печатает поля юнита (с --json — JSON); юнита, которого на сервере нет
                                     # (load state not-found), — ошибка, код выхода 1 (с --json — JSON и код 0)
mp logs <unit> [-n 100]              # журнал юнита через агент: mp logs monopanel-apache@<логин>; имя без типа юнита — .service,
                                     # как у systemctl (php8.4-fpm — php8.4-fpm.service); на EL юниты — mysqld, php84-php-fpm
mp metrics [--range 1h|6h|24h|7d|30d]
mp job list [--status …] [--limit …] | show <id> | wait <id> | cancel <id>   # cancel — задачу, которая ещё не началась: свою или, администратору, любую;
                                     # wait и ждущая команда завершаются на отменённой с кодом 3
mp audit [-n 50] [--actor <login>] [--action auth.|token.|site.]   # журнал действий: входы, токены, изменения; --action — начало имени как есть (% и _ — просто символы)
mp token create [--name …] [--scopes …] [--expires <дней>] [--user <login>] [--current-password …|--current-password-stdin]
                                     # scope migrate:user:… — только со сроком 1–7 дней; token.create в журнале называет scope и срок;
                                     # выпущенный по токену (--server) действует не дольше него; в консоли Web UI нужен текущий пароль
mp token list [--user …] | revoke <id>   # начиная с 0.9.14 id токена не выдаётся повторно (и id токенов, отозванных раньше, — по журналу аудита); token.revoke в журнале называет токен и его аккаунт
mp webhook add --url … [--events job.failed,backup.run.*] [--secret …|--secret-stdin]   # секрет печатается, только если его сгенерировала панель
mp webhook list | test <id> | rm <id>   # id до 0.9.14, начинающийся с «-»: mp webhook rm -- <id>; пароль и токен в адресе показаны как ***
mp completion bash|zsh|fish|powershell   # скрипт автодополнения
```

Соглашения:
- Команды, за которыми стоит задача, по умолчанию ждут её завершения и печатают прогресс и лог (`--no-wait` — вернуть номер задачи сразу).
- Коды выхода: 0 — ok, 1 — ошибка (в том числе неизвестная команда или флаг, лишний аргумент и нехватка аргументов: `mp service list` — неизвестная команда группы, `mp cron list alex` — лишний аргумент, аккаунт задаётся `--user`), 2 — неверный ввод (значение отклонила команда или API с 400/422, на stdin пусто, на вопрос нет ответа), 3 — задача завершилась с ошибкой (так же — `mp doctor` с проваленной проверкой и `mp migrate plan`, когда переезд пока невозможен), 4 — нет прав (сокет закрыт, API ответил 401/403, `--local` не от root). `mp --json doctor` завершается с 0 и при проваленной проверке: её статус — в JSON.
- `--json` печатает один JSON-объект (или массив), без прогресса и подсказок.
- Объект, которого нет, — код 1 и по id, и по имени (`mp ssl show 9999` и `mp ssl show nosuch.example.com` — оба «certificate not found: …»); имя, под которое подходят несколько объектов, — код 2 со списком их id.
- Секрет не обязательно писать в командную строку, где его видно в `ps` и в истории: у каждого пароля, токена, секрета webhook, учётных данных DNS-провайдера и переменных репозитория бэкапов и app-сервиса есть пара `--…-stdin` (`--password-stdin`, `--token-stdin`, `--secret-stdin`, `--cred-stdin`, `--env-stdin`). Значение берётся из первой строки stdin, а в терминале спрашивается без эха; списки `KEY=VALUE` идут по строке на значение, до пустой строки или конца — после строки с паролем, если команда читает и его. Свой API-токен для `--server` передаётся в `MP_TOKEN`. На `--token` в командной строке — свой или источника переноса — `mp` отвечает предупреждением в stderr и продолжает.
- `--user <login>` — чей объект. Администратор называет аккаунт (у `site add`, `db create`, `mail domain add` и `files` — обязательно; `mail webmail` без него ставит вебпочту в отдельный аккаунт), обычный аккаунт работает со своим: свой логин в `--user` — то же, что без него, а чужой (есть такой аккаунт или нет) везде получает один и тот же отказ — 403 «only administrators can act for another account», код выхода 4; объект ни за кого не создаётся. До 0.9.14 `site add`, `db create` и `mail domain add` молча создавали объект на вызывающего, `cron`, `app` и `valkey` отвечали 404, а `token create --user <свой логин>` отклонялся. У `cron`, `app` и `valkey` без `--user` — свой аккаунт, а `list` администратора показывает все; у root на сокете аккаунта панели нет, и кроме `list` он указывает `--user` всегда.
- Команды, которые спрашивают подтверждение (`user rm`, `selinux permissive`), принимают `--yes`; если ответить некому (stdin закрыт), они завершаются с кодом 2.
- У `migrate plan|run` флаги `--token` и `--insecure` относятся к источнику, у `update settings` `--token` — токен репозитория с релизами; поэтому свой токен для `--server` этим командам передают в `MP_TOKEN`, а `migrate plan|run` — и `MP_INSECURE=1` вместо `--insecure`.
- Язык CLI и TUI — по локали терминала, как язык Web UI по браузеру: язык стран СНГ в `LC_ALL`, `LC_MESSAGES`, `LANG` или `LANGUAGE` — русский, любой другой, в том числе `C`/`POSIX`, — английский; `MP_LANG=ru` или `MP_LANG=en` задаёт язык явно. Сообщения самого сервера — на английском.
- Автодополнение печатает `mp completion <shell>`; в пакет оно пока не входит.
- Свои директивы nginx (`mp site nginx --set`) агент проверяет как сгенерированные: `fastcgi_pass` — только на сокет пула сайта, без `fastcgi_param PHP_VALUE/PHP_ADMIN_VALUE`; `proxy_method` — только слово, `uwsgi_modifier1` — только 0, `include` — без `/etc/nginx/default.d` и с шаблоном только в имени файла (подробно — [03 §3](03-web-stack.md#3-шаблон-nginx-режим-a-сокращённо)). Отклоняются и логи глубже `sites/<логин>/` или прямо в `sites/` (`access_log`, `error_log`), и location, который проксирует на Apache аккаунта без `include monopanel/apache/<логин>.conf;` — Apache ответил бы на его запросы 403 ([03 §3](03-web-stack.md#3-шаблон-nginx-режим-a-сокращённо)). Такой отказ API возвращает как 422 «the panel does not take these directives (nothing was changed)» — до записи и без `nginx -t`; «nginx rejected the configuration» значит, что директивы записались, `nginx -t` их не принял, и прежняя версия восстановлена. «nginx did not take the configuration on reload, although nginx -t passed» — `nginx -t` директивы принял, а мастер nginx при перезагрузке нет (например, `listen` на порту, который занят другой программой: `nginx -t` портов не занимает). Тогда панель возвращает прежнюю версию с перезагрузкой и говорит, чем это кончилось: «previous version restored», «the previous version is back in place, but nginx did not take that reload either» (мастер не принимает и её, причина — в журнале ошибок nginx) или «the new directives are still in place». То же при удалении директив (`--clear`). Запись и возврат прежней версии доходят до конца, даже если клиент ушёл во время ожидания перезагрузки (страницу обновили, вкладку закрыли, Ctrl-C в CLI): отказ мастера ждётся 15 секунд и дольше, и раньше ушедший клиент оставлял в файле директивы, которые мастер не принимает. Если агент вообще не ответил (не уложился в 5 минут, перезапускался), ответ — 502 «the agent gave no answer…»: изменился ли файл, неизвестно, и панель так и говорит, ничего не возвращая вслепую; что в файле сейчас, показывает `mp site nginx <домен>`. Файл директив, который панель прочитать не может (например, root записал его руками с umask 077), она не трогает: ответ — 502 «the directives were not changed: the panel cannot read …» — иначе при отказе мастера она «вернула» бы его пустым, то есть удалила.
- Так же панель обходится с другими файлами nginx, которые пишет целиком и по одному, с `nginx -t` и перезагрузкой одного nginx: доверенными прокси (`mp stack real-ip`, `http.d/10-real-ip.conf`), серверным блоком вебпочты на её порту (`mp mail settings --webmail-port`, `mp mail webmail --port`, `http.d/monopanel-webmail.conf`) и блоком phpMyAdmin на его порту (`mp db phpmyadmin install --port`). `nginx -t` пропускает то, что работающий мастер nginx при перезагрузке может не принять: порт, занятый другой программой (`nginx -t` портов не занимает), файл, который на EL мастер в своём домене SELinux прочитать не может, OpenSSL, заменённую под работающим мастером. Тогда прежняя версия файла возвращается с перезагрузкой (прежней не было — новый файл удаляется): оставленный файл мастер не принял бы ни при одной следующей перезагрузке — ни нового сайта, ни нового сертификата, — и следующий запуск nginx не удался бы. Ответ говорит, чем кончилось: «previous version restored»; «the previous version is back in place, but nginx did not take that reload either» — мастер не принимает и прежнюю версию, значит, причина в другом месте конфигурации: она в журнале ошибок nginx, и перезапускать nginx, пока она не устранена, нельзя — перезапуск прочтёт ту же конфигурацию; или новая версия осталась на месте («…is still in place»). Настройки следуют за файлом: доверенные прокси сохраняются, когда nginx их принял, а также когда прежнюю версию вернуть не удалось и новая осталась на месте (ответ так и говорит: «…and the stored setting says so»); порт вебпочты или phpMyAdmin, чей блок вернулся, в настройках возвращается к порту прежнего блока, так что `mp mail`, `mp doctor`, страница почты и firewall панели говорят правду. Прежнего блока не было: phpMyAdmin после первой установки остаётся неустановленным, а у вебпочты снова нет порта, если порт новый для этого изменения (первый `--webmail-port` или порт, снова включённый после `--webmail-port 0`). Порт, на котором вебпочта уже работала, а блок пропал по другой причине (его унёс перенос сайта вебпочты на другой адрес, его удалили руками), остаётся выбранным: ответ говорит «the mail settings still name port N, which nothing serves until nginx takes the webmail's server block on it», `mp doctor` показывает порт закрытым, а следующее изменение почты (`mp mail apply`) пишет блок снова, когда помеха ушла. Блок вебпочты, который панель прочитать не может, остаётся как есть, а остальное изменение почты проходит; смена порта вебпочты тогда не сохраняется: ответ — 502 «the webmail's server block was not changed: the panel cannot read …», и настройки снова называют порт блока на диске. Файл доверенных прокси, который панель прочитать не может, тоже не меняется (502). Запись, ожидание перезагрузки и возврат в запросах API — real-ip, любое изменение почты (настройки, домены, ящики, алиасы, ключ DKIM) и перерисовка почты после сертификата (`mp ssl import`, `mp ssl rm`, сертификат панели, выпуск и продление) — доходят до конца, даже если клиент ушёл, но не дольше 5 минут, которые отсчитываются, когда до изменения дошла очередь; остаток запроса (firewall панели, ответ, запись в журнале аудита) получает свои 5 минут после него. Если агент не ответил на саму запись (не уложился в 5 минут, перезапускался) или ответил, что вызов кончился раньше, чем nginx показал, принял ли он перезагрузку (агент больше не считает такую перезагрузку принятой), ответ — 502 «the agent gave no answer…», и ничего не возвращается вслепую. Если агент не ответил на возврат прежней версии, ответ — 422 «…, and the agent gave no answer to putting the previous version back: which version the file holds now is not known».
- Серверный блок сайта (`mp site add`, `mp site set`, `mp site apply` и всё остальное, что применяет сайт) возвращается так же: если `nginx -t` прошёл, а работающий мастер перезагрузку не принял, на место встаёт прежний блок (у нового сайта блок удаляется), задача завершается ошибкой «nginx did not take the site's server block on reload, although nginx -t passed (previous version restored…)», сайт получает статус error с этой причиной, а перезагрузки других сайтов проходят. Если nginx не принял и прежний блок, причина не в этом сайте: она в журнале ошибок nginx, и сайт применяют снова (`mp site apply <домен>`), когда она устранена.
- Строку `api socket` в `mp doctor` даёт API, о своём хосте (она же — в `--json`, на дашборде, в TUI). `mp doctor` предупреждает строкой `[WARN] api socket`, если API слушает порт сам, хотя `monopanel-api.socket` мог бы его держать (сокет упал, его остановили или он слушает не там, где `web.listen`; включён он или нет — неважно: юнит API запускает его вместе с собой), — пока API перезапускается, порт может занять любой локальный аккаунт. Причину ищут в `journalctl -u monopanel-api -u monopanel-api.socket`, сокет возвращает `mp setup`. Предупреждает и тогда, когда API работает на порту, который ему передал сокет, а сам сокет с тех пор остановлен («Остановить» на странице «Службы» или `systemctl restart monopanel-api.socket` вручную, пока API работает, — такой сокет systemd снова не запускает): как только API остановится или упадёт, порт никто не держит; сокет возвращают `mp setup` или `systemctl restart monopanel-api`. И тогда, когда `web.listen` сменили без перезапуска панели, даже если потом вернули прежний: сокет значится работающим, но порта у него уже нет. Его возвращает `mp service restart monopanel-api`, обычного `systemctl restart` здесь мало. Чтобы API слушал порт сам намеренно, сокет маскируют: `systemctl mask monopanel-api.socket` — строка тогда ok, и `mp setup` его не трогает; вернуть — `systemctl unmask monopanel-api.socket`, затем `mp setup`. При установке без пакета `mp setup` пишет юнит сокета в `/etc/systemd/system`: перед `systemctl mask` этот файл удаляют. Для порта ниже `net.ipv4.ip_unprivileged_port_start` сокет нарочно выключен, и предупреждения нет. Для API, который такой строки не даёт, `mp doctor` считает её сам. Подробности проверок `mp doctor` печатает в одну строку, без управляющих последовательностей.
- Строки `service <юнит>` в `mp doctor` — nginx, Apache аккаунтов, php-fpm каждой ветки и php-fpm аккаунтов с сайтами в режиме apache, сервер БД, fail2ban, firewall, почта, а также memcached и Sphinx, если они установлены, и каждый экземпляр Valkey аккаунта (`monopanel-valkey-<логин>-<назначение>.service`): остановленный — провал; работающий nginx, который не принял последнюю перезагрузку, — тоже («it did not take its last reload»): он отдаёт прежнюю конфигурацию, причина — в его журнале ошибок, и перезапускать его до исправления нельзя (агент помнит отказ до следующей принятой перезагрузки или своего перезапуска); memcached, Sphinx или Valkey, остановленный и выключенный (`systemctl disable --now memcached`: оставлен установленным, но не нужен), — предупреждение. Те же юниты (memcached, Sphinx, Valkey) — в строке «Службы» `mp status`, на дашборде и на странице «Службы»; в имени юнитов аккаунта — его логин, поэтому аккаунт (не администратор) видит в `mp status` и на дашборде только свои Apache, php-fpm и Valkey. Проверки конфигурации называются по тому, что проверяют: `config nginx`, `config monopanel-apache@<логин>.service`, `config <юнит php-fpm>` (`config php8.4-fpm.service`, `config monopanel-php8.4-fpm@<логин>.service`, на EL — `config php84-php-fpm.service`: у веток Remi один и тот же бинарник `php-fpm`).
- Строки `mp doctor` об обновлении до 0.9.0, стеке и других механизмах 0.9.0 (тексты сервера — на английском):
  - `service apache2.service` — общий Apache 0.8.19 ещё работает (и где стоит переезд сайтов на Apache аккаунтов: задание в очереди, неудачи и время следующей попытки) или выключен, но включён в автозагрузку: при следующей загрузке он стартовал бы с общей конфигурацией 0.8.19 — `systemctl disable apache2`; остановленный, пока на нём ещё есть непереехавшие сайты, — провал: они отвечают 502, нужен `systemctl start apache2.service`;
  - `apache move` — переезд на Apache аккаунтов не закончен: какие сайты ещё обслуживает общий `apache2.service` и у каких аккаунтов свой Apache появится с первым переехавшим сайтом (до тех пор он не проверяется); провал, если переезд держит переопределение шаблона сайта, которое не подходит к этой версии (как у `site logs`);
  - `backend monopanel-apache@<логин>.service` — Apache аккаунта настроен до секрета nginx: отвечает — или ответит после запуска — любому локальному процессу; исправит следующий старт панели или `mp stack install apache`;
  - `site logs` — сайты, которые ещё пишут логи в `data/logs`, и почему: задание в очереди, неудачи с ошибкой и временем следующей попытки, ожидание правила SELinux; провал, если переопределение шаблона сайта (`nginx/site.conf.tmpl`, `php-fpm/pool.conf.tmpl`, `apache/site.conf.tmpl` …) не подходит к этой версии — `site.apply` каждого сайта, который его рендерит, падает (всех сайтов — у блока server, сайтов с пресетом — у пресета, сайтов в режиме Apache — у шаблонов Apache), строка называет переопределение (у блока, который пресет больше не определяет, — все переопределения набора);
  - `templates` — переопределения в `templates_dir`: «no overrides» или «N override(s) fit this version», в подробностях — переопределения без строки `monopanel-base` (основа неизвестна) и файлы, которые не совпадают ни с одним шаблоном; `template <имя>` — провал, если переопределение не подходит к этой версии (файл, строка, поле и тип: `mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix`) или содержит строку, которую не примет агент (`catch_workers_output = yes` в шаблоне пула, отладчик Xdebug в `php/monopanel.ini.tmpl`), предупреждение — если оно снято со встроенного шаблона, который с тех пор изменился, или панель его не может прочитать ([01](01-architecture.md));
  - `php X.Y pool www` — штатный пул ветки ещё не пуст или изменён администратором; `php-fpm pools` — пулы с `catch_workers_output = yes`;
  - `update <строка>` (`update nginx`, `update apache`, `update php-8.4`, `update percona`) — в репозитории ждёт версия новее установленной (`mp stack upgrade nginx|php|apache` или ежедневное обновление; сервер БД — только `mp stack upgrade db`), `updates` — сводка: новее ничего нет или менеджер пакетов не сказал, что предлагают репозитории, `held <строка>` — новые версии удержаны через `apt-mark hold`, `stack upgrade` — последнее обновление не удалось; `service <юнит>` с «on the binary an upgrade replaced» — служба работает на старом коде до перезапуска; у находок об ожидающем обновлении и о службах nginx, PHP, Apache и сервера БД на старом бинарнике в Web UI — ссылка «к обновлению»;
  - `kernel modules` — есть ли правило, которое не даёт загружаться sctp, dccp, rds и tipc, и не загружен ли (не встроен ли в ядро) какой-то из них; в контейнере — предупреждение, что модули грузит ядро хоста и правило нужно на хосте ([02](02-platform-matrix.md#1-поддерживаемые-ос));
  - `restic sandbox` — как работает restic и с какой версией он запустился в песочнице бэкапа («restic starts as a backup's restic would (…)»); без Landlock, если он собран в ядро, но не включён (Oracle Linux с UEK), — ещё и как его включить; «restic does not start in its sandbox» — установленный restic в песочнице не запускается, бэкапы падают с той же ошибкой: сообщите её разработчикам панели (это сбой — `mp doctor` завершается с кодом 3); «restic took too long to start in its sandbox» — предупреждение: `restic version` не уложился в 30 с (перегруженный хост); агент повторит проверку при первом запросе состояния через 10 минут, а если тайм-аут повторяется, бэкапы будут зависать так же — смотрите нагрузку, память и диск хоста и `time restic version` вне панели;
  - `backup target <имя>` — репозиторий, с которым агент restic не запустит: переменная, которую его правила не пропускают, — файл `RESTIC_CACERT` или `RESTIC_TLS_CLIENT_CERT` лежит там, куда пишет не только root, — или адрес, который панель не принимает. Строка называет файл и команды: скопировать его (`install -D …`) и дать цели новый путь (`mp backup target set <имя> --env …`). Сбой, если у цели есть расписание, иначе предупреждение; когда всё в порядке, строки нет;
  - `kept files` — что в веб-корне (на два уровня вглубь, как смотрит выдача uid/gid) не принадлежит ни одному аккаунту: дом, оставленный удалением без `--purge` (root:root 0700), или дом и файлы, которые старая панель оставила под числами удалённых аккаунтов, — числами, которых нет ни у кого, или, раз до 0.9.14 `useradd` отдавал их следующему созданному аккаунту, числами этого аккаунта: тогда дом с логином, которого нет, принадлежит (владельцем или группой) другому аккаунту, и строка называет этот аккаунт (теперь такие числа не выдаются никогда). По каждому строка говорит, как вернуть (`mp user add <логин>` получает дом с его файлами, `chown -R <логин>: <путь>` — файл в доме живого аккаунта), закрыть (дом чужого аккаунта: `chown root:root <путь> && chmod 0700 <путь>` — только сам каталог, без `-R`, — и он становится оставленным домом) или удалить (`rm -rf <путь>` от root). Дом аккаунта, созданного заново, передача которого не закончилась, передаст следующая подготовка аккаунта, а её ставит только смена режима: у аккаунта с shell — `mp user set <логин> --sftp-only`, затем `--shell`; у SFTP-only — `--shell`, затем сразу `--sftp-only`, и строка предупреждает, что между ними у аккаунта есть SSH-shell, — сначала уберите то, что назвал журнал задачи. Веб-корень, перенесённый администратором (`/var/www` — симлинк root на другой каталог), просматривается там, куда он ведёт; симлинки внутри — нет. Предупреждение, только если что-то нашлось;
  - `site links` — символьные ссылки на пути к корню сайта, по которым nginx не идёт: владелец ссылки — не владелец каталога, куда она ведёт, и сайт отвечает 404. Путь проходит сам аккаунт: куда ему нельзя, о том строка так и говорит, что не смотрела. По каждой строка говорит, чья ссылка, куда ведёт и что сделать: `chown -h <логин>:<логин> <ссылка>` (на Ubuntu 26.04 — `gnuchown -h`) или смонтированный каталог вместо неё ([03 §3](03-web-stack.md#3-шаблон-nginx-режим-a-сокращённо)). Предупреждение, только если такие есть;
  - `site backends` — proxy-сайты, чей сохранённый backend nginx не передаётся (сайт отвечает 503, пока backend не задан заново), и те, чей unix-сокет лежит вне дома аккаунта или чей backend — порт memcached или Sphinx (0.9.18): они работают, а строка нужна, чтобы администратор видел, что это его выбор. Предупреждение, только если такие есть;
  - `shared folders` — смонтированы ли общие папки: «N mounted» или несмонтированные с причиной (владелец подменил папку ссылкой, гость или владелец в системной группе…) и те, где смонтирован другой каталог, чем у общей папки в базе («another folder is mounted there, <каталог>»); `mp site fix <домен>` монтирует папки сайта снова ([10](10-shared-folders.md)). Папки, смонтированные без запрета PHP, с которым их выдали («K of N mounted without the rule against PHP they were given with»), строка называет отдельно: `mp site apply <домен>` пишет правило. Ещё строка называет папки, которые агент держит, а ни одна общая папка базы не называет («… kept by the agent that no shared folder of the panel names — <точка монтирования>: in use»): их панель размонтирует при старте, как только ими никто не пользуется (`systemctl restart monopanel-api`);
  - `firewall table` — таблица nftables панели (0.9.18): провал — firewall включён, а таблицы нет, хотя юнит `active` (`nft flush ruleset`, остановка `nftables.service`); предупреждение — её правила изменили вручную, она собрана с прежними правилами или портами, nft не ответил или рядом запущен firewalld; команда — `mp firewall apply`. У выключенного firewall строка говорит, что фильтрует вместо него firewalld или что не фильтрует ничего (`mp firewall enable`);
  - `ssh ports` — если включён firewall или стоит fail2ban (0.9.18): порты, на которых отвечает sshd; предупреждение — узнать их не удалось и остаются последние известные или sshd не принимает свой конфиг и после остановки не запустится;
  - `shared services` — если стоит memcached или Sphinx (0.9.18): кто из аккаунтов подключается. Провал — таблицы `monopanel_guard` нет и подключаются все (`systemctl reload-or-restart monopanel-guard`); предупреждение — в списке больше одного аккаунта (они делят всё, что в службе), таблица собрана для других аккаунтов, юнит выключен или nft не ответил; строка называет и число отказов ([03 §6](03-web-stack.md#6-изоляция-и-лимиты));
  - `direct smtp` — на сервере с почтой панели (0.9.18): могут ли аккаунты сами подключаться к порту 25 чужих серверов, в обход почтовой политики. По умолчанию могут, и строка называет настройку, которая это закрывает (`mp mail settings --block-direct-smtp true`); если она включена — действует ли запрет и сколько попыток отклонено ([06 §12](06-mail.md#12-границы));
  - `valkey memory` — экземпляры Valkey, которым до 0.9.18 дали больше памяти, чем аккаунт может взять сейчас; уменьшить — `mp valkey add`, оставить — та же команда с `--force`;
  - `mysql connections` — сколько соединений MySQL держит одна учётка (0.9.18); предупреждение — все: предел ещё не действует ([02 §4](02-platform-matrix.md#4-субд));
  - `mail policy` — на сервере с почтой: служба `monopanel-mailpolicy` отвечает postfix на своём сокете, на EL работает `monopanel-mailguard` и его таблица есть в nft (0.9.18), и `main.cf` спрашивает политику; сбой называет, что не так, и что выполнить (`mp mail apply`, `systemctl start …`; юниты работают, а на сокете никто не слушает — после `apt-get purge postfix` — `mp mail apply` привязывает сокет заново, а если пропал и `main.cf` — `mp mail install`); предупреждение — конфигурация почты этой версии ещё не на месте или файл политики не записан при последнем изменении (повтор — раз в час); провал — конфигурация почты этой версии не на месте из-за переопределения почтового шаблона, которое не подходит к ней или не рендерится: каждая попытка падает, строка называет переопределение и `mp config templates diff` ([06 §11](06-mail.md#11-почтовая-политика));
  - `mail to root` — на сервере с почтой: куда идёт системная почта root (cron, unattended-upgrades), которую postfix адресует `root@<имя почтового сервера>`: доставляется на сервере (`/etc/aliases`, затем `/var/mail/root`), в ящик, алиас или catch-all почтового домена с тем же именем или на MX домена, если имя — домен аккаунта; предупреждение — имя является почтовым доменом панели без ящика и алиаса `root` и без catch-all: такая почта отклоняется, исправление — `mp mail alias add root@<имя> <ваш адрес>`; или выключенным почтовым доменом: почта root уходит на MX домена и, пока MX — этот сервер, возвращается как петля, исправление — `mp mail domain set <имя> --active true` ([06 §2](06-mail.md#2-что-где-лежит));
  - `mail aliases` — на сервере с почтой: есть ли `/etc/aliases` и его база (`/etc/aliases.db`, на EL 10 — `.lmdb`) и не старше ли база файла; без них почта локальным получателям (`root@localhost`, postmaster) ждёт в очереди — предупреждение с исправлением: нет файла — `mp mail apply` (создаёт его с `postmaster: root`), нет базы — `newaliases`, база старше файла — `newaliases` ([06 §2](06-mail.md#2-что-где-лежит));
  - `mail sockets` — на сервере с почтой, только если есть что сказать: собственные сокеты dovecot в `/run/dovecot`, к которым может подключиться любой аккаунт (`lmtp`, `indexer`, `dns-client`, `imap-urlauth`, `auth-userdb`); предупреждение с исправлением — `mp mail apply`, а если `dovecot.conf` переопределён шаблоном — перенести в него блоки `service` (`mp config templates diff`) и выполнить `mp mail apply` ([06 §2](06-mail.md#2-что-где-лежит));
  - `webmail account` (0.9.18) — только если есть что сказать: в аккаунте вебпочты есть другие сайты, приложения или shell (предупреждение с исправлением — `mp mail webmail <домен> --own-account`) или её перенос в отдельный аккаунт остановился на полпути (ошибка: вебпочта не работает, пока та же команда не закончит) ([06 §10](06-mail.md#10-вебпочта));
  - `jobs` — упавшие за сутки задачи (сутки считаются от падения, а не от постановки в очередь: бэкап или переезд идут часами), кроме тех, что позже исправила та же работа (тот же тип и ключ блокировки, у задач стека — и компонент; переезд на Apache аккаунтов исправляет и `mp stack install apache`), и тех, чей объект удаление убрало уже после них, — сайт или аккаунт её ключа блокировки, у `mail.webmail` ещё и сайт вебпочты и, пока сайта с таким именем нет, аккаунт, для которого её просили (прошёл `site.delete` сайта или `user.delete` аккаунта, который уносит и его сайты, — поставленный в очередь после задачи или, если шёл рядом с ней под другим ключом блокировки, закончившийся уже после её старта); `site.apply` уже удалённого сайта завершается успешно («the site is gone: nothing to apply»); упавший `backup.run` считается, пока не пройдёт следующий бэкап в ту же цель, какой бы аккаунт или сайт он ни сохранял; неудачи сайтов, которые унёс `user.delete`, поставленный прежней версией панели, считаются, пока не пройдут сутки;
  - `update attempt` — установка обновления панели не удалась или откатилась; если версия уже числится в базе пакетов, строка говорит, что `mp update apply` поставит её ещё раз (сама панель её не повторяет).
  - `update` — предупреждение, пока новая версия не установлена из-за переопределений шаблонов, которые к ней не подходят: какие и почему, и что сделать — перенести их (`mp config templates diff`) или `mp update apply --force-templates`.
  - `dns <имя панели>` — куда имя панели (`web.hostname`) указывает в публичном DNS. Если там такого имени нет (NXDOMAIN), строка спрашивает резолвер самого хоста: адрес этого сервера или частный (10/8, 172.16/12, 192.168/16, fc00::/7) — это внутреннее имя, строка ok и говорит, что Let's Encrypt на него сертификат не выдаст; `127.0.1.1` из `/etc/hosts` и чужой публичный адрес предупреждение оставляют. Собственное имя сервера (hostname), которое знает только nss-myhostname, тоже внутреннее — строка ok и напоминает, что для входа по нему снаружи нужна A-запись.
  - `host names` — предупреждение, пока имя панели (и то, что записано в `config.yaml` и ждёт перезапуска) или почтового сервера есть у обычного аккаунта — это его сайт, алиас или почтовый домен: cookie, которые браузер хранит для панели и вебпочты на этом имени, получает и сайт аккаунта; строка даёт команду, которая задаёт другое имя, и команду, которая подтверждает это (`--shared-name`): о подтверждённом совпадении с теми же аккаунтами она не напоминает ([01 §7](01-architecture.md#7-безопасность)).
  - `htaccess` — предупреждение о сайтах в режиме apache, чей `.htaccess` просит пароль, пока статику отдаёт nginx: картинки, архивы, PDF и остальное, что nginx отдаёт сам, этот пароль не закрывает ([03 §3](03-web-stack.md#3-шаблон-nginx-режим-a-сокращённо)); команда — `mp site set <домен> --static-by-nginx=false`. И об общих папках с `--no-php`, для которых `.htaccess` выше них просит пароль: nginx держит их закрытыми, а пускать по паролю можно своим `location` ([10 §1](10-shared-folders.md#1-как-это-устроено)).
  - `sendmail` — пока есть сайты на PHP: есть ли `/usr/sbin/sendmail` (по цепочке симлинков), куда пулы отдают `mail()`; без него письма пропадают молча ([03](03-web-stack.md)).
  - `http3` — пока сайт отдаёт HTTP/3: на EL с SELinux — есть ли у udp/443 метка `http_port_t` (провал, в permissive — предупреждение, с командой `semanage port -a -t http_port_t -p udp 443` или `mp site apply` сайта с HTTP/3: без метки nginx не займёт порт, отвергнет каждую перезагрузку и не стартует при загрузке), затем — пускает ли udp/443 файрвол панели или firewalld ([03](03-web-stack.md#3-шаблон-nginx-режим-a-сокращённо));
  - `databases` — записи панели против MySQL: база, которая есть в панели, а в MySQL её нет (удалена мимо панели: `mp db rm` уберёт запись; базу с именем `<логин>_<имя>` `mp db create <имя> --user <логин>` создаст пустой заново, перенесённую с именем источника — нет); учётка MySQL с правами на базу панели без записи в панели (так оставлял учётки перенос до 0.9.14, если падал после их создания) — с командой `mp db adopt <база> <учётка@хост>`; база с именем вида `<логин>_…` аккаунта, о которой панель не знает (остаток неудачного `mp db create` до 0.9.14): `mp db create` это имя не возьмёт, удалять её — `DROP DATABASE` вручную. Сама строка ничего не удаляет и не меняет.
  - `mysql network` — MySQL слушает только loopback; предупреждение — классический протокол или X Protocol (порт 33060, в MySQL 8.4 по умолчанию на всех адресах) слушает другой адрес. `zz-monopanel.cnf` привязывает оба к 127.0.0.1, но MySQL читает файл только при перезапуске; `mp db engine tune` перезапускает сейчас.
  - `mysql config` — `zz-monopanel.cnf` изменился после запуска MySQL (так его оставляет обновление панели: при старте API файл переписывается без перезапуска MySQL): новые параметры заработают при следующем перезапуске — `mp db engine tune` или перезагрузка.
  - `repository keys` — срок ключей, которыми подписаны источники вендоров панели: на Debian и Ubuntu — keyring'и в `/etc/apt/keyrings`, которые называют её источники nginx.org, Sury и repo.mysql.com (из нескольких ключей файла — самый долгий), на EL — `gpgkey` её репозитория MySQL и копия его ключа в rpm (`gpg-pubkey-a8d3785c`). Истёкший ключ — провал (apt или dnf отвергают репозиторий; на EL без rpm-sequoia, то есть EL9, — предупреждение: там отказ не проверен), истекающий в ближайшие 30 дней — предупреждение, как и отсутствие копии ключа в rpm при установленных пакетах MySQL (dnf-automatic ключей не импортирует). Ключ MySQL обновляет старт API ([02](02-platform-matrix.md#2-источники-пакетов)); без источников вендоров строки нет.
  - `ipv6` — только на хосте без IPv6 (`ipv6.disable=1` или `disable_ipv6 = 1` на всех интерфейсах) или пока конфигурации не догнали его выключение или включение: `ok` — IPv6 выключен, сайты и почта слушают только IPv4; `warn` — у перечисленных сайтов IPv6-строки `listen` опущены до его возвращения (`mp site set <домен> --ipv6 none` убирает адрес насовсем), или конфигурации отрендерены для прежнего состояния — догонит следующий старт панели ([03](03-web-stack.md), §9).
- Действие над юнитом, которое агент не выполняет (у экземпляров шаблонов, целей, оболочек, юнитов питания, `systemd-tmpfiles-*` и запусков самой панели — `monopanel-update`, `monopanel-pkg-*` — только состояние; mount-юниты ниже веб-корня не запускаются, не перечитываются и не включаются; запуск, перезапуск и reload php-fpm, nginx и Apache — пока дерево логов не только root'а или не вычищено, а php-fpm — и пока каталог сокетов пулов не только root'а), `mp service` получает как отказ API с причиной агента и кодом выхода 4, а не как ошибку агента.

## 3. TUI-меню

- Запуск: `mp` без аргументов в интерактивном терминале (иначе — справка), в том числе по SSH. TUI — клиент того же API: локально — через сокет с правами процесса (root — администратор, аккаунт с shell — он сам), удалённо — `mp --server https://host:8443` с токеном в `MP_TOKEN` (`--insecure` — для самоподписанного сертификата).
- Шапка: версия панели, хост, нагрузка и память, кто вошёл (логин и роль, удалённо — и адрес панели); обновляется раз в 15 секунд и говорит, если панель или агент недоступны.

Разделы — как в навигации Web UI и в том же порядке. В каждом — свои экраны и все команды его групп `mp` (`*`), так что в меню есть каждая команда. Консоли в TUI нет: в терминале команды и так под рукой — палитра `:`. Группа команд, которой нет ни в одном разделе, попала бы в раздел «Другое»; сейчас таких нет, и этого раздела в меню нет.

| Раздел | Что в нём | Группы `mp` |
|---|---|---|
| Дашборд | сводка, диагностика с действиями «починить сайт», «починить все сайты», «включить enforcing» и «обновить» (`u` на строке ждущего обновления или службы на заменённом бинарнике: `mp stack upgrade <компонент>`), метрики, SELinux | `status`, `metrics`, `doctor`, `selinux` |
| Сайты | список сайтов с размером; страница сайта: размер (z — измерить сейчас), настройки, PHP-параметры, сертификат, CMS, логи, свои и сгенерированные nginx-директивы, apply, fix, приостановка, удаление, файлы сайта | `site`, `cms` |
| Пользователи | список аккаунтов; страница аккаунта: изменение, пароль, shell или только SFTP, сброс 2FA, удаление; его cron, app-сервисы, Valkey, общие папки, API-токены и файлы | `user`, `cron`, `app`, `valkey`, `token` |
| PHP | ветки: установка, удаление, расширения; php.ini сервера | `php` |
| Расширения | компоненты стека: установка, переустановка, удаление, обновление из репозиториев (u — компонент строки, в том числе строки, служба которой или один из Apache аккаунтов работает на заменённом бинарнике: тогда перезапуск после проверки; U — nginx, PHP и Apache), ежедневное обновление (a); memcached, real-ip | `stack` |
| Базы данных | базы, их пароли и сайты, сервер БД и его параметры | `db` |
| Почта | состояние, домены, ящики, алиасы, настройки, вебпочта | `mail` |
| Файлы | файловый менеджер аккаунта | `files` |
| SSL | сертификаты, сертификат панели, центры сертификации, DNS-провайдеры | `ssl`, `web`, `dns-provider` |
| Задачи | задачи с фильтром, журнал задачи, ожидание, отмена ждущей (d) | `job` |
| Журнал | журнал действий с фильтром | `audit` |
| Firewall | состояние, правила, баны, доверенные адреса | `firewall` |
| Службы | юниты панели и стека: запуск, остановка, перезапуск, автозапуск, журнал; любой юнит по имени | `service`, `logs` |
| Бэкапы | репозитории, запуски, снимки, восстановление | `backup` |
| Перенос | токен для другой панели, разбор, перенос | `migrate` |
| Настройки | API-токены, 2FA, `whoami`; у администратора — webhooks, обновления, конфигурация панели, шаблоны | `token`, `totp`, `whoami`, `webhook`, `update`, `config` |

- Экраны — таблицы и карточки с данными API, их читает `internal/client`, как и CLI. Действия привязаны к выбранной строке и вызываются буквой (подсказки внизу), Enter открывает строку.
- Каждое действие — команда `mp`. Форма строится из её аргументов и флагов, значения выбранной строки уже подставлены; у флага с перечнем значений — выбор, у `--php` — установленные ветки. Форма изменения открывается с текущими значениями, и в команду попадает только изменённое — такие поля отмечены ●. Пока форма заполняется, под ней видна строка `mp …`, которая выполнится, с секретами под `•••`.
- Пароли, токены и учётные данные форма передаёт команде через stdin (`--password-stdin` и другие пары), а не в командной строке; для флага без такой пары она предупреждает, что значение видно в `ps`.
- Команда запускается дочерним процессом того же бинарника: адрес панели и токен он получает через окружение (`MP_SERVER`, `MP_TOKEN`, `MP_INSECURE`), не в аргументах. Вывод идёт в окно по мере появления, команды с задачей ждут её, как в CLI. Просмотры (`show`, `status`, логи) выполняются сразу, без формы, если всё нужное известно.
- Подтверждения — там же, где их спрашивает Web UI, и перед всем, что удаляет, останавливает или прерывает: команда целиком, пояснение, что произойдёт, и `y/N`. Удаление аккаунта, удаление сайта с файлами (`--purge`) и восстановление снимка поверх файлов (`--in-place`) требуют ввести логин, домен или номер снимка. Команде, которая спрашивает сама (`user rm`), TUI после своего вопроса передаёт `--yes`.
- Файлы и свои nginx-директивы сайта правятся в `$VISUAL` или `$EDITOR` (без них — `editor`, nano или vi): `mp files get` → редактор → `mp files put` (или `mp site nginx --set` с проверкой `nginx -t`). Если сохранить не удалось, `e` открывает правку снова; копию, которая могла не сохраниться, главное меню покажет при следующем запуске, через сутки она удаляется. `mp totp setup` выполняется прямо в терминале, чтобы показать QR-код. После `mp migrate plan` окно вывода предлагает `mp migrate run` с теми же значениями.
- `?` или F1 — справка: действия экрана с их командами `mp`, все команды раздела и клавиши; Enter выполняет выбранное. В форме F1 — справка по команде и каждому полю. `*` — все команды раздела. `:` — палитра: любая строка `mp` с дополнением команд и флагов по Tab; чего в строке не хватает, спросит форма, а группа (`site`) открывает список своих команд.
- Роли: обычный аккаунт видит разделы, которые ему показывает Web UI, — Дашборд, Сайты, Аккаунт (свои cron, app-сервисы, Valkey, общие папки, токены, пароль и 2FA), Базы данных, Почта, Файлы, Задачи, Журнал и Настройки; команд и флагов администратора (`--user` и других) в его меню и формах нет. Решает всё равно API.
- Локально и удалённо: с `--server` меню не предлагает того, что меняет машину напрямую, в обход API, — `mp update trust` и флаг `--local` у `mp config show|set`.

Клавиши:

| Где | Клавиши |
|---|---|
| Меню и списки | ↑/↓ или j/k, Home/End, в списках и PgUp/PgDn — выбор; Enter — открыть (в файлах — войти в каталог, Backspace — на уровень выше); буква — действие; `/` — поиск по списку; `f` — фильтр (задачи, журнал, метрики); `r` — обновить; `*` — все команды раздела; Esc или q — назад, в главном меню — выход |
| Форма | Tab, Shift+Tab, ↑/↓ — поля; пробел, ←/→ — переключатель и выбор; Enter — следующее поле, на последнем — выполнить; Ctrl+S — выполнить; Ctrl+R — показать секрет; Ctrl+P — передать флаг, даже если значение не менялось; F1 — справка по команде; Esc — отмена. Буквы в форме — текст, поэтому `?`, `:` и `q` там не действуют |
| Вывод | ↑/↓, PgUp/PgDn, Home/End — прокрутка; Ctrl+C — прервать команду (задачу на сервере это не отменяет); r — ещё раз (просмотры); e — править снова; n — следующая команда (`migrate run` после `plan`); Esc, q или Enter — назад, к форме, если команда не удалась |
| Подтверждение | y или Enter — да, n или Esc — нет; где просят ввести логин, домен или номер снимка — ввести и Enter |
| Справка и палитра | ↑/↓ — выбор, Enter — выполнить; в палитре Tab или Enter на подсказке дополняют строку; Esc — закрыть |
| Везде | `?` или F1 — справка, `:` — палитра, Ctrl+C — выход (в окне работающей команды — прервать её) |

## 4. REST API

- Базовый путь `/api/v1`, спецификация `/api/v1/openapi.json`, интерактивная документация `/api/v1/docs` (Stoplight Elements, вшит в бинарник). Документация, спецификация и `/schemas/*` отдаются только вошедшим (сессия или API-токен; токен переезда — нет): `curl -H "Authorization: Bearer $TOKEN" https://host:8443/api/v1/openapi.json`.
- Аутентификация: `Authorization: Bearer <token>`, cookie-сессия для UI (+ CSRF), unix peer-cred для CLI на локальном сокете. Токен действует с правами своего аккаунта (`admin` или `user`); scope `migrate:user:<login>` ограничивает его чтением переезда одного аккаунта, остальные scope — пометки. Scope переезда бывает только у токена администратора (обычно его выдаёт `mp migrate grant`); такие токены обычных аккаунтов панель отзывает при запуске. Без срока или со сроком больше 7 дней `POST /tokens` такой токен не выпускает (422); удаление аккаунта удаляет и токены, которые его открывают. Токен, который выпускает сессия (`POST /tokens`, `POST /migrate/grant`), требует текущего пароля аккаунта в `current_password` (403 без него), а выпущенный токеном действует не дольше него — `expires_at` в ответе. Отзыв токена, выход и блокировка действуют со следующего запроса, в том числе для `/migrate/files` и `/migrate/dump`: поток, который уже идёт, доходит до конца.
- Мутации, которым нужна работа на сервере, асинхронны: `202 Accepted` и `job_id` в ответе; `GET /jobs/{id}`, `GET /jobs/{id}/events` (SSE: прогресс, строки лога, завершение; каждые 15 секунд — `ping`, и если сессия или токен к этому времени уже не действуют, поток заканчивается). Быстрые операции (токен, настройка, экземпляр Valkey) — синхронные `200/201/204`. Администратор видит все задачи, другой аккаунт — те, что запускал он; секреты из параметров задачи (пароли, токены, секреты, зашифрованные поля `*_enc`) в ответах заменены на `[redacted]`. Повторный запрос на ту же работу может вернуть `job_id` задачи, которая уже ждёт. `POST /jobs/{id}/cancel` отменяет задачу, которая ещё не началась, — статус `cancelled`; идущая, закончившаяся, прерванная перезапуском панели (она запустится снова) и та, что заводит unix-пользователя или меняет ему shell (`user.provision`), — 409. Когда у обычного аккаунта ждут сто задач, следующий такой запрос получает 429, ничего не изменив (кроме удаления сайта).
- Действия, которые перезапускают саму панель, выполняются после ответа: `PUT /system/config` с `restart: true`, остановка и перезапуск `monopanel-api` и `monopanel-agent` и перезапуск `monopanel-api.socket` через `POST /services/{unit}`. Клиенту нужно переподключиться через несколько секунд — по новому адресу, если сменился `web.listen`.
- Порт панели держит `monopanel-api.socket` ([01 §3.1](01-architecture.md#31-monopaneld-api--непривилегированный-процесс)). Перезапуск, который не меняет адрес, перезапускает только `monopanel-api.service` — порт всё это время держит сокет. Перезапуск, который применяет новый `web.listen` (вместе с изменением или позже отдельным `restart`), и перезапуск API на странице «Службы» сначала останавливают сокет, и он поднимается вместе с API на новом адресе. Остановка `monopanel-api` или `monopanel-agent` сокет не трогает: следующее соединение с портом панели снова запустит API, а вместе с ним, через `Requires=`, и агента. Остановить панель целиком: `systemctl stop monopanel-api.socket monopanel-api monopanel-agent`; обновление пакета такую панель не запускает — postinstall перезапускает только то, что работало (`try-restart`). Перезапуск `monopanel-api.socket` (`mp service restart monopanel-api.socket`, «Службы») выполняется после ответа как остановка сокета и перезапуск API; `mp` ждёт, пока панель снова ответит. `mp config set --local web.listen …` пишет и drop-in сокета; без `--restart` применить так: `systemctl stop monopanel-api.socket && systemctl restart monopanel-api`. `monopanel api`, запущенный вручную, порт не получит, пока слушает сокет. `GET /system/status` отдаёт источник порта в `panel.listen_via`: `socket` или `itself`. Drop-in `/etc/systemd/system/monopanel-api.service.d/socket.conf` перед каждым стартом API спрашивает бинарник (`monopanel api-socket-sync --probe`), и версия 0.8.19 или ниже — после отката самообновления или даунгрейда пакета — получает порт без сокета, сама ([01 §9](01-architecture.md#9-упаковка-установка-обновление)).
- `PUT /system/config` меняет семь ключей `config.yaml` — `web.hostname`, `web.listen`, `log.level`, `log.format`, `log.audit_keep_days`, `jobs.workers`, `jobs.keep_days`; файл пишет агент, ключ подписи релизов сюда не входит. Новый `web.listen` должен быть адресом, который сервер может слушать, и его порт открывается в firewall до записи. Новое `web.hostname`, которое есть у обычного аккаунта — сайт, алиас или почтовый домен с этим самым именем, — ответит 422: cookie браузер отдаёт всем портам имени, и сайт аккаунта получал бы cookie панели; с `shared_name: true` имя берётся всё равно, сайт администратора именем панели быть может. Изменения действуют после перезапуска monopanel-api, `restart_pending` в `GET /system/config` говорит, что файл уже не совпадает с тем, что загрузил работающий процесс.
- Ошибки — RFC 9457 `application/problem+json` с полем `errors[]` для валидации по полям. 429 на `POST /sites`, `PATCH /sites/{domain}` и `POST /sites/{domain}/cms` — слишком много изменений пулов PHP подряд от обычного аккаунта ([03 §5](03-web-stack.md#5-шаблон-пула-php-fpm)): ничего не изменилось, `Retry-After` — через сколько секунд повторить. `/services/{unit}` передаёт отказ агента с его же статусом (403, 409, 400, 422) и причиной; 502 — только когда агент недоступен или сама операция не удалась. Так же выдача и удаление общей папки (`POST /users/{login}/shares`, `DELETE /users/{login}/shares/{name}`): 403 — папку или точку монтирования агент не принимает (у `mp user share add|rm` — код выхода 4), 409 — папка занята, 503 — блокировку общих папок держат распаковка архива, восстановление или другой долгий обход дерева ниже веб-корня (chown и ACL в `mp site fix`), повторите, когда они закончатся.
- Списки отдаются целиком; у задач есть `?limit` и `?status`, у журнала действий — `?limit`, `?actor` и `?action`, у бэкапов — `?limit` и `?target`. Курсорная пагинация, фильтры, выбор полей и `Idempotency-Key` — планируются.
- Webhooks: `POST` JSON на URL при завершении задач — события `job.done`, `job.failed` и `<тип задачи>.done|failed` (`site.apply.done`, `cert.issue.failed`, `backup.run.*`, `*`), заголовки `X-MonoPanel-Event` и `X-MonoPanel-Signature: sha256=<HMAC тела>`, три попытки. Ответ 3xx — это неудача: перенаправление не выполняется, а в журнале панели сказано, куда оно вело, — укажите этот адрес. `GET /webhooks` показывает пароль и токен в адресе как `***`. Имя события, которого не бывает у задач (`backup.failed` вместо `backup.run.failed`), отклоняется с 422 и списком типов задач; секрет подписи ответ `POST /webhooks` возвращает, только если его сгенерировала панель. События вне задач (`service.down`, истекающий сертификат) — планируются.

Ресурсы:

```
POST            /auth/login | logout              GET /auth/me
GET             /auth/totp                        POST /auth/totp/setup | enable | disable
GET/POST        /users                            GET/PATCH/DELETE /users/{login}     POST /users/{login}/totp/reset
GET/POST        /users/{login}/cron               PATCH/DELETE /users/{login}/cron/{id}         GET /cron
GET/POST        /users/{login}/apps               GET/PATCH/DELETE /users/{login}/apps/{name}   GET /apps
GET             /users/{login}/apps/{name}/logs   POST /users/{login}/apps/{name}/{start|stop|restart}
GET             /users/{login}/valkey             PUT/DELETE /users/{login}/valkey/{cache|sessions}   GET /valkey
GET/POST        /users/{login}/shares             PATCH/DELETE /users/{login}/shares/{name}   (mount_point — где папка смонтирована;
                                                  share.status failed и share.last_error — почему агент её не смонтировал)
POST            /users/{login}/valkey/{purpose}/restart
GET/POST        /sites                            GET/PATCH/DELETE /sites/{domain}   GET /sites/presets
POST            /sites/{domain}/apply | fix | suspend | unsuspend | cms | tls/issue    POST /sites/move-ip
GET             /sites/{domain}/logs/{type}       GET/PUT /sites/{domain}/nginx      GET /sites/{domain}/php
GET             /cms
GET/POST        /php/versions                     DELETE /php/versions/{version}     GET/PUT /php/settings
GET/POST        /php/versions/{version}/extensions
GET/POST        /databases                        DELETE /databases/{name}           POST /databases/{name}/password
POST            /databases/{name}/accounts        # mp db adopt
GET             /db/engine                        POST /db/engine/tune               GET/PUT /db/engine/config
GET             /stack                            POST /stack/install                DELETE /stack/{component}
GET/PUT         /stack/memcached | /stack/nginx/real-ip | /stack/auto-upgrade   ({enabled, hour}: ежедневное обновление)
GET/PUT         /stack/memcached/access | /stack/sphinx/access   ({allow, deny}: какие аккаунты подключаются к общей службе)
POST            /stack/upgrade                    (задача stack.upgrade, тело {component}: nginx | php | apache | db | all;
                                                  тело необязательно — без него или с {} обновляется all: nginx, PHP и Apache)
                (строки GET /stack несут upgrade {component, from, to, origin, packages}; статус службы — binary_replaced;
                 instances.replaced у apache — сколько запущенных Apache аккаунтов работает на заменённом бинарнике;
                 пока переезд на Apache аккаунтов не закончен, instances.waiting у apache — сколько сайтов ждут переезда,
                 а service — общий apache2.service, который их обслуживает)
GET/POST        /certificates                     GET/DELETE /certificates/{id}      POST /certificates/import | /{id}/renew
GET/DELETE      /ssl/panel                        POST /ssl/panel/issue | import      GET /web/tls
GET/PUT         /ssl/policy                       {post_quantum, early_renewal}: PUT с post_quantum ставит задачу tls.apply (job_id)
GET/POST/PUT    /ssl/authorities                  PUT/DELETE /ssl/authorities/{name}  центры с ключами подписки: PUT {default} — центр новых сертификатов,
                                                  PUT /{name} — другие ключи; поле ca есть в заказах /certificates, /ssl/panel/issue и /sites/{domain}/tls/issue
GET/POST        /dns-providers                    DELETE /dns-providers/{name}        GET /dns-providers/types
GET/POST        /backups/targets                  DELETE /backups/targets/{ref}       GET /backups/targets/{ref}/snapshots
GET             /backups                          POST /backups/run | restore
GET             /firewall                         POST /firewall/enable | disable | apply | rules | ban | unban | trust | untrust
DELETE          /firewall/rules/{id}
GET             /mail                             POST /mail/install | apply | webmail    PUT /mail/settings
GET/POST        /mail/domains | mailboxes | aliases    PATCH/DELETE /mail/domains/{name} | mailboxes/{address}
POST            /mail/domains/{name}/dkim         GET /mail/domains/{name}/dns        DELETE /mail/aliases/{address}
GET             /files?user=&path=                GET/PUT /files/content              POST /files/op   (через helper)
POST            /migrate/grant | plan | run       GET /migrate/plan | state | files | dump   (источник — только по токену переезда)
GET             /services                         GET/POST /services/{unit}   (start | stop | reload | restart | reload-or-restart | enable | disable)
GET             /jobs | /jobs/{id} | /jobs/{id}/events    POST /jobs/{id}/cancel
GET/POST        /tokens                           DELETE /tokens/{id}
GET/POST        /webhooks                         DELETE /webhooks/{id}               POST /webhooks/{id}/test
GET             /system/status | doctor | metrics | logs/{unit} | audit    GET/PUT /system/selinux
                (status: host.container — тип контейнера, в котором работает агент; пусто на хосте и в VM)
GET/PUT         /system/update                    POST /system/update/check | apply
                (last_attempt.reinstall — откатившаяся версия уже числится в базе пакетов: apply поставит её ещё раз;
                templates_refused — версия, которую не поставили переопределения шаблонов, и почему; apply {force_templates: true} — поставить всё равно)
GET/PUT         /system/config                    GET /system/templates   (настройки панели в config.yaml, шаблоны, их переопределения и подходят ли те)
POST            /system/console                   (команды mp с потоковым выводом, только администратор)
GET             /health
```

## 5. Интеграция с биллингом (WHMCS и др.)

Модуль WHMCS ещё не написан; API закрывает его действия так:

| Действие WHMCS | Вызовы API |
|---|---|
| `CreateAccount` | `POST /users` → `POST /sites` (+ `POST /databases` по пакету) |
| `SuspendAccount` / `UnsuspendAccount` | `PATCH /users/{login}` со `status: suspended\|active` (вход в панель, сеансы, API-токены и локальный сокет — `mp` на сервере отвечает приостановленному аккаунту 403 «the account … is suspended» с командой, которая снимает приостановку, а не «authentication required»; SFTP/SSH остаётся; приостановка завершает сессии аккаунта в браузере); заглушка 503 на сайтах — `POST /sites/{domain}/suspend` / `unsuspend` |
| `TerminateAccount` | `DELETE /users/{login}?purge=true` |
| `ChangePassword` | `PATCH /users/{login}` с `password` (сессии аккаунта в браузере завершаются, API-токены остаются) |
| `ChangePackage` | `PATCH /sites/{domain}` (ветка PHP, `php_ini`, `fpm_max_children`…); квоты и лимиты пакета — планируются |
| `ServiceSingleSignOn` | планируется (одноразовая ссылка входа) |
| `UsageUpdate` | планируется (учёт диска и трафика по аккаунту) |

Требования к API, которые это закрывает: токены с правами аккаунта, webhooks на завершение задач, стабильные идентификаторы (`login`, `domain`).
