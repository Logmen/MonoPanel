// Тексты блока главной, который собирает build.mjs: вопросы с ответами. Один источник на
// страницу и на разметку FAQPage — они не разойдутся.
//
// Правила для правок:
// - каждое утверждение должно подтверждаться README или docs/ (в скобках ниже — где именно);
// - {version}, {date} и {notes} подставляет сборка: версия из README, дата из дорожной карты.

const REPO = 'https://github.com/Logmen/MonoPanel';

export const HOME = {
  ru: {
    menu: 'Вопросы',
    faq: {
      title: 'Вопросы и ответы',
      lead: 'Коротко о главном; подробности — в документации.',
      items: [
        {
          // README: вступление; LICENSE.
          q: 'Что такое MonoPanel?',
          a: 'MonoPanel — бесплатная панель управления хостингом с открытым кодом (Apache-2.0) для одного Linux-сервера. Она управляет сайтами, PHP, базами данных, сертификатами TLS, почтой, бэкапами, firewall и переносом аккаунтов. Всё это — один статический бинарник <code>monopanel</code> (он же <code>mp</code>) с веб-интерфейсом, командной строкой, меню в терминале и REST API.'
        },
        {
          q: 'MonoPanel бесплатная? Какая у неё лицензия?',
          a: `Да. Код открыт на <a href="${REPO}">GitHub</a> под лицензией Apache-2.0, лицензионные ключи не нужны.`
        },
        {
          // README «Установка», docs/02-platform-matrix.md §1, docs/08-testbed.md.
          q: 'На каких системах работает MonoPanel?',
          a: 'Debian 12 и 13, Ubuntu 22.04, 24.04 и 26.04, AlmaLinux 9 и 10, Rocky Linux 9 и 10, Oracle Linux 9 и 10; пакеты .deb и .rpm собираются для amd64 и arm64. Нужны root и systemd. Перед релизом установка и сквозной сценарий проходят на всех одиннадцати ОС тестовой площадки (её машины — amd64). На EL SELinux остаётся в enforcing. Debian 11, EL8 и CentOS Stream не поддерживаются.'
        },
        {
          // README «Установка», docs/02-platform-matrix.md §1 (минимальные требования).
          q: 'Как установить MonoPanel и что нужно серверу?',
          a: 'Одной командой от root: <code>curl -fsSL https://monopanel.app/install.sh | sh</code>, затем <code>mp setup</code> — он создаёт администратора и печатает адрес панели и пароль. Скрипт определяет ОС и архитектуру, скачивает пакет последнего релиза и сверяет его с опубликованной контрольной суммой; пакет можно поставить и вручную. Минимум — 1 vCPU, 1 ГБ памяти и 10 ГБ диска, рекомендуется 2 vCPU и 2 ГБ. Подробнее — в <a href="/docs/install/">разделе об установке</a>.'
        },
        {
          // README «Сайты», «PHP», «Базы», «Valkey»; docs/02-platform-matrix.md §2–§4.
          q: 'Какие веб-серверы, версии PHP и базы данных поддерживаются?',
          a: 'Сайт работает в одном из трёх режимов: nginx → php-fpm, nginx → Apache → php-fpm (на Debian и Ubuntu) или nginx как прокси на своё приложение. PHP от 5.6 до 8.5 ставится параллельно из репозиториев Sury (Debian, Ubuntu) и Remi (EL), у каждого сайта свой пул php-fpm. Набор старых веток зависит от репозитория: на EL10 веток ниже 7.4 может не быть. Базы — Percona Server или MySQL 8.4 LTS, плюс отдельный Valkey на аккаунт для кеша и сессий.'
        },
        {
          // README «Почта», «Чего пока нет».
          q: 'Есть ли в MonoPanel почта?',
          a: 'Да: postfix, dovecot и opendkim — домены, ящики с квотами, алиасы, подпись DKIM, фильтры sieve и вебпочта Roundcube. Панель показывает нужные записи MX, SPF, DKIM, DMARC и PTR и проверяет их. Фильтра спама по содержимому (rspamd) и SRS для пересылки наружу пока нет.'
        },
        {
          // README «Переезд», docs/07-migration.md.
          q: 'Можно ли переехать с FASTPANEL или BitrixVM?',
          a: 'Да. Команда <code>mp migrate</code> переносит аккаунт целиком по ssh: исходный сервер только читается и остаётся запасным, пока не переключён DNS, а <code>mp migrate plan</code> заранее показывает, что приедет и что мешает. С FASTPANEL переезжают сайты, базы, сертификаты и cron, но не почта; с BitrixVM — сайты и базы, без кеша Битрикса, push-сервера и memcached. Между двумя MonoPanel переезжает и почта. Подробности — в <a href="/docs/migrate/">разделе о переезде</a>.'
        },
        {
          // README «Чего пока нет», docs/01-architecture.md §1, docs/05-roadmap.md «Этап 3».
          q: 'Умеет ли MonoPanel управлять DNS или несколькими серверами?',
          a: 'Нет. MonoPanel управляет одним сервером — тем, на котором установлена. DNS-сервера в ней нет: записи остаются у регистратора или DNS-провайдера, а панель показывает и проверяет записи для почты и выпускает wildcard-сертификаты через API провайдера. Нет также управления несколькими серверами, роли реселлера, FTP (файлы — по SFTP), дисковых квот и WAF.'
        },
        {
          // README: вступление и «Как устроено».
          q: 'Что будет, если сломается конфигурация сайта?',
          a: 'Панель останется доступной: она слушает свой порт (HTTPS, 8443) и не зависит от системного nginx. Изменение сайта — это запись в базе, из которой собираются конфиги. Перед применением их проверяют <code>nginx -t</code>, <code>apache2 -t</code> и <code>php-fpm -t</code>, а при любой ошибке весь набор файлов откатывается, и панель возвращает текст ошибки.'
        },
        {
          // README «Обновления».
          q: 'Как обновляется панель?',
          a: 'Панель сама находит новый релиз на GitHub, скачивает пакет под свою ОС, проверяет подпись ed25519 и ставит его отдельным юнитом systemd. Если новая версия не отвечает, возвращается прежний бинарник. Обновление запускается командой <code>mp update apply</code>, из настроек в веб-интерфейсе или автоматически, если это включено.'
        },
        {
          // README «Что умеет», «Токены, 2FA и вебхуки»; docs/04-cli-tui-api.md.
          q: 'Есть ли у MonoPanel API?',
          a: 'Да. Веб-интерфейс, команды <code>mp</code> и меню в терминале работают через один REST API с описанием OpenAPI 3.1: всё, что делается мышью, можно сделать скриптом. Есть API-токены, двухфакторный вход TOTP и вебхуки с подписью HMAC-SHA256 на события задач. Описание — в <a href="/docs/cli-api/">разделе о CLI, TUI и API</a>.'
        },
        {
          // README: строка «Состояние»; docs/05-roadmap.md (дата версии).
          q: 'Какая версия сейчас и готова ли панель для рабочего сервера?',
          a: 'Текущая версия — {version}, выпущена {date}. Панель каждый день работает на рабочем сервере с несколькими сайтами и почтой. Разработка идёт быстро, и до версии 1.0 возможны несовместимые изменения; что меняется в каждой версии, написано в <a href="{notes}">заметках к релизам</a>.'
        },
        {
          // demo/README.md.
          q: 'Можно ли посмотреть панель без установки?',
          a: 'Да, в <a href="https://demo.monopanel.app/">живом демо</a>: настоящий веб-интерфейс панели поверх сервера-имитации, без регистрации. Демо закрывается через 5 минут без действий или через 15 минут после запуска и начинается заново.'
        }
      ]
    }
  },

  en: {
    menu: 'FAQ',
    faq: {
      title: 'Questions and answers',
      lead: 'The short version; the details are in the documentation.',
      items: [
        {
          q: 'What is MonoPanel?',
          a: 'MonoPanel is a free, open-source (Apache-2.0) web hosting control panel for a single Linux server. It manages sites, PHP, databases, TLS certificates, mail, backups, the firewall and account migration. All of it is one static binary, <code>monopanel</code> (also <code>mp</code>), with a web UI, a command line, a terminal menu and a REST API.'
        },
        {
          q: 'Is MonoPanel free? What is its licence?',
          a: `Yes. The source is on <a href="${REPO}">GitHub</a> under the Apache-2.0 licence, and no licence key is needed.`
        },
        {
          q: 'Which operating systems does MonoPanel run on?',
          a: 'Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04, AlmaLinux 9 and 10, Rocky Linux 9 and 10, Oracle Linux 9 and 10; .deb and .rpm packages are built for amd64 and arm64. It needs root and systemd. Before a release, the installation and the end-to-end scenario pass on all eleven OSes of the testbed (its machines are amd64). On EL, SELinux stays enforcing. Debian 11, EL8 and CentOS Stream are not supported.'
        },
        {
          q: 'How do I install MonoPanel, and what does the server need?',
          a: 'With one command as root: <code>curl -fsSL https://monopanel.app/install.sh | sh</code>, then <code>mp setup</code>, which creates the administrator and prints the panel’s address and password. The script detects the OS and architecture, downloads the latest release package and checks it against the published checksum; the package can be installed by hand as well. The minimum is 1 vCPU, 1 GB of RAM and 10 GB of disk; 2 vCPU and 2 GB are recommended. More in the <a href="/en/docs/install/">install guide</a>.'
        },
        {
          q: 'Which web servers, PHP versions and databases are supported?',
          a: 'A site runs in one of three modes: nginx → php-fpm, nginx → Apache → php-fpm (on Debian and Ubuntu) or nginx as a proxy to your own application. PHP 5.6 to 8.5 installs side by side from the Sury (Debian, Ubuntu) and Remi (EL) repositories, with a php-fpm pool per site. Which old branches exist depends on the repository: on EL10 the branches below 7.4 may be missing. Databases are Percona Server or MySQL 8.4 LTS, plus a separate Valkey per account for cache and sessions.'
        },
        {
          q: 'Does MonoPanel include mail?',
          a: 'Yes: postfix, dovecot and opendkim — domains, mailboxes with quotas, aliases, DKIM signing, sieve filters and Roundcube webmail. The panel shows the MX, SPF, DKIM, DMARC and PTR records you need and checks them. There is no spam content filter (rspamd) and no SRS for mail forwarded outward yet.'
        },
        {
          q: 'Can I move from FASTPANEL or BitrixVM?',
          a: 'Yes. The <code>mp migrate</code> command moves a whole account over ssh: the source server is only read and stays a fallback until DNS is switched, and <code>mp migrate plan</code> shows in advance what would arrive and what stands in the way. From FASTPANEL come the sites, databases, certificates and cron, but not mail; from BitrixVM, the sites and databases, without the Bitrix cache, the push server and memcached. Between two MonoPanel servers mail moves too. More in the <a href="/en/docs/migrate/">moving-in guide</a>.'
        },
        {
          q: 'Does MonoPanel manage DNS or several servers?',
          a: 'No. MonoPanel manages one server: the one it is installed on. It has no DNS server: records stay with your registrar or DNS provider, while the panel shows and checks the records mail needs and issues wildcard certificates through the provider’s API. Also missing are management of several servers, a reseller role, FTP (files go over SFTP), disk quotas and a WAF.'
        },
        {
          q: 'What happens if a site’s configuration breaks?',
          a: 'The panel stays reachable: it listens on its own port (HTTPS, 8443) and does not depend on the system nginx. A change to a site is a database write that the configs are rendered from. Before they are applied, <code>nginx -t</code>, <code>apache2 -t</code> and <code>php-fpm -t</code> check them, and any failure rolls back the whole set of files and returns the error text.'
        },
        {
          q: 'How does the panel update?',
          a: 'The panel finds a new release on GitHub itself, downloads the package for its OS, verifies the ed25519 signature and installs it from a separate systemd unit. If the new version does not answer, the previous binary comes back. An update is started with <code>mp update apply</code>, from Settings in the web UI, or automatically if that is switched on.'
        },
        {
          q: 'Does MonoPanel have an API?',
          a: 'Yes. The web UI, the <code>mp</code> commands and the terminal menu all work through one REST API described with OpenAPI 3.1: anything you can do with a mouse you can script. There are API tokens, TOTP two-factor sign-in and webhooks signed with HMAC-SHA256 on job events. See <a href="/en/docs/cli-api/">CLI, TUI and API</a>.'
        },
        {
          q: 'What is the current version, and is it ready for production?',
          a: 'The current version is {version}, released on {date}. The panel is in daily use on a production server hosting several sites and mail. Development moves quickly and breaking changes are possible before 1.0; what changes in each version is in the <a href="{notes}">release notes</a>.'
        },
        {
          q: 'Can I try the panel without installing it?',
          a: 'Yes, in the <a href="https://demo.monopanel.app/">live demo</a>: the panel’s real web UI over a pretend server, with no sign-up. The demo closes after 5 idle minutes or 15 minutes after it started, and then starts over.'
        }
      ]
    }
  }
};
