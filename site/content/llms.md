# MonoPanel

> MonoPanel is a free, open-source (Apache-2.0) web hosting control panel for a single Linux server. It manages sites, PHP, databases, TLS, mail, backups, firewall and account migration from one static binary, `monopanel` (also `mp`), with no runtime and no external services.

Key facts:

- Current version: {{version}}{{released}}. It is in daily use on a production server hosting several sites and mail. The 0.9.x line polishes what is already there; no breaking changes are planned before 1.0.
- One binary runs in four roles with privilege separation; state is kept in SQLite. Config changes are validated (`nginx -t`, `apache2 -t`, `php-fpm -t`) and rolled back as a set on failure.
- The panel listens on its own port (HTTPS, 8443) and does not depend on the system nginx, so it stays reachable when a site's config breaks.
- The web UI, the `mp` CLI, the terminal menu (TUI) and integrations all use the same REST API (OpenAPI 3.1), with TOTP 2FA, API tokens and webhooks.
- Supported OSes: Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04, AlmaLinux 9 and 10, Rocky Linux 9 and 10, Oracle Linux 9 and 10. Packages: .deb and .rpm for amd64 and arm64 (the test matrix runs on amd64). Requires root and systemd; the minimum is 1 vCPU, 1 GB RAM and 10 GB of disk. Debian 11, EL8 and CentOS Stream are not supported.
- Web stack: nginx + php-fpm, nginx + Apache + php-fpm (Debian and Ubuntu only; EL has no Apache mode), or nginx as a proxy to your own backend. PHP 5.6 to 8.5 side by side from the Sury (Debian, Ubuntu) and Remi (EL) repositories, one php-fpm pool per site, never `mod_php`. Installers for WordPress, Joomla, OpenCart and 1C-Bitrix.
- Databases: Percona Server or MySQL 8.4 LTS; separate Valkey instances per account for cache and PHP sessions.
- TLS: Let's Encrypt over HTTP-01 and DNS-01 (wildcards), Sectigo and other certificate authorities with ACME and the keys of a subscription (EAB), renewal 30 days before expiry; certificates issued elsewhere can be imported.
- Mail: postfix, dovecot and opendkim, mailboxes with quotas, aliases, DKIM, sieve filters, Roundcube, DNS record checks. No spam content filter (rspamd) and no SRS yet.
- Firewall: nftables with a drop policy and fail2ban; a rule that would lock you out is refused. On EL, SELinux stays enforcing.
- Backups: restic to local storage, SFTP, S3, B2 or REST.
- Migration: whole accounts from another MonoPanel (by token), BitrixVM or FASTPANEL (over ssh); the source server is only read. FASTPANEL mail does not move. Other panels are planned.
- Updates: the panel installs ed25519-signed releases from GitHub and returns to the previous binary if the new version does not answer.
- Install: `curl -fsSL https://monopanel.app/install.sh | sh`, then `mp setup`.
- MonoPanel manages a single server: the one it is installed on. It has no DNS server (it checks the DNS records mail needs and uses DNS-provider APIs for wildcard certificates), does not manage several servers from one panel (no multi-server or cluster mode) and has no reseller role. Also not there: FTP (SFTP only), disk quotas, per-site cgroup limits and a WAF.
- The site and docs are also available in Russian at https://monopanel.app/ and https://monopanel.app/docs/.

{{sections}}
