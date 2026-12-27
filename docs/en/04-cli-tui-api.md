# 04. CLI, TUI and REST API

## 1. Principle

One API. The web UI, CLI, TUI and external integrations (billing, scripts) call the same `/api/v1` endpoints. The CLI and TUI are thin clients: the Go client `internal/client` with types from `internal/apitypes`, and `huma` generates the OpenAPI 3.1 description from the same types; the web UI calls the same endpoints through a small wrapper around `fetch`. A feature is implemented once — in the API — and is therefore available everywhere.

The three clients can do the same things. Every API operation has an `mp` command and a place in the web UI, the TUI menus offer every `mp` command, and every request field can be set with an `mp` flag or argument (and so with a field of a TUI form) and is part of the request the web UI page builds. Neither the web UI nor the TUI offers an ordinary account the actions and flags of an administrator. `go test ./internal/parity/` checks all of this, as part of `make test` and CI: the test compares the server's OpenAPI description, the `mp` command tree, the TUI menus for an administrator and for an ordinary account and the sources under `web/src` with the manifest in `internal/parity/manifest_*.go`, and names what is missing where.

The exceptions are deliberate, and there are few of them (`internal/parity/exempt.go` and the lists in the test itself):

- browser sign-in and sign-out (`POST /auth/login`, `/auth/logout`) — web UI only: `mp` and the TUI authenticate every request by the process uid on the socket or with an API token;
- the console (`POST /system/console`) — web UI only: it runs `mp` itself, and a terminal has `mp` and the TUI already;
- the API reference (`/api/v1/docs`, `openapi.json`, `/schemas`) is a set of pages, not operations; `GET /health` is the clients' own probe (the sign-in screen, `mp setup`), and `mp status` and the TUI header show the version;
- the server-to-server half of a migration (`GET /migrate/plan`, `state`, `files`, `dump`, and `DELETE /migrate/grant`, with which a migration token revokes itself) — the receiving panel's job calls it with the migration token, never a person;
- `mp update trust` — root on the server only: the release signing key never passes through the panel process, and the web UI shows its state read-only; `mp config show|set --local` — root's recovery path when the API does not start, while the normal path goes through the API and is in the web UI too;
- installation and the binary's daemon roles (`mp setup`, `api`, `agent`, `helper`, `fsop`, `update-run`, `app-exec`, `sandbox-exec`, `demo`; `mail-policy` and `mail-guard` for the mail policy's services; `local-guard` for the table of the shared services; `api-socket-sync` and `prune-unit-copies`, for the package scripts; `clean-private-tmp`, the `ExecStopPost` of the agent's unit and of the package manager's runs, which every later binary must keep: a run started before an upgrade, and the agent's unit, call the new one) and shell conveniences (`completion`, `help`, `version`);
- three reads the API allows an ordinary account too — `mp php list`, `mp web tls` and `mp dns-provider types` — are not in its TUI menus: the web UI shows them to administrators only (an ordinary account meets the PHP branches as the choices of the site form).

The `mp` flags that set no request field — output (`--json`, `--no-wait`), secret passing (`--…-stdin`) and paths to local files (`--cert`, `--key`, `--chain`, `--set`, `mp files get|put`) — need no counterpart in the web UI: it takes secrets and file contents through its own fields, file pickers and uploads.

## 2. CLI — `monopanel` (alias `mp`)

Connection: locally — `/run/monopanel/api.sock` (authorisation by the process uid: root is the administrator, a client's uid is that client's account, so a client with SSH access manages their own hosting with the same `mp`; the socket is open only to root and the `monopanel-cli` group, which the panel fills with shell accounts, and requests from sites and app services are refused — [01 §3.1](01-architecture.md#31-monopaneld-api--the-unprivileged-process)); remotely — `--server https://host:8443` or `MP_SERVER`, with the token in the `MP_TOKEN` variable, which only the user and root can see. The `--token` flag works too, but `ps` shows it to everybody on that machine, and `mp` warns about it on stderr. `--insecure` or `MP_INSECURE=1` is for a self-signed certificate. An address without TLS (`http://`) is taken only for the same machine (`localhost`, `127.0.0.1`, `::1`), and `mp` does not follow a redirect to one: the token and the passwords would go in the clear. Only `help`, `completion` and `version` work without the API, and, as root on the server, also `setup`, `config show|set --local` and `update trust`.

Global flags: `--json` (machine-readable output), `--no-wait` (do not wait for the job), `--server`, `--token`, `--insecure`, `--config` (path to `config.yaml`, by default `/etc/monopanel/config.yaml` or `$MONOPANEL_CONFIG`), `--version`.

```
mp                                   # TUI menu (in an interactive terminal; otherwise help)
mp setup [--hostname … [--shared-name]] [--listen …] [--admin-login …] [--admin-password …|--password-stdin]
         [--no-start] [--install-units] [--binary …]   # as root; running it again only creates what is missing
                                     # --install-units: overwrite the units in /etc/systemd/system, but those the package installs
mp status                            # panel, host, services, jobs
mp doctor                            # diagnostics (restic's sandbox, the shared folders, the accounts' Apaches and their secret,
                                     # the panel port's socket, the upgrade's moves, package updates that wait, kernel modules included)
mp whoami                            # who you are to the panel: account, role, how you are authenticated, token, 2FA
mp version
mp update                            # what is installed and what is available; after a rollback, that the package database lists the version already
mp update check | apply [--version v0.9.17] [--force-templates]   # apply installs a version whose install rolled back once more as well;
                                     # a template override that does not fit the new version stops the install
                                     # (its binary checks templates_dir before the install); --force-templates installs anyway
mp update settings [--repo owner/name] [--channel stable|beta] [--check-hours 24] [--auto-apply] [--api …]
                   [--token …|--token-stdin|--clear-token]   # --repo "-" turns updates off; the token stays with its repository
                                     # and API address: a change of either removes it, and over http it goes nowhere but to this very server
mp update trust [--key <fork key>] [--restart] | --clear | --off   # root on the server only; no flags — which key checks the signature
mp config show [--local]             # name, HTTPS address, logging, job workers, terms of keeping, directories, the audit log file (log.audit_file:
                                     # the one the running monopanel-api writes; with --local, the file's)
mp config set <key> <value> [--restart] [--local]       # web.hostname, web.listen, log.level, log.format, jobs.workers;
                                     # jobs.keep_days and log.audit_keep_days: how many days finished jobs and the audit log
                                     # are kept, 30–3650, 0 for ever
                                     # a web.hostname that is an ordinary account's site, alias or mail domain is refused;
                                     # --shared-name takes it all the same, --local writes it with a warning
mp config templates                  # the built-in configuration templates, their overrides and whether those fit this version (FIT)
mp config templates show <template>  # this version's built-in template; without the API
mp config templates copy <template> [--force]   # an override from the built-in, its first line {{/* monopanel-base: … */ -}}
                                     # (# monopanel-base: … for a file the panel writes as it is: nginx/snippets/* …):
                                     # the version it was copied from; root on the server, without the API
mp config templates diff <template>  # how the override differs from this version's built-in and what it was copied from
mp config templates rm <template>    # remove the override (the built-in is in effect again); root on the server, without the API

mp user add <login> [--password …|--password-stdin|--generate] [--email …] [--role user|admin] [--shell] [--quota MB]   # the quota is only stored for now
mp user set <login> [--password …|--password-stdin|--generate] [--current-password …|--current-password-stdin] [--email …] [--shell|--sftp-only] [--status active|suspended]   # one's own password is changed with the current one (asked on a terminal)
                                     # the creation failed (the account is pending) — a new password, --shell, --sftp-only or --status active finishes it;
                                     # a switch of the shell did not go through — the same command repeats it
mp user list | show <login> | totp-reset <login>
mp user rm <login> [--purge] [--yes]   # with the sites, databases, mail domains (mailboxes and mail — without --purge too), cron, app services, Valkey;
                                     # --purge — the home too; without --purge the home and the site logs stay, but become root's (root:root, 0700):
                                     # mp user add <login> gives them back, mp doctor names such homes (kept files)
mp user share list <login> | add <login> --site <domain> --path <folder> [--name …] [--no-php] [--entry] | entry <login> <name> [--off] | rm <login> <name>   # a folder of another account's site over SFTP; entry — the session starts inside it; IN HOME — the path in the home, --json adds mount_point, php_denied (whether nginx does deny PHP) and the status (share.status: active, pending — waits for the site's apply, failed; share.last_error: why the folder is not mounted)
mp totp status | setup [--qr] | enable <code> | disable [--password …|--password-stdin]   # 2FA of your own account; set it up again after disable;
                                                    # setup and disable ask for the account's password (setup on the server itself does not)

mp site add <domain> --user <login> [--php 8.4] [--mode fpm|apache|proxy] [--backend http://127.0.0.1:3000]
            [--alias www.<domain>] [--www] [--redirect-www none|to_www|to_root] [--preset wordpress|joomla|opencart|bitrix]
            [--ssl auto|none] [--no-https-redirect] [--http2=false] [--http3] [--ip …] [--ipv6 …|none] [--docroot public]
            [--ini key=value] [--allow CIDR] [--pm ondemand|dynamic|static] [--max-children 8] [--max-body 64m]
            [--static-by-nginx=false] [--allow-exec] [--security-headers] [--rate-limit 10]
mp site set <domain> [the flags of site add but --user and --no-https-redirect] [--rm-alias …] [--no-www]
            [--https-redirect=false] [--allow-all] [--sessions files|valkey]   # --docroot '' — the site root, --preset '' — generic
            [--cert <id|name>|auto]                                           # a certificate by hand (administrators); auto — the panel chooses
            [--default-tls[=false]]                                           # TLS clients without SNI on the site's address (a reverse proxy by IP) get its certificate; one site per address (administrators)
mp site list | show <domain> | presets   # list: SIZE — the site's directory and the databases linked with it (the last measuring;
                                     # "-" not measured yet, "measuring…" no size yet and a measuring runs: the first one or
                                     # one after failed ones); show and --json: files_bytes, files_measured_at, files_measuring,
                                     # files_error, databases, total_bytes
mp site size <domain>                # measure the site's directory now (in the background, at the lowest priority) and wait for it —
                                     # minutes for a big site (--no-wait does not wait); shows the files, the linked databases, the
                                     # logs and the total (03 §2); a failed measuring exits 1, with --json too
mp site apply | fix | suspend | unsuspend <domain>   # fix — owner, permissions, ACLs and SELinux labels of the site's files
mp site rm <domain> [--purge]                     # --purge takes the site's directory and its logs (/var/log/monopanel/sites/<login>/<domain>.*); without it the logs stay, and the job says where
mp site logs <domain> [--type access|error|php|slow|apache-access|apache-error] [-n 100]
mp site nginx <domain> [--set file | --clear | --generated]   # custom directives in server {}: the agent's check, nginx -t, rollback
mp site php <domain>                 # the PHP settings the panel writes into the pool and where each one comes from
mp site tls <domain> [--ca <authority>] [--dns <provider>] [--staging] [--email …]   # a certificate for the domain and its aliases; the site switches to HTTPS
mp site move-ip <new-address> [--from <previous>]  # after the host's IP changes: all sites on the vanished addresses at once; each site under its lock: only the address changes, sites deleted or being deleted are skipped, the webmail's block on its port moves with its site; the job ends once the sites are applied on the new address and fails naming those whose apply did not go through (they have no server block until mp site apply succeeds) — take the old address off the interface after it
mp selinux [enforcing|permissive] [--yes]
mp cms list
mp cms install <domain> wordpress|joomla|opencart|bitrix [--title …] [--admin-login …] [--admin-password …|--password-stdin]
               [--admin-email …] [--force]   # Bitrix: --edition start|standard|small_business|business, --solution clean|demo|<id>

mp php list [--available]            # PACKAGE is the FPM package as installed now, as in mp stack list
mp php install <version> | remove <version>
mp php ext list <version> | enable <version> <extension> | disable <version> <extension>   # built into PHP — opcache from 8.5,
                                     # sodium from 7.3 on Debian and Ubuntu (there is no phpX.Y-sodium package there), sockets
                                     # from 8.5 on EL — always on, not switched; enable of one not installed installs its package —
                                     # on Debian and Ubuntu the package does not restart the branch's running php-fpm —, then the
                                     # branch's php-fpm reloads; installed means the module is there: an ini whose package was
                                     # removed without purge is "not installed" ("enabled, module missing" when switched on),
                                     # enable installs the package and checks the module, refused when no repository has one;
                                     # mp doctor (php extensions) names such ones switched on; apcu does not come with a
                                     # branch: enable installs it and says that its cache is common to all accounts of the
                                     # branch (shared_cache in the API), mp doctor (php shared cache) names where it matters
mp php ini [set key=value … | unset key …]   # PHP settings for all sites

mp stack list                        # apache shows "N of M running": an Apache per account with sites in that mode; UPDATE —
                                     # what the repository offers; STATE "on a replaced binary" — the service runs the old code
                                     # until a restart (mp stack upgrade restarts it after the check even with nothing to install;
                                     # php-fpm it reloads: its master executes the new binary on a reload);
                                     # a row on a replaced binary gets its restart: mp stack upgrade <component> for nginx, PHP,
                                     # Apache and the database server, systemctl restart <unit> for the rest; with the daily
                                     # upgrade off — "mp stack auto-upgrade --on"; while the move onto the accounts' Apaches has
                                     # not finished — "sites waiting for the move: K · apache2.service <state>" (an account's
                                     # Apache with no moved site is not counted), and a stopped shared Apache gets the hint
                                     # "systemctl start apache2.service": the sites that wait answer 502 until then
mp stack install nginx|apache|percona|mysql|fail2ban|memcached|valkey|jpegoptim|git|composer|sphinx
mp stack remove memcached|valkey|jpegoptim|git|composer|sphinx
mp stack memcached [--memory-mb 256] [--max-conn 2048] [--allow <login>] [--deny <login>]   # without flags — show the settings; --allow and
                                     # --deny say which accounts connect (0.9.18): the service is shared and has no password
mp stack sphinx [--allow <login>] [--deny <login>]   # the same for Sphinx
mp stack real-ip [--cloudflare|--no-cloudflare] [--from CIDR] [--clear-from]
mp stack upgrade [nginx|php|apache|db|all]   # upgrade the panel's packages from their repositories (default all = nginx, PHP,
                                     # Apache; the database server only as db): the configuration of nginx, PHP and the database
                                     # server is checked with the running version first — one that already fails keeps its
                                     # component from the upgrade (its package would restart the service and take it down); after
                                     # the upgrade with the new one (nginx -t, php-fpm -t, apache2 -t, mysqld --validate-config),
                                     # then the services reload or restart — on Debian and Ubuntu the packages of the branches being
                                     # upgraded do not stop or restart a php-fpm that runs (for its run of apt the agent puts its
                                     # /usr/sbin/policy-rc.d in place, an administrator's back after it), and the panel reloads every
                                     # such branch, an extension's upgrade alone included; a php-fpm its package restarted during the
                                     # upgrade (Remi's on EL) is not restarted a second time, the others reload (the master takes up
                                     # the new binary once the requests that run finished, for up to the branch's
                                     # process_control_timeout) and restart only when the reload took them down or did not get them
                                     # there within process_control_timeout and 10 s more; where that wait is over 2 min such a
                                     # master is not restarted (it may be letting a long request finish), and the job warns; a
                                     # failed check leaves the service as it was (unless its package's restart already took it
                                     # down: it stays down, the job says so), nothing is rolled back; a service that is down after
                                     # the panel's reload or restart the job names with what the panel did: "<unit> was reloaded
                                     # and is failed now", "<unit> was restarted but did not come up", "<unit> was restarted after
                                     # a failed reload …"; when the answer of the run of apt is lost (the agent or the API restarted in
                                     # the middle of it), the panel reloads the branches it kept running once the run is over: at
                                     # the API's start, hourly, or with the next mp stack upgrade php; while the move to the
                                     # accounts' Apaches has not
                                     # finished, also apache2ctl -t of the shared apache2.service before the upgrade (Apache is not
                                     # upgraded when that fails) and its restart after it (graceful when its binary is unchanged);
                                     # it never runs at the same time as the panel update (the job that comes second waits in the
                                     # queue)
mp stack auto-upgrade [--on|--off] [--hour 4]   # the daily upgrade of nginx, PHP and Apache (on by default, 04:00 server
                                     # time), once a day; without flags — show it, the next and the last run (an error in one
                                     # line, all of it in mp job show <id>)
mp valkey add cache|sessions [--user <login>] [--memory 128] [--force]   # the account's instance: create it or change its memory (restarts it);
                                     # more than an eighth of the server's memory takes an administrator and --force (0.9.18)
mp valkey list [--user <login>] | restart cache|sessions | rm cache|sessions [--force]   # restart empties the cache; rm refuses an instance with clients connected or keys in it (an application may use it directly) unless --force

mp db create <name> --user <login> [--password …|--password-stdin] [--legacy-auth] [--remote] [--site <domain>]   # database and user <login>_<name>; the password is generated
                                     # (--site links the database with a site of its owner: the site's size counts it)
                                     # if omitted (your own must pass validate_password, otherwise 422 with what the policy asks);
                                     # for the owner's existing database it is no error but a new password for its users (a moved database keeps their names): the API
                                     # answers 200 with rekeyed, mp says "already existed", the old password no longer works;
                                     # a database or account of that name the panel has no record of is not taken over (409);
                                     # refused as well (409) when an account of the database opens another one too, as a move may bring it:
                                     # a new password would cut that one off;
                                     # --remote is refused: MySQL listens on localhost only, the panel's accounts are @localhost
mp db list | passwd <name> [--password …|--password-stdin] | rm <name>   # list: "not in MySQL" — dropped outside the panel;
                                     # "?" after an account — it holds privileges on the database without a record in the panel;
                                     # SITE — the linked site;
                                     # rm drops the accounts of the database too, but leaves one that opens another database of
                                     # the owner's to that
mp db set <name> --site <domain> | --no-site   # link the database with a site of the same account or unlink it (--site "" too):
                                     # the site's size counts its linked databases; the link changes nothing else — a site: backup
                                     # takes every database of the account
mp db adopt <name> <account@host>    # record such an account with the database (administrator; MySQL stays as it is) — then
                                     # passwd, rm and the owner's purge include it; refused for an account with privileges on the
                                     # whole server, with roles or PROXY, or with privileges on other accounts' databases
mp db engine                         # the database server; tune — recalculate its settings for the available memory
mp db engine tune
mp db config [set key=value … | unset key …]   # MySQL server settings; if it fails to start, the previous ones come back
mp db phpmyadmin [status]                         # phpMyAdmin's release, port and address
mp db phpmyadmin install [--port N] [--php V]     # install, or move to another port/PHP branch (2083 by default, the newest suitable PHP 7.4–8.5)
mp db phpmyadmin remove                           # remove: temporary accounts, pool, port, files
mp db phpmyadmin open <name>                      # one-time link (one minute, once): opens the database signed in, as a temporary account mp.pma.… on it alone; a fourth open of the same database ends the oldest session
# TUI: Databases → o opens the database in phpMyAdmin, m the phpMyAdmin screen (i install/move, d remove),
#      s the database's site (link, unlink); Sites → the Size column, on the site's page z measures it now.
# API: GET/POST/DELETE /api/v1/db/phpmyadmin, POST /api/v1/databases/{name}/phpmyadmin;
#      PATCH /api/v1/databases/{name} {"site": "<domain>"|""}, POST /api/v1/sites/{domain}/size.

mp ssl list | show <id|name> | rm <id|name>   # name: the record's name (NAME), else a name the certificate carries; show prints a card, --json the record
mp ssl renew <id|name> | --all                # ACME only: an imported one is refused with exit code 2; --all skips the others and counts them
mp ssl issue <name> [name…] [--ca <authority>] [--dns <provider>] [--staging] [--key-type ec384|rsa3072|rsa4096] [--rsa] [--email …] [--no-auto-renew] [--directory URL]
                                     # the default key is ECDSA P-384, --rsa is RSA-3072; ec256 and rsa2048 (in the API) are ordered as ec384 and rsa3072
mp ssl import [name] --cert f --key f [--chain f] [--no-auto-renew] [--site <domain>…]   # --site: the site keeps this certificate;
                                     # one the panel will not renew itself with a key below ECDSA P-384 / RSA-3072 is refused (422);
                                     # names in it that are neither hostnames nor IP addresses are left out (the audit log has them)
mp ssl panel                         # the panel's own certificate and the record behind it
mp ssl panel issue [--ca <authority>] [--dns …] [--staging] [--key-type …] [--rsa] [--email …] | import --cert f --key f | self-signed
mp ssl ca list                       # certificate authorities: letsencrypt and those added with a subscription's keys (Sectigo and others, ACME EAB; 03 §7)
mp ssl ca add <name> --eab-kid <EAB MAC ID> --eab-hmac-key …|--eab-hmac-key-stdin [--directory <Server URL>] [--email …] [--default]
                                     # the Server URL is https://acme.sectigo.com/v2/DV by default; the keys are checked at once, by registering at the CA
mp ssl ca keys <name> --eab-kid … --eab-hmac-key …|--eab-hmac-key-stdin   # put other keys in their place
mp ssl ca default <name|letsencrypt> # where new certificates are ordered; those already issued are renewed where they were
mp ssl ca rm <name>                  # refused (409) while certificates are renewed there
mp ssl policy                        # post-quantum key exchange per service (nginx, SMTP, IMAP, the panel, SSH), the certificate
                                     # minimum and how many certificates are below it (early, within 30 days, imported)
mp ssl policy --pq on|off            # the hybrid X25519MLKEM768 first (on by default) — the tls.apply job: nginx -t and a reload,
                                     # mail, sshd (reload, only when it runs), the panel's port without a restart; on also retries what a service refused
mp ssl policy --early-renew on|off   # early renewal of ACME certificates below the minimum (on by default, ≤3 per 11 hours)
mp web tls                           # which certificate the panel is serving right now
mp dns-provider types | list
mp dns-provider add <name> --type cloudflare --cred CLOUDFLARE_DNS_API_TOKEN=…|--cred-stdin | rm <name>   # the type's own keys only, 03 §7

mp backup target add <name> --type local|sftp|s3|b2|rest --repo … [--password …|--password-stdin] [--env KEY=…|--env-stdin]
                   [--schedule "daily 03:00"|"weekly sun 03:00"] [--scope server|user:<login>|site:<domain>|db:<name>] [--keep-daily 7] [--keep-weekly 4] [--keep-monthly 3]
                                     # the name is not digits alone (a number names a target by its id); a local repository is a clean
                                     # absolute path without spaces outside the system's directories (/etc, /usr, /run, /root, …), the web
                                     # root (itself included), /etc/monopanel and the agent's directories — the rules the agent runs restic
                                     # by, anything else is refused (422); nor is a new one in the panel's data directory (/var/lib/monopanel:
                                     # restic's cache and the dumps being staged, which the panel clears itself), while a target registered
                                     # there before 0.9.14 keeps running; --env takes one variable a flag (a value may hold commas);
                                     # RESTIC_REPOSITORY, RESTIC_PASSWORD and RESTIC_CACHE_DIR the panel sets itself, and --env with one is
                                     # refused (422): the repository is --repo, the password --password-stdin;
                                     # a retention of 0/0/0 is refused, as by set
mp backup target set <name> [--schedule "daily HH:MM"|"weekly <mon…sun> HH:MM"|none] [--scope …] [--keep-daily N] [--keep-weekly N] [--keep-monthly N] [--env KEY=…|--env-stdin]
                                     # --env — a variable's new value (the storage has a new key, the certificate lies elsewhere); KEY= removes
                                     # it, the ones not named stay, and so does the repository's password; a value the agent would not run restic
                                     # with is refused
                                     # --scope — what the schedule backs up, as mp backup run takes it: the whole server (the default), an account, a site or a database
                                     # the schedule is in the server's time; daily alone is 03:00; a run by hand does not move the planned one,
                                     # one missed while the server was down runs once it is up; list shows the next run
                                     # retention runs after each run, for each scope (server, account, site, database) on its own and for this
                                     # server's snapshots only: another server in a shared repository prunes its own, and those made under an
                                     # earlier host name stay (restic forget --host <name> removes them)
                                     # once the account, site or database a target's schedule backs up is deleted, the schedule is turned
                                     # off (by hand, the scope stays); the audit log and the log of the deleting job say so; a schedule is
                                     # turned on again only with a scope the panel has (422 otherwise, without --scope too)
mp backup target list | rm <name>    # a target is named by its name or, when no target has that name, its id; rm forgets the target (the
                                     # repository's data stays) and removes the repository's local restic cache unless another target uses
                                     # it; restic removes the cache of a repository it could not reach once it is unused for 30 days;
                                     # a password in the repository's address (rest:https://name:password@…) shows as ***
mp backup run --target … [--scope server|user:<login>|site:<domain>|db:<name>]   # server — the web root, the panel's configuration, certificates and ACME, database dumps, the panel's database and the mailboxes (/var/mail/monopanel, once the mail is installed); the DKIM keys stay out
                                     # site: — the site's directory and the dumps of every database of its account (the link of a
                                     # database with the site, mp db set --site, does not change that yet)
                                     # the first run creates the repository; where runs of the target made snapshots and restic finds no
                                     # repository any more (a disk not mounted), the run fails rather than make a new one in its place
mp backup list [--target …] [-n 50] | snapshots --target …   # status: running, done, partial (a snapshot without some files or databases, named next to it), failed;
                                     # WITHOUT in the list of snapshots is what a snapshot lacks: what the agent left out for the backup to end,
                                     # and the damaged tables of a database (01, §7); left_out in JSON;
                                     # a target that has not run yet has no snapshots (its first run creates the repository);
                                     # snapshots, ls and restore install restic where it is not yet (a new server, an old one's repository);
                                     # HOST is the snapshot's server: a repository servers share holds each one's
mp backup ls <snapshot> [directory] --target …   # what a directory of a snapshot holds (without one, the snapshot's paths, the dumps with their size): type, size, time —
                                     # to pick what to restore, down to a file; a path the snapshot does not hold is an error
mp backup restore <snapshot> --target … [--scope user:<login>|site:<domain>|db:<name>] [--in-place]   # by scope: an account — its home and its databases, a site — its files,
                                     # a database — in place its dump is loaded back as its own account (tables replaced), aside as a .sql file;
                                     # the panel finds the paths and dumps in the snapshot; the whole snapshot goes aside only
                                     # <snapshot> is an id (8 characters or more) or latest: the newest snapshot this server's panel made
                                     # (another server's in a shared repository by its id only), with --scope the newest of them that holds
                                     # the scope; an unknown snapshot is refused at once (404), no job is queued;
                                     # what a snapshot is WITHOUT it does not restore (422); when that is a part of what was chosen, the job
                                     # restores the rest and names what is missing
mp backup restore <snapshot> --target … [--include path…] [--in-place]   # a snapshot with device files, FIFOs, sockets or
                                     # set-user-ID/set-group-ID files in the paths chosen the job refuses, naming the first — choose paths without them
                                     # --include takes one path a flag (a path may hold commas; a list "a,/b" in one flag is refused, exit 2);
                                     # a database dump chosen in place by its path is loaded into its database and removed, as with
                                     # --scope db:; the panel's database copy (panel.db) goes aside only
                                     # owners go by the names of this server, not by the snapshot's numbers: a home's files are the
                                     # account's (but root's files and the group monopanel-web); a home without its account here is
                                     # closed as root's until mp user add; ACL entries of a user or a group the snapshot does not name
                                     # or this server does not have are not brought back
                                     # --in-place into the home of an account or the tree of a site being deleted is refused;
                                     # mp user rm and mp site rm refuse (409) while such a restore is queued or running

mp cron list | add --schedule "*/5 * * * *" --command "…" [--comment …] [--disabled]   # the command and the "  # comment" behind it:
                                     # at most 998 bytes (not characters: a Cyrillic letter takes 2) — Debian's and Ubuntu's cron
                                     # reads no more; a disabled job too, or it could never be enabled
mp cron set <id> [--schedule …] [--command …] [--comment …] [--enable|--disable] | enable <id> | disable <id> | rm <id>
mp app add <name> --command … [--workdir …] [--env KEY=…|--env-stdin] [--env-file …] [--restart always|on-failure|no]
           [--description …] [--disabled]
mp app set <name> [--command …] [--workdir …] [--env …|--env-stdin] [--env-file …] [--restart …] [--description …]
           [--enable|--disable]
mp app list | show | start | stop | restart | logs [-n 100] | rm <name>   # cron, app and valkey: [--user <login>], your own account without it
                                     # --env takes the value whole, commas and all (--env ALLOWED_HOSTS=a.com,b.com is one
                                     # variable; several: the flag several times). The command runs as typed: a % is just a sign
                                     # (date +%F), ${VAR} in a word and $VAR as a word of its own are the app's variables and its
                                     # env file's, $$ is a $ (systemd's rules: $VAR splits into words at whitespace, not in quotes;
                                     # ${VAR:-default} and ${VAR:+…} systemd leaves alone, a shell expands them when the command is
                                     # sh -c '…'). A %% gave a % before 0.9.14: the first start of 0.9.14, before the API answers,
                                     # rewrites the stored commands once with a single % (date +%%F becomes date +%F; app.update by
                                     # system in the audit log), and a %% typed after that reaches the program as %%. systemd specifiers
                                     # (%h, %n…) are no longer expanded: the same start names the commands that had them in the log and
                                     # the audit log with what systemd gave for them (specifiers: "%h = /root": an app's unit is a system
                                     # unit, and %h, %u, %U, %g, %G are those of root, whom systemd runs as, not of the account's
                                     # User=; who expected the account's home writes its path). Apps from MonoPanel 0.9.13 and older move the
                                     # same way (mp migrate): the plan and the job's log name those commands.
                                     # add, set, start and restart watch the service for another second and
                                     # a half: one that stopped right away (the command does not run, exits at once) is failed, with
                                     # why, and the exit code is 1. rm and user rm reset systemd's record of a failed unit (reset-failed)
mp files ls|get|put|mkdir|touch|rm|mv|chmod|extract|size --user <login> <path…>   # through the helper, as the client; touch --force empties a file; chmod takes setuid/setgid/sticky too (2770, 1777); size of a missing path is an error
                                     # get and put stream: get has no size limit, put takes up to 10 GB; a file is replaced once the new one
                                     # has come whole, with its mode, and a link stays a link; a get that breaks off fails and leaves no half;
                                     # four transfers per account at a time (an administrator has four of their own), one more waits for its
                                     # turn and says so on stderr; one nobody moves for a minute (get … - into less) is broken off

mp firewall status | enable | disable | apply   # status: the open ports, mail, webmail and phpMyAdmin ones too; when off, what filters (firewalld)
                                     # 0.9.18: and whether the table is in nft; apply brings back one that is gone or changed, but does not
                                     # switch a disabled firewall on; disable starts a firewalld the panel had stopped
mp firewall allow|deny --port 8443 [--proto tcp] [--source CIDR] [--comment …]   # port 1-65535 or N-M (N<=M); --port, --source or both are required;
                                     # with no port any protocol (so no --proto udp), an allow from 0.0.0.0/0 or ::/0 only with a port
mp firewall rm <id> | ban <ip> | unban <ip> | trust <ip|cidr> | untrust <ip|cidr>   # ban (and a deny with a source): not your own address, not the server's, not
                                     # loopback, not a network with a trusted address (0.9.18), not one an allow with a source lets in whole; a part is fine, and status names that allow
                                     # from 0.9.14 on, a rule id is never given again (nor, going by the audit log, one of a rule deleted before)

mp mail install [--hostname … [--shared-name]] [--no-pop3] [--listen public|local] | status | apply   # details in 06-mail.md
mp mail settings [--hostname … [--shared-name]] [--max-size MB] [--pop3 true|false] [--port25 true|false] [--dkim true|false] [--block-direct-smtp true|false]   # --dkim true after an install without DKIM: then mp mail install again (06 §12)
                 [--rbl …] [--webmail-port 2096] [--listen public|local]   # without flags: show the settings, nothing is sent
                 [--send-limit N]    # 0.9.17: recipients an hour per account, 0 — no limit (06 §12)
                 [--webmail-cookies name[,name…]]   # 0.9.18: cookies the webmail gets besides its own, for plugins added by hand; an empty value clears them (06 §10)
                                     # --listen local: 127.0.0.1 and ::1 only, when every domain is send-only (06 §8)
mp mail domain list | add <domain> --user <login> [--send-only] [--lenient] [--no-dkim] | dkim <domain> | dns <domain> | rm <domain>
mp mail domain set <domain> [--active true|false] [--send-only true|false] [--lenient true|false]
                                     # to an ordinary account, add and set --send-only false first name the TXT record that shows the domain to be its own (06 §7)
mp mail box list [--domain …] | add <mailbox> [--password …|--password-stdin] [--name …] [--quota 1024] | rm <mailbox> [--purge]
mp mail box set <mailbox> [--password …|--password-stdin] [--name …] [--quota …] [--active true|false]   # no flags — a new password; --quota 0 — no limit
mp mail alias list [--domain …] | add <alias> <dest> [dest…] | rm <alias>   # @example.com — catch-all
mp mail webmail <domain> [--user <login>] [--php …] [--port 2096]   # Roundcube as a site of its own; without --user (0.9.18) in an account
                                                                    # the panel makes for it alone; run again, a reinstall in place
mp mail webmail <domain> --own-account   # 0.9.18: move the installed webmail into such an account, with its contacts and settings (06 §10)

mp migrate grant user:<login> [--hours 24] [--current-password …|--current-password-stdin]   # on the source: a token for one account, read-only; details in 07-migration.md
mp migrate plan | run --source https://old:8443 --token-stdin|--token … --scope user:<login> [--as <login>] [--insecure]
mp migrate plan | run --from fastpanel|bitrixvm --source root@old.example.com[:22] [--key …|--password-stdin] [--host-key SHA256:…]
                      [--scope user:<login>] [--domain …] [--as <login>]   # --domain — the main BitrixVM site
                                     # --host-key — the fingerprint of the old server's ssh key; required with a password: on a
                                     # terminal mp asks about it, a script without it gets exit code 2 and no password is sent (07 §6)

mp service status [unit] | start | stop | reload | restart | reload-or-restart | enable | disable <unit>
                                     # template instances (but monopanel-apache@<login>
                                     # and monopanel-php<X.Y>-fpm@<login>), targets, shell/power units and
                                     # systemd-tmpfiles-*: status only; php-fpm, nginx, Apache: refused while
                                     # /var/log/monopanel/sites is not root's alone or not cleared, php-fpm also while
                                     # /run/monopanel/php is not (installing, upgrading and removing packages: as php-fpm);
                                     # monopanel-update and monopanel-pkg-* (the panel's own runs): status only; a mount unit below
                                     # the web root is never started, reloaded or enabled (use systemctl for those); a reload of
                                     # the php-fpm of a branch whose master has not taken up the panel's process_control_timeout
                                     # yet first waits up to 30 s for the pools to finish their requests (03 §5)
mp service status|stop|start monopanel-apache@<login>   # an account's Apache
mp service status|stop|start monopanel-php8.4-fpm@<login>   # the php-fpm of its sites in apache mode; a stop or
                                     # restart of php8.4-fpm acts on it too (03 §5)
                                     # status <unit> prints the unit's fields (JSON with --json); a unit the server does not
                                     # have (load state not-found) is an error, exit code 1 (with --json: JSON, exit code 0)
mp logs <unit> [-n 100]              # the unit's journal, through the agent: mp logs monopanel-apache@<login>; a name without a
                                     # unit type is a .service, as for systemctl (php8.4-fpm is php8.4-fpm.service); on EL the
                                     # units are mysqld, php84-php-fpm
mp metrics [--range 1h|6h|24h|7d|30d]
mp job list [--status …] [--limit …] | show <id> | wait <id> | cancel <id>   # cancel takes a job that has not started: one's own or, for an administrator, any;
                                     # wait and a command that waits exit with 3 on a cancelled job
mp audit [-n 50] [--actor <login>] [--action auth.|token.|site.]   # audit log: sign-ins, tokens, changes; --action is a literal prefix (% and _ are plain characters)
mp token create [--name …] [--scopes …] [--expires <days>] [--user <login>] [--current-password …|--current-password-stdin]
                                     # a migrate:user:… scope needs a term of 1–7 days; token.create in the audit log names the scopes and the term;
                                     # one made with a token (--server) ends no later than it; the web UI's console needs the current password
mp token list [--user …] | revoke <id>   # from 0.9.14 on, token ids are never given again (nor, going by the audit log, one of a token revoked before); token.revoke in the audit log names the token and its account
mp webhook add --url … [--events job.failed,backup.run.*] [--secret …|--secret-stdin]   # the secret is printed only when the panel generated it
mp webhook list | test <id> | rm <id>   # an id from before 0.9.14 that begins with "-": mp webhook rm -- <id>; a password and a token in the address show as ***
mp completion bash|zsh|fish|powershell   # shell completion script
```

Conventions:
- Commands backed by a job wait for it to finish by default and print its progress and log (`--no-wait` returns the job number at once).
- Exit codes: 0 — ok, 1 — error (an unknown command or flag, an extra argument and a missing one too: `mp service list` is an unknown command of the group, `mp cron list alex` an extra argument, an account is named with `--user`), 2 — invalid input (a value the command or the API refused with 400/422, nothing on stdin, no answer to a question), 3 — the job failed (also `mp doctor` with a failed check and `mp migrate plan` when the move is not possible yet), 4 — permission denied (the socket is closed, the API answered 401/403, `--local` not as root). `mp --json doctor` exits 0 even when a check failed: its status is in the JSON.
- `--json` prints a single JSON object (or array), without progress or hints.
- An object that is not there exits 1 by id and by name alike (`mp ssl show 9999` and `mp ssl show nosuch.example.com` both say "certificate not found: …"); a name that fits several objects exits 2 with their ids.
- A secret need not go on the command line, where `ps` and the shell history show it: every password, token, webhook secret, DNS provider credential and the variables of a backup repository and of an app service have a `--…-stdin` twin (`--password-stdin`, `--token-stdin`, `--secret-stdin`, `--cred-stdin`, `--env-stdin`). The value is the first line of stdin, and a terminal asks for it without echo; `KEY=VALUE` lists come one per line up to an empty line or the end — after the password line when the command reads one too. Your own API token for `--server` goes in `MP_TOKEN`. To a `--token` on the command line — your own or the one of a migration's source — `mp` answers with a warning on stderr and goes on.
- `--user <login>` says whose object it is. An administrator names the account (required for `site add`, `db create`, `mail domain add` and `files`; without it `mail webmail` gives the webmail an account of its own), an ordinary account works with its own: its own login in `--user` is the same as none, and another one (whether such an account exists or not) gets the same refusal everywhere — 403 "only administrators can act for another account", exit code 4; nothing is made for anybody. Up to 0.9.13 `site add`, `db create` and `mail domain add` made the object for the caller without a word, `cron`, `app` and `valkey` answered 404, and `token create --user <one's own login>` was refused. For `cron`, `app` and `valkey`, no `--user` means your own account, and an administrator's `list` shows everyone's; root on the socket has no panel account and names one every time except for `list`.
- Commands that ask for confirmation (`user rm`, `selinux permissive`) take `--yes`; with nobody to answer (stdin closed) they exit with code 2.
- For `migrate plan|run` the `--token` and `--insecure` flags belong to the source, and for `update settings` `--token` is the release repository's token; so these commands get your own token for `--server` in `MP_TOKEN`, and `migrate plan|run` also gets `MP_INSECURE=1` instead of `--insecure`.
- The CLI and the TUI speak the language of the terminal locale, the way the web UI follows the browser: a CIS language in `LC_ALL`, `LC_MESSAGES`, `LANG` or `LANGUAGE` gives Russian, anything else, including `C`/`POSIX`, English; `MP_LANG=ru` or `MP_LANG=en` sets it explicitly. The server's own messages are in English.
- `mp completion <shell>` prints the completion script; it is not part of the package yet.
- The agent checks custom nginx directives (`mp site nginx --set`) like generated ones: `fastcgi_pass` only to a site's pool socket, no `fastcgi_param PHP_VALUE/PHP_ADMIN_VALUE`, `proxy_method` a plain word, `uwsgi_modifier1` 0, and `include` never of `/etc/nginx/default.d` and with a wildcard in the file name only (see [03 §3](03-web-stack.md#3-nginx-template-mode-a-abridged)). So are logs deeper than `sites/<login>/` or right in `sites/` (`access_log`, `error_log`), and a location that proxies to an account's Apache without `include monopanel/apache/<login>.conf;` — the Apache would answer it 403 ([03 §3](03-web-stack.md#3-nginx-template-mode-a-abridged)). The API returns such a refusal as a 422 "the panel does not take these directives (nothing was changed)" — before anything is written and without `nginx -t`; "nginx rejected the configuration" means the directives were written, `nginx -t` refused them and the previous version was restored. "nginx did not take the configuration on reload, although nginx -t passed" means `nginx -t` took them and nginx's master did not on the reload (a `listen` on a port another program holds, say: `nginx -t` binds no port). The panel then puts the previous version back with a reload and says what came of it: "previous version restored", "the previous version is back in place, but nginx did not take that reload either" (the master refuses that as well; nginx's error log says why) or "the new directives are still in place". The same goes for removing the directives (`--clear`). The write and the putting back of the previous version run to their end even when the client leaves during the wait for the reload (a page reloaded, a tab closed, Ctrl-C in the CLI): a master's refusal is waited for 15 seconds and more, and a client that left used to leave directives in the file that the master refuses. Where the agent gave no answer at all (not within 5 minutes, or it restarted), the answer is 502 "the agent gave no answer…": whether the file changed is not known, the panel says so and puts nothing back blindly; `mp site nginx <domain>` shows what the file holds now. A directives file the panel cannot read (root wrote it by hand with umask 077, say) it leaves alone: the answer is 502 "the directives were not changed: the panel cannot read …" — otherwise, on the master's refusal, it would "put it back" empty, that is, remove it.
- The panel treats the other nginx files it writes whole and one at a time, with `nginx -t` and a reload of nginx alone, the same way: the trusted proxies (`mp stack real-ip`, `http.d/10-real-ip.conf`), the webmail's server block on its port (`mp mail settings --webmail-port`, `mp mail webmail --port`, `http.d/monopanel-webmail.conf`) and phpMyAdmin's block on its port (`mp db phpmyadmin install --port`). `nginx -t` passes what the running nginx master may still refuse on the reload: a port another program holds (`nginx -t` binds no port), a file the master may not read in its SELinux domain on EL, an OpenSSL replaced under the running master. The previous version of the file then goes back with a reload (none before: the new file is removed): a file left in place would have the master refuse every later reload — of any new site, any new certificate — and nginx's next start would fail. The answer says what came of it: "previous version restored"; "the previous version is back in place, but nginx did not take that reload either" — the master refuses the previous version as well, so the cause is elsewhere in its configuration: nginx's error log says what, and nginx must not be restarted before that is fixed, a restart reads the same configuration; or the new version is still in place ("…is still in place"). The settings follow the file: the trusted proxies are saved once nginx took them, and also when the previous version could not go back and the new one stays in place (the answer says so: "…and the stored setting says so"); a webmail or phpMyAdmin port whose block went back is set back to the port of the previous block, so that `mp mail`, `mp doctor`, the mail page and the panel's firewall tell the truth. With no previous block, phpMyAdmin stays not installed after a first install, and the webmail has no port again if the port is new to that change (a first `--webmail-port`, or a port switched on again after `--webmail-port 0`). A port the webmail was already served on, whose block went for another reason (a move of the webmail's site to another address took it, a hand removed it), stays chosen: the answer says "the mail settings still name port N, which nothing serves until nginx takes the webmail's server block on it", `mp doctor` shows the port closed, and the next mail change (`mp mail apply`) writes the block again once the obstacle is gone. A webmail block the panel cannot read stays as it is, and the rest of a mail change goes through; a change of the webmail's port is not saved then: the answer is 502 "the webmail's server block was not changed: the panel cannot read …", and the settings name the port of the block on disk again. A file of the trusted proxies the panel cannot read is not changed either (502). The write, the wait for the reload and the putting back in requests of the API — real-ip, every mail change (settings, domains, mailboxes, aliases, a DKIM key) and the mail render that follows a certificate (`mp ssl import`, `mp ssl rm`, the panel's certificate, an issue or renewal) — run to their end even when the client leaves, for up to 5 minutes counted from when the change's turn comes; the rest of the request (the panel's firewall, the answer, the audit entry) gets 5 minutes of its own after it. Where the agent gave no answer to the write itself (not within 5 minutes, or it restarted) or answered that the call ended before nginx showed whether it took the reload (the agent no longer counts such a reload as taken), the answer is 502 "the agent gave no answer…", and nothing is put back blindly. Where it gave no answer to putting the previous version back, the answer is 422 "…, and the agent gave no answer to putting the previous version back: which version the file holds now is not known".
- A site's server block (`mp site add`, `mp site set`, `mp site apply` and whatever else applies a site) goes back the same way: where `nginx -t` passed and the running master did not take the reload, the previous block returns (a new site's is removed), the job fails with "nginx did not take the site's server block on reload, although nginx -t passed (previous version restored…)", the site gets status error with that reason, and the reloads of the other sites go through. Where nginx did not take the previous block either, the cause is not this site: nginx's error log says what it is, and the site is applied again (`mp site apply <domain>`) once it is fixed.
- The `api socket` line of `mp doctor` comes from the API, about its own host (and is in `--json`, on the dashboard, in the TUI). `mp doctor` warns with `[WARN] api socket` when the API listens on the port itself although `monopanel-api.socket` could hold it (the socket failed, was stopped or listens elsewhere than `web.listen`; enabled or not makes no difference: the API's unit starts it with itself) — while the API restarts, any local account can take the port. Look for the cause in `journalctl -u monopanel-api -u monopanel-api.socket`; `mp setup` brings the socket back. It warns as well when the API runs on the port the socket passed it but the socket has been stopped since (Stop on the Services page, or `systemctl restart monopanel-api.socket` by hand while the API runs, which systemd does not start again): once the API stops or crashes, nothing holds the port; `mp setup` or `systemctl restart monopanel-api` brings the socket back. And it warns when `web.listen` was changed without a restart of the panel, even if the old value was put back afterwards: the socket is shown as active but has no port any more. `mp service restart monopanel-api` brings it back; a plain `systemctl restart` is not enough here. To have the API listen on the port itself on purpose, mask the socket: `systemctl mask monopanel-api.socket` — the line is ok then, and `mp setup` leaves it alone; to bring it back, `systemctl unmask monopanel-api.socket`, then `mp setup`. On an install without the package `mp setup` writes the socket's unit into `/etc/systemd/system`: remove that file before `systemctl mask`. For a port below `net.ipv4.ip_unprivileged_port_start` the socket is off on purpose, and there is no warning. For an API that gives no such line, `mp doctor` judges it itself. `mp doctor` prints each check's detail on one line, without escape sequences.
- The `service <unit>` lines of `mp doctor`: nginx, the accounts' Apaches, every branch's php-fpm and the php-fpm of the accounts with sites in apache mode, the database server, fail2ban, the firewall, mail, and memcached and Sphinx where they are installed, and every account's Valkey instance (`monopanel-valkey-<login>-<purpose>.service`): a stopped one is a failure; so is a running nginx that did not take its last reload ("it did not take its last reload"): it serves its previous configuration, its error log says why, and it must not be restarted before that is fixed (the agent remembers the refusal until nginx takes a reload or the agent restarts); a memcached, Sphinx or Valkey that is stopped and disabled too (`systemctl disable --now memcached`: kept installed, not used) is a warning. The same units (memcached, Sphinx, Valkey) are on the Services line of `mp status`, the dashboard and the Services page; an account's units carry its login in their names, so an account (not an administrator) sees only its own Apache, php-fpm and Valkey in `mp status` and on the dashboard. The configuration checks are named after what they check: `config nginx`, `config monopanel-apache@<login>.service`, `config <the php-fpm unit>` (`config php8.4-fpm.service`, `config monopanel-php8.4-fpm@<login>.service`, on EL `config php84-php-fpm.service`: Remi's branches all have the same `php-fpm` binary).
- The `mp doctor` lines on the upgrade to 0.9.0, the stack and the other mechanisms of 0.9.0:
  - `service apache2.service` — the shared Apache of 0.8.19 still runs (and where the move of the sites to their accounts' Apaches stands: a queued job, the failures and the next try), or it is off but enabled at boot: it would start with the shared 0.8.19 configuration at the next boot — `systemctl disable apache2`; stopped while sites that have not moved are still on it, it is a failure: they answer 502, and it wants `systemctl start apache2.service`;
  - `apache move` — the move to the accounts' Apaches has not finished: which sites the shared `apache2.service` still serves, and which accounts get an Apache of their own with their first site that moves (it is not checked until then); a failure when an override of a site's template that does not fit this version holds the move up (as for `site logs`);
  - `backend monopanel-apache@<login>.service` — an account's Apache was set up before nginx's secret: it answers — or will once it starts — any local process; the next panel start or `mp stack install apache` fixes it;
  - `site logs` — the sites that still write their logs into `data/logs`, and why: a queued job, failures with the error and the next try, the wait for the SELinux rule; a failure when an override of a site's template (`nginx/site.conf.tmpl`, `php-fpm/pool.conf.tmpl`, `apache/site.conf.tmpl` …) does not fit this version — the `site.apply` of every site that renders it fails (every site for the server block, the sites with the preset for a preset, the sites in Apache mode for Apache's templates), and the line names the override (for a block a preset no longer defines, every override of the set);
  - `templates` — the overrides in `templates_dir`: "no overrides" or "N override(s) fit this version", in its detail the overrides without a `monopanel-base` line (base unknown) and the files that match no template; `template <name>` — a failure when an override does not fit this version (the file, the line, the field and the type: `mail/main.cf.tmpl:101: field .Milter does not exist in render.Postfix`) or has a line the agent does not take (`catch_workers_output = yes` in a pool's template, Xdebug's debugger in `php/monopanel.ini.tmpl`), a warning when it was copied from a built-in that has changed since or the panel cannot read it ([01](01-architecture.md));
  - `php X.Y pool www` — the branch's stock pool not idle yet, or changed by the administrator; `php-fpm pools` — pools with `catch_workers_output = yes`;
  - `update <row>` (`update nginx`, `update apache`, `update php-8.4`, `update percona`) — a newer version waits in the repository (`mp stack upgrade nginx|php|apache`, or the daily upgrade; the database server only with `mp stack upgrade db`), `updates` — the summary: nothing newer, or the package manager could not say what the repositories offer, `held <row>` — newer versions held back with `apt-mark hold`, `stack upgrade` — the last upgrade failed; `service <unit>` with "on the binary an upgrade replaced" — the service runs the old code until a restart; in the web UI the findings on a waiting update and on an nginx, PHP, Apache or database service on the old binary have a "To the upgrade" link;
  - `kernel modules` — whether the rule that keeps sctp, dccp, rds and tipc from loading is in place, and whether one of them is loaded (or built into the kernel); in a container, a warning that the host's kernel loads the modules and the rule belongs on the host ([02](02-platform-matrix.md#1-supported-operating-systems));
  - `restic sandbox` — how restic runs and which version started in a backup's sandbox ("restic starts as a backup's restic would (…)"); without Landlock, where the kernel has it built in but not enabled (Oracle Linux's UEK), also how to turn it on; "restic does not start in its sandbox" — the installed restic does not start in the sandbox, and backups fail with that same error: report it to the panel's developers (a failure: `mp doctor` exits 3); "restic took too long to start in its sandbox" — a warning: `restic version` did not finish within 30 s (a busy host); the agent tests it again on the first status request 10 minutes later, and if it keeps timing out, backups hang the same way — look at the host's load, memory and disk, and at `time restic version` outside the panel;
  - `backup target <name>` — a repository the agent would not run restic for: a variable its rules do not let through — the file of `RESTIC_CACERT` or `RESTIC_TLS_CLIENT_CERT` lies where others than root can write — or an address the panel does not take. The line names the file and the commands: copy it (`install -D …`) and give the target the new path (`mp backup target set <name> --env …`). A failure when the target has a schedule, a warning otherwise; no line while all is well;
  - `kept files` — what the web root holds (two levels deep, where the uid/gid allocator looks) that no account owns: a home a removal without `--purge` kept (root:root 0700), or homes and files an older panel left under the numbers of the accounts it removed — numbers nobody has, or, as before 0.9.14 `useradd` gave them to the next account made, that account's: then a home of a login nobody has belongs (by its owner or its group) to another account, and the line names that account (such numbers are never handed out now). For each, the line says how to give it back (`mp user add <login>` gets the home with its files, `chown -R <login>: <path>` a file in a live account's home), close it (another account's home: `chown root:root <path> && chmod 0700 <path>` — the directory alone, no `-R` — makes it a kept home) or remove it (`rm -rf <path>` as root). The home of an account made again whose handover did not finish goes over with the account's next provision, which only a change of its mode queues: for an account with a shell `mp user set <login> --sftp-only`, then `--shell`; for an SFTP-only one `--shell`, then at once `--sftp-only`, and the line warns that the account has an SSH shell between the two — mend what the job log names first. A web root an administrator moved (`/var/www` a symlink of root's to another directory) is looked through where it points; symlinks inside it are not followed. A warning, only when something is found;
  - `site links` — symlinks on the way to a site's root that nginx does not follow: the link's owner is not the owner of the directory it leads to, and the site answers 404. The way is walked as the account: of a place it cannot reach the line says that it did not look. For each the line says whose the link is, where it leads and what to do: `chown -h <login>:<login> <link>` (`gnuchown -h` on Ubuntu 26.04), or a directory with the data mounted on it in its place ([03 §3](03-web-stack.md#3-nginx-template-mode-a-abridged)). A warning, only when there are any;
  - `site backends` — the proxy sites whose stored backend is not given to nginx (the site answers 503 until the backend is set again), and those whose unix socket lies outside the account's home or whose backend is the port of memcached or Sphinx (0.9.18): they work, and the line lets the administrator see that this is their choice. A warning, only when there are any;
  - `shared folders` — whether the shared folders are mounted: "N mounted", or the ones that are not, with why (an owner swapped the folder for a symlink, a guest or owner in a system group …), and those where another directory than the database's share is mounted ("another folder is mounted there, <directory>"); `mp site fix <domain>` binds a site's folders again ([10](10-shared-folders.md)). Folders mounted without the denial of PHP they were given with ("K of N mounted without the rule against PHP they were given with") are named apart: `mp site apply <domain>` writes the rule. The line also names folders the agent keeps that no share of the database names ("… kept by the agent that no shared folder of the panel names — <mount point>: in use"): the panel unbinds them at its start once nothing uses them (`systemctl restart monopanel-api`);
  - `firewall table` — the panel's nftables table (0.9.18): a failure — the firewall is on and the table is gone, though the unit is `active` (`nft flush ruleset`, a stop of `nftables.service`); a warning — its rules were changed by hand, it was made with earlier rules or ports, nft did not answer, or firewalld runs beside it; the command is `mp firewall apply`. With the firewall off the line says that firewalld filters instead, or that nothing does (`mp firewall enable`);
  - `ssh ports` — with the firewall on or fail2ban installed (0.9.18): the ports sshd answers on; a warning — they cannot be told and the last known ones stay, or sshd refuses its configuration and would not start again once stopped;
  - `shared services` — where memcached or Sphinx is installed (0.9.18): which accounts connect. A failure — the table `monopanel_guard` is gone and everybody connects (`systemctl reload-or-restart monopanel-guard`); a warning — more than one account is on the list (they share everything in the service), the table was made for other accounts, the unit is disabled or nft did not answer; the line also says how many were refused ([03 §6](03-web-stack.md#6-isolation-and-limits));
  - `direct smtp` — on a server with the panel's mail (0.9.18): whether accounts connect to port 25 of other hosts by themselves, past the mail policy. They may by default, and the line names the setting that closes it (`mp mail settings --block-direct-smtp true`); with it on — whether the refusal holds and how many attempts it stopped ([06 §12](06-mail.md#12-limitations));
  - `valkey memory` — Valkey instances that were given more memory before 0.9.18 than an account may take now; `mp valkey add` makes one smaller, the same command with `--force` keeps it;
  - `mysql connections` — how many of MySQL's connections one account holds (0.9.18); a warning — all of them: the limit is not in force yet ([02 §4](02-platform-matrix.md#4-database-servers));
  - `mail policy` — on a server with mail: the service `monopanel-mailpolicy` answers postfix on its socket, on EL `monopanel-mailguard` runs and its table is in nft (0.9.18), and `main.cf` asks the policy; a failure says what is wrong and what to run (`mp mail apply`, `systemctl start …`; the units run and nothing listens at the socket — after `apt-get purge postfix` — `mp mail apply` binds the socket again, and `mp mail install` where `main.cf` is gone too); a warning — the mail configuration of this version is not in place yet, or the policy file was not written at the last change (retried hourly); a failure — the mail configuration of this version is not in place because of an override of a mail template that does not fit it or does not render: every try fails, and the line names the override and `mp config templates diff` ([06 §11](06-mail.md#11-mail-policy));
  - `mail to root` — on a server with mail: where the system's mail to root (cron, unattended-upgrades) goes, which postfix addresses to `root@<mail host name>`: delivered on the server (`/etc/aliases`, then `/var/mail/root`), to the mailbox, alias or catch-all of the mail domain of the same name, or to the domain's MX where the name is an account's domain; a warning — the name is a mail domain of the panel without a mailbox or alias `root` and without a catch-all: such mail is refused, the fix is `mp mail alias add root@<name> <your address>`; or a disabled mail domain: root's mail goes to the domain's MX and, while the MX is this server, bounces as a loop, the fix is `mp mail domain set <name> --active true` ([06 §2](06-mail.md#2-what-lives-where));
  - `mail aliases` — on a server with mail: whether `/etc/aliases` and its database (`/etc/aliases.db`, `.lmdb` on EL 10) are there and the database is not older than the file; without them mail to local recipients (`root@localhost`, the postmaster) waits in the queue — a warning with the fix: no file — `mp mail apply` (makes it with `postmaster: root`), no database — `newaliases`, a database older than the file — `newaliases` ([06 §2](06-mail.md#2-what-lives-where));
  - `mail sockets` — on a server with mail, only when there is something to say: dovecot's own sockets in `/run/dovecot` that every account can connect to (`lmtp`, `indexer`, `dns-client`, `imap-urlauth`, `auth-userdb`); a warning with the fix — `mp mail apply`, and where a template overrides `dovecot.conf`, take the `service` blocks over into it (`mp config templates diff`) and run `mp mail apply` ([06 §2](06-mail.md#2-what-lives-where));
  - `webmail account` (0.9.18) — only when there is something to say: the webmail's account has other sites, apps or a shell (a warning with the fix — `mp mail webmail <domain> --own-account`), or its move into an account of its own stopped half way (a failure: the webmail does not work until the same command finishes) ([06 §10](06-mail.md#10-webmail));
  - `jobs` — the jobs that failed in the last day (counted from the failure, not from the queueing: a backup or a migration may run for hours), but for those the same work fixed later (the same type and lock key, for the stack's jobs the component as well; `mp stack install apache` also fixes the move to the accounts' Apaches) and those whose object a removal took away after them — the site or the account of its lock key, for `mail.webmail` also the webmail's site and, while no site of that name is there, the account it was asked for (a `site.delete` of the site or a `user.delete` of the account, which takes the account's sites along, went through, queued after the job or, running beside it under another lock key, over after the job had started); a `site.apply` of a site already deleted ends done ("the site is gone: nothing to apply"); a failed `backup.run` counts until a later backup to the same target goes through, whatever account or site it was to save; the failures of the sites a `user.delete` queued by an older panel took along count until a day has passed;
  - `update attempt` — the install of a panel update failed or rolled back; when the package database lists that version already, the line says that `mp update apply` installs it once more (the panel does not retry it on its own).
  - `update` — a warning while a new version is not installed because template overrides do not fit it: which and why, and what to do — port them (`mp config templates diff`) or `mp update apply --force-templates`.
  - `dns <panel name>` — where the panel's name (`web.hostname`) points in public DNS. For a name public DNS does not have (NXDOMAIN), the line asks the host's own resolver: an address of this server or a private one (10/8, 172.16/12, 192.168/16, fc00::/7) makes it an internal name, the line is ok and says that Let's Encrypt issues no certificate for it; `127.0.1.1` from `/etc/hosts` or another host's public address keeps the warning. The server's own hostname, which only nss-myhostname knows, is internal too — the line is ok and reminds that coming in by it from outside needs an A record.
  - `host names` — a warning while the name of the panel (or the one written to `config.yaml` that waits for the restart) or of the mail server is an ordinary account's as well, as its site, alias or mail domain: the account's site receives the cookies browsers keep for the panel and the webmail on that name; the line gives the command that sets another one and the one that says this name is meant (`--shared-name`): a collision with the same accounts that was confirmed is not named again ([01 §7](01-architecture.md#7-security)).
  - `htaccess` — a warning about sites in apache mode whose `.htaccess` asks for a password while nginx serves the static files: the password does not cover images, archives, PDFs and whatever else nginx serves itself ([03 §3](03-web-stack.md#3-nginx-template-mode-a-abridged)); the command is `mp site set <domain> --static-by-nginx=false`. And about shared folders with `--no-php` for which a `.htaccess` above them asks for a password: nginx keeps them closed, and a `location` of the site's own lets people in by a password ([10 §1](10-shared-folders.md#1-how-it-works)).
  - `sendmail` — while there are PHP sites: whether `/usr/sbin/sendmail` (through its symlinks), where the pools hand `mail()`, is there; without it mail is lost quietly ([03](03-web-stack.md)).
  - `http3` — while a site serves HTTP/3: on EL with SELinux, whether udp/443 is labelled `http_port_t` (a failure, a warning in permissive mode, with `semanage port -a -t http_port_t -p udp 443` or `mp site apply` of a site with HTTP/3: without the label nginx cannot bind the port, refuses every reload and does not start at boot), then whether the panel's firewall or firewalld lets udp/443 in ([03](03-web-stack.md#3-nginx-template-mode-a-abridged));
  - `databases` — the panel's records against MySQL: a database the panel has and MySQL does not (dropped outside the panel: `mp db rm` removes the record; one named `<login>_<name>` `mp db create <name> --user <login>` makes again, empty, one a migration brought under its source's name it cannot); a MySQL account with privileges on a database of the panel and no record in the panel (what a migration before 0.9.14 left when it failed after creating it), with the command `mp db adopt <database> <account@host>`; an account of one owner with privileges on another's database (before 0.9.18 they stayed in MySQL when a database was removed, and the next one of that name was open to it), with the `REVOKE` command; a database named `<login>_…` of an account that the panel does not know (the leftover of a failed `mp db create` before 0.9.14): `mp db create` does not take the name, and it is dropped by hand with `DROP DATABASE`. The line itself drops and changes nothing.
  - `mysql network` — MySQL listens on the loopback only; a warning: the classic protocol or the X Protocol (port 33060, on every address by default in MySQL 8.4) listens elsewhere. `zz-monopanel.cnf` binds both to 127.0.0.1, but MySQL reads the file only when it restarts; `mp db engine tune` restarts it now.
  - `mysql config` — `zz-monopanel.cnf` changed after MySQL started (a panel update leaves it so: at the API's start the file is rewritten without restarting MySQL): the new settings take effect at the next restart — `mp db engine tune` or a reboot.
  - `repository keys` — the expiry of the keys that sign the panel's vendor sources: on Debian and Ubuntu the keyrings in `/etc/apt/keyrings` that its sources of nginx.org, Sury and repo.mysql.com name (of several keys in a file, the one valid longest), on EL the `gpgkey` of its MySQL repository and rpm's copy of that key (`gpg-pubkey-a8d3785c`). An expired key is a failure (apt or dnf refuses the repository; on EL without rpm-sequoia, i.e. EL9, a warning, as the refusal is not established there), one that expires within 30 days a warning, as is no copy of the key in rpm while MySQL's packages are installed (dnf-automatic imports no key). The start of the API renews the MySQL key ([02](02-platform-matrix.md#2-package-sources)); without vendor sources there is no line.
  - `ipv6` — only on a host without IPv6 (`ipv6.disable=1`, or `disable_ipv6 = 1` on every interface), or while the configuration has not followed it going off or coming back: `ok` — IPv6 is off, the sites and mail listen on IPv4 alone; `warn` — the sites listed have their IPv6 `listen` lines left out until it is back (`mp site set <domain> --ipv6 none` drops the address for good), or the configuration is rendered for the state before — the panel's next start follows ([03](03-web-stack.md), §9).
- An action on a unit the agent does not take (template instances, targets, shells, power units, `systemd-tmpfiles-*` and the panel's own runs — `monopanel-update`, `monopanel-pkg-*` — only report their state; a mount unit below the web root is never started, reloaded or enabled; php-fpm, nginx and Apache are not started, restarted or reloaded while the site log tree is not root's alone or not cleared, and php-fpm also while the pools' socket directory is not root's alone) reaches `mp service` as the API's refusal with the agent's reason and exit code 4, not as an agent failure.

## 3. TUI menu

- Start: `mp` without arguments in an interactive terminal (otherwise it prints help), over SSH too. The TUI is a client of the same API: locally over the socket with the process's rights (root is the administrator, an account with a shell is that account), remotely with `mp --server https://host:8443` and the token in `MP_TOKEN` (`--insecure` for a self-signed certificate).
- The header: the panel version, the host, its load and memory, who is signed in (login and role, and the panel's address when remote); it refreshes every 15 seconds and says so when the panel or the agent is unreachable.

The areas are those of the web UI navigation, in the same order. Each has its own screens and every command of its `mp` groups (`*`), so every command is in the menus. There is no console in the TUI: in a terminal the commands are at hand anyway — the `:` palette. A command group no area owns would land in an "Other" area; there is none now, so the menu has no such area.

| Area | What is there | `mp` groups |
|---|---|---|
| Dashboard | the summary, diagnostics with "fix the site", "fix every site", "switch to enforcing" and "upgrade" (`u` on a row of an update waiting or of a service on a replaced binary: `mp stack upgrade <component>`), metrics, SELinux | `status`, `metrics`, `doctor`, `selinux` |
| Sites | the site list with sizes; the site page: its size (z measures it now), settings, PHP values, certificate, CMS, logs, the custom and the generated nginx directives, apply, fix, suspend, delete, the site's files | `site`, `cms` |
| Users | the account list; the account page: change, password, shell or SFTP only, 2FA reset, delete; its cron jobs, app services, Valkey, shared folders, API tokens and files | `user`, `cron`, `app`, `valkey`, `token` |
| PHP | branches: install, remove, extensions; the server's php.ini | `php` |
| Extensions | stack components: install, reinstall, remove, upgrade from their repositories (u — the row's component, also on a row whose service or one of the accounts' Apaches runs a replaced binary: a restart after the check then; U — nginx, PHP and Apache), the daily upgrade (a); memcached, real-ip | `stack` |
| Databases | databases, their passwords and sites, the database server and its settings | `db` |
| Mail | status, domains, mailboxes, aliases, settings, webmail | `mail` |
| Files | an account's file manager | `files` |
| SSL | certificates, the panel certificate, certificate authorities, DNS providers | `ssl`, `web`, `dns-provider` |
| Jobs | jobs with a filter, a job's log, waiting for one, cancelling one that waits (d) | `job` |
| Audit log | the audit log with a filter | `audit` |
| Firewall | status, rules, bans, trusted addresses | `firewall` |
| Services | the units of the panel and the stack: start, stop, restart, autostart, journal; any unit by name | `service`, `logs` |
| Backups | repositories, runs, snapshots, restore | `backup` |
| Migration | a token for another panel, the dry run, the move | `migrate` |
| Settings | API tokens, 2FA, `whoami`; for an administrator webhooks, updates, the panel configuration, templates | `token`, `totp`, `whoami`, `webhook`, `update`, `config` |

- Screens are tables and cards of API data, read through `internal/client` like the CLI does. Actions are bound to the selected row and run with a letter (hints at the bottom); Enter opens the row.
- Every action is an `mp` command. Its form is built from the command's arguments and flags, with the selected row's values filled in; a flag with a list of values becomes a choice, `--php` offers the installed branches. An edit form opens with the current values, and only what changed goes to the command — such fields are marked with ●. While the form is filled in, the `mp …` line that will run is shown under it, secrets as `•••`.
- Passwords, tokens and credentials go to the command through stdin (`--password-stdin` and the other twins), never on its command line; for a flag without such a twin the form warns that `ps` shows the value.
- The command runs as a child process of the same binary, which gets the panel address and the token through the environment (`MP_SERVER`, `MP_TOKEN`, `MP_INSECURE`), not as arguments. The output streams into a window as it comes, and commands backed by a job wait for it, as in the CLI. Views (`show`, `status`, logs) run at once, without a form, when nothing is missing.
- Confirmations come wherever the web UI asks, and before whatever deletes, stops or interrupts something: the whole command, a note on what will happen and `y/N`. Deleting an account, deleting a site with its files (`--purge`) and restoring a snapshot over the files (`--in-place`) need the login, the domain or the snapshot ID typed. A command that asks by itself (`user rm`) gets `--yes` from the TUI after the TUI has asked.
- Files and a site's custom nginx directives are edited in `$VISUAL` or `$EDITOR` (without them — `editor`, nano or vi): `mp files get` → the editor → `mp files put` (or `mp site nginx --set`, checked with `nginx -t`). If saving fails, `e` opens the edit again; a copy that may not have been saved is named on the main menu at the next start and removed after a day. `mp totp setup` runs in the terminal itself to show the QR code. After `mp migrate plan` the output window offers `mp migrate run` with the same values.
- `?` or F1 — help: the screen's actions with their `mp` commands, every command of the area and the keys; Enter runs the chosen one. In a form F1 is the help of the command and of each field. `*` — every command of the area. `:` — the palette: any `mp` line, with Tab completing commands and flags; a form asks for whatever the line lacks, and a group (`site`) opens the list of its commands.
- Roles: an ordinary account sees the areas the web UI shows it — Dashboard, Sites, Account (its own cron jobs, app services, Valkey, shared folders, tokens, password and 2FA), Databases, Mail, Files, Jobs, Audit log and Settings — and the administrators' commands and flags (`--user` and others) are not in its menus and forms. The API decides anyway.
- Local and remote: with `--server` the menus do not offer what changes the machine directly, past the API — `mp update trust` and the `--local` flag of `mp config show|set`.

Keys:

| Where | Keys |
|---|---|
| Menus and lists | ↑/↓ or j/k, Home/End, in lists PgUp/PgDn too — move; Enter — open (in files — enter a directory, Backspace — one level up); a letter — an action; `/` — search the list; `f` — filter (jobs, audit log, metrics); `r` — refresh; `*` — every command of the area; Esc or q — back, quit on the main menu |
| Form | Tab, Shift+Tab, ↑/↓ — fields; space, ←/→ — toggle and choose; Enter — next field, run on the last one; Ctrl+S — run; Ctrl+R — reveal a secret; Ctrl+P — pass a flag even if its value has not changed; F1 — the command's help; Esc — cancel. Letters are text in a form, so `?`, `:` and `q` do nothing there |
| Output | ↑/↓, PgUp/PgDn, Home/End — scroll; Ctrl+C — interrupt the command (a job on the server goes on); r — run again (views); e — edit again; n — the next command (`migrate run` after `plan`); Esc, q or Enter — back, to the form when the command failed |
| Confirmation | y or Enter — yes, n or Esc — no; where the login, the domain or the snapshot ID is asked for, type it and press Enter |
| Help and palette | ↑/↓ — choose, Enter — run; in the palette Tab, or Enter on a suggestion, completes the line; Esc — close |
| Everywhere | `?` or F1 — help, `:` — palette, Ctrl+C — quit (in the window of a running command — interrupt it) |

## 4. REST API

- Base path `/api/v1`, specification `/api/v1/openapi.json`, interactive documentation `/api/v1/docs` (Stoplight Elements, embedded in the binary). The documentation, the specification and `/schemas/*` are served only to signed-in callers (a session or an API token; a migration token does not count): `curl -H "Authorization: Bearer $TOKEN" https://host:8443/api/v1/openapi.json`.
- Authentication: `Authorization: Bearer <token>`, a cookie session for the UI (+ CSRF), unix peer-cred for the CLI on the local socket. A token acts with the rights of its account (`admin` or `user`); the `migrate:user:<login>` scope restricts it to reading what a migration of one account needs, and any other scope is just a label. A finished move revokes such a token (`DELETE /migrate/grant`, since 0.9.18). Only an administrator's token can carry a migration scope (usually issued with `mp migrate grant`); the panel revokes such tokens of ordinary accounts when it starts. `POST /tokens` does not issue one without a term or for more than 7 days (422), and deleting an account deletes the tokens that open it. A token made by a session (`POST /tokens`, `POST /migrate/grant`) takes the account's current password in `current_password` (403 without it), and one made by a token ends no later than it — `expires_at` in the answer. A revoked token, a sign-out and a suspension apply from the next request on, for `/migrate/files` and `/migrate/dump` too: a stream already under way runs to its end.
- Mutations that need work on the server are asynchronous: `202 Accepted` with a `job_id` in the response; `GET /jobs/{id}`, `GET /jobs/{id}/events` (SSE: progress, log lines, completion; a `ping` every 15 seconds, and the stream ends there once the session or token is no longer valid). Fast operations (a token, a setting, a Valkey instance) are synchronous `200/201/204`. An administrator sees every job, any other account the jobs it started; the secrets in a job's parameters (passwords, tokens, secrets, the encrypted `*_enc` fields) come back as `[redacted]`. Asking for the same work again may return the `job_id` of the job that waits already. `POST /jobs/{id}/cancel` cancels a job that has not started — its status is `cancelled`; one that runs or is over, one that a restart of the panel cut off (it runs again), and the one that makes a unix user or changes its shell (`user.provision`), answer 409. With a hundred jobs of an ordinary account waiting, its next such request gets a 429 and changes nothing (a site's removal excepted).
- Actions that restart the panel itself are carried out after the answer: `PUT /system/config` with `restart: true`, and stopping or restarting `monopanel-api` and `monopanel-agent` and restarting `monopanel-api.socket` with `POST /services/{unit}`. The client reconnects a few seconds later — at the new address when `web.listen` changed.
- `monopanel-api.socket` holds the panel's port ([01 §3.1](01-architecture.md#31-monopaneld-api--the-unprivileged-process)). A restart that keeps the address restarts `monopanel-api.service` alone — the socket holds the port throughout. A restart that applies a new `web.listen` (with the change or later, on its own) and a restart of the API on the Services page stop the socket first, and it comes back with the API on the new address. Stopping `monopanel-api` or `monopanel-agent` leaves the socket be: the next connection to the panel's port starts the API again, and through `Requires=` the agent with it. To stop the panel completely: `systemctl stop monopanel-api.socket monopanel-api monopanel-agent`; a package upgrade does not start such a panel — postinstall restarts only the units that ran (`try-restart`). A restart of `monopanel-api.socket` (`mp service restart monopanel-api.socket`, the Services page) is carried out after the answer as a stop of the socket and a restart of the API; `mp` waits until the panel answers again. `mp config set --local web.listen …` writes the socket's drop-in too; without `--restart`, apply it with `systemctl stop monopanel-api.socket && systemctl restart monopanel-api`. `monopanel api` started by hand gets no port while the socket listens. `GET /system/status` gives where the port comes from in `panel.listen_via`: `socket` or `itself`. The drop-in `/etc/systemd/system/monopanel-api.service.d/socket.conf` asks the binary before every start of the API (`monopanel api-socket-sync --probe`), and a version 0.8.19 or older — after a self-update that rolled back or a package downgrade — takes the port itself, without the socket ([01 §9](01-architecture.md#9-packaging-installation-updates)).
- `PUT /system/config` changes seven keys of `config.yaml` — `web.hostname`, `web.listen`, `log.level`, `log.format`, `log.audit_keep_days`, `jobs.workers`, `jobs.keep_days`; the agent writes the file, and the release signing key is not among them. A new `web.listen` must be an address the server can listen on, and its port is opened in the firewall before anything is written. A new `web.hostname` that an ordinary account has — a site, an alias or a mail domain by that very name — gets 422: browsers send the cookies of a name to all of its ports, so the account's site would receive the panel's; `shared_name: true` takes the name all the same, and an administrator's own site may have it. Changes take effect once monopanel-api restarts; `restart_pending` in `GET /system/config` says the file no longer matches what the running process loaded.
- Errors are RFC 9457 `application/problem+json` with an `errors[]` field for per-field validation. 429 on `POST /sites`, `PATCH /sites/{domain}` and `POST /sites/{domain}/cms` is too many changes of PHP pools in a row by an ordinary account ([03 §5](03-web-stack.md#5-php-fpm-pool-template)): nothing changed, `Retry-After` says in how many seconds to try again. `/services/{unit}` passes an agent's refusal on with its own status (403, 409, 400, 422) and reason; 502 means the agent is unreachable or the action itself failed. So do giving and taking away a shared folder (`POST /users/{login}/shares`, `DELETE /users/{login}/shares/{name}`): 403 — the agent does not take the folder or the mount point (`mp user share add|rm` exits with 4), 409 — the folder is in use, 503 — an extraction, a restore or another long walk of a tree below the web root (the chown and ACLs of `mp site fix`) holds the shared folders' lock: try again once it is done.
- Lists are returned whole; jobs support `?limit` and `?status`, the audit log `?limit`, `?actor` and `?action`, backups `?limit` and `?target`. Cursor pagination, filters, field selection and `Idempotency-Key` are planned.
- Webhooks: a JSON `POST` to the URL when jobs finish — events `job.done`, `job.failed` and `<job type>.done|failed` (`site.apply.done`, `cert.issue.failed`, `backup.run.*`, `*`), headers `X-MonoPanel-Event` and `X-MonoPanel-Signature: sha256=<HMAC of the body>`, three attempts. A 3xx answer is a failure: the redirect is not followed, and the panel's log says where it led — give that address. `GET /webhooks` shows a password and a token in the address as `***`. An event name no job raises (`backup.failed` for `backup.run.failed`) is refused with 422 and the list of job types; the response of `POST /webhooks` carries the signing secret only when the panel generated it. Events outside jobs (`service.down`, an expiring certificate) are planned.

Resources:

```
POST            /auth/login | logout              GET /auth/me
GET             /auth/totp                        POST /auth/totp/setup | enable | disable
GET/POST        /users                            GET/PATCH/DELETE /users/{login}     POST /users/{login}/totp/reset
GET/POST        /users/{login}/cron               PATCH/DELETE /users/{login}/cron/{id}         GET /cron
GET/POST        /users/{login}/apps               GET/PATCH/DELETE /users/{login}/apps/{name}   GET /apps
GET             /users/{login}/apps/{name}/logs   POST /users/{login}/apps/{name}/{start|stop|restart}
GET             /users/{login}/valkey             PUT/DELETE /users/{login}/valkey/{cache|sessions}   GET /valkey
GET/POST        /users/{login}/shares             PATCH/DELETE /users/{login}/shares/{name}   (mount_point — where the folder is mounted;
                                                  share.status failed and share.last_error — why the agent did not bind it)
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
GET/PUT         /stack/memcached | /stack/nginx/real-ip | /stack/auto-upgrade   ({enabled, hour}: the daily upgrade)
GET/PUT         /stack/memcached/access | /stack/sphinx/access   ({allow, deny}: which accounts connect to a shared service)
POST            /stack/upgrade                    (job stack.upgrade, body {component}: nginx | php | apache | db | all;
                                                  the body is optional — none, or {}, upgrades all: nginx, PHP and Apache)
                (GET /stack rows carry upgrade {component, from, to, origin, packages}; a service status carries
                 binary_replaced; apache's instances.replaced — how many running accounts' Apaches run a replaced binary;
                 while the move onto the accounts' Apaches has not finished, apache's instances.waiting — how many sites
                 wait for the move, and its service — the shared apache2.service that serves them)
GET/POST        /certificates                     GET/DELETE /certificates/{id}      POST /certificates/import | /{id}/renew
GET/DELETE      /ssl/panel                        POST /ssl/panel/issue | import      GET /web/tls
GET/PUT         /ssl/policy                       {post_quantum, early_renewal}: a PUT with post_quantum queues the tls.apply job (job_id)
GET/POST/PUT    /ssl/authorities                  PUT/DELETE /ssl/authorities/{name}  CAs with a subscription's keys: PUT {default} — the CA of new certificates,
                                                  PUT /{name} — other keys; the orders /certificates, /ssl/panel/issue and /sites/{domain}/tls/issue take ca
GET/POST        /dns-providers                    DELETE /dns-providers/{name}        GET /dns-providers/types
GET/POST        /backups/targets                  DELETE /backups/targets/{ref}       GET /backups/targets/{ref}/snapshots
GET             /backups                          POST /backups/run | restore
GET             /firewall                         POST /firewall/enable | disable | apply | rules | ban | unban | trust | untrust
DELETE          /firewall/rules/{id}
GET             /mail                             POST /mail/install | apply | webmail    PUT /mail/settings
GET/POST        /mail/domains | mailboxes | aliases    PATCH/DELETE /mail/domains/{name} | mailboxes/{address}
POST            /mail/domains/{name}/dkim         GET /mail/domains/{name}/dns        DELETE /mail/aliases/{address}
GET             /files?user=&path=                GET/PUT /files/content              POST /files/op   (through the helper)
POST            /migrate/grant | plan | run       GET /migrate/plan | state | files | dump · DELETE /migrate/grant   (on the source: migration token only)
GET             /services                         GET/POST /services/{unit}   (start | stop | reload | restart | reload-or-restart | enable | disable)
GET             /jobs | /jobs/{id} | /jobs/{id}/events    POST /jobs/{id}/cancel
GET/POST        /tokens                           DELETE /tokens/{id}
GET/POST        /webhooks                         DELETE /webhooks/{id}               POST /webhooks/{id}/test
GET             /system/status | doctor | metrics | logs/{unit} | audit    GET/PUT /system/selinux
                (status: host.container — the kind of container the agent runs in; empty on a host or a VM)
GET/PUT         /system/update                    POST /system/update/check | apply
                (last_attempt.reinstall — a rolled-back version the package database lists already: apply installs it once more;
                templates_refused — the version template overrides kept from being installed, and why; apply {force_templates: true} installs anyway)
GET/PUT         /system/config                    GET /system/templates   (the panel's settings in config.yaml, the templates, their overrides and their fit)
POST            /system/console                   (mp commands with streamed output, administrator only)
GET             /health
```

## 5. Billing integration (WHMCS and others)

The WHMCS module has not been written yet; the API covers its actions as follows:

| WHMCS action | API calls |
|---|---|
| `CreateAccount` | `POST /users` → `POST /sites` (+ `POST /databases` according to the package) |
| `SuspendAccount` / `UnsuspendAccount` | `PATCH /users/{login}` with `status: suspended\|active` (sign-in to the panel, sessions, API tokens and the local socket — `mp` on the server answers a suspended account 403 "the account … is suspended" with the command that lifts the suspension, not "authentication required"; SFTP/SSH stays; a suspension ends the account's browser sessions); the 503 placeholder on the sites — `POST /sites/{domain}/suspend` / `unsuspend` |
| `TerminateAccount` | `DELETE /users/{login}?purge=true` |
| `ChangePassword` | `PATCH /users/{login}` with `password` (the account's browser sessions end, API tokens stay) |
| `ChangePackage` | `PATCH /sites/{domain}` (PHP branch, `php_ini`, `fpm_max_children`…); the package's quotas and limits are planned |
| `ServiceSingleSignOn` | planned (a one-time sign-in link) |
| `UsageUpdate` | planned (disk and traffic accounting per account) |

The API requirements this covers: tokens with an account's rights, webhooks when jobs finish, stable identifiers (`login`, `domain`).
