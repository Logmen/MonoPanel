# Security Policy

Reports in Russian are equally welcome — сообщения об уязвимостях на русском языке тоже приветствуются.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting:
[Security → Report a vulnerability](https://github.com/Logmen/MonoPanel/security/advisories/new).
If that is unavailable to you, write to <logmen11@gmail.com> with `MonoPanel security`
in the subject.

Please include:

- the version (`mp version`) and the OS,
- what an attacker gains and what access they need to start,
- the smallest sequence of steps that shows it — a diff against a fresh
  `mp setup` is ideal,
- any logs from `journalctl -u monopanel-api -u monopanel-agent`.

MonoPanel is maintained by one person. Expect an acknowledgement within three
working days. For anything that crosses a privilege boundary, expect a fix or a
concrete plan within fourteen days; smaller issues may take longer. You will be
credited in the advisory and the release notes unless you ask otherwise.

Please test against your own installation. The panel installs on a throwaway VM
in a couple of minutes — never probe someone else's server.

## Supported versions

Only the latest release receives fixes; there are no maintenance branches before
1.0. Update with `mp update apply`.

| Version | Supported |
| --- | --- |
| latest release (0.9.x) | yes |
| anything older | no — update first |

## What the panel considers a boundary

The panel's whole design is a set of privilege boundaries. A report that crosses
one of these is in scope, and the more precisely it names the boundary the faster
it gets fixed.

- **API process → root.** `monopanel api` runs as an unprivileged user and reaches
  root only through `monopanel agent`, over a unix socket, with a closed set of
  typed operations and a path allow-list. Anything that makes the agent run,
  write, or install something outside that set is the most serious class of bug.
  That includes `config.yaml` and `secret.key`, which no generic agent operation
  writes, and the directories and files under `/var/www` that the agent makes or
  reads as root: a symlink a client plants there must not redirect such a write
  or read. So are the php-fpm socket directory and the site log tree, in which
  root's daemons act on paths by name although they lie below directories the API
  may write to: making either one the API's own, or keeping there something root
  did not put there, is in scope — including what the agent's start could not
  clear. Until the site log tree is root's alone and cleared, the agent starts,
  restarts or reloads none of nginx, Apache and php-fpm, runs none of their
  configuration checks and installs, upgrades or removes no packages; until the
  socket directory is root's alone, the same holds for php-fpm and the packages.
  The agent treats the API as untrusted: a program, an argument shape, a
  configuration directive, a systemd unit or a path the panel itself never sends,
  accepted by the agent and turned into root, is in scope — so is a path the API
  could swap between the agent's check and its use, and so is an upgrade through
  the agent that brings a package the API names onto the host, moves one that is
  not the panel's (nginx, PHP, Apache, the database server) or, through apt,
  removes one. The package manager's changes run as transient units of their own
  (`monopanel-pkg-<run>.service`) with the agent's fences, and an argument with a
  `$`, which systemd would expand in a unit's command line, is refused. The agent
  binds the shared folders itself, from directories it opened without following
  a symlink, and starts no mount unit below the web root: a way to have it bind
  anything else is in scope. For the move off the shared Apache of 0.8.19, the
  agent reads that Apache's custom directive files for the API: plain files with
  one name in `/etc/apache2/monopanel/sites/<domain>.d/`, 1 MiB each at most,
  reached as the agent reaches `/etc` (only root's own symlinks on the way) and
  from `/etc/apache2/monopanel/sites` down without any symlink. They are carried
  with their permission bits, so a file only root could read stays so. restic,
  which reads the web root and the panel's trees as root for a backup and writes
  a snapshot for a restore, runs in a Landlock sandbox: a directory swapped for a
  symlink while it works makes root neither read nor write outside those trees,
  and a restore makes no device file, FIFO or socket and restores no set-user-ID
  or set-group-ID file (the agent refuses such a snapshot before restic writes
  anything). A backup also reads every tree it saves in a mount namespace of its
  own where those trees follow no symlink and take in no mount that appears
  meanwhile — with Landlock or without it (a kernel that lacks it, or one like
  Oracle Linux's UEK that has it built in but not enabled), wherever the agent
  may mount; an in-place restore is staged in a directory of root's alone on the
  destination's file system (`<www_root>/.restore`), which inherits no ACL and
  which none of the agent's calls for the API reach.
- **The panel's port.** `monopanel-api.socket` (PID 1) holds the panel's HTTPS
  port and hands it to the API, so the port is never free while the API
  restarts, is stopped or has not started yet at boot. A way for a local account
  to bind that port is in scope, and so is a way for the API to make PID 1 bind
  a port the API could not bind itself (below
  `net.ipv4.ip_unprivileged_port_start`) or to write a socket drop-in of its own
  choosing.
- **User → user, and user → administrator.** A panel account may only act on its
  own sites, databases, files and cron. Escaping that, or reaching an
  administrator-only endpoint, is in scope. Migration scopes, which read a whole
  account (password hashes, keys, files, databases), belong to administrators'
  tokens only; one that works for an ordinary account is in scope as well. So is
  a password or token of the panel that another local user can read on a command
  line (`ps`): the panel hands them to installers, tools and child `mp` processes
  on stdin or in the environment.
- **Migration source → this panel.** An account being moved in comes from
  another server: FASTPANEL or BitrixVM read over ssh, or a MonoPanel with an
  administrator of its own. The receiving panel holds every value of the bundle
  to the rules of its own API, rebuilds the database accounts instead of running
  the source's statements, loads the dumps as the database's own account and
  keeps only plain files, directories and links inside the tree from the file
  stream. A bundle, a dump or an archive that gets something past that — a file
  or a grant outside the account, a line of its own in a configuration — is in
  scope.
- **Client → host.** `monopanel helper` drops privileges irreversibly before
  touching client files, and SFTP-only accounts are chrooted. Escaping either is
  in scope, as is one site's php-fpm pool reading another site's files (out of the
  OPcache a PHP branch shares as well; Apache mode has a known limitation there,
  docs/en/03-web-stack.md §5), one
  account's site in Apache mode reaching another account's files, php-fpm pools
  or requests (through its .htaccess, a symlink, a status page, a request sent
  straight to another account's Apache for its dotfiles, or the port of an Apache
  that restarts), or the guest of a shared folder with `--no-php` running code as
  the site's owner or reading the owner's files outside the folder. So is a guest
  that gets its shared folder bound anywhere but its mount point, anything but the
  folder bound there (a folder its owner swapped for a symlink: the agent binds
  the directory it opened without following one), a folder below another shared
  folder's mount point bound for another guest (whatever the agent's records say
  at the time), or a mount of its own inside the folder shown in the owner's
  site, and so is making a backup store a file outside the account's home — or
  another account's — as the account's own
  (restic's Landlock sandbox and the view without symlinks of every tree a backup
  reads, which holds without Landlock too; `mp doctor` warns on a kernel without
  Landlock, saying how to turn it on where it is built in, where the agent may
  not mount, or when the installed restic took too long to start in the sandbox,
  and fails when it does not start there). So is
  reaching another account's Apache (Apache mode) past nginx, its allow list, its
  rate limit and the client address its `.htaccess` and PHP see, without that
  account's backend secret.
- **Mail: one account's sender, another account's domain.** Before 0.9.0 an
  account's site or mailbox could send mail as a domain of another account on the
  same server, and opendkim signed it with that domain's key. Since 0.9.0 postfix
  asks the panel's mail policy (the milter `monopanel-mailpolicy`) about every
  message before opendkim signs it and refuses one whose envelope sender or header
  From is in another account's domain: "550 5.7.1 <domain>: this server does not
  send mail as a domain of another account"; the doctor's "mail policy" line says
  whether the policy works. In scope: an account sending mail as another account's
  domain (DKIM signature, this server's SPF/DMARC) — closed by the mail policy (on
  EL `monopanel-mailguard` also closes the milter ports to the accounts). Out of
  scope (known limitations): inbound mail with a forged sender (the panel does not
  enforce DMARC on inbound); forwarding: an inbound message whose envelope and From
  are in another account's domain, forwarded by a panel alias or an account's
  `~/.forward` to an outside address, leaves this server with its envelope
  unchanged (SPF passes) — until SRS.
- **phpMyAdmin → the rest of the host.** phpMyAdmin runs in a php-fpm pool of its
  own as the system user monopanel-pma (no login, no group of the panel's), with
  open_basedir on its code (root's, read-only to it), its state
  (/var/lib/monopanel-pma) and its tickets (/run/monopanel-pma), exec functions off.
  Its PHP reaches MySQL over the socket as whoever signs in — a database user with
  that user's own password, or a temporary account (mp.pma.<random>) the panel makes
  for the button, granted on one database by its literal name (_ and % escaped),
  alive for 8 hours at most, at most three per user and database, and dropped when
  the database or its account is deleted or phpMyAdmin is removed; MySQL's root
  (auth_socket) cannot sign in there. The panel never learns the database users'
  passwords. A ticket is readable by the pool user alone, works once within 60
  seconds and is kept out of nginx's access log. Browsers send cookies regardless of
  the port, so the panel's session cookie (__Host-mp_session; mp_session on
  sessions from before it was renamed) also reaches
  https://<panel>:<phpMyAdmin port>/ — and the webmail's port when the mail server's
  name is the panel's; nginx hands phpMyAdmin's PHP the Cookie header without it
  (other cookies pass, and a request carrying it twice gets no cookie at all) and the
  webmail's PHP the cookies of Roundcube alone, on its port and at its site's address,
  so neither phpMyAdmin's pool nor the account's pool the webmail runs in sees panel
  sessions. An account reading phpMyAdmin's configuration, sessions or
  tickets, a temporary account with grants beyond its database or outliving its
  expiry, its database or its removal, the pool reaching another account's files, or
  the panel's session cookie reaching PHP on phpMyAdmin's or the webmail's port is
  in scope.
- **Authentication.** Session handling (a password change ends the account's
  other browser sessions, a suspension all of them), Bearer tokens, TOTP (setting
  it up anew takes switching it off with the password first), the limits on
  trying passwords and one-time codes (one client, one account, a closed code
  step), the Origin check that stands in for CSRF tokens. The local socket takes
  root and accounts with a shell; a site or an app service of such an account that
  drives the panel over it — other than through what the account itself starts, a
  cron job, a key in ~/.ssh or a systemd --user unit — is in scope. A suspension closes the
  panel alone — sign-in, sessions, API tokens and the local socket; in 0.9.0 it
  does not close SFTP/SSH, a known limitation the next release lifts.
- **Generated configuration.** Values that reach nginx, Apache, php-fpm, cron or
  systemd templates and the mail maps come from user input. Anything that escapes
  its context there — a domain name that becomes a directive, a value that starts
  a line of its own in a crontab, a unit or a mail map, a custom snippet that
  survives validation and rollback — is in scope. nginx configurations hand
  FastCGI requests to the panel's own site pools alone
  (`fastcgi_pass unix:<run_dir>/php/<domain>.sock`, no
  `PHP_VALUE`/`PHP_ADMIN_VALUE`, no include of EL's `/etc/nginx/default.d`) and
  never let a client choose the first bytes nginx sends to a socket
  (`proxy_method` a plain word, `uwsgi_modifier1` 0, no stream relay to a unix
  socket by `proxy_pass` or an upstream). The panel makes every PHP branch's
  stock `www` pool idle (nobody, a root-only socket) once, writes nothing else at
  that path, and no other file may add to it; a `www.conf` an administrator
  restores afterwards is theirs and the doctor warns about it — nothing the panel
  writes can send requests there (nginx's `fastcgi_pass` names only the panel's
  own pools, and every account's Apache runs as the account).
  Include patterns of nginx, php-fpm and dovecot are checked the way glob(3)
  expands them (a wildcard in the file name only, no backslash or braces), and
  an account's Apache includes nothing but its check of nginx's secret, its own
  virtual hosts and their directives. Neither the API nor a client can run code
  as `www-data`, `apache` or `nobody` through php-fpm.
- **The update chain.** The panel installs packages into itself. Making it accept
  a package the release key did not sign, or one that does not match the signed
  checksums, is in scope. So is anything that lets a panel administrator (not
  root) change the trust anchor: the key built into the panel, or the one
  `/etc/monopanel/config.yaml` names in its place (`update.public_key`).
  The panel changes only its own seven settings in that file (`web.hostname`,
  `web.listen`, `log.level`, `log.format`, `log.audit_keep_days`,
  `jobs.workers`, `jobs.keep_days`), through a dedicated agent operation that
  refuses every other key; the key itself is changed only by root on the server
  with `mp update trust`, and the web console refuses that command.
- **Secrets at rest.** DNS provider credentials, database and backup passwords,
  repository addresses with a password in them, the variables of app services,
  webhook addresses and secrets and TOTP secrets are encrypted with the key in
  `/etc/monopanel/secret.key`. Recovering them from `panel.db` or a copy of it
  without that file is in scope, and so is reading back through the API or a
  webhook a secret a job carries: both show `[redacted]` in its place, and the
  database forgets it when the job ends.

## What is not a vulnerability

- Actions by an administrator. The panel administrator is root on that server by
  design: installing packages, running the database, writing nginx configuration.
  There is no boundary between them and the host, and there is not meant to be.
- Anything that already requires root on the host.
- Bugs in nginx, Apache, PHP, MySQL/Percona, restic or fail2ban themselves —
  report those upstream. Do tell us if MonoPanel's default configuration makes an
  upstream weakness reachable when it otherwise would not be.
- The self-signed certificate warning right after `mp setup`. It is documented and
  is replaced by `mp ssl issue <hostname>`.
- Missing hardening headers on a hosted site: the site owner controls those, and
  the panel provides a place to set them.
- Resource exhaustion caused by an authenticated administrator.
- Scanner output with no demonstrated impact.

## Kernel attack surface

The package keeps the kernel modules sctp, dccp, rds and tipc from loading
(`/usr/lib/modprobe.d/monopanel.conf`; an `/etc/modprobe.d/monopanel.conf`
replaces it, and `mp setup` writes that one on an install without the package):
any local account has the kernel load a protocol's module by opening a socket of
it. `mp doctor` warns when one is loaded anyway.

## How updates are protected

Releases are built by GitHub Actions from a tag. The workflow signs `SHA256SUMS`
with an ed25519 key held as a repository secret; the public half is built into the
panel (a fork builds in its own, or pins it on each server with `mp update trust`).
Before an update is installed, the API process verifies the signature and the
package digest, and the agent — which runs as root — verifies both again itself
rather than trusting the unprivileged process that downloaded them. The agent
copies the package into its own root-only directory
(`/var/lib/monopanel-agent/updates`) without following a symlink, and only a
copy whose SHA-256 is the one the signed checksum list gives the release's own
package file takes the name `update-run` installs; a request that does not match
changes nothing already staged. A panel with a key, built in or pinned, refuses
an unsigned release outright. The agent also refuses to go back: an older
release, or the release a later build (`git describe`, e.g. `0.8.19-5-gabc1234`)
was made from, is a downgrade — an older signed release would bring back what
later ones fixed — and the refusal points to the documented way back (README,
"Going back to an older version") instead of inviting it. Root can still
install an older package by hand; below 0.9.0 the package's preremove then says
what that breaks and how to mend it, without failing the package transaction.

If you believe the signing key or a published release has been tampered with,
report it the same way as any other vulnerability.
