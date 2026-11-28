# 06. Mail server

Working since 2026-09-07. Verified on Ubuntu 24.04 (postfix 3.8.6, dovecot 2.3.21, opendkim 2.11, Roundcube 1.7.4) and on Ubuntu 26.04 (postfix 3.10.6, dovecot 2.4.2). Since 2026-09-30 on EL too: AlmaLinux, Rocky and Oracle Linux 9 (postfix 3.5, dovecot 2.3.16) and 10 (postfix 3.8, dovecot 2.3.21), SELinux enforcing.

The panel runs a complete mail server for the domains it serves: receiving and sending (SMTP), mailbox access (IMAP/POP3), message signing (DKIM) and webmail (Roundcube). As everywhere in MonoPanel, the source of truth is the panel database: the postfix and dovecot configuration is regenerated whole on every change, and there is no need to edit it by hand.

## 1. What it is built from

| Component | Role | Why |
|---|---|---|
| **postfix** | SMTP: receiving on 25, submission by clients on 587/465, outbound transport | The de facto standard, a predictable configuration, a set of maps that is cheap to maintain |
| **dovecot** | IMAP, POP3, LMTP delivery, SASL for postfix, quotas, sieve filters | One daemon is responsible for the mailboxes as a whole: passwords, delivery, quotas and filters. postfix does not touch the mail files at all |
| **opendkim** | Signing outgoing and verifying incoming mail | A separate milter instead of built-in solutions: the keys live apart from postfix, and rotation does not touch the MTA |
| **Roundcube** | Webmail | Installed as a regular panel site: its own php-fpm pool, its own certificate, its own owner |
| **monopanel-mailpolicy** | The mail policy: a milter postfix asks before opendkim | No account sends mail as another account's domain; the panel's own binary, without privileges (§11) |

Mail users are **not** unix accounts: all mailboxes belong to the system user `vmail`, while addresses, passwords and quotas live in the panel database.

## 2. What lives where

| Path | What it is |
|---|---|
| `/etc/postfix/main.cf`, `master.cf` | Generated whole by the panel |
| `/etc/postfix/monopanel/domains`\|`mailboxes`\|`aliases`\|`senders` | Maps (`hash:`), built with `postmap` after being written |
| `/etc/postfix/monopanel/submission_header_checks` | Strips `Received` and `X-Originating-IP` from messages sent through 587/465 |
| `/etc/dovecot/dovecot.conf` | Generated whole; the distribution's `conf.d` is deliberately not included. The template is chosen by the installed dovecot version: 2.3 (Debian 12, Ubuntu 22.04/24.04) or 2.4 (Debian 13, Ubuntu 26.04) |
| `/etc/dovecot/monopanel/users` | passwd file: address, `{BLF-CRYPT}` hash, the quota (`userdb_quota_rule` for dovecot 2.3, `userdb_quota_storage_size` for 2.4) |
| `/etc/postfix/monopanel/mail-policy.json` | The mail policy: the accounts and their domains (root:monopanel-mail 0640, §11) |
| `/etc/opendkim.conf`, `/etc/opendkim/KeyTable`, `SigningTable`, `TrustedHosts` | Signing tables |
| `/etc/opendkim/keys/<domain>/<selector>.private` | Private key (0600, opendkim); a copy is kept encrypted in the panel database |
| `/var/mail/monopanel/<domain>/<mailbox>/` | Maildir, owned by `vmail` |

The panel keeps domains, mailboxes and aliases in the tables `mail_domains`, `mailboxes`, `mail_aliases` (migration `0011_mail.sql`); server settings are in `settings` under the `mail` key.

## 3. Mail flow

**Incoming:** `:25 smtpd` → checks (HELO, sender domain, `reject_unlisted_recipient`, optionally RBL) → `opendkim` verifies the signature → `virtual_transport = lmtp:unix:private/dovecot-lmtp` → dovecot stores the message in the Maildir, applies sieve filters and counts the quota.

**Outgoing from a client:** `:587` (STARTTLS) or `:465` (TLS from the start) → SASL to dovecot over `private/auth` → `reject_sender_login_mismatch` (you can send only from your own address or from an alias that leads to this mailbox) → `submission-header-cleanup` removes traces of the client's IP → the mail policy checks the sender (§11) → opendkim signs → delivery.

**Mail from sites:** PHP `mail()` goes through `/usr/sbin/sendmail` → `pickup` → `pickup-cleanup` → the same path, the mail policy and DKIM signing included.

## 4. Ports

| Port | What | Notes |
|---|---|---|
| 25 | SMTP | Receiving mail from outside. If the port is taken by another daemon, the installation sees it by the banner and turns receiving off (`port25=false`) instead of bringing postfix down |
| 587, 465 | Submission, SMTPS | Only with authentication and TLS |
| 143, 993 | IMAP, IMAPS | `ssl = required`, plaintext login without TLS is forbidden |
| 110, 995 | POP3, POP3S | Switched off as a whole (`mp mail settings --pop3 false`) |
| 4190 | ManageSieve | Filters from Roundcube |
| 2096 (any) | Webmail | Optional: Roundcube on the mail server's name and certificate |

The ports are opened in the panel's firewall automatically. The panel does not take systemd's word for it: after applying the configuration it checks that the ports really answer (the postfix unit is a wrapper and reports "active" even when the master did not come up).

## 5. TLS

The certificate is taken from the panel's store by the mail server's name (the same ACME as for sites). If there is no certificate, the panel issues a self-signed one so that the daemons start, and says so in the warnings. When an ACME certificate for that name is issued or renewed, the `cert.issue` job regenerates the mail configuration itself and restarts postfix and dovecot.

## 6. DNS

`mp mail domain dns <domain>` (and the "DNS" button in the web UI) shows the required records and what is published right now — the queries go to public resolvers (1.1.1.1, 8.8.8.8), not to the system one:

- `A` of the mail host → the server's public address, the one the sites use; private addresses (10/8, 172.16/12, 192.168/16, 100.64/10 — an internal network, a VPN) are not suggested. For a server with private addresses only (behind NAT) the panel does not see the public address its provider forwards to it: the A and PTR records name "the server's public address", the A record found is not compared (status "not checked"), and the dialog says why;
- `MX` of the domain → the mail host. An MX with another name that points to this server's address (say `mail.<domain>` after a move from another panel) counts as well: the mail arrives here. The panel adds a warning to it: the mail server's certificate is issued for its own name, and senders that check the certificate (MTA-STS, DANE) expect that name in the MX;
- `TXT` SPF: `v=spf1 mx a:<host> -all`;
- `TXT` `<selector>._domainkey.<domain>` — the DKIM public key (RSA 2048). Every key has a selector of its own: `mp` and the UTC date it was issued, and a key issued on the same day gets a letter after the date (`mp20261128b`, `…c`, and past `z` the time too, `mp20261128t153045`). A selector the domain already had that day never comes back. So after `mp mail domain dkim` the new record is published next to the old one, not in its place: the mail signed before the rotation keeps verifying against the old one. It can go a few days later;
- `TXT` `_dmarc.<domain>`. The panel suggests reports (`rua=mailto:postmaster@<domain>`) only if this server takes `postmaster@` of the domain — as a mailbox, an alias or through a catch-all. The panel does not create this address itself, and the server refuses mail to an address that does not exist, so the reports would be lost. While the address is missing, the suggested record comes without `rua=`, and a warning says how to create it (`mp mail alias add postmaster@<domain> <your address>`). If the published record sends reports to an address of the same account that does not exist here, the check warns too; it does not judge the addresses of send-only domains — their mail, the reports' mailbox included, is received by the provider. A send-only domain's `postmaster@` lives at the mail provider, so its record is suggested without `rua=`: the provider knows the address for the reports;
- `PTR` for the public IP — set up by the hosting provider; without it, mail ends up in spam more often.

The check's warnings are shown under the table (`! MX example.com: …`), in the web UI under the record, and in JSON as the `warning` field.

## 7. Commands

```bash
mp mail install --hostname mail.example.com   # postfix + dovecot + opendkim, certificate, ports
mp mail status                                # services, ports, TLS, warnings
mp mail settings --pop3 false --max-size 25 --rbl zen.spamhaus.org
mp mail domain add example.com --user alex    # + a DKIM key
mp mail domain add shop.example.com --user alex --send-only   # a provider receives the mail; only DKIM and sending here
mp mail domain dns example.com                # what to publish in DNS and what is already published
mp mail domain dkim example.com               # a new key
mp mail domain set example.com --active false # switch the whole domain off
mp mail box add ivan@example.com --quota 2048 # the password is generated and shown once
mp mail box add info@example.com --quota 0    # no limit; without --quota — 1024 MB
mp mail box set ivan@example.com --password-stdin   # a new password from stdin; with no flags — generate one
mp mail alias add info@example.com ivan@example.com
mp mail alias add @example.com ivan@example.com   # catch-all: the addresses that are neither a mailbox nor an alias
mp mail webmail webmail.example.com --user alex   # Roundcube as a separate site
mp mail apply                                  # regenerate the configuration
```

A disabled mailbox (`--active false`) disappears both from the postfix map and from the dovecot passwords: mail to it is not accepted, logging in is impossible, the messages on disk stay. If the domain has a catch-all, the catch-all takes the disabled mailbox's mail: for the mail server that address does not exist. A disabled domain drops out of all the maps at once: its mail is not accepted, its mailboxes cannot log in over IMAP, POP3 or SMTP, and outgoing messages are not signed with DKIM; the messages on disk stay here too.

The same can be done on the "Mail" page of the web UI ([09](09-web-ui.md#mail)). There an administrator installs the mail server, changes its settings (the name, the message size, the blocklists, the webmail port, POP3, DKIM signing, receiving on port 25), applies the configuration again ("Apply now" — `mp mail apply`) and installs the webmail — the domain, the owner, the PHP version and the port — or reinstalls it ("Reinstall / update", §10); the services, the certificate and the ports are shown there too. An ordinary account sees and edits only its own domains, mailboxes and aliases. Adding a domain has the "Send only" and "Lenient domain" boxes and, while DKIM signing is on for the server, "DKIM key" (unticked, it is `--no-dkim`); a domain's row has DNS, a new DKIM key, the send-only and lenient toggles, switching off and deletion. A mailbox is created with a password of your own or without one — then the password is generated and shown once; later its name, quota (0 — no limit), password and state are edited, and the "Password" button issues a new random one; a mailbox is deleted with its messages if you choose. An alias — the catch-all `@domain` too — is created with a list of destinations, edited and deleted. Mailboxes and aliases can be shown for one domain. Before anything that changes how mail is received or signed, the page asks and explains the consequences.

**Mailboxes, aliases and the catch-all.** postfix looks at the aliases map first and at the mailboxes map after it. So an address has either a mailbox or an alias, not both: the alias would take all of the mailbox's mail. The panel refuses (409) both an alias on a mailbox's address and a mailbox on an alias's address. Version 0.9.13 let the second case through. Where such a pair already exists, after the update the mailbox gets its own mail and the alias's recipients get a copy; delete whichever of the two you do not need. The catch-all `@domain` takes only the mail for addresses that are neither a mailbox nor an alias of the domain. For that, each mailbox of a domain with a catch-all gets a line mapping it to itself in the aliases map (`ivan@example.com ivan@example.com`, as in postfix's VIRTUAL_README). Before 0.9.14 these lines were missing, and the catch-all took the mail of every mailbox of the domain, including the mail that reached them through aliases. A server upgraded from 0.9.13 gets the new maps by itself at the panel's first start (a `mail.apply` job by `system`). Destinations are full addresses only, `user@example.com`. postfix would read a bare `@example.org` as "the same name at another domain", so it is refused: write that name out in full. A repeated address, also one in another case, is folded into one. Aliases saved earlier work as before and are listed without repeats. A migration from a 0.9.13 server (`mp migrate`) brings an alias with an `@example.org` recipient as it is, and it delivers as it did on the old server; the migration plan shows a warning for such an alias and the command that writes the recipient as a full address (`mp mail alias add fwd@example.com fwd@example.org`). A catch-all with such a recipient ("every address of the domain to the same name at another domain") has no full form: it moves and works, but it cannot be saved again here in that form.

**Domain names.** Every command takes a domain the way `mp mail domain add` does: case and a trailing dot do not matter (`Example.COM.` is `example.com`), in the addresses of mailboxes and aliases too.

**Used.** A mailbox's `size_bytes` is how much space its Maildir takes on disk (`du -sb`). The size is measured when the list of mailboxes is shown (`mp mail box list`, the "Used" column in the TUI and the web UI) and in a migration plan, but no more than once a minute per mailbox: the Mail page asks for the list after each of its actions, and there is no need to measure every Maildir each time. The list waits a couple of seconds for the measurements; a mailbox not measured in time shows the size measured last, while its measurement goes on and is saved, so the next listing shows the new size. A mailbox that has had no mail yet and that nobody has logged in to has no Maildir, and it takes 0.

## 8. Send-only domain

Sometimes another server receives the domain's mail — the MX is at a mail provider — while this server hosts only a site that needs to send mail from the domain with a DKIM signature. Such a domain is added with the `--send-only` flag (in the web UI — the "send only" checkbox when adding a domain and a toggle in the list): the panel creates a DKIM key and allows sending, but the domain does not enter postfix's receiving maps. So a message from the site to an address of the same domain goes to the real MX instead of a local mailbox that does not exist. Such a domain has no mailboxes or aliases; the DNS hint does not require an MX pointing at this server and suggests adding the server to the provider's SPF rather than replacing the record.

## 9. Lenient domain

The panel will not deliver to a regular domain a message from a sender with a non-existent domain or a broken HELO — and rightly so. But there are domains for which incoming mail is not correspondence but material for analysis: a diagnostic sink has to see exactly the message the others rejected, otherwise it cannot explain to the sender what is broken on their side.

For such domains there is the "lenient" flag (`mp mail domain add … --lenient`, `mp mail domain set <domain> --lenient true`). Technically it puts the domain into the `check_recipient_access` map, and the strict HELO and sender checks have been moved into the same list as the recipient checks — an `OK` from the map cuts that list short before they are reached. Receiving stays closed for foreign domains (`reject_unauth_destination`) and for non-existent mailboxes.

This is how the mail server and mail-tester coexist on the panel's dev host: postfix listens on port 25, the tester's domain is declared lenient with a catch-all into a separate service mailbox, and the tester itself fetches the messages from that mailbox over IMAP (`[imap] enabled = yes`) and takes the sender IP, HELO and TLS from the `Received` header that postfix added. The tester no longer needs its own SMTP daemon, and the panel no longer has to give up the port.

## 10. Webmail

`mp mail webmail <domain>` creates a regular panel site, downloads the official Roundcube archive (the version and sha256 are built into the panel), unpacks it as root (the code does not belong to the site owner and cannot be rewritten over the web), creates a MySQL database, loads the schema and writes `config/config.inc.php`: IMAP and SMTP go to the mail host over TLS, the plugins `archive`, `zipdownload`, `managesieve`, `newmail_notifier`, and the `installer` directory is removed. From then on it is a regular site: its own certificate, its own php-fpm pool, its own PHP version.

**Reinstalling and updating.** `mp mail webmail <domain>` over an installed webmail ("Reinstall / update" in the web UI) runs the installation again: Roundcube of the version that comes with the panel is unpacked over the site's files, and `config/config.inc.php` is written from the mail server's current settings (name, certificate, port). Everything the webmail keeps stays: the database with the users' contacts, identities and settings, its password and the DES key — a new key would sign everybody out of the webmail — and plugins added to the configuration by hand stay enabled. A database of an older Roundcube has its schema brought up to date by Roundcube's own `bin/updatedb.sh`; a database of a Roundcube newer than the one the panel installs stops the job before a single file is touched. Other manual edits in `config.inc.php` are replaced. An existing site keeps its owner; the webmail does not go into a site that already holds files of its own — only into a new site, an empty one, one with the panel's placeholder page or one with an earlier Roundcube.

**A port instead of a domain.** `--port 2096` (or `mp mail settings --webmail-port 2096`) publishes the same installation on a port of the mail host: `https://<mail host>:2096/`. The panel writes a separate nginx server block to `http.d/monopanel-webmail.conf` with the mail server's name and certificate, opens the port in the firewall (in the panel's nftables firewall too, if it is on: the port opens when the webmail job installs it and closes when its site is removed) and also listens on loopback, so that checks from the host itself work. The block is written once the apply of the webmail's site is through and the socket of its php-fpm pool is there: before, the port answered 404 or 502 for up to several minutes after the install. The panel's session cookie (`mp_session`) does not reach the webmail's PHP: a browser sends a host's cookies to every port of it, and when the mail server's name is the panel's, Roundcube, which runs in an account's pool, would see an administrator's session; the block passes PHP the Cookie header without it. No separate DNS record and no separate certificate for webmail are needed then — handy when mail is set up on a server that already has a name. `--port 0` removes the publication. The block logs into the site log tree; on an enforcing EL host it waits for that tree's SELinux label rule: without it the block stays as it is, and the rest of a mail change is applied with a warning ([02 §6](02-platform-matrix.md#6-selinux-el9--el10)).

**A new name or certificate of the mail server.** `config/config.inc.php` names the server Roundcube connects to over IMAP, SMTP and ManageSieve: the mail server's name, its certificate checked against that name, while the name has an ACME or an imported certificate, and localhost unchecked while it has the self-signed one (§5). Only the webmail job writes that file, so the panel queues it by itself — the same reinstall as "Reinstall / update": the configuration is written again, and the database, its password, the DES key and the plugins stay. That happens when the name changes (`mp mail settings --hostname`, the Name field on the Mail page, the TUI, or `mp mail install --hostname <another name>`) and when the name's certificate changes kind: issued for a name that had the self-signed one, or expired or removed. The panel compares the kind after every application of the mail settings (`cert.issue` for the mail server's name does one too) and once an hour; the job is queued only on a real change, and not a second time while one waits in the queue or runs.

**Deleting the webmail's site.** Deleting the site the webmail lives in (`mp site rm`, or with its account, `mp user rm`) takes the webmail with it: its server block on the port (`http.d/monopanel-webmail.conf`) goes in the same checked nginx reload as the site's own, and the mail settings no longer name it (the chosen port stays for the next install; `mp mail webmail <domain>` installs the webmail again). The webmail job changes the site's tree, the database and the mail settings under the site's lock, and reads the site and its owner again first. A deletion of the site or its account asked for earlier stops it before it changes anything ("is being removed"). One asked for later waits for it and takes away what it made: a site's deletion takes the webmail out of the settings and, with `--purge`, the site's tree; an account's deletion also drops the `<login>_roundcube` database with its MySQL account (the database is recorded as the site owner's) and, with `--purge`, takes the home. `mp site move-ip` moves the webmail's block on its port along with its site: the block goes with the site's, and a `mail.apply` job writes it again on the new address. If an older panel deleted the webmail's site and the settings still name it, the first mail change (or `mp mail apply`) takes the webmail out of the settings, and its block off the port if it has one: before, with a port every mail change failed on it, and without one the mail status kept linking to the deleted site.

## 11. Mail policy

An account does not send mail as another account's domain. Postfix asks the panel's milter — the service `monopanel-mailpolicy` — about every message before opendkim signs it: a message whose envelope sender or header From is in a domain of another account is refused with "550 5.7.1 <domain>: this server does not send mail as a domain of another account" — whether a mailbox sends it over 587/465, a program through sendmail, or over SMTP to this server. Domains the panel does not have are free. While the policy does not answer, mail waits rather than leaving unchecked.

**Who sends.** A mailbox that logged in (SMTP AUTH) is its account. Mail through sendmail (PHP `mail()`, cron, a shell) is the account of the uid postfix writes into its `Received` header (the `pickup-cleanup` service copies its first line to the top: postfix shows milters no first `Received` of its own). SMTP from one of the server's own addresses without a login is the account of the client socket's uid in `/proc/net/tcp`; a socket its client already closed is nobody's. Inbound mail from elsewhere without a login is not checked. root and system users may send as anything; a user whose home is in `www_root` and whom the policy does not name yet (a new account, a migration) owns nothing, and so does a sender that cannot be told.

**Whose domain.** An account owns its mail domains, sites and site aliases with their subdomains; the longest match decides. A mail domain is its owner's alone: an ordinary account cannot take its name as a site or an alias ("is a mail domain of another account"), and an alias an administrator gives does not share the name. Case, a trailing dot and IDNs do not matter.

**The mail server's host name.** An account may send as `<its login>@<host name>`, and as `root@<host name>` (Debian's and Ubuntu's cron signs job mail so) while the host name is no account's domain; not as other logins. When the host name is an account's domain (a site of the same name, say), the cron mail of the other accounts from `root@<host name>` is refused and comes back to the account as a bounce: give the mail server a name of its own (`mp mail settings --hostname mail.<domain>`) or send the jobs' output to a log (`MAILTO=""`). A From without a domain ("From: John Smith") gets the host name from postfix and is refused; PHP's `mail()` still returns true — refusals show in the journal (below).

**What is checked.** Every From header — addresses in display names and comments too, and as opendkim reads them (without comments and blanks inside the domain) — and the envelope. A From that cannot be read (no domain, more than 8 From headers or 64 addresses) is refused: "550 5.7.1 the From header cannot be read".

**Sieve.** Redirects and vacation replies are mail of the script's owner. A redirect leaves with the forwarding mailbox as its envelope sender (`sieve_redirect_envelope_from = recipient`): mail from another account's domain cannot be redirected, and the refusal, with the message in it, returns to the forwarder — to its mailbox when the redirect keeps a copy (`:copy`), on along the same redirect otherwise. Forwarding by the panel's aliases is not affected. Vacation replies leave with the mailbox as envelope sender (`sieve_vacation_send_from_recipient`), and their `:from` must be the account's own; notifications may use no domain the panel has.

**How it works.** `/etc/postfix/monopanel/mail-policy.json` (root:monopanel-mail 0640) is written at every change of accounts, sites and mail and once an hour; the service reads it again with each message. It runs as `monopanel-mail` without privileges; systemd holds its socket: on Debian and Ubuntu `/var/spool/postfix/private/monopanel-mailpolicy` (postfix's own, 0600; `monopanel-mailpolicy-unix.socket`), on EL `127.0.0.1:8890` (`milter_port_t`; `monopanel-mailpolicy-inet.socket`). While the service restarts, postfix's connections wait in the socket's backlog, and nobody can take the port. On EL, `monopanel-mailguard` (nftables — the package comes with the mail install; the table `inet monopanel_mailguard`) resets the connections of everyone but root and postfix to 8890 and to opendkim's 8891. With the socket and the service both stopped, postfix answers 451 and keeps sendmail's messages queued. opendkim's `TrustedHosts` are 127.0.0.1, ::1 and the server's own addresses, no names: a program that sends to the server's public name through a NAT is inbound mail to opendkim and the policy (unsigned); send through 127.0.0.1 or sendmail.

**Limit.** An inbound message whose envelope and From are in another account's domain, forwarded by a panel alias or an account's `~/.forward` to an outside address, leaves this server with its envelope unchanged (SPF of that domain passes); SRS is planned ([05](05-roadmap.md#what-090-leaves-for-the-next-release)).

**Troubleshooting.** `mp doctor` — the `mail policy` line: the service, its socket, the guard on EL, and that `main.cf` asks the policy; `systemctl status monopanel-mailpolicy`; `journalctl -u monopanel-mailpolicy` — "mail policy: refused" lines with sender and address; `milter-reject` in postfix's log.

## 12. Limitations

- **EL is built a little differently.** The packages are `postfix`, `dovecot`, `dovecot-pigeonhole` and `opendkim` from EPEL; on EL 10 its libraries are in EPEL too, while on EL 9 only CodeReady Builder has them (`crb`, `ol9_codeready_builder` on Oracle Linux). The panel does not switch that repository on: when the packages do not install without it, it serves that one transaction (`dnf install --enablerepo=…`). Enabled for good, it would feed its own packages into a plain `dnf upgrade`. The flip side: `sendmail-milter` and `libmemcached-awesome` on EL 9 get no updates while the repository is off. Version 0.8.15 switched it on for good; if it is still enabled, `mp doctor` says so and shows the command. The rest the panel adapts itself:
  - postfix 3.5 in EL 9 knows neither `compatibility_level = 3.6` nor `>=TLSv1.2` — it gets `2` and an exclusion list;
  - postfix in EL 10 is built without Berkeley DB — the maps and the TLS session caches are `lmdb:` there instead of `hash:` and `btree:` (the panel asks `postconf -m`);
  - opendkim listens on `127.0.0.1:8891` rather than a unix socket: the EL 10 policy has no domain for it and smtpd is kept away from its socket, but not from the port;
  - the panel's certificate directory is labelled `cert_t`, otherwise smtpd cannot read the certificate and STARTTLS answers "TLS not available";
  - the mail server's self-signed pair (`<data_dir>/mail/tls.crt` and `tls.key`, §5) is `cert_t` as well, those two files alone: while the mail server's name has no certificate, STARTTLS on 587 works and the webmail sends mail. A host whose mail server an earlier version installed gets the label at the panel's first start after the upgrade;
  - the webmail port (`--port`) is labelled `http_port_t` and opened in firewalld.
- **Anti-spam** — only postfix's own tools: HELO/sender checks, connection limits and optional RBLs. There is no full content filter (rspamd) yet; incoming messages go through DKIM verification, but nothing is rejected based on its result.
- **Quotas** are counted by dovecot (`maildir:User quota` on 2.3, the `count` driver on 2.4); going over is reported to the sender as `552 5.2.2 Mailbox is full`. A quota of 0 means no limit (in the passwd file it is `userdb_quota_rule=*:storage=0` for dovecot 2.3 and `userdb_quota_storage_size=unlimited` for 2.4); a mailbox created without a quota gets 1024 MB.
- There is no mailbox password change from webmail: passwords are changed in the panel. A mailbox password is at most 72 bytes, and the panel refuses a longer one: bcrypt reads no further (a Latin letter is one byte, a Cyrillic one two).
- **The maps are checked on every write.** A domain that does not follow the DNS name rules; the mail server's hostname, a mailbox's address or local part, a DKIM selector, an alias's address or recipient that is empty or has a blank, a control character, `:`, `/` or `,`; a mailbox whose address is not "local part@domain"; a password hash with a colon or a control character — any of these stops the apply: the panel names the entry, and no file is written. So a value that got into the panel database past the API (a move from another server, a hand edit of the database) cannot add lines of its own to the maps — a password for somebody else's address or a mailbox in somebody else's Maildir — and deleting such a mailbox with its messages leaves the Maildir in place.
- The DKIM key starts signing messages at once, while recipients verify it against the DNS record — until that record is published, the signature will show as "not matching". Publish the TXT record right after adding the domain (`mp mail domain dns`) or add the domain with `--no-dkim` if there is nowhere to put the key yet. The same goes after `mp mail domain dkim`: the new key has a selector of its own (§6), and its record has to be published. The panel deletes the old key's file only after opendkim has switched to the new one, and with it the keys left by a rotation that did not finish (an error while applying the configuration).
- **DKIM switched on after the install.** When the mail server was installed without DKIM signing and it is switched on later (`mp mail settings --dkim true`, the Mail page, the TUI), the panel only renders the configuration: the install's DKIM steps — the keys directory `root:opendkim 0750`, postfix in the `opendkim` group, opendkim enabled and started — do not run. On EL 10 opendkim then defers signed mail (451); on Debian and Ubuntu mail goes out unsigned. Once DKIM is on, run `mp mail install` again; the next release takes those steps itself.
