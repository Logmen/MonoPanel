# 09. Web UI

The web UI works through the same REST API as the CLI, the TUI and integrations: anything
done here with the mouse can be repeated with an `mp` command or in the TUI, and vice
versa — the `internal/parity` test checks this on every build
([01](01-architecture.md#11-testing)). The interface is in English and Russian, with a
light and a dark theme; on a phone the menu slides in from the side and tables become
cards. Long operations — installing packages, applying configs, issuing certificates,
backups — run as jobs: the page does not wait, and the progress and the log are visible
in "Jobs".

Before anything that deletes, stops or overwrites, the page asks and explains what will
happen; deleting an account, and deleting a site together with its files, also asks you
to type its name. An administrator sees every page. An ordinary account sees the
dashboard — the server's load and services, without the diagnostics — and, on the
sites, "Account", databases, mail, files, jobs, audit log and settings pages, only its
own things.

The screenshots were taken on a sample server — Ubuntu 24.04, MonoPanel 0.9.14, sites on
example.com. How to retake them: [at the end of the page](#how-to-retake-the-screenshots).

## Sign-in

![Sign-in screen](img/login.webp)

The panel serves its own port — 8443 — with its own certificate and does not depend on the
system nginx. The language can be switched right on the sign-in screen, and the theme
follows the system one. If two-factor authentication is enabled for the account, the panel
asks for the code from the authenticator app after the password.

## Dashboard

![Dashboard: load, memory, disk, services and charts](img/dashboard.webp)

Load, memory and swap, the disks and the panel — its version, uptime, jobs by status (a
click opens their list) and the number of accounts (an ordinary account sees only its own
jobs); below them, the state of the services
and charts of CPU, load average, memory, used disk, and network received and sent over an
hour, six hours, a day, a week or a month. The "Table" button shows the same points as a
list, like `mp metrics`. If the agent does not answer, a warning says so at the top. For
an administrator a service in the list opens on the "Services" page, and at the bottom
are the diagnostics, the same as `mp doctor`: services, config syntax, disk, memory,
certificates, DNS, jobs, drift of generated files, restic's sandbox, the shared folders,
the panel port's socket, the stack's package updates that wait, kernel modules and the
moves of the upgrade to 0.9.0. A finding's details expand on a click, and the checks
can be run again. Some findings have a button next to them:
fix a site or "Fix all sites", "Back to enforcing" for SELinux; findings about waiting
updates, and about nginx, PHP, Apache and database services on a binary an upgrade
replaced, have a "To the upgrade" link to the Extensions page.

## Sites

![Site list: owner, PHP, mode, CMS preset, SSL and status](img/sites.webp)

The list shows the owner, the PHP branch, the mode and CMS preset (and the CMS itself if
the panel installed it), the IPv4 and IPv6 addresses, SSL, the size and the status. "Size"
is the site's directory together with the databases linked with it, with "files · databases"
under it and, in its tooltip, when the directory was measured and each database. The panel
measures the directory by itself, in the background and at the lowest priority, when the last
measuring is over an hour old ([03 §2](03-web-stack.md#2-file-layout-on-the-server)); the
list waits for it a couple of seconds at most, a site never measured shows "measuring…" or a
dash, never zero, and while a measuring goes on the list refreshes by itself. A site can be
applied again, suspended — a 503 page is served in its place — and deleted; suspending
and enabling is for administrators (until it is enabled its owner can neither delete the
site nor take a name off it), and deleting with the files asks you to type the domain.

The new site form has the domain, the owner (for an administrator), the mode, PHP and the
preset, and under "More settings" the rest of `mp site add`'s fields: aliases, the docroot
subdirectory, the www redirect, the IPv4 and IPv6 addresses (automatic, no IPv6 or an
address of your own), `client_max_body_size`, the php-fpm pool's `pm` and
`max_children`, a limit of requests per second from one address, access only from the
listed IPs, PHP settings as `key=value` lines, and the flags for the HTTPS redirect
(+HSTS), HTTP/2, HTTP/3, static files through nginx (apache mode), exec/system and the
security headers. The "Change IP" button (administrators) moves every site from one
address of this server to another in a single job — for when the server's address has
changed; with "From" left empty, the sites on addresses the server no longer has move.

![The new site form with "More settings" open](img/site-new.webp)

![Site page for example.com](img/site.webp)

The site page has the "Settings", "CMS", "PHP", "nginx", "Files" and "Logs" tabs, and its
header has "Apply", "Fix files" (owner, modes, ACLs and SELinux labels, like
`mp site fix`), suspending and enabling (administrators) and "JSON" — the whole site
record, like `mp site show`. The last apply error is shown above the tabs, and above them
the site's size: the files (the last measuring of the directory and its time), each linked
database with its size (a link to "Databases", where a database is linked with a site), the
site's logs with the rotated ones, and the total — files and databases. "Measure now" asks
for a new measuring of the directory, as `mp site size`; a big site takes minutes, and the
page waits for it by itself. The settings
cover the aliases, the mode (nginx → php-fpm, nginx → Apache or a proxy to an
application), the PHP branch, the CMS preset, where PHP keeps sessions (files or the
account's Valkey), the docroot subdirectory, SSL with the certificate's state (an
administrator issues it from here: HTTP-01, or DNS-01 through a DNS provider) and the
certificate itself — the panel picks it (the one named after the site, then one that has
its name among its names, then a wildcard) or an administrator does, and then the chosen
one stays with the site even when another is issued for its names — the www redirect,
the php-fpm pool, `client_max_body_size`, the IPv4 and IPv6 addresses, the request limit,
access only from the listed IPs and the HTTP/2, HTTP/3, HSTS, static files through nginx,
exec/system and security header flags. The "Clients without SNI" flag (administrators)
gives the site's certificate to TLS clients that come to its address without SNI — a
reverse proxy that connects by IP — and lets their Host pick the site; one such site per
address. "Save and apply" sends only the
fields that changed and queues a job: the configs are rendered again, checked with
`nginx -t`, `apache2 -t` (the configuration of the account's Apache) and `php-fpm -t` and
written all at once — or not written at all if the check fails.

On the "CMS" tab the panel installs WordPress, Joomla, OpenCart or 1C-Bitrix (edition and
solution) into the site — how that works is in [03](03-web-stack.md#10-cms-installation);
the CMS administrator's password is shown once. Until the install has finished the site is
closed to visitors, and its page says so. "PHP" lists the settings the panel writes
into the pool with the source of each (panel, global, preset, site) and the site's
overrides; saving restarts the pool; a proxy site, which has no pool, has no such tab.
"Logs" offers only the logs the site can have (Apache's in apache mode, PHP's unless it is a
proxy site) and calls a log nothing has written yet so, not "0 bytes". "nginx" holds your own directives inside `server {}`, checked with
`nginx -t` and rolled back on error (an administrator changes and removes them), and the
generated server block to read. Directives the panel does not take (`fastcgi_pass` to
anything but the site's pool, `fastcgi_param PHP_VALUE` and others —
[03 §3](03-web-stack.md#3-nginx-template-mode-a-abridged)) are refused before anything is
written, and the message says so — "the panel does not take these directives (nothing
was changed)" — rather than blaming nginx. "Logs" shows access, error, php, slow and the Apache logs,
from the last 50 to 5000 lines (for a site that has not moved out of `data/logs` since the
upgrade to 0.9.0, from the file written last: the one in `~/data/logs`, read as the
account, or the log tree's).

![The site page's "Logs" tab: the access log of example.com](img/site-logs.webp)

## PHP

![PHP: branches from 5.6 to 8.5 and settings for all sites](img/php.webp)

Every branch from 5.6 to 8.5 with its status from the PHP developers — eol, security,
active; a branch can be installed and removed, and a failed installation retried. An
installed branch shows the version of its FPM package as installed now (the Extensions
page shows the same, and an upgrade of the package past the panel shows there too) and
expands into its list of extensions, which can be switched on and off;
the dashed ones are in the repository but not installed — a click installs the package
and enables the extension. A yellow one is switched on while its module is not there (its
package was removed and left the ini; php-fpm cannot load it): a click installs the package
again, and one no package brings can only be switched off. Below are the PHP settings for
all sites: every site inherits these values, a CMS preset sets what it needs, and a value
set on the site itself wins over everything. "Several at once" edits them as a list of
`key=value` lines: the pools of all sites are rebuilt once, not once per key.

## Extensions

![Extensions: web servers, database server, fail2ban and tools](img/stack.webp)

Everything the panel installs on the server besides PHP: nginx and Apache, Percona Server
or MySQL, fail2ban, memcached, Valkey, jpegoptim, git, composer and Sphinx for 1C-Bitrix —
with the version, the service state and install buttons; the tools can also be removed.
An installed component can be reinstalled — that is how a broken one is repaired, and how
composer is updated; a failed installation can be retried, and the reason is shown in its
row. Apache shows "N of M running" instead of one service's state: every account with
sites in apache mode has an Apache of its own, and the row tells whether all of them run.
While the move of the sites onto their accounts' Apaches after an upgrade from 0.8.19 has
not finished, the row also gives the number of sites that wait and the state of the
shared `apache2.service` that serves them (the tag's tooltip explains); stopped, it is
red: those sites answer 502. The PHP branches are listed here too, with the state of
their php-fpm, and are managed on the PHP page. The memory and the number of connections
for memcached are set here as well.

memcached and Sphinx are one each for the server and have no passwords, so below the list of
components each installed one has a card, "who connects" (0.9.18): the accounts that may, and
a list of the others with a "Let it connect" button. The accounts on the list read and change
everything in the service, as the confirmation reminds. An account taken off loses its open
connections at once. When the table that refuses the others is not loaded, the card says so
in red and shows the command ([03 §6](03-web-stack.md#6-isolation-and-limits)).

When a component's repository has a newer version than the installed one, the version
carries a "→ new version" tag (the tooltip says where from) and the row an Upgrade
button. When updates of nginx, PHP or Apache wait, a banner above the list offers
"Upgrade nginx, PHP and Apache" and says when the daily upgrade will install them, or
that it is off, with a link to Settings. The panel
asks before an upgrade and explains what restarts; the database server is upgraded only
with its own button, as its restart is downtime for the sites. The PHP branches are
upgraded together. A service still running the binary an upgrade replaced is marked: the
new version takes effect after a restart. The Upgrade button also shows on a row whose
service (or one of the accounts' Apaches) runs such a binary (apache2 upgraded by
unattended-upgrades, say): there is nothing to install, and the service restarts after
its configuration check. How an upgrade goes: [01 §9](01-architecture.md#9-packaging-installation-updates).

## Databases

![Databases and their users](img/databases.webp)

Databases are named `<login>_<name>` (MySQL limits the name to 32 characters, and the
form shows it in full), and each has its own MySQL user. The password is generated so
that it passes `validate_password`, or you set your own; a new password is set right from
the list, and a generated one is shown once. The form marks the name of an existing
database right away: creating it again gives its users a new password, and the card after it
says that the database existed already and the old password no longer works. An empty
database weighs 0 B; one that MySQL no longer has is marked "not in MySQL". In the "Site"
column a database is linked with a site of its owner or unlinked ("— none"), as
`mp db set --site`, and the form of a new database picks the site at once: the site's size,
in the list of sites and on its page, then counts the database. The link changes nothing
else — a site's backup still takes every database of its account. The database the CMS
installer made the panel links with its site by itself. An
administrator also sees, among the accounts, MySQL accounts with privileges on the
database that the panel has no record of ("not in the panel"); "Record" adds one to the
database without changing anything in MySQL (`mp db adopt`) — from then on changing the
password and deleting the database or its owner include it. The authentication plugin is chosen when the
database is created: by default `mysql_native_password` if the owner has a site on PHP
below 7.4, otherwise `caching_sha2_password`; only an administrator can switch
`mysql_native_password` on for the server, since that restarts MySQL. Above the table:
which database server is installed, where its socket is and whether
`mysql_native_password` is on; while there is no database server, an administrator
installs Percona Server or MySQL 8.4 from here. Below, for an administrator, are the MySQL
settings: the panel's values, sized for the host's memory, and the ones set by hand, like
`mp db config`; saving restarts MySQL after checking the configuration, and "Retune for
this host" recalculates the panel's values.

Below, an administrator finds phpMyAdmin: whether it is installed, its address (a port of its own, 2083 by default,
with the panel's name and certificate), its release and PHP branch; it is installed, moved to another port or PHP
branch and removed here. Once it is installed, every database gets a "phpMyAdmin" button: it opens the database in a
new tab signed in — as a temporary MySQL account on that database only, for 8 hours or until you sign out; the link
works once, within a minute. A user keeps at most three such sessions per database (a fourth press ends the
oldest); deleting the database or the account ends them at once. The ordinary phpMyAdmin login takes a database
user's name and password.

![phpMyAdmin opened by the button of the alex_wordpress database: already signed in](img/phpmyadmin.webp)

## Mail

![Mail: services, ports, webmail and domains](img/mail.webp)

The state of postfix, dovecot and opendkim, the certificate, open ports (and ones taken
by a foreign daemon), Roundcube webmail, domains, mailboxes and aliases; mailboxes and
aliases can be shown for one domain. A domain's DNS button shows which MX, SPF, DKIM,
DMARC and PTR records to publish and checks them against public resolvers; what is worth
knowing about a record — an MX by another name that leads to this server, DMARC reports to
an address that does not exist here — is shown under it as a warning. A domain's row
has a new DKIM key, "send only", the lenient domain mode, switching off and deletion; a
mailbox's row has how much it takes on disk, editing of its name, quota (0 — no limit), password and state, a new
random password and deletion, optionally with the messages; an alias's row has editing of
its destinations.

An ordinary account that adds a domain, or turns its "send only" off, first gets a window
with the TXT record that shows the domain to be its own: the name and the value with
"Copy" buttons, and "Check again" for when DNS has the record
([06 §7](06-mail.md#7-commands)). An administrator needs no record.

The "Listen on localhost only" checkbox in the mail settings and in the install form is
for a server whose domains only send their mail: postfix and dovecot listen on 127.0.0.1
and ::1, no mail port is opened in the firewall, and the ports card says "localhost
only". While a domain receives mail here or a mailbox or alias exists, the panel refuses
and names what is in the way ([06 §8](06-mail.md#8-send-only-domain)).

![Mail, the "Mailboxes" tab: address, name, quota and disk usage](img/mail-boxes.webp)

An administrator installs the mail server, changes its settings,
applies the configuration again ("Apply now") and installs the webmail or reinstalls it
over itself — the Roundcube database with the users' contacts and settings stays. The
webmail goes into an account the panel makes for it alone; when it shares its account with
other sites, apps or a shell, the card says so, and its "Into its own account" button moves
it together with the contacts ([06 §10](06-mail.md#10-webmail)). If the
mail server runs on a self-signed certificate, the panel warns about it (on EL STARTTLS
on 587 does not work then — issue a certificate for the mail host name on the SSL page).
DKIM switched on in the settings after the mail server was installed without it works
once the mail server is installed again (`mp mail install`,
[06 §12](06-mail.md#12-limitations)). More in [06. Mail server](06-mail.md).

## Files

![File manager in a site directory](img/files.webp)

Files are opened as their owner: the panel sees in them exactly what the owner sees.
Upload (drag-and-drop too), new files and folders, renaming and moving to another path,
permissions, extraction of zip and tar (tar.gz), download, deletion — of several at once
as well — going to a path or to a site's directory, and a folder's size on request; a
symlink to a directory opens as a directory. A path for renaming and extraction works as
in a shell: without a leading `/` (`dir/new.php`, `../x.php`) it starts at the open
folder, with one at the home directory; it never goes above the home. Modification
times are in the browser's zone, as are the panel's other dates. A file of any size can be
downloaded and one of up to 10 GB uploaded; the panel's memory does not depend on the size.
Up to four transfers per account run at a time, and an administrator at work in an
account's files has four of their own: one more waits for a moment and then asks to try
again. A download paused in the browser for more than a minute is broken off. An uploaded file, or one saved in the editor, takes the place of the old one
only once it has come whole, and keeps its mode; a symlink stays a symlink: the file it
leads to is written. A download that breaks off shows as failed in the browser. An administrator picks the account, and on
a site's page the "Files" tab opens straight at its docroot.

![File editor on Monaco](img/editor.webp)

A text file opens in the VS Code editor (Monaco): highlighting for php, html, css, js,
sql, yaml and ini, find and replace, multiple cursors, folding, the command palette on F1.

## SSL

![SSL: the panel's certificate, the sites' certificates, other certificates and DNS providers](img/ssl.webp)

All the server's certificates on one administrator's page. The first card is "Key exchange
and certificate minimum" (`mp ssl policy`): the switches of post-quantum key exchange and of
the early renewal of weak certificates, and a badge per service — nginx (sites,
phpMyAdmin, webmail), SMTP, IMAP/POP3, the panel's port, SSH: "X25519MLKEM768" (the hybrid
first), "off", "unavailable: OpenSSL 3.0.13, comes with Ubuntu 26.04", "unavailable: the
server's own sshd settings" (an administrator's `KexAlgorithms`, which the panel leaves
alone), "not installed" or "refused" (the badge's tooltip and `mp doctor` say more; "refused:
restart nginx, then turn it on again" — nginx's master runs the older OpenSSL it was started
with; "refused: nginx does not take its configuration on reload" — the cause is not the list,
nginx's error log names it, and nginx must not be restarted before it is fixed; "not applied
yet" — the panel's list is not applied yet; "not reloaded" for SSH — the panel took its list
back and the reload of sshd after that failed, so sshd offers the panel's list until it is
reloaded); below the badges are the minimum
of ECDSA P-384 / RSA-3072 and how many certificates are below it: how many renew early, how
many renew within 30 days and how many are imported. Switching post-quantum
key exchange runs a job whose log shows on the page. Then comes the panel's own
certificate: self-signed, issued over ACME (HTTP-01 or DNS-01, an ECDSA P-384, RSA-3072 or
RSA-4096 key, staging if wanted) or imported; it can be renewed, or the self-signed one put back.
While the panel has only an address and no name, none can be issued — the name is set in
Settings. Below are the sites: which certificate serves their HTTPS and whether it covers
all of a site's names, the issuer and the expiry; a site's certificate is issued,
imported (a bought or corporate one, with its chain; the PEM is pasted as text or loaded
from a file) and renewed from its row. A Let's Encrypt certificate the panel then renews
itself, any other it does not: a new one goes in the same way, by import. "Other
certificates" are those served by neither the panel nor the sites, such as the mail
host's: they are ordered for any names — wildcards through DNS-01 — imported and deleted.
Every order form has the certificate authority: Let's Encrypt, its staging, or one added with
the "Certificate authority" button and the keys of a subscription (Sectigo and others: Server
URL, EAB MAC ID and EAB MAC key, which the panel checks at once); for names of their own also
another ACME directory by its address. A certificate already issued is ordered again where it
was unless another is chosen, a new one from the default. "Certificate authorities" show up at
the bottom once one is added: which certificates are renewed where and which is the default;
there the keys are changed, and one that renews nothing any more is deleted. Below are the DNS
providers for DNS-01: the fields are lego's variables for that provider, and the values
are stored encrypted and never shown again. "Renew all" orders new ACME certificates
right away; "Details" shows the names, the serial number, the validity, the certificate's
key (and the next order's, when it differs), the last attempt and what serves the
certificate. A certificate whose key is below the minimum is marked "below the minimum",
and an ACME one the panel reissues ahead of time also "early renewal pending"; one with less
than 30 days left "renews within 30 days with ECDSA P-384" (or RSA-3072): the ordinary
renewal takes it, with a key at the minimum.

![The "Certificate authority" form: the authority's address and the keys of the subscription](img/ssl-ca.webp)

## Jobs

![Jobs and the log of an OpenCart installation](img/jobs.webp)

Everything that changes the server goes through the job queue: installing packages,
applying sites, issuing certificates, backups. The list is filtered by status and by how
many of the latest jobs to show (up to 500), and a job beyond it is opened by its number.
A click opens the job's target, times, parameters and log — live while the job runs;
passwords, tokens and secrets in the parameters are not shown. A failed job stays in the
list with its error text. A job that has not started is cancelled with the "Cancel the job"
button in its details. An administrator sees every job, an account the ones it started.
Finished jobs are kept for 180 days; the settings change the term.

## Audit log

![The audit log with the "Sign-ins" filter: who signed in to the panel, from where and with what result](img/audit.webp)

Who signed in to the panel and from where (failed attempts too), who created tokens,
who changed what, whose requests to the local socket were refused. An administrator
sees everything, an account only its own entries. The entries of a removed account stay under
the name `<login>#<id>`: an administrator's filter by the login shows them too, a new account
with the same login does not see them. The filters are sign-ins, tokens,
refusals, the account (for an administrator), the start of the action (`auth.`,
`token.`, `site.`…) and the number of latest entries; a click on an account or an action
in the table filters by it, and a click on the details expands them. The same is
`mp audit`, and for incident reviews with files there is the `log.audit_file` file in
JSON lines (`/var/log/monopanel/audit.log` by default; an administrator sees under the
table which file it really is, or that the copy is off — `none`).

## Firewall

![Firewall: nftables rules and fail2ban](img/firewall.webp)

Firewall rules in nftables on top of a drop policy; SSH, 80, 443 and the panel port are
always open, and while mail, webmail and phpMyAdmin are installed, so are their ports (mail
25, 110, 143, 465, 587, 993, 995, 4190; webmail 2096; phpMyAdmin 2083), and udp/443 while a
site has HTTP/3: the page header names them all. Allow rules with a source are checked
before deny rules, so a port can be closed to everyone except your own network or VPN, and
the panel will not accept a rule that would lock you out; the rule table lists the rules in
the order the chain checks them. A rule is allow or deny, a protocol, a port or a range
(1–65535, N-M with N ≤ M), a source and a comment; it needs a port, a source or both — a rule
with neither would match every packet, and Add stays unavailable until then. A rule is
applied before it is stored: if nft refuses it or the table does not load, nothing
changes — not the rules, not the loaded table, not the file loaded when the server boots.
Rules that older versions accepted (a port above 65535, a reversed range, an allow with
neither port nor source, an allow from every address, 0.0.0.0/0 or ::/0, with no port) are
left out of the table: the page and `mp doctor` name them;
delete them and add what was meant again. The closed ports and whom they are open to are
shown as tags. The buttons at the top apply the firewall again, enable and disable it, and
if its nftables table is gone, had its rules changed by hand or was made with earlier rules
and ports, the page warns about it, and Apply brings the panel's rules back. While it is off, the header
says so, and if firewalld filters the server (EL), the page shows its zone, services and
ports: Enable stops it and replaces it with the panel's table, and Disable starts it again.
If nothing filters, the page says that too. Below are the fail2ban jails
and their bans; an address is unbanned with a click, and an address can also be banned or
unbanned by hand. A ban is a deny rule of the panel's firewall, so your own address cannot
be banned, nor loopback (which the chain accepts before any rule), nor an address an allow
rule with a source lets in whole: such allows are checked before every deny, and the address
would get in while listed as banned — delete that rule first. The same goes for a deny rule
with a source added in the form. A network an allow lets only a part of in (a network denied
around an explicit exception) can be banned or denied: its row in the table is marked with
the allows that let their part through. An allow from every address (0.0.0.0/0, ::/0) needs
a port, and a rule with a source and no port matches every protocol. fail2ban, if missing,
is installed from here too. Under them are the trusted addresses: fail2ban does not ban those (a manual
ban still blocks them), and other people's wrong passwords do not close the panel's sign-in
from them — the office and the administrators' addresses go there. The list is kept even
before fail2ban is installed.

## Services

![Services: the units the panel watches](img/services.webp)

The systemd units the panel watches — the agent, nginx, the Apache of every account with
sites in apache mode (`monopanel-apache@<login>`) and the php-fpm of these sites
(`monopanel-php<X.Y>-fpm@<login>`), the database server, the php-fpm of every installed PHP branch, memcached and Sphinx where they are installed, and the
accounts' Valkey instances — with their state, autostart and start time;
any other unit of the server opens by name (postfix, dovecot, fail2ban, a timer or a
socket).

![The monopanel-apache@alex.service unit — the Apache of the alex account: state, actions and the systemd journal](img/service.webp)

A unit has start, stop, restart, reload (re-read the configuration) and "Reload
or restart", and its autostart is enabled or disabled, like `mp service …`; its systemd
journal has the number of last lines, a text filter and a refresh every 5 seconds.
Before a stop the page says what will stop working: for nginx every site, for the
database server the databases, for `monopanel-api` and the agent the panel itself; the
page survives a restart of the panel and reconnects by itself. Stopping `monopanel-api`
leaves the port to its socket, `monopanel-api.socket`, and the next connection starts the
panel again; a restart of the socket itself is carried out as a stop of it and a restart
of the API. Stopping `monopanel-api.socket` itself leaves the API running on its copy of
the port, but once the API stops or crashes nothing holds the port: the diagnostics'
"api socket" line warns of it, and a restart of `monopanel-api` brings the socket back.
Instances of template units (modprobe@…, getty@…), targets, slices, devices
and scopes, as well as debug-shell, emergency, rescue, console-getty, the power units
(systemd-halt, -poweroff, -reboot, -kexec, -soft-reboot, -exit, -suspend, -hibernate,
-hybrid-sleep, -suspend-then-hibernate), systemd-sysext/confext and systemd-tmpfiles-*
only report their state: the agent takes no action on them; the accounts' Apaches
(`monopanel-apache@<login>`) and their php-fpm (`monopanel-php<X.Y>-fpm@<login>`) are the exception. The panel's own runs — its self-update,
`monopanel-update.service`, and the package manager, `monopanel-pkg-<run>.service` (they
open by name while they run; a stop would break a dpkg/rpm transaction off halfway) —
only report their state too, and a mount unit below the web root the agent never starts,
reloads or enables: such units are for `systemctl`. While the site log tree `sites/` is
not root's alone or not cleared, the agent refuses to start, restart or reload php-fpm,
nginx and Apache, and to install, upgrade or remove packages (PHP and stack installation
jobs fail with that reason); while the socket directory `/run/monopanel/php` is not root's
alone, it refuses the same for php-fpm and the packages. It says the agent should be
restarted, and a site log tree not cleared yet it tries to clear again before each such
action. The page shows an agent's refusal with its reason (the API answers 403, not 502).
The page is for administrators.

## Backups

![Backups: two restic repositories and the backup runs](img/backups.webp)

Backups go to restic repositories — a local directory, SFTP, S3, B2 or a REST server —
with a schedule (daily or weekly at a set time of the server's clock — its zone is shown
next to it, and the next run in the browser's time; a run missed while the server was off
happens once it is up; backing up the whole server, an account, a site or a database as a
run by hand does; the pencil button changes it, the retention and the storage's variables on an
existing repository: only the variables named, and `KEY=` with nothing after it removes its
own) or manual runs and retention by days, weeks and months — after each run, for each scope (server, account, site,
database) on its own and for this server's snapshots only; once the account, site or database a repository's schedule backs up is
deleted, the schedule is turned off (by hand; the scope stays, and a schedule is turned on again only with a scope the
panel has), and the audit log says so; the repository password is generated and shown once, and the S3, B2 and REST
credentials are stored encrypted.

![A repository's schedule: weekly, at a time of the server's clock, the example.com site](img/backups-schedule.webp)

A backup can be run for the whole server, an account, a site or a database; a snapshot is
restored alongside, into `/var/lib/monopanel-agent/restore/<snapshot>` (root's alone), or
in place after an explicit confirmation.

![Restoring a snapshot: "pick from the snapshot", two wp-content folders ticked](img/backups-restore.webp)

What to restore is chosen as for a backup: an account (its home and its databases), a
site, a database (in place its dump is loaded back as the database's own account) — the panel finds the paths and dumps
in the snapshot — or "pick from the snapshot": the snapshot opens a directory at a time,
and the directories or single files needed are ticked (in place: in the web root, the
panel's configuration, certificates, the ACME account and dumps); what the snapshot was taken of is preselected. A database dump ticked for an in-place
restore is loaded into its database and removed, as a restore of the database is; the copy
of the panel's database (`panel.db`) is restored aside only. Before an in-place restore the agent checks that the file system the files
go back to has room: the snapshot is first staged next to them, in a directory of the
agent's on that file system. When there is not enough, the job fails at once, saying how
much it takes and how much is free. A restore aside is checked for room too — in
`/var/lib/monopanel-agent/restore`, on its file system — and refused at once when it is
short: choose only the paths needed. A snapshot with device files, FIFOs, sockets or
set-user-ID / set-group-ID files in the paths chosen is restored neither in place nor
aside: the job fails at once, naming the first such file — choose the paths without it.
While an in-place restore runs, no shared folder is bound or unbound: a change of a
folder waits up to 30 seconds, then is refused — try it again once the restore is done.
Below is the history of runs, for all repositories or one, with their size and number of
files. A repository no run has gone to yet has no snapshots: its first run creates it. A
repository can be forgotten: the panel stops writing to it, forgets its password and
removes its own local restic cache of it, and the snapshots in it stay — they can be read
again by adding the repository back with the same password.

restic runs in a sandbox ([01 §7](01-architecture.md#7-security)). A run in which restic
could not read some files (exit code 3: a file vanished during the backup or the sandbox
refused it) is marked `partial`: the snapshot is there and restores, and below the status
are how many paths it lacks and which. So is a run that could not dump a database, or a
damaged table of one, and one from which the agent left out what would have kept the backup
from ever ending: files of holes, thousands of hard links, a home that grows while it is read
([01 §7](01-architecture.md#7-security)). When it is a database, a table or a whole home that
the snapshot lacks, the job fails, although everything else is saved. In the list of snapshots
one that lacks something says "without: …", and so does the restore dialog: it cannot bring that back,
take an earlier one. For SFTP, root's key and the server's entry in
`/root/.ssh/known_hosts` are set up beforehand
(`ssh-keyscan -H <host> >> /root/.ssh/known_hosts`): the agent has `/root` read-only, and
ssh refuses an unknown host key. S3/B2/REST credentials go in the target's variables, and
a private CA for a REST server goes into the system store (`update-ca-certificates` /
`update-ca-trust`): root's own files such as `~/.aws/credentials` are out of the
sandbox's reach, and the file `RESTIC_CACERT` or `RESTIC_TLS_CLIENT_CERT` names has to lie
where only root writes and to hold certificates (a directory in `/etc/ssl/certs` will do, in
`/etc/pki/tls/certs` on Enterprise Linux); a run with another one is refused, and `mp doctor`
names such a target with the commands that mend it. A local repository is a
directory of restic's own (such as `/var/backups/monopanel`): the agent refuses one that
holds other files too, and the panel registers none with a space in its path, in the
system's directories (`/run`, `/etc`, `/root` …), in the web root or the web root itself. When `mp doctor` says a backup follows the symlinks in the trees
it saves, or that restic reads `resolv.conf` by inode, the agent is not allowed to mount
(usually a container's profile): a server backup is then guarded by Landlock alone, and a
remote repository loses DNS if the host replaces `resolv.conf` during a backup. On Oracle
Linux's UEK, which has Landlock built in but not enabled, the line says how to turn it
on. If `mp doctor` says "restic does not start in its sandbox", backups fail with that
same error: the line names what the sandbox kept from restic — report it to the panel's
developers and upgrade the panel once a release fixes it. The dashboard's diagnostics
block counts it as a failure. "restic took too long to start in its sandbox" is a
warning: the test did not finish within 30 seconds, as on a host too busy at that moment;
the agent runs it again 10 minutes later, and if it keeps timing out, backups hang the
same way — the line says what to look at.

## Migration

![Migration: moving an account here from FASTPANEL](img/migrate.webp)

Moving an account between servers, an administrator's page; how it works is in
[07. Migration between panels](07-migration.md). The "Hand an account over" tab is for
the old MonoPanel: the account, a lifetime from 1 to 168 hours, your current password,
"Issue a token". The
panel shows its address, the account, the token (once) and a ready `mp migrate plan …`
command, and below, the migration tokens this administrator has issued: when, until when
each is valid, and whether the new panel has used it yet; revoke the token as soon as the
move is over.

![Migration, the "Hand an account over" tab: issuing a token and the token issued for maria](img/migrate-grant.webp)

The "Move an account here" tab is for the new server. The source is another MonoPanel
(the address, the account and the token; an `mp migrate plan …` line pasted into the
address field fills in the address and the account), FASTPANEL or BitrixVM (ssh as root: a password,
a private key or both, and for BitrixVM the domain of the main site), and, if needed,
another login here. For a sign-in with a password the page first shows the fingerprint of
the ssh host key the old server answered with, and the command that prints it there: the
password goes out only after "It is the same, continue", and from then on the move deals
with that key alone. "Check" shows the dry run and changes nothing: what stands in the way
— with a link to where it is fixed — warnings, the source's notes, the fingerprint of its
ssh host key, the sites (their own nginx directives behind the "own nginx" button: the
panel will not apply them but keep them for review), databases (each with the site it
will go with here), mail, certificates, the
whole crontab that will move, app services and Valkey. "Move the account" queues the job,
and once it is done the page gives `curl --resolve` and `hosts` lines for checking the
sites before the DNS switch; for an account from a foreign panel it reminds you to set a
password for signing in to the panel, and it says so when the account arrived suspended or
had 2FA, which does not move.

## Console

![Console: the output of mp site list](img/console.webp)

`mp` commands as the administrator, with the output arriving as the command runs: the
same binary and the same commands as over SSH, buttons for frequent commands, a history
and an "Abort" button. Every command gets a one-time token that lives while it runs, 30
minutes at most and no longer than the session it was started from: after a sign-out, a
password change in another session, a password reset or a suspension the command is stopped
(a job it queued goes on); it receives the panel's address and the token through the environment,
and passwords and tokens typed in the line on stdin, not on its command line; the audit
log and the command's echo hide their values. The binary's service roles (`api`,
`agent`, `helper`, `fsop`, `update-run`, `app-exec`, `sandbox-exec`), `setup`, `update trust` and
whatever reads or writes files on the server (`files get|put`, `ssl import`,
`ssl panel import`, `site nginx --set`, `migrate --key`) are not available in the
console — the panel's pages do the same.

## Users

![Panel users](img/users.webp)

A panel account is a unix user with its own home directory: SFTP (chroot) or SSH access,
cron jobs (added, edited in place and switched off) and app services — background applications such as a bot or a Node or Python
backend under systemd, with a journal, details and editing in place. The panel and SFTP
share one password; it can be generated, and changing it ends the account's browser
sessions — its API tokens keep working; one's own password is changed with the current one.
The login, blanks, one character repeated and the most common passwords are not taken as a
new password. A new account takes a login, a password, an
e-mail, a role, a quota (only stored so far) and SSH access. An account's row has its card
(e-mail, UID, home directory, 2FA reset), the password, switching SFTP ↔ shell, cron, app
services, Valkey, shared folders, API tokens, suspension (sign-in to the panel is closed
and the sessions end, while SFTP/SSH, sites, databases and cron keep working) and
deletion, which asks you to type the login. The "Cron", "App services" and "Valkey" tabs
show the same for all accounts at once. Deleting an account also removes its sites,
databases, mail domains with their mailboxes, cron, app services, Valkey instances and
certificates, and with the box ticked its home directory with all the files too. The mail
of the account's domains (`/var/mail/monopanel/<domain>`) and their DKIM keys are not in
the home and go without the box as well: the domain they were received for is gone. Keep
the mail you need before the deletion — a backup of the whole server takes the mailboxes too.

![The shared folders of the maria account: the uploads folder of example.com, the SFTP entry point](img/shares.webp)

The "folders" button is for shared folders: a folder of another account's site,
bind-mounted into this account's home (for an account with a shell in
`/var/www/.shares/<login>`, with a symlink in the home; the "In the home" column shows the
path in the home). The guest sees it after signing in over SFTP and
nothing else, both accounts and the web server read and write the files, and the "no
PHP" box stops the site from executing scripts uploaded there. The "entry point" box (and the
"entry point" button in the table) makes the SFTP session start right inside the folder
instead of the home. That is how a contractor or an exchange service gets one folder of a
site without getting the account. The panel's agent binds the folders, after a reboot at
the panel's start. The table shows whether a folder is mounted; one the agent refused to
bind (its owner swapped it for a symlink, the guest or the owner is in a system group)
shows as not mounted, with why: once that is fixed, "Fix files" on the site
(`mp site fix`) or the panel's next start binds it ([10](10-shared-folders.md)). A folder
with the "no PHP" box is mounted once the site is applied and nginx has the denial; until
then it "waits for the site", and the PHP column says "not denied yet".

![The account's Valkey: instances for the cache and for PHP sessions](img/valkey.webp)

The valkey button opens the account's two Valkey instances — one for the cache and one for
PHP sessions. Each runs as the account with a memory limit and listens only on its own
unix socket: the path and a hint on how to connect phpredis or WordPress are shown right
there. An account gives an instance at most an eighth of the server's memory, an
administrator gives more after a confirmation (0.9.18). A site moves its sessions to Valkey in its own settings — the "PHP sessions" field.

## Account

![The alex account seen by the account itself: its card and tabs](img/account.webp)

Instead of "Users", an ordinary account sees the "Account" page — its own things and
nothing else. At the top is its card: login, role, access (SFTP or SSH), e-mail (which it
can change), UID, home directory and the password change, which takes the current password
(its other browser sessions end, this one stays). Below are the "Cron", "App services" and "Valkey" tabs with the same
actions as an administrator has, but for itself only, "Shared folders" — folders of other
accounts' sites given to this one (an administrator gives and takes them) — and "API
tokens". Two-factor authentication is in "Settings".

## Settings

![Settings: theme, language, 2FA, API tokens and the Panel card](img/settings.webp)

Theme and language, two-factor authentication with a QR code for the authenticator app
(and the key for typing it in by hand) — it is switched on and off only with the account's
password, and set up anew only after switching it off — and API tokens for the CLI and
integrations: name, lifetime, labels and your current password (the session ends, the token
stays). After several wrong passwords the form says how long to wait. An administrator also has the "Panel" card: the panel's name
(`web.hostname`), address and port (`web.listen`), how many jobs run at once
(`jobs.workers`), for how many days finished jobs and the audit log are kept
(`jobs.keep_days`, `log.audit_keep_days`; 0 is for ever), and the log level and format
(`log.level`, `log.format`) from `config.yaml`. They take effect when `monopanel-api`
restarts, which can be done right away; if the panel's address changes, the page shows the
new one beforehand, together with the command root runs to put the old value back. A name an ordinary account has (a
site, an alias, a mail domain) is taken only once that is confirmed, and so is the mail
server's on the Mail page. When
the address changes, the restart also moves `monopanel-api.socket`, which holds the
panel's port while the API restarts.

![Settings: the panel update, webhooks, trusted proxies and the daily upgrade of the stack](img/settings-update.webp)

Below are the panel update (check,
install the new or any other version, repository, channel, token, schedule and automatic
installation; the token stays with its repository and API address and goes when either
changes; the release signing key is changed only on the server, `mp update trust`;
when an install rolled back while the package database lists that version already, the
card says that updating to it installs it once more — the panel does not retry it on its
own; when a template override that does not fit the new version kept it from being
installed, the card names the override and why and offers "Install anyway" — what that
template configures then fails to apply until the override is ported),
webhooks signed with HMAC-SHA256 with a test delivery (a password and a token in the
address show as `***`), trusted proxies for the visitor's
real address (Cloudflare's networks are built in), the "Daily upgrade of nginx, PHP and
Apache" card (on or off, the hour in server time, when it runs next and how the last run
ended: what was upgraded, or the error in one line, all of it in the job whose number is
shown there; the database server is not upgraded this way),
the SELinux mode on EL, and the list of configuration templates — which of them are
overridden by files in `/etc/monopanel/templates/` and whether the overrides fit this version
(the "This version" column: ok, base unknown, base changed, does not fit — with the reason).
The overrides change on the server only: `mp config templates copy`, `diff` and `rm`
([01](01-architecture.md)).

## How to retake the screenshots

The screenshots are taken from a real panel on a [testbed](08-testbed.md) machine filled
with sample data: `scripts/screenshots/seed.sh` first installs the system updates
(otherwise unattended-upgrades would restart services in the middle of it), then the
latest release with the same command as in the README, brings up the stack and creates
accounts, sites with WordPress and OpenCart, databases and phpMyAdmin, cron, a shared
folder, mail with webmail, the firewall with bans, tokens, a webhook, a migration token,
two backup repositories with snapshots, visits to a site for its logs and sign-ins to the
panel for the audit log, on example.com and example.org. The
addresses of the sites and of the "visitor" come from the ranges reserved for
documentation (203.0.113.0/24, 2001:db8::/32), and the certificates are signed by an
"Example Corp" CA of its own: Let's Encrypt will not issue one for example.com. Run again
after a failure, it finishes what is missing and does not repeat what is done — nothing is
written to the panel's audit log twice. `scripts/screenshots/capture.mjs` opens the panel
in headless Chrome with a temporary API token and captures every page in the light and
the dark theme: with the Russian interface into `docs/img/`, with the English one into
`docs/en/img/` for the English documentation. Both languages are taken in one run, shot by
shot, so they share the capture tokens and the traces the shots themselves leave (the
phpMyAdmin sign-in); `--lang ru` or `--lang en` takes one. Dialogs and tabs are opened before a
screenshot by its step — by the button labels from the interface's dictionaries — and the
"Account" page is taken with an ordinary account's token. With `--ssh` the browser reaches
the panel through an ssh tunnel from the machine itself, and the audit log records its
address as 203.0.113.10, not the testbed's.

```bash
make testbed-reset VM=ubuntu2404
ssh mp-ubuntu2404 sh -s < scripts/screenshots/seed.sh
node scripts/screenshots/capture.mjs --ssh mp-ubuntu2404            # all pages, ru and en
node scripts/screenshots/capture.mjs --ssh mp-ubuntu2404 jobs       # just one
node scripts/screenshots/capture.mjs --lang en --ssh mp-ubuntu2404  # English only
```

Without the testbed the same is done on your own workstation: `scripts/screenshots/kvm.sh`
(`make shots-vm ARGS=…`) creates a KVM machine through libvirt with Ubuntu 24.04 from the
official cloud image, fills it with the same `seed.sh` and leaves the disk snapshots `clean`
and `seeded` — going back to the filled machine takes half a minute. `kvm.sh browser` opens
the panel in a separate Chrome window under the name panel.example.com. For step-by-step
guides `capture.mjs` has `--out <dir>` — the screenshots go into a directory of your own
instead of the documentation — and `--shots <file.mjs>` — a shot list of your own: chains
of steps on one page, a red frame with an arrow at the button in question and a screenshot
cut to an area (`capture.mjs` itself says how the list is made). The settings and the other
commands of `kvm.sh` are at the top of the script.

```bash
scripts/screenshots/kvm.sh up        # the image, the machine mp-shots, the snapshot clean
scripts/screenshots/kvm.sh seed      # the data, the snapshot seeded
node scripts/screenshots/capture.mjs --out ~/shots --lang ru --ssh mp-shots sites
scripts/screenshots/kvm.sh reset     # back to seeded
```

Next to each screenshot lies its dark variant (`<name>.dark.webp`): the documentation site
shows the one that matches the selected theme, GitHub shows the light one. phpMyAdmin has
no dark theme, so its screenshot is the only one.
