# shellcheck shell=bash
# The warnings `mp doctor` may give on the testbed, and why. Everything else
# fails a run: full-run.sh's doctor stage and checks.sh (testbed.sh checks,
# the matrix, testbed.sh upgrade) source this file and count any warning it
# does not list as a failure. Not executable on its own; each line is
#
#   expect <where> <check> <detail> <why>
#
#   where   an extended regex on "<vm> <kernel release> <context> mail=<mail>":
#           context is deploy (a fresh deploy of this build, as the matrix
#           makes) or upgrade (the package upgrade from the previous release);
#           mail is installed when the panel's mail server is (mp mail
#           status), none when it is not
#   check   the name of the doctor's check, exactly as it prints it
#   detail  an extended regex on the check's detail
#   why     one line for the logs: what the host lacks and where that is told
#
# A rule says what is known, not what is fine: when the host gets what it
# lacked, checks.sh says the rule can go.

# Oracle Linux 9 and 10 boot the Unbreakable Enterprise Kernel, which has
# Landlock built in but not in its lsm= list (landlock: operation not
# supported): the agent runs restic without its Landlock sandbox, and a
# repository directory that holds other files is not refused, or only after
# restic init wrote into it. What else that leaves open (a backup that
# follows an account's symlinks, unless the agent reads the trees in its
# view without symlinks) the doctor's detail says. The verdict of restic's
# self-test in its sandbox — a failure, or a warning that it took too long
# to start — comes before that in the detail: this rule never covers it.
expect 'el[0-9]+uek' 'restic sandbox' '^no Landlock' "UEK boots without landlock in lsm=: restic runs without its Landlock sandbox (grubby --update-kernel=ALL --args=lsm=<the list>,landlock, or boot the Red Hat compatible kernel)"

# A testbed VM gets nginx, PHP, the database and (Debian, Ubuntu) Apache,
# but a mail server only where a run installs one (TB_EXTRA=mail, a
# migration that brings mailboxes): elsewhere no MTA provides
# /usr/sbin/sendmail, and the doctor (0.9.14 on) says that the PHP sites'
# mail() fails quietly. Only without the panel's mail server: with it,
# postfix brings sendmail, and the same warning is a failure.
expect ' mail=none$' 'sendmail' '^PHP sites send mail through /usr/sbin/sendmail, which is not there' "no mail server on this VM (mp mail install brings postfix and its sendmail): PHP's mail() has nothing to hand mail to"

# Up to 0.9.16 every PHP branch came with APCu switched on, and its cache is
# common to all accounts of the branch. A new branch no longer gets it, but an
# upgrade does not switch it off where it is on: a site may rely on it. The
# doctor names it once sites of two accounts are on the branch, as the checks'
# are. Only after an upgrade: on a fresh deploy the same line is a failure.
expect ' upgrade ' 'php shared cache' ': PHP [0-9.]+ apcu, [0-9]+ accounts' "APCu came switched on with the PHP branches of 0.9.16 and an upgrade leaves it (mp php ext disable <version> apcu)"

# The upgrade stage gives the previous release no Cloudflare token (testbed.sh,
# upgrade_one): the panel stays on the self-signed certificate it starts with,
# and its mail server shows clients the same one. Only there: a deploy of this
# build gets a certificate of Let's Encrypt, and then the line is a failure.
expect ' upgrade mail=installed$' 'mail' ' presents a self-signed certificate: mail clients complain about it; ' "the upgrade stage leaves the panel, and so its mail, on the self-signed certificate it starts with"

# No rule for a certificate that a migration from a foreign source brings
# along and that nears its end ("certificate wp.fastpanel… expires …" on the
# FASTPANEL target): it is the source's Let's Encrypt certificate, issued
# once when sources.sh seeded the source and imported as it is, and the
# doctor is right to say that it runs out — an imported certificate the
# panel does not renew is exactly what it has to name. A rule would only put
# the day off: once it has run out while a site serves it, the doctor fails
# the line ([FAIL] … expired …), and no rule here can allow a failure. The
# cure is at the source: sources.sh renew fastpanel gives it a new
# certificate in place (a new seed stops at the rows already there), before
# it has two weeks left.

# The FASTPANEL source serves the Let's Encrypt certificate sources.sh
# issued for its wp. site through a MonoPanel VM (DNS-01); issued under
# 0.9.15, its key is P-256. A move takes it as Let's Encrypt's with
# auto-renew (migrate_fastpanel.go; the source's self-signed certificates
# stay behind, certificateFromPEM), so on the target it is one the panel
# renews ahead of time, and the doctor (0.9.16 on) counts it below the
# minimum of ECDSA P-384 / RSA-3072 until then. Its name points at the
# source VM, not at the target: the early renewal waits a week at a time
# (no order and no job, earlyDNSWait), and the line stays. Only on the
# FASTPANEL target of full-run.sh's sources stage, and only in that form:
# an imported certificate below the minimum, or one without auto-renew,
# still fails the run, and so does the line once the certificate is within
# 30 days of its end ("renew within 30 days with …": the ordinary renewal
# takes it then, and its failure is one). The cure is at the source:
# sources.sh renew fastpanel <a VM with 0.9.16 or later> gives it a P-384
# certificate (a new record there orders ec384), and then checks.sh says
# this rule can go.
expect '^rocky9 [^ ]+ deploy ' 'certificate minimum' '^[0-9]+ below ECDSA P-384 / RSA-3072: [0-9]+ renewed ahead of time by the panel, a few a day( \([0-9]+ not renewed on the last try, which waits a week: mp ssl list says why\))?$' "the FASTPANEL source's Let's Encrypt certificate (P-256, sources.sh under 0.9.15) migrated with auto-renew: renewed early once its name points here, which on the testbed it never does (sources.sh renew fastpanel from a 0.9.16 VM makes it P-384)"
