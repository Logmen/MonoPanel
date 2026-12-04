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

# The foreign sources keep certificates the panel cannot order again — on
# FASTPANEL a self-signed one (RSA-2048, fastpanel-rows.py) and the Let's
# Encrypt one sources.sh issued for it under 0.9.15 (P-256) — and a move
# brings them as they are: as imported certificates, never refused for their
# key, so that no site arrives without its certificate. The doctor (0.9.16
# on) names those below the minimum of ECDSA P-384 / RSA-3072. Only on the
# targets of full-run.sh's sources stage, and only when every certificate
# below the minimum is an imported one: one the panel orders itself and
# still below it fails the run.
expect '^(rocky9|debian13|ubuntu2404) [^ ]+ deploy ' 'certificate minimum' '^[0-9]+ below ECDSA P-384 / RSA-3072: [0-9]+ imported: import one with a stronger key \(mp ssl import\)$' "certificates of a foreign source, migrated as they are (sources.sh): imported, never refused for their key; the doctor names those below the minimum"
