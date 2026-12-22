package setup

import (
	"strings"

	"monopanel/internal/osprofile"
)

// accountFPMUnitText is the php-fpm an account has of its own on the PHP
// branch {branch}, monopanel-php<branch>-fpm@<login>.service
// (osprofile.OfAccount), which the API enables and starts through the agent.
// It stands beside the unit of the branch's package, php<branch>-fpm.service
// (Debian, Ubuntu), and runs the same binary with the same php.ini, on the
// account's php-fpm.conf.
//
// It follows that unit in everything that happens to it, whoever does it:
// a restart — the package's scripts after an upgrade, a module enabled —, a
// stop and a reload go on to it, and a start of the branch starts it again
// after a stop (WantedBy). Those restarts come in bursts, so systemd's start
// limit is off; RestartSec keeps a master that fails from spinning. The
// fences are those of the package's unit, no more: sites that ran under it
// run the same here (sendmail's set-gid helper among what they start).
//
// A stop and a restart end the requests that run at once, as those of the
// package's unit do; a reload lets them finish (process_control_timeout, 30 s
// in the panel's file), and the panel waits for them before it stops one that
// is no longer needed (Server.waitSocketIdle).
const accountFPMUnitText = `[Unit]
Description=PHP {branch} of the account %i, a php-fpm of its own (MonoPanel)
Documentation=man:php-fpm{branch}(8)
After=network.target
# Whatever restarts, stops or reloads the PHP branch does it to this php-fpm
# too: an upgrade of its packages, a module switched on, an administrator.
PartOf=php{branch}-fpm.service
ReloadPropagatedFrom=php{branch}-fpm.service
# The packages' scripts restart the branch several times in a row.
StartLimitIntervalSec=0
# MonoPanel writes the configuration of an account whose sites need a php-fpm
# of their own; without it there is nothing to start.
ConditionPathExists=/etc/php/{branch}/fpm/monopanel/%i/php-fpm.conf

[Service]
Type=notify
ExecStart=/usr/sbin/php-fpm{branch} --nodaemonize --fpm-config /etc/php/{branch}/fpm/monopanel/%i/php-fpm.conf
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
RestartSec=2
# As in the unit of the branch's package.
ProtectSystem=full
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
RestrictNamespaces=yes

[Install]
WantedBy=multi-user.target php{branch}-fpm.service
`

// accountFPMUnit is the template of one branch.
func accountFPMUnit(version string) string {
	return strings.ReplaceAll(accountFPMUnitText, "{branch}", version)
}

// accountFPMUnits are the templates of every branch the panel knows.
func accountFPMUnits() []panelUnit {
	var out []panelUnit
	for _, v := range osprofile.FPMAccountVersions() {
		out = append(out, panelUnit{osprofile.FPMAccountTemplate(v), accountFPMUnit(v), false})
	}
	return out
}
