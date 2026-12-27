package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"monopanel/internal/config"
	"monopanel/internal/osprofile"
	"monopanel/internal/phpmyadmin"
)

// planCrontab: a client's crontab is replaced from stdin (internal/api/
// ops_cron.go) or removed with the account (ops_users_delete.go). Only the
// panel's clients: crontab -u root is a root shell on the next minute.
func (s *Server) planCrontab(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	var login string
	switch {
	case len(c.args) == 3 && c.args[0] == "-u" && c.args[2] == "-":
		login = c.args[1]
	case len(c.args) == 3 && c.args[0] == "-r" && c.args[1] == "-u":
		login = c.args[2]
	default:
		return nil, refuseArgs("crontab", c.args, "the panel only installs (-u <login> -) or removes (-r -u <login>) a client's crontab")
	}
	if _, err := s.panelAccount(login); err != nil {
		if err == errNoAccount {
			return nil, notAllowed("the crontab of "+login, "there is no such account")
		}
		return nil, err
	}
	return &toolPlan{args: c.args}, nil
}

// planDu: the size of a home or of a mail domain before a migration
// (internal/api/ops_migrate.go duBytes, which reads the number only), of a
// mailbox's Maildir (ops_mail_api.go maildirBytes) and of a site's tree,
// measured in the background at the idle priority (site_sizes.go). du
// resolves the directories on the way to its argument itself, and a symlink
// an account left in its home would have it measure /root: the agent opens
// the directory without following one and hands it over as fd 3
// (--dereference-args follows that argument alone, nothing below it).
func (s *Server) planDu(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	if len(c.args) != 2 || c.args[0] != "-sb" {
		return nil, refuseArgs("du", c.args, "the panel only asks du -sb <directory>")
	}
	dir := c.args[1]
	if !cleanAbs(dir) || !(below(dir, s.cfg.WWWRoot) || below(dir, mailStore)) || s.inRestoreArea(dir) {
		return nil, notAllowed("du of "+dir, "only the accounts' homes and the mail store are measured")
	}
	root := s.cfg.WWWRoot
	if below(dir, mailStore) {
		root = mailStore
	}
	fd, err := openDirBelow(root, dir, false, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &Error{Status: http.StatusNotFound, Message: "du: " + err.Error()}
	}
	if err != nil {
		return nil, notAllowed("du of "+dir, err.Error())
	}
	args := []string{"-sb", "--dereference-args", "/proc/self/fd/3"}
	if c.idle {
		// A site's tree, measured every hour for as long as half an hour:
		// another file system mounted inside it (a second disk, NFS, where
		// the idle I/O class means nothing) is not the site's disk, and
		// walking it would not be done at idle priority. A bind mount of a
		// directory of the same file system is the same disk and counts.
		args = []string{"-sb", "--one-file-system", "--dereference-args", "/proc/self/fd/3"}
	}
	return &toolPlan{args: args, files: []*os.File{fdFile(fd, dir)}, idle: c.idle}, nil
}

var (
	phpModuleRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,63}$`)
)

// planPHPMod: phpenmod/phpdismod -v <branch> <module> switch an extension on
// Debian (internal/api/ops_php_ext.go).
func (s *Server) planPHPMod(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	if len(c.args) != 3 || c.args[0] != "-v" || !osprofile.ValidPHPVersion(c.args[1]) || !phpModuleRe.MatchString(c.args[2]) {
		return nil, refuseArgs(c.name, c.args, "the panel only runs "+c.name+" -v <branch> <module>")
	}
	return &toolPlan{args: c.args}, nil
}

// planSSHD: sshd -T prints the effective configuration: the firewall reads
// the ports from it (internal/api/ops_firewall.go), the doctor the key
// exchange (internal/api/tls_policy.go). -f, -o, -D, -d are a
// root sshd of the caller's configuration.
func (s *Server) planSSHD(c *toolCall) (*toolPlan, error) {
	plan, err := exactShapes(c, []string{"-T"})
	if err != nil {
		return nil, err
	}
	// sshd -T needs the privilege separation directory as sshd -t does
	// (prepareValidator). Where ssh is socket activated (Ubuntu 24.04 and
	// later) ssh.service, which makes it, runs only from the first
	// connection on: after a boot or an upgrade of openssh-server the
	// doctor's key exchange line would report the directory instead.
	plan.prepare = s.prepareSSHDRunDir
	return plan, nil
}

var journalUnitRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:\\-]*\.(service|socket|device|mount|automount|swap|target|path|timer|slice|scope)$`)

// planJournalctl: the journal of a unit (internal/api/metrics.go system
// logs, ops_apps.go app logs). Reading any unit's journal is an
// administrator's feature; --file, -D, --vacuum-*, --flush, --rotate and
// --setup-keys are not reading a unit's journal.
func (s *Server) planJournalctl(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	if len(a) == 7 && a[0] == "-u" && journalUnitRe.MatchString(a[1]) && a[2] == "-n" && a[4] == "--no-pager" && a[5] == "-o" && a[6] == "short-iso" {
		if n, err := strconv.Atoi(a[3]); err == nil && n >= 1 && n <= 5000 && strconv.Itoa(n) == a[3] {
			return &toolPlan{args: a}, nil
		}
	}
	return nil, refuseArgs("journalctl", a, "the panel only reads a unit's journal: -u <unit> -n <1..5000> --no-pager -o short-iso")
}

var (
	dnfRepoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
	// pkgNameRe is a package name: no path, no URL, no option, no version
	// pin. rpm and deb names alike start with a letter or digit.
	pkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+._:~-]*$`)
)

// validPkgName accepts a package name, not a file: dnf and apt take a name
// ending in .rpm or .deb for a local package.
func validPkgName(p string) bool {
	return pkgNameRe.MatchString(p) && !strings.HasSuffix(p, ".rpm") && !strings.HasSuffix(p, ".deb")
}

// planDnf: the mail installation looks for CodeReady Builder and, when the
// packages need it, installs them with that repository on for one
// transaction (internal/api/ops_mail_install.go crbRepo,
// installMailPackagesEL). --setopt, --nogpgcheck, -c, --repofrompath and
// local or remote packages are not among them.
func (s *Server) planDnf(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	if s.profile.Family() != osprofile.FamilyRHEL {
		return nil, notAllowed("dnf", "this is not an EL host")
	}
	a := c.args
	if equalArgs(a, []string{"-q", "repolist", "--all"}) || equalArgs(a, []string{"-q", "-C", "repolist", "--all"}) {
		return &toolPlan{args: a}, nil
	}
	if len(a) >= 4 && a[0] == "-y" && a[1] == "install" && strings.HasPrefix(a[2], "--enablerepo=") {
		repo := strings.TrimPrefix(a[2], "--enablerepo=")
		lower := strings.ToLower(repo)
		if !dnfRepoRe.MatchString(repo) || !(lower == "crb" || strings.Contains(lower, "codeready")) {
			return nil, notAllowed("dnf --enablerepo="+repo, "only CodeReady Builder is switched on for a transaction")
		}
		for _, p := range a[3:] {
			if !validPkgName(p) {
				return nil, notAllowed("the package "+p, "only package names are installed, no files, URLs or options")
			}
		}
		if err := validRunID(c.run); err != nil {
			return nil, err
		}
		run := c.run
		// As /v1/pkg install: the scriptlets of what it upgrades on the
		// way restart php-fpm and nginx, and the transaction runs on to its
		// end in a unit of its own, whatever becomes of the request or the
		// agent (pkg_unit.go).
		return &toolPlan{args: a, wrap: func(ctx context.Context, _ toolRun, out io.Writer) (int, error) {
			if err := s.vetPackageScripts(ctx, "install"); err != nil {
				return 0, err
			}
			return s.runPkgTool(ctx, run, append([]string{"dnf"}, a...), out)
		}}, nil
	}
	return nil, refuseArgs("dnf", a, "not a form the panel uses")
}

// validRunID refuses the name of a run the caller did not get from
// newRunID; none is fine, the agent picks one then.
func validRunID(run string) error {
	if run != "" && !runIDRe.MatchString(run) {
		return &Error{Status: http.StatusBadRequest, Message: "invalid run id " + strconv.Quote(run)}
	}
	return nil
}

// planPerconaRelease: the Percona repository for Percona Server 8.4
// (internal/api/ops_db.go). It is a script that runs the package manager —
// apt-get update, dnf module disable —, so it runs as that does: in a run's
// unit, one at a time with the others, from the chosen server of the
// repository (repo_server.go).
func (s *Server) planPerconaRelease(c *toolCall) (*toolPlan, error) {
	plan, err := exactShapes(c, []string{"setup", "ps-84-lts"})
	if err != nil {
		return nil, err
	}
	if err := validRunID(c.run); err != nil {
		return nil, err
	}
	run, argv := c.run, append([]string{c.name}, plan.args...)
	plan.wrap = func(ctx context.Context, _ toolRun, out io.Writer) (int, error) {
		return s.runPkgTool(ctx, run, argv, out)
	}
	return plan, nil
}

var jailRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// planFail2banClient: the jails' state and unbanning an address
// (internal/api/ops_firewall.go). set <jail> action…, addaction, -c and
// the like make fail2ban (root) run a command of the caller's choosing.
func (s *Server) planFail2banClient(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	switch {
	case equalArgs(a, []string{"status"}):
	case len(a) == 2 && a[0] == "status" && jailRe.MatchString(a[1]):
	case len(a) == 2 && a[0] == "unban" && validAddress(a[1]):
	default:
		return nil, refuseArgs("fail2ban-client", a, "the panel only asks status, status <jail> and unban <address>")
	}
	return &toolPlan{args: a}, nil
}

// validAddress accepts an IP address or a network in CIDR notation.
func validAddress(v string) bool {
	if net.ParseIP(v) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(v)
	return err == nil
}

// nftRulesPath is the panel's nftables table (internal/api/ops_firewall.go).
const nftRulesPath = "/etc/nftables.d/monopanel.nft"

// planNft: check and load the panel's table, list it, delete it
// (internal/api/ops_firewall.go).
func (s *Server) planNft(c *toolCall) (*toolPlan, error) {
	return exactShapes(c,
		[]string{"-c", "-f", nftRulesPath},
		[]string{"-f", nftRulesPath},
		[]string{"list", "table", "inet", "monopanel"},
		[]string{"delete", "table", "inet", "monopanel"},
	)
}

var (
	firewalldPortRe   = regexp.MustCompile(`^--add-port=([0-9]{1,5})/(tcp|udp)$`)
	firewalldQueryRe  = regexp.MustCompile(`^--query-port=([0-9]{1,5})/(tcp|udp)$`)
	firewalldRemoveRe = regexp.MustCompile(`^--remove-port=([0-9]{1,5})/tcp$`)
)

// firewalldMailPorts are the TCP ports of the mail protocols the panel opens
// in firewalld (internal/api ops_mail_install.go mailPorts) and closes there
// again: when mail listens on localhost only, nothing outside may reach them.
// Neither SSH nor the panel's own port is among them by default, and the API
// leaves out a port either listens on. Any other TCP port it closes one at a
// time, and only while firewalldClosable lets it.
var firewalldMailPorts = map[string]bool{
	"25": true, "110": true, "143": true, "465": true, "587": true, "993": true, "995": true, "4190": true,
}

// firewalldServicePortMin is where the ports begin that the panel closes once
// nothing of its own is on them: from here on any account of the host may
// listen, and be reached at the panel's name where the port is still open.
const firewalldServicePortMin = 1024

// firewalldClosable refuses to close the ports an administrator comes in by:
// one sshd answers on — all of them while sshd's are not known — and the one
// config.yaml gives the panel.
func (s *Server) firewalldClosable(port int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ssh, err := s.sshPorts(ctx, nil)
	switch {
	case err != nil:
		return err
	case ssh.Error != "":
		return fmt.Errorf("port %d stays open: which port sshd answers on is not known (%s)", port, ssh.Error)
	case slices.Contains(ssh.Ports, port):
		return fmt.Errorf("port %d stays open: sshd answers on it", port)
	}
	file, err := config.Load(s.configPath())
	if err != nil {
		return fmt.Errorf("port %d stays open: which port the panel is to listen on is not known (%w)", port, err)
	}
	if _, own, err := net.SplitHostPort(file.Web.Listen); err != nil || own == strconv.Itoa(port) {
		return fmt.Errorf("port %d stays open: the panel is to listen on %s", port, file.Web.Listen)
	}
	return nil
}

// planFirewallCmd: firewalld's state, what its default zone lets in now
// (the zone, its services and ports — read-only, for the firewall page),
// whether a port is open (now and for good), opening the panel's ports (for
// good and now — no --reload, which would drop everybody else's runtime
// rules), closing UDP 443 the panel opened for HTTP/3, the mail ports it
// opened and a port the panel, the webmail or phpMyAdmin has left, on either
// side (internal/api/firewalld.go, firewalld_ports.go, firewall_http3.go).
// Closing does not take the host's own way in: SSH never runs on UDP, the
// mail ports are the protocols' fixed ones, and for any other port the agent
// asks sshd and config.yaml itself (firewalldClosable).
func (s *Server) planFirewallCmd(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	if equalArgs(a, []string{"--state"}) ||
		equalArgs(a, []string{"--get-default-zone"}) ||
		equalArgs(a, []string{"--list-services"}) ||
		equalArgs(a, []string{"--list-ports"}) ||
		equalArgs(a, []string{"-q", "--remove-port=443/udp"}) ||
		equalArgs(a, []string{"-q", "--permanent", "--remove-port=443/udp"}) {
		return &toolPlan{args: a}, nil
	}
	if len(a) < 2 || a[0] != "-q" {
		return nil, refuseArgs("firewall-cmd", a, "not a form the panel uses")
	}
	rest := a[1:]
	if rest[0] == "--permanent" {
		rest = rest[1:]
	}
	if len(rest) == 1 && firewalldQueryRe.MatchString(rest[0]) {
		return &toolPlan{args: a}, nil
	}
	if len(rest) == 0 {
		return nil, refuseArgs("firewall-cmd", a, "not a form the panel uses")
	}
	if strings.HasPrefix(rest[0], "--remove-port=") {
		if m := firewalldRemoveRe.FindStringSubmatch(rest[0]); m != nil && len(rest) == 1 && !firewalldMailPorts[m[1]] {
			n, _ := strconv.Atoi(m[1])
			if n < firewalldServicePortMin || n > 65535 || strconv.Itoa(n) != m[1] {
				return nil, refuseArgs("firewall-cmd", a, "the panel closes no port below 1024 but those of the mail protocols and udp/443")
			}
			return &toolPlan{args: a, prepare: func() error { return s.firewalldClosable(n) }}, nil
		}
		for _, p := range rest {
			m := firewalldRemoveRe.FindStringSubmatch(p)
			if m == nil || !firewalldMailPorts[m[1]] {
				return nil, refuseArgs("firewall-cmd", a, "the panel closes the mail ports it opened (--remove-port=<25|110|143|465|587|993|995|4190>/tcp), udp/443 and, one at a time, a port of its own from 1024 on")
			}
		}
		return &toolPlan{args: a}, nil
	}
	for _, p := range rest {
		m := firewalldPortRe.FindStringSubmatch(p)
		if m == nil {
			return nil, refuseArgs("firewall-cmd", a, "the panel only adds ports (--add-port=<port>/tcp)")
		}
		if n, _ := strconv.Atoi(m[1]); n < 1 || n > 65535 {
			return nil, notAllowed("the port "+m[1], "out of range")
		}
	}
	return &toolPlan{args: a}, nil
}

// selinuxContexts are the file contexts the panel adds, rule → type
// (internal/api/selinux.go selinuxFileContexts and selinuxSiteLogsContext,
// ops_mail_install.go selinuxMailPolicy, ops_valkey.go). /run and /var/run
// are one directory to the policy, and semanage asks for the spelling it
// wants ("Try adding …"): both are accepted.
func (s *Server) selinuxContexts() map[string]string {
	m := map[string]string{
		"/var/www/[^/]+/data/www(/.*)?":                         "httpd_sys_content_t",
		"/run/monopanel(/.*)?":                                  "httpd_var_run_t",
		"/var/www/[^/]+/data/logs(/.*)?":                        "httpd_log_t",
		`/var/www/[^/]+/\.ssh(/.*)?`:                            "ssh_home_t",
		filepath.Join(s.cfg.LogDir, "sites") + "(/.*)?":         "httpd_log_t",
		filepath.Join(s.cfg.DataDir, "certs") + "(/.*)?":        "cert_t",
		"/run/monopanel-valkey(/.*)?":                           "redis_var_run_t",
		"/var/lib/monopanel-valkey/[^/]+(/.*)?":                 "redis_var_lib_t",
		filepath.Clean(s.cfg.RunDir) + "(/.*)?":                 "httpd_var_run_t",
		filepath.Clean(s.cfg.WWWRoot) + `/[^/]+/\.ssh(/.*)?`:    "ssh_home_t",
		filepath.Clean(s.cfg.WWWRoot) + "/[^/]+/data/www(/.*)?": "httpd_sys_content_t",
		// phpMyAdmin (ops_phpmyadmin.go): its code nginx and its pool
		// read, its sessions and temporary files, its tickets.
		phpmyadmin.Root + "(/.*)?":     "httpd_sys_content_t",
		phpmyadmin.StateDir + "(/.*)?": "httpd_sys_rw_content_t",
		phpmyadmin.RunDir + "(/.*)?":   "httpd_var_run_t",
		// The mail server's self-signed pair (ops_mail.go mailTLS): the two
		// files alone, the rest of <data>/mail stays var_lib_t.
		filepath.Join(s.cfg.DataDir, "mail") + `/tls\.(crt|key)`: "cert_t",
	}
	out := make(map[string]string, 2*len(m))
	for spec, label := range m {
		out[spec] = label
		switch {
		case strings.HasPrefix(spec, "/run/"):
			out["/var"+spec] = label
		case strings.HasPrefix(spec, "/var/run/"):
			out[strings.TrimPrefix(spec, "/var")] = label
		}
	}
	return out
}

// planSemanage: the panel's file contexts, an http_port_t label for a TCP
// port nginx listens on, and one for udp/443 alone, where nginx binds the
// QUIC sockets of HTTP/3 (internal/api/selinux.go, selinux_quic.go); and
// the list of the ports' labels (port -l), which tells whether the loaded
// policy has udp/443 as http_port_t already. The list says only what the
// policy makes of each port, the same on every host of a release.
func (s *Server) planSemanage(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	if len(a) == 5 && a[0] == "fcontext" && (a[1] == "-a" || a[1] == "-m") && a[2] == "-t" {
		if label, ok := s.selinuxContexts()[a[4]]; ok && label == a[3] {
			return &toolPlan{args: a}, nil
		}
		return nil, notAllowed("the file context "+a[4]+" → "+a[3], "the panel labels only its own directories")
	}
	if len(a) == 2 && a[0] == "port" && a[1] == "-l" {
		return &toolPlan{args: a}, nil
	}
	if len(a) == 7 && a[0] == "port" && (a[1] == "-a" || a[1] == "-m") && a[2] == "-t" && a[3] == "http_port_t" && a[4] == "-p" {
		switch a[5] {
		case "tcp":
			if n, err := strconv.Atoi(a[6]); err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == a[6] {
				return &toolPlan{args: a}, nil
			}
		case "udp":
			// QUIC alone: no other UDP port is the web server's.
			if a[6] == "443" {
				return &toolPlan{args: a}, nil
			}
		}
	}
	return nil, refuseArgs("semanage", a, "the panel only adds its file contexts, http ports and udp/443 for HTTP/3, and lists the ports' labels")
}

// selinuxBooleans are the booleans the panel sets (internal/api/selinux.go).
var selinuxBooleans = map[string]bool{
	"httpd_unified": true, "httpd_can_network_connect": true, "httpd_can_network_connect_db": true,
	"httpd_can_sendmail": true, "httpd_execmem": true, "httpd_setrlimit": true,
}

func (s *Server) planSetsebool(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	if len(a) < 2 || a[0] != "-P" {
		return nil, refuseArgs("setsebool", a, "the panel only runs setsebool -P <boolean>=<value>…")
	}
	for _, kv := range a[1:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !selinuxBooleans[k] || (v != "0" && v != "1") {
			return nil, notAllowed("the boolean "+kv, "the panel sets only its hosting booleans")
		}
	}
	return &toolPlan{args: a}, nil
}

// selinuxModulePath is the panel's policy module (internal/api/selinux.go).
const selinuxModulePath = "/etc/monopanel/selinux/monopanel.cil"

func (s *Server) planSemodule(c *toolCall) (*toolPlan, error) {
	return exactShapes(c, []string{"-i", selinuxModulePath})
}

// planRestorecon: labels back to what the policy says, for the trees the
// panel manages (internal/api/selinux.go, ops_mail_install.go). The agent
// does it itself: accounts own most of these trees, and restorecon goes by
// their names (selinux.go).
func (s *Server) planRestorecon(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	run := labelRun{}
	i := 0
	for ; i < len(a) && strings.HasPrefix(a[i], "-"); i++ {
		switch a[i] {
		case "-R":
			run.recursive = true
		case "-F":
			run.force = true
		case "-RF", "-FR":
			run.recursive, run.force = true, true
		case "-i":
			run.missingOK = true
		default:
			return nil, notAllowed("restorecon "+a[i], "the panel uses only -R, -F and -i")
		}
	}
	if i == len(a) {
		return nil, refuseArgs("restorecon", a, "no path")
	}
	// the hosting tree, the site logs, the mail certificates and the mail
	// server's self-signed pair, the mail store after a migration
	// (ops_migrate_import.go relabel)
	roots := []string{s.cfg.WWWRoot, s.cfg.RunDir, s.cfg.LogDir, filepath.Join(s.cfg.DataDir, "certs"), "/etc/nginx", "/var/log/nginx", mailStore,
		filepath.Join(s.cfg.DataDir, "mail", "tls.crt"), filepath.Join(s.cfg.DataDir, "mail", "tls.key"),
		phpmyadmin.Root, phpmyadmin.StateDir, phpmyadmin.RunDir}
	for _, p := range a[i:] {
		ok := false
		for _, r := range roots {
			if cleanAbs(p) && atOrBelow(p, r) {
				ok = true
			}
		}
		if !ok {
			return nil, notAllowed("restorecon of "+p, "the panel relabels only its own trees")
		}
	}
	return &toolPlan{native: func(ctx context.Context, _ io.Reader, out io.Writer) int {
		run := run
		run.ctx = ctx
		if err := s.relabel(&run, a[i:]...); err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		return 0
	}}, nil
}

var (
	ausearchDateRe = regexp.MustCompile(`^[0-9]{2}/[0-9]{2}/[0-9]{2}$`)
	ausearchTimeRe = regexp.MustCompile(`^[0-9]{2}:[0-9]{2}:[0-9]{2}$`)
)

// planAusearch: today's AVC denials, or those since a time, for the doctor
// (internal/api/selinux.go selinuxCheck).
func (s *Server) planAusearch(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	if equalArgs(a, []string{"-m", "AVC", "-ts", "today", "--raw"}) {
		return &toolPlan{args: a}, nil
	}
	if len(a) == 6 && a[0] == "-m" && a[1] == "AVC" && a[2] == "-ts" && ausearchDateRe.MatchString(a[3]) && ausearchTimeRe.MatchString(a[4]) && a[5] == "--raw" {
		return &toolPlan{args: a}, nil
	}
	return nil, refuseArgs("ausearch", a, "the panel only reads today's AVC records")
}

// planSetenforce: mp selinux enforcing|permissive.
func (s *Server) planSetenforce(c *toolCall) (*toolPlan, error) {
	return exactShapes(c, []string{"0"}, []string{"1"})
}

var postmapArgRe = regexp.MustCompile(`^(hash|btree|lmdb|cdb):(/etc/postfix/[A-Za-z0-9_./-]+)$`)

// planPostmap: the panel's lookup tables (internal/api/ops_mail.go).
func (s *Server) planPostmap(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	if len(c.args) == 1 {
		if m := postmapArgRe.FindStringSubmatch(c.args[0]); m != nil && cleanAbs(m[2]) {
			return &toolPlan{args: c.args, wrap: s.postmapRun(c.args, m[1], m[2])}, nil
		}
	}
	return nil, refuseArgs("postmap", c.args, "the panel only builds tables below /etc/postfix (postmap <type>:<file>)")
}

// postmapSuffix is the file postmap compiles a table of the type into, next
// to its source.
var postmapSuffix = map[string]string{"hash": ".db", "btree": ".db", "lmdb": ".lmdb", "cdb": ".cdb"}

// postmapRun runs postmap and keeps the compiled table as closed as its
// source. postmap gives a table it makes the source's group and read
// permissions, but writes into one that is there without touching its mode:
// a table that 0.9.16 or an earlier panel compiled, readable by every
// account, would stay so for good. It is closed before the run, while it
// still holds what it held, and looked at again after it.
func (s *Server) postmapRun(args []string, typ, source string) func(context.Context, toolRun, io.Writer) (int, error) {
	compiled := source + postmapSuffix[typ]
	return func(_ context.Context, run toolRun, _ io.Writer) (int, error) {
		if err := s.modeOf(source, compiled); err != nil {
			return 0, err
		}
		code, err := run(args, nil)
		if err != nil || code != 0 {
			return code, err
		}
		return code, s.modeOf(source, compiled)
	}
}

// modeOf gives the file the owner, the group and the mode of source, its
// neighbour in the same directory. A file that is not there is left to
// whoever makes it; neither name is followed if it is a symlink.
func (s *Server) modeOf(source, file string) error {
	w, err := walkDir("/", filepath.Dir(source), walkOpts{trust: s.trust(), follow: s.managedDepth(source), uid: -1, gid: -1})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer w.close()
	open := func(p string) (int, unix.Stat_t, error) {
		var st unix.Stat_t
		fd, err := unix.Openat(w.fd, filepath.Base(p), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, st, &os.PathError{Op: "open", Path: p, Err: err}
		}
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			unix.Close(fd) //nolint:errcheck // a file opened for reading
			return -1, st, fmt.Errorf("%s is not a plain file", p)
		}
		return fd, st, nil
	}
	src, want, err := open(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil // postmap says so itself
	}
	if err != nil {
		return err
	}
	unix.Close(src) //nolint:errcheck // a file opened for reading
	fd, st, err := open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // a file opened for reading
	// The mode first where it closes the file, so that no moment is left in
	// which the new group reads what it should not.
	if mode := want.Mode & 0o777; st.Mode&0o7777 != mode {
		if err := unix.Fchmod(fd, mode); err != nil {
			return &os.PathError{Op: "chmod", Path: file, Err: err}
		}
	}
	if st.Uid != want.Uid || st.Gid != want.Gid {
		if err := unix.Fchown(fd, int(want.Uid), int(want.Gid)); err != nil {
			return &os.PathError{Op: "chown", Path: file, Err: err}
		}
	}
	return nil
}

// planPostconf: which lookup table types postfix has (ops_mail_install.go).
func (s *Server) planPostconf(c *toolCall) (*toolPlan, error) {
	return exactShapes(c, []string{"-m"})
}

// doveadmUserRe is a mailbox's address as doveadm kick takes it. The argument
// is a mask to doveadm: "*" and "?" would end the sessions of others, and an
// address (or a network) of the client's side is told from a user by its
// look — an "@" with a name on each side is always a user. The first
// character keeps an option out.
var doveadmUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+=-]{0,63}@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// planDoveadm: the end of the open IMAP, POP3 and ManageSieve sessions of
// one mailbox, whose password changed or which went (internal/api/
// mail_sessions.go). Nothing else of doveadm, which reads and deletes mail.
func (s *Server) planDoveadm(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	if len(c.args) == 2 && c.args[0] == "kick" && len(c.args[1]) <= 320 && doveadmUserRe.MatchString(c.args[1]) {
		return &toolPlan{args: c.args}, nil
	}
	return nil, refuseArgs("doveadm", c.args, "the panel only ends the sessions of one mailbox, named by its full address (doveadm kick <address>)")
}

// planNewaliases: the alias database of /etc/aliases, with no option at all
// (-oA would have it write the database of any file, as root). A missing
// /etc/aliases is made first (aliasesRun).
func (s *Server) planNewaliases(c *toolCall) (*toolPlan, error) {
	plan, err := exactShapes(c, []string{})
	if err != nil {
		return nil, err
	}
	plan.wrap = s.aliasesRun(plan.args)
	return plan, nil
}

// valkeySocketRe is the socket of an account's Valkey instance
// (internal/api/ops_valkey.go valkeySocketFor).
var valkeySocketRe = regexp.MustCompile(`^/run/monopanel-valkey/([a-z_][a-z0-9_-]{0,31})-(cache|sessions)/valkey\.sock$`)

// planValkeyCLI: what an account's instance holds before its removal — its
// clients and its keys (INFO clients, INFO keyspace), on its own socket and
// nothing else: no command that reads or changes a key. The directory of the
// socket is the account's, and so is what answers there: valkey-cli runs as
// the account, which gets no further with another one's socket than it does
// by itself.
func (s *Server) planValkeyCLI(c *toolCall) (*toolPlan, error) {
	if err := onlyTool(c); err != nil {
		return nil, err
	}
	a := c.args
	if len(a) == 4 && a[0] == "-s" && a[2] == "INFO" && (a[3] == "clients" || a[3] == "keyspace") {
		if m := valkeySocketRe.FindStringSubmatch(a[1]); m != nil {
			plan := &toolPlan{args: a}
			if err := s.runAs(plan, m[1]); err != nil {
				return nil, err
			}
			return plan, nil
		}
	}
	return nil, refuseArgs("valkey-cli", a, "the panel only asks an instance's socket for INFO clients or keyspace")
}
