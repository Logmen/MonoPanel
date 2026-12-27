package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/acme"
	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// mailPackages is the stack: postfix delivers over LMTP to dovecot, which owns
// the mailboxes, the passwords and the sieve filters; opendkim signs.
var mailPackages = []string{
	"postfix", "dovecot-core", "dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd",
	"dovecot-sieve", "dovecot-managesieved", "opendkim", "opendkim-tools",
}

// mailPackagesEL is the same stack under its EL names: dovecot is one package
// with pigeonhole (sieve) beside it, and opendkim comes from EPEL; nftables
// loads the mail guard (mailpolicy.GuardUnit).
var mailPackagesEL = []string{"postfix", "dovecot", "dovecot-pigeonhole", "opendkim", "opendkim-tools", "nftables"}

// mailPkgs is the package list of this OS and the name dovecot's version is
// asked under.
func (s *Server) mailPkgs() (pkgs []string, dovecot string) {
	if s.profile.Family() == osprofile.FamilyDebian {
		return mailPackages, "dovecot-core"
	}
	return mailPackagesEL, "dovecot"
}

var postfixVersionRe = regexp.MustCompile(`(?:^|:)([0-9]+)\.([0-9]+)`)

// postfixCompat is the compatibility_level to write: Postfix before 3.6 knows
// only the integer levels and refuses to start on "3.6" (EL 9 ships 3.5).
func postfixCompat(version string) string {
	m := postfixVersionRe.FindStringSubmatch(version)
	if m == nil {
		return "3.6"
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 3 || (major == 3 && minor < 6) {
		return "2"
	}
	return "3.6"
}

// postfixMapType asks postfix which lookup tables it was built with: EL 10
// dropped Berkeley DB, so hash: and btree: are gone there and lmdb: takes
// their place.
func (s *Server) postfixMapType(ctx context.Context) string {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "postconf", Args: []string{"-m"}, TimeoutSeconds: 30})
	if err != nil || res.ExitCode != 0 {
		return "hash"
	}
	types := map[string]bool{}
	for _, f := range strings.Fields(res.Output) {
		types[f] = true
	}
	if !types["hash"] && types["lmdb"] {
		return "lmdb"
	}
	return "hash"
}

// crbRepo finds the CodeReady Builder repository of this EL — crb on Alma and
// Rocky, ol<N>_codeready_builder on Oracle Linux, codeready-builder-… on RHEL —
// and says whether it is switched on. cached asks dnf's cache only (the doctor
// must not wait for the mirrors).
func (s *Server) crbRepo(ctx context.Context, cached bool) (id string, enabled bool) {
	args := []string{"-q", "repolist", "--all"}
	if cached {
		args = []string{"-q", "-C", "repolist", "--all"}
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "dnf", Args: args, TimeoutSeconds: 120})
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(res.Output, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name := strings.ToLower(f[0])
		if (name == "crb" || strings.Contains(name, "codeready")) && !strings.Contains(name, "debug") && !strings.Contains(name, "source") {
			return f[0], f[len(f)-1] == "enabled"
		}
	}
	return "", false
}

// installMailPackagesEL installs the stack on EL. EPEL's opendkim needs
// libmilter and libmemcached: on EL 10 they are in EPEL itself, on EL 9 only
// in CodeReady Builder. That repository is not switched on for good — with it
// enabled a plain dnf upgrade starts pulling other packages from it (Oracle
// marks it unsupported) — it serves this one transaction, and only when the
// install does not resolve without it.
func (s *Server) installMailPackagesEL(ctx context.Context, jc *jobs.Context, pkgs []string) error {
	first := s.ensurePackages(ctx, jc, pkgs...)
	if first == nil {
		return nil
	}
	crb, _ := s.crbRepo(ctx, false)
	if crb == "" {
		return first
	}
	jc.Logf("the packages do not install from the enabled repositories; retrying with %s for this transaction only (it is not switched on)", crb)
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "dnf", Args: append([]string{"-y", "install", "--enablerepo=" + crb}, pkgs...), TimeoutSeconds: 900})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("dnf install --enablerepo=%s: %s", crb, strings.Join(lastLines(res.Output, 12), "\n"))
	}
	return nil
}

// mailPorts are the listeners the panel manages, in the order the UI shows them.
var mailPorts = []struct {
	Port int
	Name string
}{
	{25, "SMTP"}, {587, "Submission"}, {465, "SMTPS"},
	{143, "IMAP"}, {993, "IMAPS"}, {110, "POP3"}, {995, "POP3S"}, {4190, "Sieve"},
}

var dovecotVersionRe = regexp.MustCompile(`([0-9]+)\.([0-9]+)\.([0-9]+)`)

type mailInstallPayload struct {
	Hostname string `json:"hostname,omitempty"`
	POP3     *bool  `json:"pop3,omitempty"`
	// Listen is the mail setting listen the install sets; "" keeps the
	// one the settings have.
	Listen string `json:"listen,omitempty"`
	// SharedName: the name may be one an account's site has (mailNameFree).
	SharedName bool `json:"shared_name,omitempty"`
}

// jobMailInstall installs and configures postfix, dovecot and opendkim.
func (s *Server) jobMailInstall(ctx context.Context, jc *jobs.Context) error {
	var p mailInstallPayload
	if err := jc.Unmarshal(&p); err != nil {
		return err
	}
	// Checked by the request too; a domain that receives mail may have come
	// since, while the job waited for its turn. Checked once more where the
	// setting is saved (changeMailListen): the packages take minutes.
	if p.Listen == mailListenLocal {
		if why, err := s.mailLocalBlockers(ctx); err != nil {
			return err
		} else if why != "" {
			return errors.New(why)
		}
	}
	// The mail ports an earlier version opened in firewalld are decided
	// before this install opens and records its own (adoptMailFirewalld),
	// by the panel's mail as it is before the install: a first install
	// adopts nothing, an install again what the earlier version opened.
	// Once the install saved its settings, a start-up refresh that came to
	// the adoption only then would take the administrator's openings for
	// an earlier version's.
	s.adoptMailFirewalld(ctx)
	pkgs, dovecotPkg := s.mailPkgs()
	c := s.loadMailConfig(ctx)
	if p.Hostname != "" {
		c.Hostname = acme.NormalizeName(p.Hostname)
	}
	if c.Hostname == "" {
		info, err := s.agent.SystemInfo(ctx)
		if err != nil {
			return err
		}
		c.Hostname = info.Hostname
	}
	if !strings.Contains(c.Hostname, ".") {
		return fmt.Errorf("mail server hostname must be fully qualified: %q cannot be used for HELO and the certificate", c.Hostname)
	}
	if err := s.mailNameFree(ctx, c.Hostname, p.SharedName); err != nil {
		return err
	}
	if p.POP3 != nil {
		c.POP3 = *p.POP3
	}
	if p.Listen != "" {
		c.Listen = mailListenValue(p.Listen)
	}
	jc.Logf("mail server: %s", c.Hostname)
	if c.local() {
		jc.Logf("mail listens on localhost only: the sites send through sendmail and 127.0.0.1:25, nothing of it is reachable from outside")
	}

	// Порты проверяются до установки: пакет postfix стартует сам, и если 25-й
	// уже занят чужим демоном, установка упала бы на его postinst.
	installed, err := s.agent.Pkg(ctx, "query", "postfix", dovecotPkg)
	if err != nil {
		return err
	}
	fresh := installed.Installed["postfix"] == ""
	if fresh {
		s.stopRemovedPostfix(ctx, jc)
	}
	// Чужой демон на 25 порту — не редкость (на этом хосте его занимает
	// приёмник mail-tester). Свой postfix узнаётся по баннеру с именем хоста.
	port25Taken := false
	if open, banner := s.probe(25, true); open && !strings.Contains(banner, c.Hostname) {
		c.Port25, port25Taken = false, true
		jc.Logf("port 25 is taken by another service (%s), so accepting mail from outside is off; free the port and enable it in the settings", defaultBanner(firstLine(banner)))
	}
	if fresh {
		jc.Progress(5, "stub postfix configuration")
		if err := s.stubPostfix(ctx, c); err != nil {
			return err
		}
	}

	jc.Progress(10, "installing packages")
	// A stale package index fails the install with 404 on files the mirrors
	// have already replaced; nothing before this step refreshes it.
	if fresh {
		if _, err := s.agent.Pkg(ctx, "update-index"); err != nil {
			jc.Logf("warning: package index not refreshed: %v", err)
		}
	}
	if s.profile.Family() != osprofile.FamilyDebian {
		// opendkim lives in EPEL.
		if epel := s.profile.EPELPackage(); epel != "" {
			if q, err := s.agent.Pkg(ctx, "query", "epel-release"); err != nil || q.Installed["epel-release"] == "" {
				jc.Logf("installing the EPEL repository")
				if _, err := s.agent.Pkg(ctx, "install", epel); err != nil {
					return err
				}
			}
		}
		if err := s.installMailPackagesEL(ctx, jc, pkgs); err != nil {
			return err
		}
	} else if err := s.ensurePackages(ctx, jc, pkgs...); err != nil {
		return err
	}
	q, err := s.agent.Pkg(ctx, "query", "postfix", dovecotPkg, "opendkim")
	if err != nil {
		return err
	}
	c.PostfixVersion, c.DovecotVersion = q.Installed["postfix"], q.Installed[dovecotPkg]
	c.MapType = s.postfixMapType(ctx)
	if c.MapType != "hash" {
		jc.Logf("postfix has no Berkeley DB here: lookup tables are %s", c.MapType)
	}
	jc.Logf("postfix %s, dovecot %s, opendkim %s", c.PostfixVersion, c.DovecotVersion, q.Installed["opendkim"])
	if dovecot24(c) {
		jc.Logf("dovecot 2.4: the configuration is written in the 2.4 syntax")
	}

	// EL's postfix makes its data directory (/var/lib/postfix, a %ghost
	// of the package) at its first start, labelled postfix_data_t; postfix
	// check, which every change of the configuration runs before the
	// reload, makes a missing one as well — with /var/lib's label, in which
	// the master cannot make its lock file, and postfix never starts (EL 10).
	// It starts once before the first check: on the install's stub, which
	// binds no port, or on the configuration it has.
	if s.profile.Family() != osprofile.FamilyDebian {
		if _, err := s.agent.Service(ctx, postfixService, "start"); err != nil {
			jc.Logf("warning: postfix did not start before its configuration is written: %v", err)
		}
	}
	if err := s.selinuxMailPolicy(ctx, jc); err != nil {
		return err
	}

	jc.Progress(35, "vmail system user")
	if _, err := s.agent.EnsureGroup(ctx, &agent.EnsureGroupRequest{Name: vmailUser, System: true}); err != nil {
		return err
	}
	vm, err := s.agent.EnsureUnixUser(ctx, &agent.EnsureUnixUserRequest{
		Login: vmailUser, System: true, Home: mailBase, PrimaryGroup: vmailUser, Comment: "MonoPanel virtual mail",
	})
	if err != nil {
		return err
	}
	c.VmailUID, c.VmailGID = vm.UID, vm.GID
	if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{
		{Path: mailBase, Mode: 0o750, Owner: vmailUser, Group: vmailUser},
	}}); err != nil {
		return err
	}
	jc.Logf("mail is stored in %s (%s, uid %d)", mailBase, vmailUser, vm.UID)

	// The EL package leaves /etc/opendkim/keys closed to everyone but root on
	// some releases (root:root 0750 on EL 10): opendkim then cannot reach the
	// keys and every signed message is deferred with 451.
	if c.DKIM {
		if _, err := s.agent.EnsureDirs(ctx, &agent.EnsureDirsRequest{Dirs: []agent.DirSpec{
			{Path: dkimDir + "/keys", Mode: 0o750, Owner: "root", Group: "opendkim"},
		}}); err != nil {
			return fmt.Errorf("opendkim keys directory: %w", err)
		}
	}
	// smtpd обращается к сокету opendkim, а тот открыт для группы opendkim.
	if c.DKIM {
		if _, err := s.agent.EnsureUnixUser(ctx, &agent.EnsureUnixUserRequest{Login: "postfix", System: true, Groups: []string{"opendkim"}}); err != nil {
			jc.Logf("warning: could not add postfix to the opendkim group: %v", err)
		}
	}
	// /etc/aliases and its database, which main.cf reads: Debian's and
	// Ubuntu's postfix makes no /etc/aliases (the agent does, mailAliases).
	// A failure does not stop the install — the virtual domains do not
	// need the aliases —, but it is said: local mail waits until it works.
	// Mail can have waited for them only where a postfix ran before: an
	// install again, or over a postfix that was on the host (c.Installed
	// is still the settings as they were before this install).
	if _, err := s.mailAliases(ctx, c, true, c.Installed || !fresh, jc.Logf); err != nil {
		jc.Logf("warning: %v", err)
	}

	jc.Progress(55, "certificate")
	// What the install found and decided goes in, over the settings as they
	// are by now: the settings were read minutes ago, and a change made
	// since — mp mail settings, the webmail its site's removal took out —
	// stays (changeMailConfig). A name the request gave is the install's;
	// without one, a name set meanwhile stays.
	found := c
	renamed, since := false, time.Now()
	c, err = s.changeMailListen(ctx, p.Listen, func(cur *mailConfig) {
		if p.Hostname != "" || cur.Hostname == "" {
			renamed = cur.Installed && cur.Hostname != found.Hostname
			cur.Hostname = found.Hostname
		}
		if p.POP3 != nil {
			cur.POP3 = *p.POP3
		}
		if port25Taken {
			cur.Port25 = false
		}
		cur.PostfixVersion, cur.DovecotVersion, cur.MapType = found.PostfixVersion, found.DovecotVersion, found.MapType
		cur.VmailUID, cur.VmailGID = found.VmailUID, found.VmailGID
		cur.Installed = true
	})
	if err != nil {
		return err
	}
	// An install again under another name: the webmail follows it, as
	// after mp mail settings --hostname (webmailFollowsHostname); its job
	// waits for this one, under the same lock.
	if renamed && c.Webmail != "" {
		if err := s.webmailFollowsHostname(ctx, c, jc.RequestedBy, since); err != nil {
			jc.Logf("warning: the webmail was not set up for the new name: %v; mp mail webmail %s does it", err, c.Webmail)
		} else {
			jc.Logf("the webmail on %s is set up for the new name by a job of its own", c.Webmail)
		}
	}
	s.orderMailCertificate(ctx, jc, c)
	// Asked for before the mail server was here.
	if c.BlockDirectSMTP {
		if _, err := s.applyLocalGuard(ctx, true); err != nil {
			jc.Logf("warning: every account connects to port 25 of other hosts by itself still: %v", err)
		}
	}

	jc.Progress(70, "postfix and dovecot configuration")
	// Установка перезагружает сервисы даже когда файлы не изменились: пакеты
	// только что поставлены и демоны стартовали с чужой конфигурацией.
	if err := s.applyMailConfig(ctx, jc.Logf, true); err != nil {
		return err
	}
	// A reload keeps postfix on the listeners it started with: the install
	// stub bound it to loopback only, and inet_interfaces changes need a full
	// restart — without one, ports 25/465/587 stay unreachable from outside
	// until the next reboot.
	if _, err := s.agent.Service(ctx, postfixService, "restart"); err != nil {
		return err
	}
	// Dovecot started on the package's configuration, every address, and
	// a reload is not asked to give up a listener: on localhost only, or
	// back from it (a switch not finished yet, ListenPending), it starts
	// again on the panel's, as after mp mail settings --listen
	// (mailListenMoved).
	if c.local() || c.ListenPending {
		if _, err := s.agent.Service(ctx, dovecotService, "restart"); err != nil {
			return err
		}
	}
	for _, unit := range []string{postfixService, dovecotService, dkimService} {
		if unit == dkimService && !c.DKIM {
			continue
		}
		if _, err := s.agent.Service(ctx, unit, "enable"); err != nil {
			return err
		}
		st, err := s.agent.Service(ctx, unit, "status")
		if err != nil {
			return err
		}
		jc.Logf("%s: %s (%s)", unit, st.Status.ActiveState, st.Status.SubState)
		if st.Status.ActiveState != "active" {
			return fmt.Errorf("%s is in the %s state after installation", unit, st.Status.ActiveState)
		}
	}

	// fail2ban's jails for the sign-ins to the mailboxes, where fail2ban was
	// installed first (applyFail2ban).
	s.refreshFail2ban(ctx)

	jc.Progress(90, "firewall ports")
	if enabled, err := s.db.GetSetting(ctx, settingFirewall); err == nil && enabled == "yes" {
		if err := s.applyFirewall(ctx); err != nil {
			jc.Logf("warning: firewall reload failed: %v", err)
		} else if list := mailPortList(c); list != "" {
			jc.Logf("firewall: opened ports %s", list)
		} else {
			jc.Logf("firewall: no mail port opened, mail listens on localhost only")
		}
	}
	// firewalld: the mail protocols' ports while mail listens on every
	// address (the panel's own openings recorded, to close them again when
	// it switches to localhost only), the webmail's port while it has one.
	// With the daemons started again above, a switch of listen is done
	// once firewalld has followed; a failure is logged, and the switch
	// stays pending for mp mail apply.
	if err := s.mailFirewalldFollow(ctx, jc.Logf, c); err == nil && c.ListenPending {
		s.mailListenSettled(ctx, c)
	}
	if c.WebmailPort > 0 && c.Webmail != "" {
		s.firewalldOpen(ctx, jc.Logf, fmt.Sprintf("%d/tcp", c.WebmailPort))
	}
	probes := s.probePorts(allMailPorts())
	open := []string{}
	for _, mp := range mailPorts {
		if probes[mp.Port].Open {
			open = append(open, fmt.Sprintf("%d", mp.Port))
		}
	}
	jc.Logf("listening ports: %s", strings.Join(open, ", "))
	// systemd отвечает «active» и когда мастер postfix не поднялся: у него
	// юнит-обёртка. Верить можно только тому, что порт действительно открыт.
	if missing := missingMailPorts(c, probes); len(missing) > 0 {
		hint := "see journalctl -u postfix -u dovecot"
		if !c.local() && mailLoopbackOnly(c, probes) {
			hint = s.mailLoopbackHint(ctx, c)
		}
		return fmt.Errorf("ports %s did not come up; %s", strings.Join(missing, ", "), hint)
	}
	if outside := outsideMailPorts(c, probes); len(outside) > 0 {
		jc.Logf("warning: mail listens on localhost only by the settings, yet %s answer on %s", strings.Join(outside, ", "), s.outsideIP())
	}
	jc.Progress(100, "mail server is ready")
	return nil
}

// mailListenValue is the stored form of the setting listen as the API
// takes it: "" for public, which every host had before the setting.
func mailListenValue(v string) string {
	if v == mailListenLocal {
		return mailListenLocal
	}
	return ""
}

// mailPortName is the protocol of a mail port, as mailPorts names it.
func mailPortName(port int) string {
	for _, mp := range mailPorts {
		if mp.Port == port {
			return mp.Name
		}
	}
	return ""
}

// missingMailPorts lists the listeners the settings promise but which nothing
// answers on, out of probes already taken. On every address (public) a
// port that answers on the loopback alone is missing too: nobody outside
// reaches it. On localhost only the loopback is where it belongs.
func missingMailPorts(c mailConfig, probes map[int]probeResult) []string {
	if !c.Installed {
		return nil
	}
	missing := []string{}
	for _, port := range mailPortsFor(c) {
		switch {
		case !probes[port].Open:
			missing = append(missing, fmt.Sprintf("%d/%s", port, mailPortName(port)))
		case probes[port].LocalOnly && !c.local():
			missing = append(missing, fmt.Sprintf("%d/%s (only on 127.0.0.1)", port, mailPortName(port)))
		}
	}
	sort.Strings(missing)
	return missing
}

// outsideMailPorts lists, while mail listens on localhost only, the mail
// ports that answer on the host's outside address all the same: a daemon
// that did not start again on the panel's configuration, an override of a
// template, another program.
func outsideMailPorts(c mailConfig, probes map[int]probeResult) []string {
	if !c.Installed || !c.local() {
		return nil
	}
	out := []string{}
	for _, port := range mailPortsFor(c) {
		if probes[port].Outside {
			out = append(out, fmt.Sprintf("%d/%s", port, mailPortName(port)))
		}
	}
	sort.Strings(out)
	return out
}

// mailLoopbackOnly says whether every port the settings promise answers on
// the loopback alone — what template overrides that bind postfix and
// dovecot to localhost look like, while the settings say every address. A
// postfix alone on the loopback (the install's stub still bound) is not
// that.
func mailLoopbackOnly(c mailConfig, probes map[int]probeResult) bool {
	ports := mailPortsFor(c)
	for _, port := range ports {
		if !probes[port].LocalOnly {
			return false
		}
	}
	return len(ports) > 0
}

// outsideIP is the address the probes try a port on from outside.
func (s *Server) outsideIP() string {
	if ips := s.hostIPs(); len(ips) > 0 {
		return ips[0]
	}
	return "the host's address"
}

// allMailPorts is every port the panel knows about, managed or not.
func allMailPorts() []int {
	out := make([]int, 0, len(mailPorts))
	for _, mp := range mailPorts {
		out = append(out, mp.Port)
	}
	return out
}

// firstLine trims a service banner to its first line; TLS-wrapped ports answer
// with nothing readable, and an empty string is the honest answer there.
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func defaultBanner(s string) string {
	if s == "" {
		return "no banner received"
	}
	return s
}

// mailPortList is the human list of ports the firewall opens.
func mailPortList(c mailConfig) string {
	out := []string{}
	for _, p := range firewallMailPorts(c) {
		out = append(out, fmt.Sprint(p))
	}
	return strings.Join(out, ", ")
}

// firewallMailPorts is everything the firewall opens for mail, including the
// webmail port when the webmail is published on one (nginx serves it on
// the host's address whatever mail listens on).
func firewallMailPorts(c mailConfig) []int {
	ports := mailOutsidePorts(c)
	if c.WebmailPort > 0 && c.Webmail != "" {
		ports = append(ports, c.WebmailPort)
	}
	return ports
}

// mailOutsidePorts are the mail protocols' ports the firewall opens: none
// while mail listens on localhost only, where nothing outside may reach
// them.
func mailOutsidePorts(c mailConfig) []int {
	if c.local() {
		return nil
	}
	return mailPortsFor(c)
}

// mailPortsFor is what the mail protocols themselves need: where they
// listen, on every address or on the loopback alone.
func mailPortsFor(c mailConfig) []int {
	if !c.Installed {
		return nil
	}
	ports := []int{587, 465, 143, 993, 4190}
	if c.Port25 {
		ports = append(ports, 25)
	}
	if c.POP3 {
		ports = append(ports, 110, 995)
	}
	return ports
}

// stopRemovedPostfix stops a postfix whose package is gone while it runs:
// apt-get purge postfix (and remove) takes the package and its unit file and
// leaves the master running on its deleted binary — on port 25 too, where it
// takes connections and says nothing, the configuration gone. The install's
// probe of port 25 took that master for another service and switched mail
// from outside off for good. Stopped, the port is free for the postfix the
// install puts in place. A unit that is only inactive, or whose file is
// there, is not touched.
func (s *Server) stopRemovedPostfix(ctx context.Context, jc *jobs.Context) {
	st, err := s.agent.Service(ctx, postfixService, "status")
	if err != nil || st.Status.ActiveState != "active" || st.Status.LoadState != "not-found" {
		return
	}
	jc.Logf("postfix runs, though its package is gone (apt-get purge postfix leaves the master running, on port 25 too): it stops, and the install starts the new one")
	if _, err := s.agent.Service(ctx, postfixService, "stop"); err != nil {
		jc.Logf("warning: the postfix left by the removal of its package did not stop: %v", err)
	}
}

// stubPostfix writes a configuration that binds nothing, so installing the
// package cannot fail on a port another daemon already holds. The real
// configuration is written a few steps later.
func (s *Server) stubPostfix(ctx context.Context, c mailConfig) error {
	main := fmt.Sprintf("# MonoPanel: temporary configuration while the package is being installed.\ncompatibility_level = 2\nmyhostname = %s\ninet_interfaces = loopback-only\nmydestination = localhost\n", c.Hostname)
	master := "# MonoPanel: no inet services, so that the installation takes no ports.\npickup unix n - n 60 1 pickup\ncleanup unix n - n - 0 cleanup\nqmgr unix n - n 300 1 qmgr\nrewrite unix - - n - - trivial-rewrite\nbounce unix - - n - 0 bounce\ndefer unix - - n - 0 bounce\ntrace unix - - n - 0 bounce\nverify unix - - n - 1 verify\nflush unix n - n 1000? 0 flush\nsmtp unix - - n - - smtp\nrelay unix - - n - - smtp\nshowq unix n - n - - showq\nerror unix - - n - - error\nretry unix - - n - - error\ndiscard unix - - n - - discard\nlocal unix - n n - - local\nvirtual unix - n n - - virtual\nlmtp unix - - n - - lmtp\nanvil unix - - n - 1 anvil\nscache unix - - n - 1 scache\npostlog unix-dgram n - n - 1 postlogd\n"
	_, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{
		{Path: postfixDir + "/main.cf", Content: main, Mode: 0o644},
		{Path: postfixDir + "/master.cf", Content: master, Mode: 0o644},
	}, Origin: "mail:stub"})
	return err
}

// orderMailCertificate orders a certificate for the mail hostname when it
// resolves to this host; until it arrives the services use a self-signed pair.
func (s *Server) orderMailCertificate(ctx context.Context, jc *jobs.Context, c mailConfig) {
	if existing := s.systemCert(ctx, c.Hostname); existing != nil {
		jc.Logf("certificate %s covers %s, valid until %s", existing.Name, c.Hostname, store.CertDay(*existing.NotAfter))
		return
	}
	local := map[string]bool{}
	for _, ip := range s.hostIPs() {
		local[ip] = true
	}
	addrs, err := s.lookup(ctx, c.Hostname)
	points := false
	for _, a := range addrs {
		if local[a] {
			points = true
		}
	}
	if err != nil || !points {
		jc.Logf("certificate: %s does not point to this server yet; create an A record and issue a certificate (mp ssl issue %s)", c.Hostname, c.Hostname)
		return
	}
	email, _ := s.db.GetSetting(ctx, settingACMEEmail)
	cert := &store.Certificate{Name: c.Hostname, Names: []string{c.Hostname}, Kind: store.CertKindACME, Email: email, KeyType: acme.DefaultKeyType, AutoRenew: true, Status: store.CertPending}
	existing, err := s.db.GetCertificateByName(ctx, c.Hostname)
	if err == nil {
		cert.ID, cert.KeyType = existing.ID, recordKeyType(existing)
	}
	if cert.CA, cert.DirectoryURL, err = s.orderCA(ctx, caChoice{}, existing); err != nil {
		jc.Logf("certificate: %v", err)
		return
	}
	if err := s.db.UpsertCertificate(ctx, cert); err != nil {
		jc.Logf("certificate: %v", err)
		return
	}
	if _, err := s.jobs.Enqueue(ctx, "cert.issue", certIssuePayload{CertID: cert.ID}, jobs.WithLockKey("cert:"+cert.Name), jobs.WithRequestedBy(jc.RequestedBy)); err != nil {
		jc.Logf("certificate: %v", err)
		return
	}
	jc.Logf("certificate ordered for %s; the mail services switch to it automatically", c.Hostname)
}

// jobMailApply re-renders the configuration and reloads the services even when
// nothing changed — an administrator asks for it exactly when something looks
// off.
func (s *Server) jobMailApply(ctx context.Context, jc *jobs.Context) error {
	rerr := s.applyMailConfig(ctx, jc.Logf, true)
	if rerr != nil && !mailConfigApplied(rerr) {
		return rerr
	}
	// A switch of listen whose render, restart or firewalld step failed
	// (ListenPending) is finished here: the setting is saved, postfix and
	// dovecot start again on it, the panel's firewall and firewalld follow
	// — also when only the webmail's block failed (mailWebmailError), whose
	// error is the job's then.
	c := s.loadMailConfig(ctx)
	// A missing /etc/aliases or alias database (mp doctor's "mail
	// aliases") is made again.
	if _, err := s.mailAliases(ctx, c, false, true, jc.Logf); err != nil {
		jc.Logf("warning: %v", err)
	}
	if !c.ListenPending {
		return rerr
	}
	jc.Logf("finishing the switch of listen (%s): postfix and dovecot start again", c.listenMode())
	if err := s.mailListenCatchUp(ctx, c, jc.Logf); err != nil {
		return err
	}
	return rerr
}

// mailStatus is the payload of GET /mail.
func (s *Server) mailStatus(ctx context.Context) apitypes.MailStatus {
	c := s.loadMailConfig(ctx)
	_, _, kind, until := s.mailTLS(ctx, c)
	out := apitypes.MailStatus{
		Installed: c.Installed, Hostname: c.Hostname, POP3: c.POP3, DKIM: c.DKIM, Port25: c.Port25, Listen: c.listenMode(),
		MaxSizeMB: c.MaxSizeMB, SendLimit: c.SendLimit, BlockDirectSMTP: c.BlockDirectSMTP, RBL: c.RBL, Webmail: c.Webmail, WebmailPort: c.WebmailPort, TLS: kind, CertName: c.Hostname, CertUntil: until,
		Versions: map[string]string{"postfix": c.PostfixVersion, "dovecot": c.DovecotVersion, "roundcube": c.WebmailVersion},
	}
	if !c.Installed {
		out.TLS = ""
	}
	out.WebmailCookies = c.WebmailCookies
	if c.Webmail != "" {
		out.WebmailURL = "https://" + c.Webmail + "/"
		if c.WebmailPort > 0 {
			out.WebmailURL = fmt.Sprintf("https://%s:%d/", c.Hostname, c.WebmailPort)
		}
		if site, err := s.db.GetSiteByDomain(ctx, c.Webmail); err == nil {
			out.WebmailUser = site.Login
			if owner, err := s.db.GetUserByID(ctx, site.UserID); err == nil {
				out.WebmailOwn = s.isWebmailOwn(ctx, owner)
				out.WebmailShared, _ = s.webmailNeighbours(ctx, owner, site.Domain)
			}
		}
	}
	if domains, err := s.db.ListMailDomains(ctx, 0); err == nil {
		out.Domains = len(domains)
		for _, d := range domains {
			out.Mailboxes += d.Mailboxes
			out.Aliases += d.Aliases
		}
	}
	if c.Installed {
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		units := []string{postfixService, dovecotService}
		if c.DKIM {
			units = append(units, dkimService)
		}
		for _, u := range units {
			if st, err := s.agent.Service(actx, u, "status"); err == nil {
				out.Services = append(out.Services, st.Status)
			}
		}
		managed := map[int]bool{}
		for _, port := range mailPortsFor(c) {
			managed[port] = true
		}
		ports := allMailPorts()
		if c.WebmailPort > 0 && c.Webmail != "" {
			ports = append(ports, c.WebmailPort)
		}
		probes := s.probePorts(ports)
		for _, mp := range mailPorts {
			r := probes[mp.Port]
			p := apitypes.MailPort{Port: mp.Port, Name: mp.Name, Open: r.Open, Managed: managed[mp.Port]}
			if r.Open {
				p.Owner = firstLine(r.Banner)
			}
			out.Ports = append(out.Ports, p)
		}
		if c.WebmailPort > 0 && c.Webmail != "" {
			out.Ports = append(out.Ports, apitypes.MailPort{Port: c.WebmailPort, Name: "Webmail", Open: probes[c.WebmailPort].Open, Managed: true})
		}
		out.Warnings = s.mailWarnings(ctx, c, kind, probes)
	}
	return out
}

// selinuxMailPolicy labels the certificate store so that postfix may read
// it: smtpd runs in postfix_smtpd_t, which reads cert_t but not the var_lib_t
// the store gets by default — STARTTLS answered "TLS not available due to
// local problem". nginx and dovecot read cert_t as well, and new certificates
// inherit the label from the directory.
func (s *Server) selinuxMailPolicy(ctx context.Context, jc *jobs.Context) error {
	if s.profile.MAC() != "selinux" {
		return nil
	}
	if _, err := s.agent.Pkg(ctx, "install", "policycoreutils-python-utils"); err != nil {
		return fmt.Errorf("install semanage: %w", err)
	}
	if err := s.selinuxMailCerts(ctx); err != nil {
		return err
	}
	jc.Logf("selinux: %s is labelled cert_t so that postfix reads the certificate", filepath.Join(s.cfg.DataDir, "certs"))
	if err := s.selinuxMailTLS(ctx); err != nil {
		return err
	}
	jc.Logf("selinux: the self-signed pair %s is labelled cert_t", filepath.Join(s.cfg.DataDir, "mail", "tls.{crt,key}"))
	return nil
}

// selinuxMailCerts adds the file context of the certificate store and labels
// it. The store is made here if there is none yet: a mail server installed
// before the first certificate had nothing to label, and the order that made
// the directory later gave it var_lib_t — smtpd could not read the
// certificate, and 25, 465 and 587 had no TLS.
func (s *Server) selinuxMailCerts(ctx context.Context) error {
	certs := filepath.Join(s.cfg.DataDir, "certs")
	if err := os.MkdirAll(certs, 0o755); err != nil {
		return err
	}
	if err := s.selinuxFileContext(ctx, certs+"(/.*)?", "cert_t"); err != nil {
		return err
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restorecon", Args: []string{"-RF", certs}})
	if err != nil {
		return fmt.Errorf("restorecon: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("restorecon: %s", strings.TrimSpace(res.Output))
	}
	return nil
}

// selinuxMailTLSSpec is the file context of the mail server's self-signed
// pair (mailTLS): <data>/mail is var_lib_t, which smtpd (postfix_smtpd_t)
// may not read — STARTTLS said "TLS not available due to local problem" and
// the webmail could not send on EL while the mail name had no certificate.
// The two files alone become cert_t; the rest of the directory stays.
func (s *Server) selinuxMailTLSSpec() string {
	return filepath.Join(s.cfg.DataDir, "mail") + `/tls\.(crt|key)`
}

// selinuxMailTLS adds the file context of the self-signed pair and labels
// the pair if it is there.
func (s *Server) selinuxMailTLS(ctx context.Context) error {
	if err := s.selinuxFileContext(ctx, s.selinuxMailTLSSpec(), "cert_t"); err != nil {
		return err
	}
	return s.restoreconMailTLS(ctx)
}

// restoreconMailTLS labels the self-signed pair as the policy says (-i: a
// file not made yet is no error).
func (s *Server) restoreconMailTLS(ctx context.Context) error {
	dir := filepath.Join(s.cfg.DataDir, "mail")
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "restorecon", Args: []string{"-F", "-i", filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")}})
	if err != nil {
		return fmt.Errorf("restorecon: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("restorecon: %s", strings.TrimSpace(res.Output))
	}
	return nil
}

// relabelMailTLS labels a self-signed pair mailTLS has just made; a failure
// is logged (the next start's refresh, or mp mail apply, labels it again).
func (s *Server) relabelMailTLS(ctx context.Context) {
	if s.profile.MAC() != "selinux" {
		return
	}
	if err := s.restoreconMailTLS(ctx); err != nil {
		s.log.Warn("mail: the self-signed certificate keeps the label of its directory, smtpd may not read it", "err", err)
	}
}

// settingSELinuxMailTLS records that a host whose mail server an older
// panel set up has the file contexts of the mail server's certificates;
// selinuxMailTLSDone is its value ("1": the self-signed pair alone).
const (
	settingSELinuxMailTLS = "selinux.mail_tls"
	selinuxMailTLSDone    = "2"
)

// refreshSELinuxMailTLS gives, once, an EL host whose mail server an older
// panel installed the file contexts of the self-signed pair (selinuxMailTLS)
// and of the certificate store (selinuxMailCerts), and labels both: a fresh
// install does it in selinuxMailPolicy. A failure leaves the flag as it was,
// and the next start tries again.
func (s *Server) refreshSELinuxMailTLS(ctx context.Context) {
	if s.profile.MAC() != "selinux" || !s.loadMailConfig(ctx).Installed {
		return
	}
	if v, _ := s.db.GetSetting(ctx, settingSELinuxMailTLS); v == selinuxMailTLSDone {
		return
	}
	if err := errors.Join(s.selinuxMailTLS(ctx), s.selinuxMailCerts(ctx)); err != nil {
		s.log.Warn("selinux: the mail server's certificates are not labelled cert_t yet; the next start tries again", "err", err)
		return
	}
	s.db.SetSetting(ctx, settingSELinuxMailTLS, selinuxMailTLSDone) //nolint:errcheck // retried at the next start
	s.log.Info("selinux: the mail server's certificates are labelled cert_t (smtpd reads them)")
}
