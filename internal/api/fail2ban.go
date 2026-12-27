package api

import (
	"context"
	"encoding/json"
	"net"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/osprofile"
	"monopanel/internal/render"
	"monopanel/internal/systemd"
)

const (
	// settingFail2banTrusted is the JSON list of addresses fail2ban never bans.
	settingFail2banTrusted = "fail2ban.trusted"
	fail2banJailPath       = "/etc/fail2ban/jail.d/monopanel.local"
	// fail2banPortsPath is a .conf, which fail2ban reads before jail.local:
	// a port an administrator gave a jail there or in zz-local.local stays.
	fail2banPortsPath = "/etc/fail2ban/jail.d/monopanel.conf"
	fail2banFilterDir = "/etc/fail2ban/filter.d"
	fail2banService   = "fail2ban.service"
)

// fail2banFilters are the filters the panel ships; the ones for mail include
// the distribution's.
var fail2banFilters = []string{"monopanel", "monopanel-dovecot", "monopanel-postfix"}

// fail2banPackages is what to install and the package whose version says
// fail2ban is there. On EL the fail2ban meta package also brings
// fail2ban-sendmail, which needs some /usr/sbin/sendmail — dnf picks exim on a
// host without postfix — and fail2ban-firewalld with firewalld itself. The
// panel bans through nftables and sends no mail, so the server alone is
// installed there. nftables is named: fail2ban only recommends it, and without
// nft its jails count, report bans and close no port.
func (s *Server) fail2banPackages() (install []string, version string) {
	if s.profile.Family() == osprofile.FamilyDebian {
		return []string{"fail2ban", "python3-systemd", "nftables"}, "fail2ban"
	}
	return []string{"fail2ban-server", "python3-systemd", "nftables"}, "fail2ban-server"
}

// fail2banTrusted lists the addresses in ignoreip besides loopback.
func (s *Server) fail2banTrusted(ctx context.Context) []string {
	out := []string{}
	if raw, err := s.db.GetSetting(ctx, settingFail2banTrusted); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil { // a stored "null": GET /firewall promises a list
		out = []string{}
	}
	return out
}

func (s *Server) setFail2banTrusted(ctx context.Context, list []string) error {
	sort.Strings(list)
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.db.SetSetting(ctx, settingFail2banTrusted, string(raw))
}

// normalizeSource writes an address or a network the canonical way, so that
// the same one is not kept twice.
func normalizeSource(src string) (string, bool) {
	src = strings.TrimSpace(src)
	if ip := net.ParseIP(src); ip != nil {
		return ip.String(), true
	}
	if _, n, err := net.ParseCIDR(src); err == nil {
		return n.String(), true
	}
	return "", false
}

// fail2banSiteLogs lists the nginx logs of every site, and of the webmail
// published on a port, in their accounts' directories of the log tree. The
// files exist: a site's logs are made before its configuration is applied.
// A site an older panel set up writes into data/logs until it has moved
// (siteMoves), which fail2ban, as root, is not to read — the agent allows
// log paths in /var/log and the tree only. Its files in the tree are listed
// once the move made them, empty until the site moves (siteMove.Made): the
// move then leaves the jails as they are, and fail2ban is not restarted
// once a site. Before that they may not be there, and are left out.
func (s *Server) fail2banSiteLogs(ctx context.Context) (access, errs []string) {
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil, nil
	}
	moves := s.siteMovesState(ctx)
	for _, site := range sites {
		if mv, unmoved := moves.Sites[site.ID]; unmoved && !mv.Made {
			continue
		}
		owner, err := s.db.GetUserByID(ctx, site.UserID)
		if err != nil {
			continue
		}
		logs := s.siteLogDir(owner.Login)
		access = append(access, path.Join(logs, site.Domain+".access.log"))
		errs = append(errs, path.Join(logs, site.Domain+".error.log"))
		if c := s.loadMailConfig(ctx); c.Webmail == site.Domain && c.WebmailPort > 0 && moves.Webmail == nil {
			access = append(access, path.Join(logs, webmailLogNames[0]))
			errs = append(errs, path.Join(logs, webmailLogNames[1]))
		}
	}
	sort.Strings(access)
	sort.Strings(errs)
	return access, errs
}

// refreshFail2banAfter is refreshFail2ban once ensureSiteLogs has made the
// files made. fail2ban opens the files its jails list when it starts and
// leaves out one that is not there then until it starts again, which jails
// that stay as they were do not bring about: so a log the jails listed
// before it existed has a running fail2ban restarted — the logs of a site
// suspended under 0.8.19, which the log move leaves alone and the jails
// list all the same, made when the site is unsuspended. One that does not
// run reads them when it starts. The log move makes the logs of its sites
// before it applies them, and their applies make nothing.
func (s *Server) refreshFail2banAfter(ctx context.Context, made []string) {
	if v, _ := s.db.GetSetting(ctx, settingFail2ban); v == "installed" && s.fail2banLists(ctx, made) {
		if res, err := s.agent.Service(ctx, fail2banService, "status"); err == nil && res.Status.ActiveState == "active" {
			if err := s.applyFail2ban(ctx, true); err != nil {
				s.log.Warn("fail2ban jails", "err", err)
			}
			return
		}
	}
	s.refreshFail2ban(ctx)
}

// fail2banLists tells whether the jails list any of the files.
func (s *Server) fail2banLists(ctx context.Context, files []string) bool {
	if len(files) == 0 {
		return false
	}
	access, errs := s.fail2banSiteLogs(ctx)
	listed := map[string]bool{}
	for _, f := range append(access, errs...) {
		listed[f] = true
	}
	for _, f := range files {
		if listed[f] {
			return true
		}
	}
	return false
}

// applyFail2ban writes the jails from the panel's state: the sites' logs, the
// mail server and the trusted addresses. fail2ban is restarted only when a
// file changed (restart forces it: the package has just been installed, or
// fail2ban is down — refreshFail2ban).
func (s *Server) applyFail2ban(ctx context.Context, restart bool) error {
	nginx := false
	if q, err := s.agent.Pkg(ctx, "query", "nginx"); err == nil {
		_, nginx = q.Installed["nginx"]
	}
	mail, postfixUID := s.fail2banMail(ctx)
	own := s.ownAddresses()
	access, errs := s.fail2banSiteLogs(ctx)
	// Known or not, the jail is written: a ban for SSH closes every port
	// while nobody can tell sshd's.
	sshPorts, sshErr := s.sshPorts(ctx)
	if sshErr != nil {
		s.log.Warn("fail2ban: a ban for SSH closes every port", "err", sshErr)
	}
	sshPort := sshJailPort(sshPorts)
	webPorts, webProtocol := s.fail2banWeb(ctx)
	jail, err := s.render.Render("fail2ban/jail.local.tmpl", render.Fail2ban{
		BanTime: "1h", FindTime: "10m", MaxRetry: 5, PanelPort: strconv.Itoa(s.panelPort()), Nginx: nginx,
		IgnoreIPs: s.fail2banTrusted(ctx), OwnAddresses: own, AccessLogs: access, ErrorLogs: errs, Mail: mail, PostfixUID: postfixUID,
	})
	if err != nil {
		return err
	}
	ports, err := s.render.Render("fail2ban/ports.conf.tmpl", render.Fail2banPorts{SSHPort: sshPort, WebPorts: webPorts, WebProtocol: webProtocol})
	if err != nil {
		return err
	}
	files := []agent.FileSpec{
		{Path: fail2banPortsPath, Content: ports, Mode: 0o600},
		{Path: fail2banJailPath, Content: jail, Mode: 0o600},
	}
	for _, name := range fail2banFilters {
		filter, _, err := s.render.Source("fail2ban/filter-" + name + ".conf")
		if err != nil {
			return err
		}
		files = append(files, agent.FileSpec{Path: path.Join(fail2banFilterDir, name+".conf"), Content: string(filter), Mode: 0o644})
	}
	req := &agent.ApplyConfigSetRequest{
		Files: files,
		// A restart, not a reload: the unit reloads through fail2ban-client,
		// which SELinux confines to its own domain (fail2ban_client_t) — it
		// cannot look into the accounts' directories, finds no site logs and
		// drops them from the jails without a word. The server reads the
		// configuration itself at start and may. Bans survive the restart:
		// fail2ban keeps them in its database.
		Validate: [][]string{{"/usr/bin/fail2ban-client", "-t"}}, Restart: []string{fail2banService}, Force: restart, Origin: "fail2ban"}
	if _, err = s.agent.ApplyConfigSet(ctx, req); err == nil {
		s.fail2banOwn.Store(&own)
		s.fail2banSSH.Store(&sshPort)
	}
	return err
}

// fail2banWeb are the ports nginx answers on, which a ban of an nginx jail
// closes, and their protocol: the sites', the webmail's and phpMyAdmin's,
// over udp as well while a site serves HTTP/3 — a browser that was banned on
// tcp alone went on over it.
func (s *Server) fail2banWeb(ctx context.Context) (ports, protocol string) {
	list, protocol := []int{80, 443}, "tcp"
	for _, sp := range s.firewallServicePorts(ctx) {
		switch sp.Service {
		case "webmail", "phpmyadmin":
			if !slices.Contains(list, sp.Port) {
				list = append(list, sp.Port)
			}
		case "http3":
			protocol = "tcp,udp"
		}
	}
	return joinPorts(list, ","), protocol
}

// followFail2banAddrs writes the jails again once the host's addresses are
// others than those they leave out: after a boot an IPv6 address comes from
// the router when the start-up refresh has written them already, and an
// address can be added to a server that runs. It looks at the end of that
// refresh and once an hour.
func (s *Server) followFail2banAddrs(ctx context.Context) {
	if own := s.fail2banOwn.Load(); own != nil && !sameAddrs(*own, s.ownAddresses()) {
		s.refreshFail2ban(ctx)
	}
}

// fail2banMail tells whether the panel's mail server is installed, whose
// sign-ins get jails of their own, and the uid postfix logs as (0: no such
// user, and no jail for it). Mail the panel did not install stays the
// administrator's to watch.
func (s *Server) fail2banMail(ctx context.Context) (mail bool, postfixUID int) {
	if !s.loadMailConfig(ctx).Installed {
		return false, 0
	}
	u, err := lookupSystemUser("postfix")
	if err == nil {
		postfixUID, err = strconv.Atoi(u.Uid)
	}
	if err != nil {
		s.log.Warn("fail2ban: no jail for the sign-ins postfix refuses: its user is not to be found", "err", err)
		return true, 0
	}
	return true, postfixUID
}

// refreshFail2ban brings the jails up to date after the sites or the mail
// server changed, and at startup on a host that got its jails from an older
// panel. Without fail2ban it does nothing. A fail2ban that should run and does
// not — enabled, but stopped or failed: a restart systemd refused for the start
// limit (every new site restarts it, and an import creates them back to back),
// a crash — is restarted, once a refresh, even when the jails stay as they are:
// the agent restarts it only for jails that changed, and so nothing else would.
func (s *Server) refreshFail2ban(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingFail2ban); v != "installed" {
		return
	}
	restart := false
	if res, err := s.agent.Service(ctx, fail2banService, "status"); err == nil && fail2banDown(res.Status) {
		s.log.Warn("fail2ban is enabled but not running: restarting it with the jails", "state", res.Status.ActiveState, "sub_state", res.Status.SubState)
		restart = true
	}
	if err := s.applyFail2ban(ctx, restart); err != nil {
		s.log.Warn("fail2ban jails", "err", err)
	}
}

// ensureFail2banNft installs nft on a Debian host an older panel put fail2ban
// on without it (fail2banPackages). A ban calls it by name, so fail2ban needs
// no restart. It runs once a start: an apt that fails is not tried again with
// every site. A fail2ban the administrator took away, which the setting does
// not know, leaves the host's packages alone.
func (s *Server) ensureFail2banNft(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingFail2ban); v != "installed" {
		return
	}
	_, pkg := s.fail2banPackages()
	if q, err := s.agent.Pkg(ctx, "query", pkg); err != nil || q.Installed[pkg] == "" {
		return
	}
	if err := s.ensurePackages(ctx, nil, "nftables"); err != nil {
		s.log.Warn("fail2ban cannot ban anyone: the nftables package is not there and did not install", "err", err)
	}
}

// fail2banDown tells a fail2ban that is to run at boot and does not run
// now. One an administrator disabled stays as it is, and one starting or
// stopping is on its way.
func fail2banDown(st systemd.Status) bool {
	return st.UnitFileState == "enabled" && (st.ActiveState == "inactive" || st.ActiveState == "failed")
}
