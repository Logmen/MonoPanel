package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// A host may run without IPv6. Booted with ipv6.disable=1 its kernel has no
// such address family at all: every IPv6 socket fails ("Address family not
// supported by protocol"). With disable_ipv6 = 1 on every interface it has
// the family and no address of it, ::1 included. After a reboot into either,
// nginx did not start on the sites' IPv6 listens ("socket() [2406:…]:80
// failed (97)" — every site down), dovecot not on listen = *, :: ("listen(::,
// 143) failed"), and postfix with inet_protocols = all warned at every
// command. So while IPv6 is off the panel renders the sites without their
// IPv6 listens — each keeps its address in the database, and the listens
// come back with IPv6 —, dovecot on * (127.0.0.1 on localhost only) and
// postfix with inet_protocols = ipv4; and at each start it compares the state
// with the one it rendered for last, and follows a change (followIPv6). An
// address that is merely not there yet (router advertisements after boot) is
// no IPv6 off: the interface has IPv6 on.

// procIPv6Conf holds each interface's IPv6 settings (<name>/disable_ipv6);
// tests point it elsewhere.
var procIPv6Conf = "/proc/sys/net/ipv6/conf"

// ipv6Usable tells whether this host can use IPv6 at all, from ifInet6
// (/proc/net/if_inet6, which only a kernel with the family has) and confDir
// (procIPv6Conf): not where the file is missing (ipv6.disable=1), nor where
// every interface has disable_ipv6 = 1 — all and default do not count: a
// network manager turns it on again for the interfaces it manages
// (systemd-networkd and NetworkManager do so), and then the host has IPv6.
// What cannot be read counts as IPv6 on, the panel's behaviour before.
func ipv6Usable(ifInet6, confDir string) bool {
	if _, err := os.Stat(ifInet6); err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return true
	}
	off := false
	for _, e := range entries {
		if e.Name() == "all" || e.Name() == "default" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(confDir, e.Name(), "disable_ipv6"))
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			return true
		}
		off = true
	}
	return !off
}

// hostIPv6 is ipv6Usable of this host.
func hostIPv6() bool { return ipv6Usable(procIfInet6, procIPv6Conf) }

// ipv6On is s.ipv6: whether the host can use IPv6 at all.
func (s *Server) ipv6On() bool { return s.ipv6 == nil || s.ipv6() }

// siteIPv6 is the address a site's server block listens on besides its IPv4
// one: its own IPv6 address while the host has IPv6 at all, none while it
// has not — nginx would not start on it.
func (s *Server) siteIPv6(site *store.Site) string {
	if !s.ipv6On() {
		return ""
	}
	return site.IPv6
}

// settingIPv6Rendered is the IPv6 state ("on", "off") the start-up refresh
// last rendered the sites' nginx files and the mail server for. None is
// "on": every panel before rendered them for a host with IPv6, so a host
// that has it renders nothing again at the first start of this version.
const settingIPv6Rendered = "host.ipv6_rendered"

func ipv6Word(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// ipv6Rendered is the stored state (settingIPv6Rendered).
func (s *Server) ipv6Rendered(ctx context.Context) string {
	if v, _ := s.db.GetSetting(ctx, settingIPv6Rendered); v == "off" {
		return v
	}
	return "on"
}

// ipv6Followed tells whether the files are rendered for the host's IPv6
// state of now: followIPv6 went through, or there was nothing to follow.
func (s *Server) ipv6Followed(ctx context.Context) bool {
	return s.ipv6Rendered(ctx) == ipv6Word(s.ipv6On())
}

// followIPv6 is the start-up refresh's step for a change of the host's IPv6
// state since the panel last rendered for it: a reboot with ipv6.disable=1,
// or back without it. The sites' nginx files and the mail server are
// rendered for the state of now, a nginx that failed at boot on them is
// started, postfix and dovecot start again on their addresses, and the state
// is remembered. A step that fails leaves it as it was: the next start tries
// again. Nothing changed, nothing is done.
func (s *Server) followIPv6(ctx context.Context) {
	if s.ipv6Followed(ctx) {
		return
	}
	on := s.ipv6On()
	if on {
		s.log.Info("IPv6 is on again on this host: the sites' IPv6 listens come back, and the mail server listens on IPv6 too")
	} else {
		s.log.Warn("IPv6 is off on this host (ipv6.disable=1, or disable_ipv6 on every interface): the sites' nginx files are rendered without their IPv6 listens, which nginx cannot bind, and the mail server listens on IPv4 alone; each site keeps its IPv6 address for when it is back")
	}
	if err := s.followIPv6Nginx(ctx, on); err != nil {
		s.log.Warn("IPv6 change: the sites' nginx files are not rendered for it; the next start tries again", "ipv6", ipv6Word(on), "err", err)
		return
	}
	if err := s.followIPv6Mail(ctx); err != nil {
		s.log.Warn("IPv6 change: the mail server did not follow it; the next start tries again (mp mail apply meanwhile)", "ipv6", ipv6Word(on), "err", err)
		return
	}
	if err := s.db.SetSetting(ctx, settingIPv6Rendered, ipv6Word(on)); err != nil {
		s.log.Warn("IPv6 change: not remembered; the next start renders for it again", "err", err)
	}
}

// ipv6ListenRe is a listen on an IPv6 address in a server block, with its
// line.
var ipv6ListenRe = regexp.MustCompile(`(?m)^[ \t]*listen[ \t]+\[[^\]\n]*\][^;\n]*;[ \t]*\n`)

// followIPv6Nginx renders the sites' server blocks for the IPv6 state on,
// all in one set with one check of nginx: while one file still had an IPv6
// listen, the check of any other would fail on it where the kernel has no
// IPv6 — a site's own apply, or the start-up refresh's, could not take them
// out one by one. IPv6 off, every site's block loses its IPv6 listens as it
// is, whatever the site's state, and so do the default servers of IPv6
// addresses (pruneDefaultServers); IPv6 back, the sites the refresh may apply
// are rendered as their apply would — the others get their listens back
// with their next apply —, and their addresses get default servers at once,
// as before the change: right after boot an address from router
// advertisements is not there yet, and nginx binds it all the same
// (net.ipv6.ip_nonlocal_bind). nginx is reloaded only when a file changed,
// and started when it failed at boot (failed, or waiting for its next
// restart): a nginx an administrator stopped stays stopped. The sites are
// locked meanwhile, each in turn, as their applies lock them.
func (s *Server) followIPv6Nginx(ctx context.Context, on bool) error {
	q, err := s.agent.Pkg(ctx, "query", "nginx")
	if err != nil {
		return err
	}
	if q.Installed["nginx"] == "" {
		return nil
	}
	if !on {
		if gone := s.pruneDefaultServers(ctx); len(gone) > 0 {
			s.log.Info("IPv6 is off: removed the default servers of its addresses", "files", gone)
		}
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return err
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].ID < sites[j].ID })
	unlock := make([]func(), 0, len(sites))
	defer func() {
		for _, u := range unlock {
			u()
		}
	}()
	for _, site := range sites {
		unlock = append(unlock, s.lockSite(site.ID))
	}
	var files []agent.FileSpec
	var names, back []string
	for _, site := range sites {
		// Read again under its lock: an apply may have changed it since
		// the list.
		cur, err := s.db.GetSite(ctx, site.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		f, rendered, err := s.followIPv6Site(ctx, cur, on)
		if err != nil {
			return fmt.Errorf("%s: %w", cur.Domain, err)
		}
		if f != nil {
			files, names = append(files, *f), append(names, cur.Domain)
		}
		if rendered && !slices.Contains(back, cur.IPv6) {
			back = append(back, cur.IPv6)
		}
	}
	if on && len(back) > 0 {
		defaults, err := s.defaultServerFilesFor(s.defaultInputs(ctx), back)
		if err != nil {
			return err
		}
		files = append(files, defaults...)
	}
	web := s.profile.Web()
	if len(files) > 0 {
		res, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Files: files, Validate: [][]string{web.NginxCheckArgv}, Reload: []string{web.NginxService}, Restore: []string{"/run/nginx.pid"}, Origin: "host:ipv6"})
		if err != nil {
			return err
		}
		if len(res.Written) > 0 {
			s.log.Info("IPv6 change: the sites' server blocks follow it", "ipv6", ipv6Word(on), "sites", strings.Join(names, ", "))
		}
	}
	st, err := s.agent.Service(ctx, web.NginxService, "status")
	if err != nil {
		return err
	}
	if a := st.Status.ActiveState; a == "failed" || a == "activating" {
		if _, err := s.agent.Service(ctx, web.NginxService, "start"); err != nil {
			return err
		}
		s.log.Info("IPv6 change: nginx started; it had failed on the configuration of the state before", "was", a)
	}
	return nil
}

// followIPv6Site is the server block of a site for the IPv6 state on, nil
// when it stays as it is: a site with no IPv6 address, one with no block on
// disk; IPv6 back, one the start-up refresh may not apply. rendered: IPv6
// back, the site's block listens on its IPv6 address (changed or not).
func (s *Server) followIPv6Site(ctx context.Context, site *store.Site, on bool) (spec *agent.FileSpec, rendered bool, err error) {
	if site.IPv6 == "" {
		return nil, false, nil
	}
	p := s.siteNginxConf(site.Domain)
	disk, err := s.agent.ReadFile(ctx, p, driftMaxRead)
	var ae *agent.Error
	switch {
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case disk.Missing || disk.Truncated:
		return nil, false, nil
	}
	if !on {
		out := ipv6ListenRe.ReplaceAllString(disk.Content, "")
		if out == disk.Content {
			return nil, false, nil
		}
		return &agent.FileSpec{Path: p, Content: out, Mode: 0o644}, false, nil
	}
	if site.Status != store.SiteActive {
		return nil, false, nil
	}
	u, ok := s.refreshable(ctx, site)
	if !ok {
		return nil, false, nil
	}
	l, conf, ok, err := s.renderSite(ctx, site, u)
	if err != nil || !ok {
		return nil, false, err
	}
	if conf.nginx == disk.Content {
		return nil, true, nil
	}
	return &agent.FileSpec{Path: l.nginxConf, Content: conf.nginx, Mode: 0o644}, true, nil
}

// followIPv6Mail renders the mail server for the IPv6 state of now and starts
// postfix and dovecot again on it: a reload changes neither's listeners, and
// a dovecot that failed at boot on listen = *, :: starts. The panel's
// firewall and firewalld follow as after a switch of listen.
func (s *Server) followIPv6Mail(ctx context.Context) error {
	c := s.loadMailConfig(ctx)
	if !c.Installed {
		return nil
	}
	logf := func(format string, args ...any) { s.log.Info("IPv6 change: mail: " + fmt.Sprintf(format, args...)) }
	if err := s.applyMailConfig(ctx, logf, true); err != nil && !mailConfigApplied(err) {
		return err
	}
	return s.mailListenCatchUp(ctx, c, logf)
}

// siteNginxConf is a site's server block.
func (s *Server) siteNginxConf(domain string) string {
	return path.Join(s.profile.Web().NginxConfDir, "monopanel", "sites", domain+".conf")
}

// ipv6Check is the doctor's "ipv6" line on a host whose IPv6 is off, or that
// was rendered for another state than it has now: nothing on a host with
// IPv6 rendered for it.
func (s *Server) ipv6Check(ctx context.Context) *apitypes.Check {
	const name = "ipv6"
	on, rendered := s.ipv6On(), s.ipv6Rendered(ctx)
	switch {
	case on && rendered == "on":
		return nil
	case on:
		c := check(name, "warn", "IPv6 is on again on this host, but the sites' nginx files and the mail server are rendered without it still: they follow at the panel's next start (systemctl restart monopanel-api)")
		return &c
	case rendered == "on":
		c := check(name, "warn", "IPv6 is off on this host (ipv6.disable=1, or disable_ipv6 on every interface), and the sites' nginx files and the mail server are not rendered without it yet: nginx and dovecot may not start on its addresses; the panel's start renders them (systemctl restart monopanel-api; journalctl -u monopanel-api says why the last one did not)")
		return &c
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil {
		return nil
	}
	var left []string
	for _, site := range sites {
		if site.IPv6 != "" && site.Status != store.SiteDeleting {
			left = append(left, site.Domain)
		}
	}
	sort.Strings(left)
	if len(left) == 0 {
		c := check(name, "ok", "IPv6 is off on this host (ipv6.disable=1, or disable_ipv6 on every interface): the sites and the mail server listen on IPv4 alone")
		return &c
	}
	c := check(name, "warn", fmt.Sprintf("IPv6 is off on this host (ipv6.disable=1, or disable_ipv6 on every interface): the IPv6 listens of %d sites are left out until it is back, the mail server listens on IPv4 alone; mp site set <domain> --ipv6 none drops a site's for good: %s", len(left), strings.Join(left, ", ")))
	return &c
}
