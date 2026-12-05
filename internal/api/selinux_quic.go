package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// HTTP/3 runs over QUIC, on udp/443: nginx binds that port on every address a
// site serves it on (the site's own listen … quic, the default servers'
// socket with reuseport). Under SELinux nginx's domain, httpd_t, binds only
// ports of the types it may name_bind, http_port_t among them, and EL9's
// policy has udp/443 in the range 1-511, reserved_port_t. nginx -t binds
// nothing and passes; the master refuses the configuration on its reload —
// the site's apply fails, nginx keeping its previous configuration, and so
// does every reload of nginx after it while the block stays on disk, and at
// the next boot nginx does not start at all. So before nginx gets its first
// QUIC listen the panel makes sure udp/443 is http_port_t, on an enforcing
// host and on a permissive one alike — switched to enforcing later, it would
// deny the bind just the same —, adding the label only where the loaded
// policy does not have it already (EL10's has udp/80 and udp/443 as
// http_port_t). Without SELinux (disabled, no policy
// loaded) nothing is labelled; the start of the API after SELinux came on
// labels it (refreshSELinuxQUIC). The label stays when the last site with
// HTTP/3 goes: it lets nginx bind one port of its own, nothing more.

// quicPortFix labels udp/443 by hand, for the messages.
const quicPortFix = "semanage port -a -t http_port_t -p udp 443"

// servesHTTP3 says whether a site serves HTTP/3 — as nginx does: http3 on, a
// certificate to serve (site.conf.tmpl listens for QUIC only with TLS), not
// suspended (the stub listens on TCP alone), not being removed.
func (s *Server) servesHTTP3(ctx context.Context, site *store.Site) bool {
	return site.HTTP3 && site.SSL == "auto" && site.Status != store.SiteSuspended && site.Status != store.SiteDeleting && s.certForSite(ctx, site) != nil
}

// selinuxPortType is the type the policy gives a port, read from the list of
// `semanage port -l` ("http_port_t   tcp   80, 81, 443, …", a range as
// 1-511): of the entries of the protocol that cover the port the narrowest,
// as the policy matches a port before the range around it. Two entries of
// one width are the base policy's and a local one (semanage port -m), and
// the local one wins; the one the panel adds is http_port_t. "" when no
// entry covers the port.
func selinuxPortType(list, proto string, port int) string {
	typ, width := "", -1
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != proto {
			continue
		}
		for _, item := range strings.Split(strings.Join(f[2:], ""), ",") {
			lo, hi, ok := strings.Cut(item, "-")
			if !ok {
				hi = lo
			}
			l, errL := strconv.Atoi(lo)
			h, errH := strconv.Atoi(hi)
			if errL != nil || errH != nil || port < l || port > h {
				continue
			}
			if w := h - l; width < 0 || w < width || (w == width && f[0] == "http_port_t") {
				typ, width = f[0], w
			}
		}
	}
	return typ
}

// quicPortType is udp/443's type in the loaded policy (selinuxPortType).
// semanage comes with the hosting policy (selinuxHostingPolicy); with
// install, a host an older panel never prepared gets it first.
func (s *Server) quicPortType(ctx context.Context, install bool) (string, error) {
	list := func() (*agent.ToolResponse, error) {
		return s.agent.Tool(ctx, &agent.ToolRequest{Name: "semanage", Args: []string{"port", "-l"}, TimeoutSeconds: 120})
	}
	res, err := list()
	var ae *agent.Error
	if install && errors.As(err, &ae) && ae.Message == "tool not installed: semanage" {
		if _, err := s.agent.Pkg(ctx, "install", "policycoreutils-python-utils"); err != nil {
			return "", fmt.Errorf("install semanage: %w", err)
		}
		res, err = list()
	}
	if err != nil {
		return "", fmt.Errorf("semanage port -l: %w", err)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("semanage port -l: %s", strings.TrimSpace(res.Output))
	}
	return selinuxPortType(res.Output, "udp", 443), nil
}

// ensureQUICPort makes udp/443 http_port_t where SELinux is on and the loaded
// policy has it as something else; added tells that it labelled it now.
// Once the port is known to be http_port_t (quicPortOK) nothing is asked
// again until the API's next start, or until the doctor finds it otherwise.
// One runs at a time (quicPortMu): the jobs of an import apply their sites
// side by side, and each would run semanage again.
func (s *Server) ensureQUICPort(ctx context.Context) (added bool, err error) {
	if s.profile.MAC() != "selinux" || !s.selinuxStatus().Supported || s.quicPortOK.Load() {
		return false, nil
	}
	s.quicPortMu.Lock()
	defer s.quicPortMu.Unlock()
	if s.quicPortOK.Load() {
		return false, nil
	}
	typ, err := s.quicPortType(ctx, true)
	if err != nil {
		return false, quicPortError("", err)
	}
	if typ == "http_port_t" {
		s.quicPortOK.Store(true)
		return false, nil
	}
	if err := s.selinuxPortLabel(ctx, "udp", 443); err != nil {
		return false, quicPortError(typ, err)
	}
	s.quicPortOK.Store(true)
	// A label fixed, as by a relabel: the doctor's selinux line counts the
	// web server's denials from now on, not the name_bind refusals of
	// today's reloads before the label (settingSELinuxRelabeledAt).
	s.db.SetSetting(ctx, settingSELinuxRelabeledAt, time.Now().UTC().Format(time.RFC3339)) //nolint:errcheck // only the doctor's count starts earlier
	return true, nil
}

// quicPortError says why udp/443 is not http_port_t, and how to make it so.
func quicPortError(typ string, err error) error {
	is := "could not be read from the loaded policy"
	if typ != "" {
		is = "is " + typ + " in the loaded policy"
	}
	return fmt.Errorf("SELinux lets nginx bind udp/443, the QUIC sockets of HTTP/3, only as http_port_t; the port %s, and the panel could not label it (%w): run `%s` (-m instead of -a where semanage says the port is already defined), then apply the site again", is, err, quicPortFix)
}

// quicPortReady is ensureQUICPort for what is about to give nginx a QUIC
// listen. The label added is logged through logf. Where it still is not in
// place, an enforcing host gets the reason back and nothing is applied —
// nginx is never handed a listen its master refuses, and with it every
// reload after —; a permissive host, which denies nothing now, gets a
// warning, and the doctor's http3 line keeps it in view.
func (s *Server) quicPortReady(ctx context.Context, logf func(string, ...any)) error {
	added, err := s.ensureQUICPort(ctx)
	switch {
	case err == nil:
		if added {
			logf("selinux: udp/443 labelled http_port_t: nginx may bind the QUIC sockets of HTTP/3")
		}
		return nil
	case s.selinuxStatus().Mode != "enforcing":
		logf("warning: %v; SELinux is permissive and denies nothing now, but enforcing it would refuse nginx the bind", err)
		return nil
	}
	return err
}

// refreshSELinuxQUIC is the start-up refresh's step for a host whose sites
// got HTTP/3 before the panel labelled udp/443. Up to 0.9.15 nobody saw the
// reload's refusal: the site applied, nginx served on with the configuration
// before it, refused every reload since and did not start at the next boot;
// a panel with the reload guard failed the apply. With a site that has
// HTTP/3 on (a certificate or not: its block may still listen from before)
// the port is labelled where the policy lacks it, first of all the steps
// that reload nginx. Labelled now, a running nginx reloads and takes the
// configuration on disk, one that failed (at boot) starts — one an
// administrator stopped stays stopped —, and the sites whose apply failed
// because nginx kept its previous configuration are applied again: their
// files are what nginx takes now, their status and the firewall's udp/443
// follow with the apply. Another site in error is left to its owner.
func (s *Server) refreshSELinuxQUIC(ctx context.Context) {
	if s.profile.MAC() != "selinux" || !s.selinuxStatus().Supported {
		return
	}
	sites, err := s.db.ListSites(ctx, 0)
	if err != nil || !slices.ContainsFunc(sites, func(site *store.Site) bool { return site.HTTP3 && site.Status != store.SiteDeleting }) {
		return
	}
	added, err := s.ensureQUICPort(ctx)
	if err != nil {
		s.log.Warn("selinux: HTTP/3", "err", err)
		return
	}
	if !added {
		return
	}
	s.log.Info("selinux: udp/443 labelled http_port_t: nginx may bind the QUIC sockets of the sites' HTTP/3")
	s.nginxTakesQUIC(ctx)
	var names []string
	for _, site := range sites {
		if site.Status != store.SiteError || !strings.Contains(site.LastError, agent.NginxKeptConfig) {
			continue
		}
		if _, err := s.enqueueSiteApply(ctx, site, "system"); err != nil {
			s.log.Warn("selinux: HTTP/3: the site is not applied again; mp site apply puts it right", "site", site.Domain, "err", err)
			continue
		}
		names = append(names, site.Domain)
	}
	if len(names) > 0 {
		s.log.Info("selinux: HTTP/3: sites applied again, their apply failed as nginx could not bind udp/443", "sites", strings.Join(names, ", "))
	}
}

// nginxTakesQUIC has nginx take the configuration on disk once udp/443 is
// labelled: a running master reloads (checked first), one that failed —
// at boot, on a QUIC listen it could not bind — starts. One an
// administrator stopped stays stopped.
func (s *Server) nginxTakesQUIC(ctx context.Context) {
	web := s.profile.Web()
	st, err := s.agent.Service(ctx, web.NginxService, "status")
	if err != nil {
		s.log.Warn("selinux: HTTP/3: nginx's state is not known; it takes the label with its next reload", "err", err)
		return
	}
	switch a := st.Status.ActiveState; a {
	case "active", "reloading":
		if _, err := s.agent.ApplyConfigSet(ctx, &agent.ApplyConfigSetRequest{Validate: [][]string{web.NginxCheckArgv}, TryReload: []string{web.NginxService}, Force: true, Origin: "selinux:quic"}); err != nil {
			s.log.Warn("selinux: HTTP/3: nginx did not reload with udp/443 labelled", "err", err)
			return
		}
		s.log.Info("selinux: HTTP/3: nginx reloaded with udp/443 labelled")
	case "failed", "activating":
		if _, err := s.agent.Service(ctx, web.NginxService, "start"); err != nil {
			s.log.Warn("selinux: HTTP/3: nginx did not start with udp/443 labelled", "was", a, "err", err)
			return
		}
		s.log.Info("selinux: HTTP/3: nginx started; it had failed on a QUIC listen it could not bind", "was", a)
	}
}

// quicPortCheck is the SELinux side of the doctor's http3 line while a site
// serves HTTP/3: nil where SELinux is not on, or udp/443 is http_port_t, or
// semanage cannot tell; else a failure (a warning where SELinux is
// permissive) with the fix. A label found missing is asked for again at the
// next apply of a site with HTTP/3, which then adds it.
func (s *Server) quicPortCheck(ctx context.Context) *apitypes.Check {
	if s.profile.MAC() != "selinux" {
		return nil
	}
	st := s.selinuxStatus()
	if !st.Supported {
		return nil
	}
	typ, err := s.quicPortType(ctx, false)
	if err != nil || typ == "http_port_t" {
		return nil
	}
	s.quicPortOK.Store(false)
	is := "is " + typ
	if typ == "" {
		is = "has no type"
	}
	status, effect := "fail", "nginx's master refuses every reload while a site's block listens there, and nginx does not start at boot"
	if st.Mode != "enforcing" {
		status, effect = "warn", "SELinux is permissive and denies nothing now; enforcing, nginx's master would refuse every reload while a site's block listens there"
	}
	c := check("http3", status, fmt.Sprintf("HTTP/3 is on, but udp/443 %s in the loaded SELinux policy, not http_port_t: nginx may not bind its QUIC sockets — %s; %s (-m instead of -a where semanage says the port is already defined), or mp site apply <a site with HTTP/3>", is, effect, quicPortFix))
	return &c
}
