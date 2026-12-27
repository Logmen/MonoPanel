package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/store"
)

// settingFirewalldPorts lists the TCP ports ("8443/tcp 2096/tcp") the panel
// opened in firewalld for good for itself, the webmail and phpMyAdmin. They
// close again once nothing of the three is on them (firewalldFollowPorts):
// from port 1024 on any account of the host may listen, and what listens on a
// port the panel left would be reached at the panel's own name. A port that
// was open for good before the panel came to it is not on the list, and stays
// open. 80 and 443 belong to the sites, the mail protocols' ports have a list
// of their own (settingMailFirewalld).
const settingFirewalldPorts = "firewall.firewalld_ports"

// panelServicePorts are the TCP ports the panel itself (the port it moves to
// at its next start as well), the webmail and phpMyAdmin are on now.
func (s *Server) panelServicePorts(ctx context.Context) []string {
	ports := s.panelPorts()
	if c := s.loadMailConfig(ctx); c.WebmailPort > 0 && c.Webmail != "" {
		ports = append(ports, c.WebmailPort)
	}
	if p := s.pmaPortOpen(ctx); p > 0 {
		ports = append(ports, p)
	}
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, fmt.Sprintf("%d/tcp", p))
	}
	return out
}

// firewalldOwnPorts is the list of settingFirewalldPorts, under
// firewalldPortsMu and with firewalld running. Where there is none yet, the
// ports the three are on now and that are open for good are taken for the
// panel's: mp setup opened the panel's own, an earlier version the others,
// neither with a record.
func (s *Server) firewalldOwnPorts(ctx context.Context) ([]string, error) {
	v, err := s.db.GetSetting(ctx, settingFirewalldPorts)
	if !errors.Is(err, store.ErrNotFound) {
		return strings.Fields(v), err
	}
	own := []string{}
	for _, port := range s.panelServicePorts(ctx) {
		// A query that fails is no closed port: it would stay off the list
		// for good.
		_, permanent, err := s.firewalldQueryPort(ctx, port)
		if err != nil {
			return nil, err
		}
		if permanent && !slices.Contains(own, port) {
			own = append(own, port)
		}
	}
	return own, s.db.SetSetting(ctx, settingFirewalldPorts, strings.Join(own, " "))
}

// firewalldAddOwn is firewalldAdd for ports of the panel, the webmail and
// phpMyAdmin: those not open for good yet go on the panel's list first, as an
// opening without a record would never close. The sites' two never close, and
// are not listed.
func (s *Server) firewalldAddOwn(ctx context.Context, ports ...string) (running bool, err error) {
	if !s.firewalldRunning(ctx) {
		return false, nil
	}
	s.firewalldPortsMu.Lock()
	defer s.firewalldPortsMu.Unlock()
	own, err := s.firewalldOwnPorts(ctx)
	if err != nil {
		return true, err
	}
	known := len(own)
	for _, port := range ports {
		if port == "80/tcp" || port == "443/tcp" || slices.Contains(own, port) {
			continue
		}
		if _, permanent := s.firewalldPort(ctx, port); !permanent {
			own = append(own, port)
		}
	}
	if len(own) > known {
		if err := s.db.SetSetting(ctx, settingFirewalldPorts, strings.Join(own, " ")); err != nil {
			return true, err
		}
	}
	return s.firewalldAdd(ctx, ports...)
}

// firewalldFollowPorts closes in firewalld the ports the panel opened there
// and has left: its own after a move, once it answers on the new one, or
// after a move taken back before the restart; the webmail's and phpMyAdmin's
// after a move or their removal. Never one sshd answers on, and none at all
// while sshd's ports are not known. What fails stays on the list for the next
// time: it runs after every such change, at every start and once an hour, and
// asks firewalld only when there is something to close or no list yet.
func (s *Server) firewalldFollowPorts(ctx context.Context, logf func(string, ...any)) {
	s.firewalldPortsMu.Lock()
	defer s.firewalldPortsMu.Unlock()
	used := s.panelServicePorts(ctx)
	for port := range s.firewalldComing {
		used = append(used, port)
	}
	left := func(own []string) bool {
		return slices.ContainsFunc(own, func(port string) bool { return !slices.Contains(used, port) })
	}
	v, err := s.db.GetSetting(ctx, settingFirewalldPorts)
	if err != nil && !errors.Is(err, store.ErrNotFound) || err == nil && !left(strings.Fields(v)) || !s.firewalldRunning(ctx) {
		return
	}
	own, err := s.firewalldOwnPorts(ctx)
	if err != nil {
		s.log.Warn("firewalld: the ports the panel opened are not known yet; the panel looks again within the hour", "err", err)
		return
	}
	if !left(own) {
		return
	}
	ssh, err := s.sshPorts(ctx)
	if err != nil {
		logf("warning: firewalld: the ports %s stay open for now: %v", strings.Join(own, " "), err)
		return
	}
	for _, p := range append(append(ssh, mailOutsidePorts(s.loadMailConfig(ctx))...), 80, 443) {
		used = append(used, fmt.Sprintf("%d/tcp", p))
	}
	var keep, closed []string
	for _, port := range own {
		if slices.Contains(used, port) {
			keep = append(keep, port)
			continue
		}
		if n, _ := strconv.Atoi(strings.TrimSuffix(port, "/tcp")); n < 1024 {
			// The agent closes none of these, and no account can listen there.
			logf("firewalld: %s stays open, though nothing of the panel is on it any more: firewall-cmd --permanent --remove-port=%s and firewall-cmd --remove-port=%s close it", port, port, port)
			continue
		}
		if err := s.firewallCmd(ctx, "-q", "--permanent", "--remove-port="+port); err != nil {
			logf("warning: firewalld: %s stays open, though nothing of the panel is on it any more: %v; the panel tries again within the hour", port, err)
			keep = append(keep, port)
			continue
		}
		if err := s.firewallCmd(ctx, "-q", "--remove-port="+port); err != nil {
			logf("warning: firewalld: %s stays open until the next reload: %v", port, err)
		}
		closed = append(closed, port)
		// A webmail that comes to the port again opens it again.
		if v, _ := s.db.GetSetting(ctx, settingWebmailPortReady); v+"/tcp" == port {
			s.setWebmailReady(ctx, "")
		}
	}
	if err := s.db.SetSetting(ctx, settingFirewalldPorts, strings.Join(keep, " ")); err != nil {
		logf("warning: firewalld: %v", err)
	}
	if len(closed) > 0 {
		logf("firewalld: closed %s, nothing of the panel is on it any more", strings.Join(closed, " "))
	}
}

// holdPanelPort keeps port open in firewalld until release is called: between
// its opening and the write of config.yaml nothing says that the panel moves
// to it.
func (s *Server) holdPanelPort(port int) (release func()) {
	name := fmt.Sprintf("%d/tcp", port)
	count := func(by int) {
		s.firewalldPortsMu.Lock()
		defer s.firewalldPortsMu.Unlock()
		if s.firewalldComing == nil {
			s.firewalldComing = map[string]int{}
		}
		if s.firewalldComing[name] += by; s.firewalldComing[name] == 0 {
			delete(s.firewalldComing, name)
		}
	}
	count(1)
	return func() { count(-1) }
}

// panelPortsFollow brings the host's firewall to the ports the panel, the
// webmail and phpMyAdmin are on after a change of them: the panel's own table
// where it is on, else firewalld.
func (s *Server) panelPortsFollow(ctx context.Context, logf func(string, ...any)) error {
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v == "yes" {
		return s.applyFirewall(ctx)
	}
	s.firewalldFollowPorts(ctx, logf)
	return nil
}
