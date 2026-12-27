package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// firewalldOpen opens ports ("80/tcp") in firewalld when it is running. Some
// EL images (Oracle Linux) ship it enabled with only ssh allowed, and a panel
// nobody can reach is no panel. Without firewalld nothing happens; once the
// panel's own nftables firewall takes over, firewalld is gone (see
// firewallEnable). Failures are logged, not fatal: the service itself works.
func (s *Server) firewalldOpen(ctx context.Context, logf func(string, ...any), ports ...string) {
	running, err := s.firewalldAddOwn(ctx, ports...)
	switch {
	case !running:
	case err != nil:
		logf("firewalld: cannot open %s: %v", strings.Join(ports, " "), err)
	default:
		logf("firewalld: opened %s", strings.Join(ports, " "))
	}
}

// firewalldAdd opens ports in firewalld for good and at once: a permanent
// rule (what a reload or a reboot brings back) and the same rule at runtime
// (what works now). No --reload: it drops every runtime-only rule, somebody
// else's included. A port open already is only a warning to firewall-cmd,
// exit code 0. running is false when there is no firewalld to talk to.
func (s *Server) firewalldAdd(ctx context.Context, ports ...string) (running bool, err error) {
	if !s.firewalldRunning(ctx) {
		return false, nil
	}
	add := make([]string, 0, len(ports))
	for _, p := range ports {
		add = append(add, "--add-port="+p)
	}
	if err := s.firewallCmd(ctx, append([]string{"-q", "--permanent"}, add...)...); err != nil {
		return true, err
	}
	return true, s.firewallCmd(ctx, append([]string{"-q"}, add...)...)
}

// firewalldPort says whether a port ("443/udp") is open in firewalld now
// (runtime) and for good (permanent). The two differ until a reload: an
// admin's --permanent alone, or a port opened at runtime only, which the
// next reload or reboot takes away. A query that fails counts as closed
// here; what must not take a failure for a closed port asks
// firewalldQueryPort (adoptMailFirewalld).
func (s *Server) firewalldPort(ctx context.Context, port string) (runtime, permanent bool) {
	runtime, permanent, _ = s.firewalldQueryPort(ctx, port)
	return runtime, permanent
}

// firewalldQueryPort is firewalldPort that tells a failed query from a
// closed port: firewall-cmd answers 0 for open and 1 for closed; any other
// exit code — firewalld busy or reloading, its D-Bus not answering — or an
// agent that did not run it is the error, the port's side unknown.
func (s *Server) firewalldQueryPort(ctx context.Context, port string) (runtime, permanent bool, err error) {
	query := func(args ...string) (bool, error) {
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "firewall-cmd", Args: args})
		switch {
		case err != nil:
			return false, err
		case res.ExitCode == 0:
			return true, nil
		case res.ExitCode == 1:
			return false, nil
		}
		if out := strings.TrimSpace(res.Output); out != "" {
			return false, fmt.Errorf("firewall-cmd %s: exit code %d: %s", strings.Join(args, " "), res.ExitCode, out)
		}
		return false, fmt.Errorf("firewall-cmd %s: exit code %d", strings.Join(args, " "), res.ExitCode)
	}
	// Both are asked, as firewalldPort always did; the first failure is
	// the one said.
	runtime, err = query("-q", "--query-port="+port)
	permanent, errPermanent := query("-q", "--permanent", "--query-port="+port)
	if err == nil {
		err = errPermanent
	}
	return runtime, permanent, err
}

// firewallCmd runs firewall-cmd; a non-zero exit is an error with its output.
func (s *Server) firewallCmd(ctx context.Context, args ...string) error {
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "firewall-cmd", Args: args})
	switch {
	case err != nil:
		return err
	case res.ExitCode != 0:
		if out := strings.TrimSpace(res.Output); out != "" {
			return errors.New(out)
		}
		return fmt.Errorf("firewall-cmd %s: exit code %d", strings.Join(args, " "), res.ExitCode)
	}
	return nil
}

// firewalldUnit is firewalld's service.
const firewalldUnit = "firewalld.service"

// firewalldRunning reports whether firewalld is installed and active.
// systemd is asked first: firewall-cmd waits for a stopped firewalld for ten
// seconds before it says so.
func (s *Server) firewalldRunning(ctx context.Context) bool {
	if st, err := s.agent.Service(ctx, firewalldUnit, "status"); err == nil && (st.Status.ActiveState == "inactive" || st.Status.ActiveState == "failed") {
		return false
	}
	res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "firewall-cmd", Args: []string{"--state"}})
	return err == nil && res.ExitCode == 0 && strings.Contains(res.Output, "running")
}

// settingFirewalldRetired says that a firewalld that filtered this host was
// stopped by the panel for its own table: mp firewall disable gives the host
// back to that one, and leaves alone a firewalld an administrator stopped.
const settingFirewalldRetired = "firewall.firewalld_retired"

// firewalldRetire stops and disables firewalld once the panel's nftables
// table is loaded: two rule sets on one host only confuse each other.
//
// The EL fail2ban unit is PartOf=firewalld.service, so stopping firewalld
// stops fail2ban too — and fail2ban lifts every ban on the way out. It
// reports whether fail2ban was running then; the caller starts it again
// (ozarign.kz, 13.10.2026: fail2ban stayed dead after an unban that enabled
// the firewall).
func (s *Server) firewalldRetire(ctx context.Context) (fail2banStopped bool, err error) {
	if !s.firewalldRunning(ctx) {
		return false, nil
	}
	if st, err := s.agent.Service(ctx, fail2banService, "status"); err == nil && st.Status.ActiveState == "active" {
		fail2banStopped = true
	}
	// Recorded first: a stop whose record is missing would not be undone.
	if err := s.db.SetSetting(ctx, settingFirewalldRetired, "1"); err != nil {
		return false, err
	}
	for _, action := range []string{"stop", "disable"} {
		if _, err := s.agent.Service(ctx, firewalldUnit, action); err != nil {
			return fail2banStopped, fmt.Errorf("firewalld %s: %w", action, err)
		}
	}
	return fail2banStopped, nil
}

// firewalldReturn puts the firewalld the panel stopped back in charge,
// before the panel's table goes. It runs with SSH, the sites and the panel
// open in it, or not at all: firewalld knows none of the ports the panel
// opened in its own table, and one that would shut the administrator out is
// stopped again. back is false without an error when the panel stopped none.
func (s *Server) firewalldReturn(ctx context.Context) (back bool, err error) {
	if v, _ := s.db.GetSetting(ctx, settingFirewalldRetired); v == "" {
		return false, nil
	}
	defer func() {
		// Once: what becomes of firewalld from here on is the
		// administrator's.
		if derr := s.db.DeleteSetting(ctx, settingFirewalldRetired); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			s.log.Warn("firewall: the record of a stopped firewalld stays", "err", derr)
		}
	}()
	if s.firewalldRunning(ctx) {
		return true, nil // started by hand meanwhile, with what it lets in
	}
	ssh, err := s.sshPorts(ctx)
	if err != nil {
		return false, fmt.Errorf("it is not started: %w, and firewalld would shut SSH out", err)
	}
	fail2ban := false
	if st, err := s.agent.Service(ctx, fail2banService, "status"); err == nil && st.Status.ActiveState == "active" {
		fail2ban = true
	}
	if _, err := s.agent.Service(ctx, firewalldUnit, "start"); err != nil {
		return false, fmt.Errorf("it did not start: %w", err)
	}
	var ports, own []string
	for _, p := range append(ssh, 80, 443) {
		if port := fmt.Sprintf("%d/tcp", p); !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	for _, p := range s.panelPorts() {
		if port := fmt.Sprintf("%d/tcp", p); !slices.Contains(ports, port) {
			own = append(own, port)
		}
	}
	running, err := s.firewalldAdd(ctx, ports...)
	if err == nil && running {
		running, err = s.firewalldAddOwn(ctx, own...)
	}
	if err == nil && !running {
		err = errors.New("it does not answer")
	}
	if err == nil {
		_, err = s.agent.Service(ctx, firewalldUnit, "enable")
	}
	if err != nil {
		s.agent.Service(ctx, firewalldUnit, "stop") //nolint:errcheck // the error that counts is the one before
		if fail2ban {
			// Its unit on EL stops with firewalld's (firewalldRetire).
			s.agent.Service(ctx, fail2banService, "start") //nolint:errcheck // best effort: refreshFail2ban starts it as well
		}
		return false, fmt.Errorf("it is stopped again, as it would have shut out %s: %w", strings.Join(append(ports, own...), ", "), err)
	}
	return true, nil
}

// firewalldServices opens in a firewalld that has just taken over from the
// panel's table what the table opened for the panel's services: the mail
// server's ports, the webmail's, phpMyAdmin's and udp/443 for HTTP/3. A
// failure is logged: SSH, the sites and the panel are open already.
func (s *Server) firewalldServices(ctx context.Context) {
	logf := func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) }
	c := s.loadMailConfig(ctx)
	_ = s.firewalldOpenMail(ctx, logf, mailOutsidePorts(c))
	var ports []string
	if c.WebmailPort > 0 && c.Webmail != "" {
		ports = append(ports, fmt.Sprintf("%d/tcp", c.WebmailPort))
	}
	if p := s.pmaPortOpen(ctx); p > 0 {
		ports = append(ports, fmt.Sprintf("%d/tcp", p))
	}
	if len(ports) > 0 {
		s.firewalldOpen(ctx, logf, ports...)
	}
	s.firewallHTTP3(ctx, logf)
}

// firewalldStatus is what a running firewalld filters with — its default
// zone with the services and ports open in it now —, nil while it does not
// run. Read-only: the panel does not manage firewalld beyond opening its own
// ports (firewalldAdd), but while its own table is off, firewalld is what
// filters the host, and the firewall page says so.
func (s *Server) firewalldStatus(ctx context.Context) *apitypes.FirewalldStatus {
	if !s.firewalldRunning(ctx) {
		return nil
	}
	st := &apitypes.FirewalldStatus{Services: []string{}, Ports: []string{}}
	read := func(arg string) string {
		res, err := s.agent.Tool(ctx, &agent.ToolRequest{Name: "firewall-cmd", Args: []string{arg}})
		if err != nil || res.ExitCode != 0 {
			return ""
		}
		return res.Output
	}
	st.Zone = strings.TrimSpace(read("--get-default-zone"))
	st.Services = append(st.Services, strings.Fields(read("--list-services"))...)
	st.Ports = append(st.Ports, strings.Fields(read("--list-ports"))...)
	return st
}

// settingMailFirewalld lists the ports ("587/tcp 993/tcp …") the panel
// opened in firewalld for the mail protocols — permanent rules it added
// there itself, a port open for good before is not on it. They are what it
// closes again once mail listens on localhost only (firewalldCloseMail); an
// administrator's opening stays. A panel before the setting listen opened
// the mail ports without this record: those become the panel's once, at the
// first start of this version (adoptMailFirewalld).
const settingMailFirewalld = "mail.firewalld_ports"

// settingMailFirewalldAdopted says that the start of this version has
// decided which of the open mail ports an earlier version opened
// (adoptMailFirewalld): it does so once.
const settingMailFirewalldAdopted = "mail.firewalld_adopted"

// adoptMailFirewalld records, once, as the panel's own the mail ports an
// earlier version of the panel opened in firewalld without a record: on a
// host whose mail server it installed before the record existed — no record
// at the first start of this version, which has not installed anything yet
// —, the mail ports open in firewalld (for good or at runtime) that the
// install opens for this configuration (mailPortsFor). Such an install
// opened exactly those, and on localhost only nothing listens on them
// outside, so a switch there that closes them cuts nothing. Any other port
// stays the administrator's — 110 while POP3 is off, say — and mp mail
// status keeps warning of it on localhost only. Without firewalld running,
// or with a query of it that fails, the next start looks again; without the panel's mail, or with a record,
// there is nothing to adopt, and an opening made later is the panel's own,
// recorded as it is made, or the administrator's. What changes firewalld's
// mail ports before the start-up refresh gets here adopts first, by the
// same rule (adoptMailFirewalldLocked): a switch of listen, which would
// close by a record not written yet, and an install of mail, which would
// write a record of its own openings alone; a switch that a request starts
// meanwhile waits for this one (mailListenMoveMu). A change of the mail
// settings that sets listen, POP3 or port 25 adopts before it is saved, by
// the ports the mail opened until then: a switch to localhost only that
// turns POP3 off as well would leave 110 and 995 out of the record.
func (s *Server) adoptMailFirewalld(ctx context.Context) {
	if v, _ := s.db.GetSetting(ctx, settingMailFirewalldAdopted); v != "" {
		return
	}
	s.mailListenMoveMu.Lock()
	defer s.mailListenMoveMu.Unlock()
	c, err := s.readMailConfig(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return
	}
	s.adoptMailFirewalldLocked(ctx, c)
}

// adoptMailFirewalldLocked is adoptMailFirewalld under mailListenMoveMu for
// c, the panel's mail as it is before the caller opens or closes anything
// of it in firewalld: nothing once the adoption is done. Mail on localhost
// only with no switch pending gets the ports it adopts closed right away:
// the switch that would close them went by while the adoption could not be
// decided — firewalld not running then, or not answering —, and none comes
// after it; a switch pending closes them itself (mailFirewalldFollow).
func (s *Server) adoptMailFirewalldLocked(ctx context.Context, c mailConfig) {
	if v, _ := s.db.GetSetting(ctx, settingMailFirewalldAdopted); v != "" {
		return
	}
	adopted := []string{}
	_, err := s.db.GetSetting(ctx, settingMailFirewalld)
	switch {
	case !c.Installed || err == nil:
	case !errors.Is(err, store.ErrNotFound):
		return
	case !s.firewalldRunning(ctx):
		return
	default:
		for _, p := range mailPortsFor(c) {
			port := fmt.Sprintf("%d/tcp", p)
			// A query that fails is no closed port: the port would stay
			// out of the record for good, open after the switch to
			// localhost only. Nothing is decided then, as without
			// firewalld running.
			rt, perm, err := s.firewalldQueryPort(ctx, port)
			if err != nil {
				s.log.Warn("firewalld: cannot tell whether a mail port an earlier version opened is open; the next start looks again", "port", port, "err", err)
				return
			}
			if rt || perm {
				adopted = append(adopted, port)
			}
		}
		if len(adopted) > 0 {
			if err := s.db.SetSetting(ctx, settingMailFirewalld, strings.Join(adopted, " ")); err != nil {
				s.log.Warn("firewalld: the mail ports an earlier version opened are not recorded as the panel's; the next start tries again", "ports", strings.Join(adopted, " "), "err", err)
				return
			}
		}
	}
	if err := s.db.SetSetting(ctx, settingMailFirewalldAdopted, "1"); err != nil {
		s.log.Warn("firewalld: the adoption of the mail ports is not marked done; the next start looks again", "err", err)
	}
	if len(adopted) == 0 {
		return
	}
	s.log.Info("firewalld: the mail ports an earlier version of the panel opened are the panel's now, closed again when mail switches to localhost only (mp mail settings --listen local)", "ports", strings.Join(adopted, " "))
	if c.local() && !c.ListenPending {
		// A failure is logged by it, the record kept; mp mail status
		// names the ports open and the commands that close them.
		_ = s.firewalldCloseMail(ctx, func(format string, args ...any) { s.log.Info(fmt.Sprintf(format, args...)) })
	}
}

// mailFirewalldPorts is the record of settingMailFirewalld.
func (s *Server) mailFirewalldPorts(ctx context.Context) []string {
	v, _ := s.db.GetSetting(ctx, settingMailFirewalld)
	return strings.Fields(v)
}

// firewalldOpenMail opens the mail protocols' ports in a running firewalld,
// for good and at once, as firewalldAdd does, and records the permanent
// rules it adds as the panel's own. Failures are logged, and answered for
// the caller to try again (ListenPending): the mail server itself works.
func (s *Server) firewalldOpenMail(ctx context.Context, logf func(string, ...any), ports []int) error {
	if len(ports) == 0 || !s.firewalldRunning(ctx) {
		return nil
	}
	own := s.mailFirewalldPorts(ctx)
	var permanent, runtime, opened []string
	for _, p := range ports {
		port := fmt.Sprintf("%d/tcp", p)
		rt, perm := s.firewalldPort(ctx, port)
		if !perm {
			permanent = append(permanent, "--add-port="+port)
			if !slices.Contains(own, port) {
				own = append(own, port)
			}
		}
		if !rt {
			runtime = append(runtime, "--add-port="+port)
		}
		if !perm || !rt {
			opened = append(opened, port)
		}
	}
	if len(permanent) > 0 {
		if err := s.firewallCmd(ctx, append([]string{"-q", "--permanent"}, permanent...)...); err != nil {
			logf("firewalld: cannot open %s: %v", strings.Join(opened, " "), err)
			return err
		}
		if err := s.db.SetSetting(ctx, settingMailFirewalld, strings.Join(own, " ")); err != nil {
			logf("warning: firewalld: the mail ports the panel opened are not recorded (%v): switched to localhost only, it would leave them open", err)
		}
	}
	if len(runtime) > 0 {
		if err := s.firewallCmd(ctx, append([]string{"-q"}, runtime...)...); err != nil {
			logf("firewalld: cannot open %s until the next reload: %v", strings.Join(opened, " "), err)
			return err
		}
	}
	if len(opened) > 0 {
		logf("firewalld: opened %s", strings.Join(opened, " "))
	}
	return nil
}

// firewalldCloseMail closes the mail ports the panel opened in firewalld
// (settingMailFirewalld), for good and at once, when mail listens on
// localhost only. A port SSH or the panel listens on is never closed,
// whatever the record says. Without firewalld running the record waits.
// The error is the permanent rules' that stay, the record with them, for
// the caller to try again (ListenPending); the runtime rules that stay
// after the permanent ones went are logged — the next reload of firewalld
// drops them.
func (s *Server) firewalldCloseMail(ctx context.Context, logf func(string, ...any)) error {
	own := s.mailFirewalldPorts(ctx)
	if len(own) == 0 || !s.firewalldRunning(ctx) {
		return nil
	}
	ssh, err := s.sshPorts(ctx)
	if err != nil {
		// One of them may be the port sshd is on.
		logf("warning: firewalld: the mail ports %s stay open: %v", strings.Join(own, " "), err)
		return err
	}
	keep := map[string]bool{}
	for _, p := range append(ssh, s.panelPorts()...) {
		keep[fmt.Sprintf("%d/tcp", p)] = true
	}
	var remove, closed, kept []string
	for _, port := range own {
		if keep[port] {
			kept = append(kept, port)
			continue
		}
		remove = append(remove, "--remove-port="+port)
		closed = append(closed, port)
	}
	if len(remove) > 0 {
		if err := s.firewallCmd(ctx, append([]string{"-q", "--permanent"}, remove...)...); err != nil {
			logf("warning: firewalld: the mail ports %s stay open: %v", strings.Join(closed, " "), err)
			return err
		}
		if err := s.firewallCmd(ctx, append([]string{"-q"}, remove...)...); err != nil {
			logf("warning: firewalld: the mail ports %s stay open until the next reload: %v", strings.Join(closed, " "), err)
		}
		logf("firewalld: closed %s, mail listens on localhost only", strings.Join(closed, " "))
	}
	if len(kept) > 0 {
		err = s.db.SetSetting(ctx, settingMailFirewalld, strings.Join(kept, " "))
	} else {
		err = s.db.DeleteSetting(ctx, settingMailFirewalld)
		if errors.Is(err, store.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		logf("warning: firewalld: %v", err)
	}
	return nil
}

// firewalldMailOpen lists the mail ports a running firewalld lets in now
// (its default zone's ports): while mail listens on localhost only, what an
// administrator opened (adoptMailFirewalld made an earlier panel's
// openings the panel's), or what a closing that failed left.
func (s *Server) firewalldMailOpen(ctx context.Context) []string {
	st := s.firewalldStatus(ctx)
	if st == nil {
		return nil
	}
	var out []string
	for _, p := range st.Ports {
		n, proto, _ := strings.Cut(p, "/")
		if proto != "tcp" {
			continue
		}
		for _, mp := range mailPorts {
			if n == strconv.Itoa(mp.Port) {
				out = append(out, p)
			}
		}
	}
	return out
}
