package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/apitypes"
)

// settingSSHPorts keeps the TCP ports sshd was last known to answer on, a
// JSON list: empty on a host without sshd, absent while the host never told.
const settingSSHPorts = "ssh.ports"

// anyPort is every TCP port the way fail2ban writes it: what a ban for SSH
// closes while the port sshd answers on is not known.
const anyPort = "1:65535"

// sshPortsInfo is what the panel knows of the ports sshd answers on.
type sshPortsInfo struct {
	// Ports are the ports the host tells now, else the last it told; Known
	// is false while it never did.
	Ports []int
	Known bool
	// Problem says why the host does not tell them now.
	Problem string
	// ConfigError is what sshd says of a configuration it does not take.
	ConfigError string
}

// readSSHPorts asks the host for the ports sshd answers on and remembers
// them. A host that cannot tell — sshd is down with a configuration it
// refuses, the agent does not answer — leaves the last ports it told.
func (s *Server) readSSHPorts(ctx context.Context) sshPortsInfo {
	info := sshPortsInfo{Ports: []int{}}
	var last []int
	raw, err := s.db.GetSetting(ctx, settingSSHPorts)
	known := err == nil && json.Unmarshal([]byte(raw), &last) == nil
	res, err := s.agent.SSHPorts(ctx)
	switch {
	case err != nil:
		info.Problem = err.Error()
	case res.Error != "":
		info.Problem, info.ConfigError = res.Error, res.ConfigError
	default:
		info.Ports, info.Known, info.ConfigError = append(info.Ports, res.Ports...), true, res.ConfigError
		if !known || !slices.Equal(last, info.Ports) {
			if b, err := json.Marshal(info.Ports); err == nil {
				if err := s.db.SetSetting(context.WithoutCancel(ctx), settingSSHPorts, string(b)); err != nil {
					s.log.Warn("the ports of sshd are not remembered", "ports", string(b), "err", err)
				}
			}
		}
		return info
	}
	if known {
		info.Ports, info.Known = append(info.Ports, last...), true
	}
	return info
}

// sshPorts are the ports sshd answers on, as the host tells them now or told
// them last. While it never did, that is an error and never 22: the table
// would close the port sshd is really on, and a ban would close one nobody
// uses. What is built on the ports then stays as it is.
func (s *Server) sshPorts(ctx context.Context) ([]int, error) {
	info := s.readSSHPorts(ctx)
	if !info.Known {
		return nil, errSSHPorts(info)
	}
	return info.Ports, nil
}

func errSSHPorts(info sshPortsInfo) error {
	return errors.New("the port sshd answers on is not known: " + strings.TrimSpace(info.Problem))
}

// sshPortsCheck is the doctor's line on sshd's ports, which the firewall
// keeps open and a ban for SSH closes. nil while neither is in use and sshd
// has nothing to complain of.
func (s *Server) sshPortsCheck(ctx context.Context) *apitypes.Check {
	info := s.readSSHPorts(ctx)
	const name = "ssh ports"
	var c apitypes.Check
	switch {
	case !info.Known:
		c = check(name, "warn", fmt.Sprintf("%v; until it is, the panel's firewall cannot be loaded and a ban for SSH closes every port; sshd -t says what is wrong with its configuration", errSSHPorts(info)))
	case info.Problem != "":
		c = check(name, "warn", fmt.Sprintf("cannot tell which port sshd answers on now (%s): the firewall and fail2ban keep the last known, %s; sshd -t says what is wrong with its configuration", strings.TrimSpace(info.Problem), joinPorts(info.Ports, ", ")))
	case info.ConfigError != "":
		c = check(name, "warn", fmt.Sprintf("sshd does not take its configuration and would not start again (%s): the ports are those of the running sshd, %s; fix it (sshd -t) before sshd restarts or the host reboots", strings.TrimSpace(info.ConfigError), joinPorts(info.Ports, ", ")))
	default:
		firewall, _ := s.db.GetSetting(ctx, settingFirewall)
		fail2ban, _ := s.db.GetSetting(ctx, settingFail2ban)
		if firewall != "yes" && fail2ban != "installed" {
			return nil
		}
		detail := joinPorts(info.Ports, ", ")
		if detail == "" {
			detail = "no sshd that others reach"
		}
		c = check(name, "ok", detail)
	}
	return &c
}

// followSSHPorts writes the jails and loads the panel's table again once
// sshd answers on other ports than those they were written for: a port
// changed by hand reaches the panel in no other way. It looks at the end of
// the start-up refresh and once an hour; mp firewall apply does it at once.
func (s *Server) followSSHPorts(ctx context.Context) {
	ports, err := s.sshPorts(ctx)
	if err != nil {
		return
	}
	if jail := s.fail2banSSH.Load(); jail != nil && *jail != sshJailPort(ports) {
		s.refreshFail2ban(ctx)
	}
	if v, _ := s.db.GetSetting(ctx, settingFirewall); v != "yes" {
		return
	}
	if rec, ok := s.firewallRecord(ctx); ok && !slices.Equal(rec.SSHPorts, ports) {
		if err := s.applyFirewall(ctx); err != nil {
			s.log.Warn("firewall: sshd answers on other ports than the loaded table opens, and it did not load again", "ports", joinPorts(ports, ","), "err", err)
			return
		}
		s.log.Info("firewall: loaded again for the ports sshd answers on now", "ports", joinPorts(ports, ","))
	}
}

// sshJailPort is the port of the [sshd] jail: sshd's own, or every port while
// they are not known (or nothing but the loopback reaches sshd: nobody is
// banned then).
func sshJailPort(ports []int) string {
	if len(ports) == 0 {
		return anyPort
	}
	return joinPorts(ports, ",")
}

func joinPorts(ports []int, sep string) string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, strconv.Itoa(p))
	}
	return strings.Join(out, sep)
}
