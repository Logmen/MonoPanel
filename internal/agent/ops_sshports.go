package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"monopanel/internal/mailpolicy"
	"monopanel/internal/systemd"
)

// sshDefaultPort is SSH's own port.
const sshDefaultPort = 22

// sshd's units: ssh.* on Debian and Ubuntu, sshd.* on EL. The socket is
// active where ssh is socket activated (Ubuntu 22.10 and later).
var (
	sshServices = []string{"ssh.service", "sshd.service"}
	sshSockets  = []string{"ssh.socket", "sshd.socket"}
)

// sshPorts tells which TCP ports sshd answers on, for the firewall, which
// keeps them open, and for fail2ban's jail, which closes them to a banned
// address. Two places know: the configuration as sshd itself reads it, and
// what listens now — the sockets sshd's main process holds and those systemd
// holds for it. Neither alone will do. A configuration sshd refuses names no
// port while the running sshd stays on its own; a port given to ssh.socket or
// to sshd's command line is not in the configuration at all; and a port
// changed by hand is in the configuration before sshd restarts, and in the
// listeners until then. So both count: a port too many costs nothing, nobody
// listens on it. An answer with Error set is no answer: the caller keeps the
// ports it knew, and never takes 22 for granted. So it is while what listens
// cannot be seen — systemd does not answer, the process went meanwhile —:
// the configuration alone may name a port nobody is on.
func (s *Server) sshPorts(ctx context.Context, _ *struct{}) (*SSHPortsResponse, error) {
	resp := &SSHPortsResponse{Ports: []int{}}
	_, missing := resolveTool("sshd")
	configured, cerr := []int(nil), missing
	if missing == nil {
		configured, cerr = s.sshdConfigPorts(ctx)
		if cerr != nil {
			resp.ConfigError = cerr.Error()
		}
	}
	listening, seen, lerr := s.sshdListenPorts(ctx)
	switch {
	case lerr == nil && (seen || cerr == nil):
		resp.Ports = append(append(resp.Ports, listening...), configured...)
	case missing != nil && lerr == nil:
		// No OpenSSH on this host, and nothing that runs as its service.
		// Another SSH server (dropbear) is known by SSH's own port alone:
		// what listens there is taken for one, or its users would be shut
		// out.
		all, err := mailpolicy.Listening(s.procRoot(), nil)
		if err != nil {
			resp.Error = "the listening sockets: " + err.Error()
			break
		}
		for _, a := range all {
			if a.Port() == sshDefaultPort && !a.Addr().IsLoopback() {
				resp.Ports = append(resp.Ports, sshDefaultPort)
			}
		}
	default:
		resp.Error = joinedErrors(cerr, lerr)
	}
	slices.Sort(resp.Ports)
	resp.Ports = slices.Compact(resp.Ports)
	return resp, nil
}

// joinedErrors are the errors that are there, on one line.
func joinedErrors(errs ...error) string {
	var out []string
	for _, err := range errs {
		if err != nil {
			out = append(out, err.Error())
		}
	}
	return strings.Join(out, "; ")
}

// sshdConfigPorts are the ports of sshd's configuration, read by sshd -T: the
// port of each address it is to listen on. A ListenAddress may name a port of
// its own, which "port" does not tell of.
func (s *Server) sshdConfigPorts(ctx context.Context) ([]int, error) {
	res, err := s.tool(ctx, &ToolRequest{Name: "sshd", Args: []string{"-T"}, TimeoutSeconds: 20})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("sshd -T: exit code %d: %s", res.ExitCode, strings.TrimSpace(res.Output))
	}
	var ports, addressed []int
	addresses := 0
	for _, line := range strings.Split(res.Output, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "port":
			if n, ok := tcpPort(f[1]); ok {
				ports = append(ports, n)
			}
		case "listenaddress":
			addresses++
			if n, ok := reachablePort(f[1]); ok {
				addressed = append(addressed, n)
			}
		}
	}
	if addresses > 0 {
		ports = addressed
	} else if len(ports) == 0 {
		return nil, errors.New("sshd -T names no port")
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

// sshdListenPorts are the ports sshd is seen listening on: by the sockets of
// its service's main process — not of any sshd process: one that serves a
// session listens for the ports its client forwards — and by its socket unit.
// seen is false while neither runs.
func (s *Server) sshdListenPorts(ctx context.Context) (ports []int, seen bool, err error) {
	pids, listen, err := s.sshdUnits(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, a := range listen {
		seen = true
		if n, ok := reachablePort(a); ok {
			ports = append(ports, n)
		}
	}
	for _, pid := range pids {
		inodes, err := s.socketsOf(pid)
		if err != nil {
			return nil, false, fmt.Errorf("the sockets of sshd: %w", err)
		}
		addrs, err := mailpolicy.Listening(s.procRoot(), inodes)
		if err != nil {
			return nil, false, fmt.Errorf("the sockets of sshd: %w", err)
		}
		for _, a := range addrs {
			seen = true
			if !a.Addr().IsLoopback() {
				ports = append(ports, int(a.Port()))
			}
		}
	}
	return ports, seen, nil
}

// socketsOf are the inodes of the sockets a process holds.
func (s *Server) socketsOf(pid int) (map[uint64]bool, error) {
	dir := filepath.Join(s.procRoot(), "proc", strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[uint64]bool{}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(dir, fd.Name()))
		if err != nil {
			continue // closed meanwhile
		}
		if n, ok := strings.CutPrefix(link, "socket:["); ok {
			if inode, err := strconv.ParseUint(strings.TrimSuffix(n, "]"), 10, 64); err == nil {
				out[inode] = true
			}
		}
	}
	return out, nil
}

// systemdSSHD asks systemd for the main processes of sshd's services and for
// what its active socket units listen on.
func systemdSSHD(ctx context.Context) (pids []int, listen []string, err error) {
	conn, err := systemd.Connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	return sshdUnitsOf(ctx, conn)
}

// sshdUnitManager is what sshdUnitsOf asks of systemd.
type sshdUnitManager interface {
	MainPID(ctx context.Context, unit string) (uint32, error)
	Status(ctx context.Context, unit string) (systemd.Status, error)
	SocketListen(ctx context.Context, unit string) ([]string, error)
}

func sshdUnitsOf(ctx context.Context, conn sshdUnitManager) (pids []int, listen []string, err error) {
	// A unit the host does not have is no error: it has no main process and
	// is not active.
	for _, u := range sshServices {
		pid, err := conn.MainPID(ctx, u)
		if err != nil {
			return nil, nil, err
		}
		if pid > 0 && !slices.Contains(pids, int(pid)) {
			pids = append(pids, int(pid))
		}
	}
	for _, u := range sshSockets {
		st, err := conn.Status(ctx, u)
		if err != nil {
			return nil, nil, err
		}
		if st.ActiveState != "active" {
			continue
		}
		l, err := conn.SocketListen(ctx, u)
		if err != nil {
			return nil, nil, err
		}
		listen = append(listen, l...)
	}
	return pids, listen, nil
}

// reachablePort is the port of a listening address ("[::]:22",
// "0.0.0.0:22", "sshd.example.com:22"), unless it is one of the loopback,
// which nobody outside reaches.
func reachablePort(addr string) (int, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, false
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return 0, false
	}
	return tcpPort(port)
}

func tcpPort(v string) (int, bool) {
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= 1 && n <= 65535
}
