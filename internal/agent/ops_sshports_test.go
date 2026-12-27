package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"monopanel/internal/systemd"
)

// fakeSSHD gives the agent an sshd whose -T prints out and exits with code,
// a process tree under a temporary root, and what systemd says of its units.
type fakeSSHD struct {
	out     string
	code    int
	gone    bool   // no sshd binary
	pid     int    // the main process, 0 for none
	sockets string // lines of /proc/net/tcp; the process holds the inodes 100-199
	socket  []string
	err     error // systemd does not answer
	// vanished is that the main process is gone by the time it is looked at.
	vanished bool
}

func sshPortsOf(t *testing.T, f fakeSSHD) *SSHPortsResponse {
	t.Helper()
	s := policyServer(t, alma9) // no /run/sshd to make here
	dir := t.TempDir()
	bin := filepath.Join(dir, "sshd")
	if !f.gone {
		script := "#!/bin/sh\ncat <<'END'\n" + f.out + "\nEND\nexit " + strconv.Itoa(f.code) + "\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := toolBinaries["sshd"]
	toolBinaries["sshd"] = []string{bin}
	t.Cleanup(func() { toolBinaries["sshd"] = old })
	s.procRootPath = dir
	proc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	if err := os.WriteFile(filepath.Join(proc, "net", "tcp"), []byte(head+f.sockets), 0o644); err != nil {
		t.Fatal(err)
	}
	var pids []int
	if f.pid > 0 {
		pids = []int{f.pid}
	}
	if f.pid > 0 && !f.vanished {
		fds := filepath.Join(proc, strconv.Itoa(f.pid), "fd")
		if err := os.MkdirAll(fds, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 100; i < 104; i++ {
			if err := os.Symlink(fmt.Sprintf("socket:[%d]", i), filepath.Join(fds, strconv.Itoa(i))); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("/dev/null", filepath.Join(fds, "0")); err != nil {
			t.Fatal(err)
		}
	}
	s.sshdUnits = func(context.Context) ([]int, []string, error) { return pids, f.socket, f.err }
	res, err := s.sshPorts(context.Background(), &struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// tcpListen is a line of /proc/net/tcp: a socket listening on addr:port.
func tcpListen(addr string, port, inode int) string {
	return fmt.Sprintf("   0: %s:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", addr, port, inode)
}

// The ports are those sshd answers on, whoever knows them: its configuration,
// a port of a ListenAddress of its own, the socket systemd holds for it, or
// the running sshd whose configuration no longer parses. What is configured
// counts also while sshd is seen elsewhere: it moves there with its restart.
func TestSSHPorts(t *testing.T) {
	const anywhere = "00000000"
	stock := "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\nusepam yes"
	for _, c := range []struct {
		name string
		sshd fakeSSHD
		want string
	}{
		{"stock", fakeSSHD{out: stock, pid: 7, sockets: tcpListen(anywhere, 22, 100)}, "[22]"},
		{"stock, sshd not running", fakeSSHD{out: stock}, "[22]"},
		{"two ports", fakeSSHD{out: "port 22\nport 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:22", pid: 7, sockets: tcpListen(anywhere, 22, 100) + tcpListen(anywhere, 2222, 101)}, "[22 2222]"},
		{"a port of the address alone", fakeSSHD{out: "port 22\nlistenaddress 192.0.2.5:2222"}, "[2222]"},
		{"an address with a routing domain", fakeSSHD{out: "port 22\nlistenaddress 192.0.2.5:2222 rdomain mgmt"}, "[2222]"},
		{"no address lines", fakeSSHD{out: "port 2200"}, "[2200]"},
		{"the port of ssh.socket", fakeSSHD{out: stock, socket: []string{"[::]:2222", "/run/ssh.sock"}}, "[22 2222]"},
		{"the port of the command line", fakeSSHD{out: stock, pid: 7, sockets: tcpListen(anywhere, 2222, 102)}, "[22 2222]"},
		{"changed back to 22, not restarted yet", fakeSSHD{out: stock, pid: 7, sockets: tcpListen(anywhere, 2222, 100)}, "[22 2222]"},
		{"changed by hand, not restarted yet", fakeSSHD{out: "port 2222\nlistenaddress 0.0.0.0:2222", pid: 7, sockets: tcpListen(anywhere, 22, 100)}, "[22 2222]"},
		{"a broken configuration, sshd running", fakeSSHD{out: "/etc/ssh/sshd_config line 5: Bad configuration option: Prot", code: 255, pid: 7, sockets: tcpListen(anywhere, 2222, 100)}, "[2222]"},
		{"others' sockets do not count", fakeSSHD{out: stock, pid: 7, sockets: tcpListen(anywhere, 22, 100) + tcpListen(anywhere, 9000, 900)}, "[22]"},
		{"the loopback does not count", fakeSSHD{out: "port 22\nlistenaddress 127.0.0.1:2222\nlistenaddress 192.0.2.5:22", pid: 7, sockets: tcpListen("0100007F", 2222, 100) + tcpListen("050200C0", 22, 101)}, "[22]"},
		{"no sshd", fakeSSHD{gone: true, sockets: tcpListen(anywhere, 443, 900)}, "[]"},
		{"another SSH server on 22", fakeSSHD{gone: true, sockets: tcpListen(anywhere, 22, 900)}, "[22]"},
		{"something on the loopback's 22 alone", fakeSSHD{gone: true, sockets: tcpListen("0100007F", 22, 900)}, "[]"},
	} {
		res := sshPortsOf(t, c.sshd)
		if got := fmt.Sprint(res.Ports); got != c.want || res.Error != "" {
			t.Errorf("%s: %s, error %q; want %s", c.name, got, res.Error, c.want)
		}
		if broken := c.sshd.code != 0; broken != strings.Contains(res.ConfigError, "Bad configuration option") {
			t.Errorf("%s: config error %q", c.name, res.ConfigError)
		}
	}
	// Nothing to go by is no port, and says so: never 22. Nor is the
	// configuration alone an answer while what listens cannot be seen: the
	// port of ssh.socket, or of an sshd not restarted yet, would be closed
	// for the one the file names.
	for _, c := range []struct {
		name string
		sshd fakeSSHD
		says string
	}{
		{"nothing known", fakeSSHD{out: "Bad configuration option", code: 255}, "exit code 255"},
		{"systemd does not answer", fakeSSHD{out: stock, err: errors.New("no bus")}, "no bus"},
		{"systemd does not answer, a broken configuration", fakeSSHD{out: "Bad configuration option", code: 255, err: errors.New("no bus")}, "exit code 255"},
		{"systemd does not answer, no sshd", fakeSSHD{gone: true, sockets: tcpListen(anywhere, 22, 900), err: errors.New("no bus")}, "no bus"},
		{"the process is gone when it is looked at", fakeSSHD{out: stock, pid: 7, vanished: true}, "the sockets of sshd"},
	} {
		if res := sshPortsOf(t, c.sshd); len(res.Ports) != 0 || !strings.Contains(res.Error, c.says) {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
}

// fakeSSHUnits is what systemd says of sshd's units: a main process, the
// addresses of an active socket, or that it does not answer for one.
type fakeSSHUnits struct {
	pids   map[string]uint32
	listen map[string][]string
	fail   string // "MainPID", "Status" or "SocketListen"
}

func (f fakeSSHUnits) MainPID(_ context.Context, unit string) (uint32, error) {
	if f.fail == "MainPID" && unit == "sshd.service" {
		return 0, errors.New("MainPID: connection reset")
	}
	return f.pids[unit], nil
}

func (f fakeSSHUnits) Status(_ context.Context, unit string) (systemd.Status, error) {
	if f.fail == "Status" {
		return systemd.Status{}, errors.New("Status: connection reset")
	}
	if _, ok := f.listen[unit]; ok {
		return systemd.Status{LoadState: "loaded", ActiveState: "active"}, nil
	}
	return systemd.Status{LoadState: "not-found", ActiveState: "inactive"}, nil
}

func (f fakeSSHUnits) SocketListen(_ context.Context, unit string) ([]string, error) {
	if f.fail == "SocketListen" {
		return nil, errors.New("SocketListen: connection reset")
	}
	return f.listen[unit], nil
}

// A unit the host does not have is no error of systemd's, which says that it
// has no process and is not active; any error leaves the ports unknown.
func TestSSHDUnits(t *testing.T) {
	ctx := context.Background()
	both := fakeSSHUnits{pids: map[string]uint32{"ssh.service": 7, "sshd.service": 7}, listen: map[string][]string{"ssh.socket": {"[::]:2222"}}}
	pids, listen, err := sshdUnitsOf(ctx, both)
	if err != nil || !slices.Equal(pids, []int{7}) || !slices.Equal(listen, []string{"[::]:2222"}) {
		t.Errorf("a service and its socket: %v %v %v", pids, listen, err)
	}
	if pids, listen, err := sshdUnitsOf(ctx, fakeSSHUnits{}); err != nil || len(pids)+len(listen) != 0 {
		t.Errorf("no such units: %v %v %v", pids, listen, err)
	}
	for _, call := range []string{"MainPID", "Status", "SocketListen"} {
		broken := both
		broken.fail = call
		if pids, listen, err := sshdUnitsOf(ctx, broken); err == nil || !strings.Contains(err.Error(), call) || len(pids)+len(listen) != 0 {
			t.Errorf("%s fails: %v %v %v", call, pids, listen, err)
		}
	}
}
