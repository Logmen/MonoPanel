package cli

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// sshClient is the address the SSH session mp runs in comes from, "" without
// one. The API sees no address over the local socket, and its guard has to
// know which one a firewall rule would shut out. sudo and su clear the
// environment, so that of the processes above is asked as well.
func sshClient() string {
	if a := sshClientOf(os.Environ()); a != "" {
		return a
	}
	return sshClientAbove("/proc", os.Getppid())
}

// sshClientAbove looks for it from a process upwards.
func sshClientAbove(proc string, pid int) string {
	for range 32 { // the depth of a tree nobody has
		if pid <= 1 {
			return ""
		}
		dir := filepath.Join(proc, strconv.Itoa(pid))
		if env, err := os.ReadFile(filepath.Join(dir, "environ")); err == nil {
			if a := sshClientOf(strings.Split(string(env), "\x00")); a != "" {
				return a
			}
		}
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			return ""
		}
		// "pid (name) state ppid": the name may hold anything, a bracket too.
		f := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
		if len(f) < 2 {
			return ""
		}
		if pid, err = strconv.Atoi(string(f[1])); err != nil {
			return ""
		}
	}
	return ""
}

// sshClientOf reads the address from what sshd puts in a session's
// environment.
func sshClientOf(env []string) string {
	for _, name := range []string{"SSH_CONNECTION=", "SSH_CLIENT="} {
		for _, e := range env {
			v, ok := strings.CutPrefix(e, name)
			if !ok {
				continue
			}
			if addr, _, _ := strings.Cut(v, " "); addr != "" {
				if a, err := netip.ParseAddr(addr); err == nil {
					return a.Unmap().WithZone("").String()
				}
			}
		}
	}
	return ""
}
