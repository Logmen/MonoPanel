package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The session's address is found in the environment of the processes above:
// sudo gives mp none of its own.
func TestSSHClientOfTheProcessesAbove(t *testing.T) {
	proc := t.TempDir()
	put := func(pid, ppid int, name, env string) {
		dir := filepath.Join(proc, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(pid) + " (" + name + ") S " + strconv.Itoa(ppid) + " 1 1 0 -1"
		for f, v := range map[string]string{"stat": stat, "environ": env} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	put(300, 200, "sudo", "PATH=/usr/bin\x00LANG=C\x00")
	put(200, 100, "a) b (c", "HOME=/root\x00SSH_CONNECTION=198.51.100.4 51000 203.0.113.10 22\x00")
	put(100, 1, "sshd", "")
	if got := sshClientAbove(proc, 300); got != "198.51.100.4" {
		t.Errorf("the session above sudo: %q", got)
	}
	if got := sshClientAbove(proc, 100); got != "" {
		t.Errorf("no session: %q", got)
	}
	if got := sshClientAbove(proc, 999); got != "" {
		t.Errorf("a process that is gone: %q", got)
	}
	for env, want := range map[string]string{
		"SSH_CONNECTION=2001:db8::7 51000 2001:db8::1 22": "2001:db8::7",
		"SSH_CLIENT=::ffff:198.51.100.5 51000 22":         "198.51.100.5",
		"SSH_CONNECTION=fe80::1%eth0 51000 fe80::2 22":    "fe80::1",
		"SSH_CONNECTION=UNKNOWN 65535 UNKNOWN 65535":      "",
		"SSH_TTY=/dev/pts/0":                              "",
	} {
		if got := sshClientOf([]string{"A=b", env}); got != want {
			t.Errorf("%s: %q, want %q", env, got, want)
		}
	}
}

// sudo and su start mp in an environment of their own: the address is then
// that of the shell above, read from the system itself.
func TestSSHClientBelowAClearedEnvironment(t *testing.T) {
	const child = "MP_TEST_SSH_CLIENT"
	if os.Getenv(child) != "" {
		t.Logf("client=%s;", sshClient())
		return
	}
	// The last command keeps the shell from handing its process over.
	cmd := exec.Command("sh", "-c", `env -u SSH_CONNECTION -u SSH_CLIENT `+child+`=1 "$0" -test.v -test.run '^TestSSHClientBelowAClearedEnvironment$'; :`, os.Args[0])
	cmd.Env = append(os.Environ(), "SSH_CONNECTION=198.51.100.4 51000 203.0.113.10 22")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "client=198.51.100.4;") {
		t.Errorf("the session above a cleared environment: %v\n%s", err, out)
	}
}
