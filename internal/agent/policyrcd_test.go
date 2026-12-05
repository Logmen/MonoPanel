package agent

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// policyRCDHost runs the policy as invoke-rc.d and deb-systemd-invoke run it
// on a host where the units of active run (systemctl is-active says so) and
// admin, when not empty, is the administrator's policy-rc.d the agent moved
// aside: a script whose lines run with the arguments in "$@"; every call of
// it is logged into the file it returns.
func policyRCDHost(t *testing.T, active []string, admin string) (run func(keep string, args ...string) int, calls string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// systemctl is-active --quiet <unit>: 0 for a unit that runs.
	systemctl := "#!/bin/sh\n[ \"$1 $2\" = \"is-active --quiet\" ] || exit 2\ncase \" " + strings.Join(active, " ") + " \" in *\" $3 \"*) exit 0 ;; esac\nexit 3\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(systemctl), 0o755); err != nil {
		t.Fatal(err)
	}
	adminPath, calls := filepath.Join(dir, "policy-rc.d.saved"), filepath.Join(dir, "calls")
	if admin != "" {
		if err := os.WriteFile(adminPath, []byte("#!/bin/sh\necho \"$*\" >>"+calls+"\n"+admin+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	policy := filepath.Join(dir, "policy-rc.d")
	if !strings.Contains(PolicyRCD, "/usr/sbin/policy-rc.d.monopanel-saved") || policyRCDSavedPath != "/usr/sbin/policy-rc.d.monopanel-saved" {
		t.Fatal("the policy asks another policy than the one the agent moves aside")
	}
	if err := os.WriteFile(policy, []byte(strings.ReplaceAll(PolicyRCD, "/usr/sbin/policy-rc.d.monopanel-saved", adminPath)), 0o755); err != nil {
		t.Fatal(err)
	}
	return func(keep string, args ...string) int {
		t.Helper()
		cmd := exec.Command(policy, args...)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", KeepFPMEnv + "=" + keep}
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return 0
		case errors.As(err, &ee):
			return ee.ExitCode()
		}
		t.Fatalf("%v: %v %s", args, err, out)
		return -1
	}, calls
}

// The policy forbids (101) what would stop or restart a php-fpm the run
// keeps, while it runs — the postinst's restart and the conf.d trigger's
// (invoke-rc.d, by the init script's name, with --quiet before it at times,
// the runlevel after it, a fallback action in the same word), the same by
// deb-systemd-invoke (by the unit's), a stop, a reload —, and lets through
// what does not: its start, anything asked of one that does not run (a
// branch being installed, one an administrator stopped), of a branch the
// run does not keep, of another service, or of anything when the run keeps
// nothing. Without an administrator's policy, what it lets through is
// decided as without a policy: allowed, but for an action invoke-rc.d puts
// in parentheses, which it does when its own check refuses the action (a
// unit neither enabled nor running) — a 0 would have it run all the same.
func TestPolicyRCDKeepsARunningFPM(t *testing.T) {
	run, _ := policyRCDHost(t, []string{"php8.4-fpm.service", "php8.3-fpm.service", "nginx.service"}, "")
	const keep = "php8.4-fpm php8.2-fpm"
	for _, c := range []struct {
		keep string
		args []string
		want int
	}{
		{keep, []string{"php8.4-fpm.service", "restart"}, 101},
		{keep, []string{"php8.4-fpm", "restart", "5"}, 101},
		{keep, []string{"--quiet", "php8.4-fpm", "restart", "5"}, 101},
		{keep, []string{"php8.4-fpm", "restart start", "5"}, 101},
		{keep, []string{"php8.4-fpm.service", "stop"}, 101},
		{keep, []string{"php8.4-fpm", "try-restart", "5"}, 101},
		{keep, []string{"php8.4-fpm", "reload", "5"}, 101},
		{keep, []string{"php8.4-fpm", "force-reload", "5"}, 101},
		{"php8.4-fpm", []string{"php8.4-fpm.service", "restart"}, 101},
		// a start of one that runs changes nothing
		{keep, []string{"php8.4-fpm.service", "start"}, 0},
		{keep, []string{"php8.4-fpm", "status", "5"}, 0},
		// php8.2-fpm does not run: its package starts it
		{keep, []string{"php8.2-fpm.service", "restart"}, 0},
		{keep, []string{"php8.2-fpm.service", "start"}, 0},
		{keep, []string{"--quiet", "php8.2-fpm", "start", "5"}, 0},
		// php8.3-fpm runs, but the run does not keep it
		{keep, []string{"php8.3-fpm.service", "restart"}, 0},
		{keep, []string{"nginx.service", "restart"}, 0},
		{"", []string{"php8.4-fpm.service", "restart"}, 0},
		{"php8.4", []string{"php8.4-fpm.service", "restart"}, 0},
		{"php8.4-fpm-extra", []string{"php8.4-fpm.service", "restart"}, 0},
		// a unit that is no php-fpm, named all the same
		{"nginx", []string{"nginx.service", "restart"}, 0},
		{keep, []string{"php8.4-fpm.service"}, 0},
		{keep, []string{"--list", "php8.4-fpm", "2", "3"}, 0},
		// invoke-rc.d's own check refused these: refused still
		{keep, []string{"php8.1-fpm", "(start)", "5"}, 101},
		{keep, []string{"--quiet", "php8.1-fpm", "(restart)", "5"}, 101},
		{"", []string{"nginx", "(try-restart)", "5"}, 101},
	} {
		if got := run(c.keep, c.args...); got != c.want {
			t.Errorf("%s=%q, policy-rc.d %s: %d, want %d", KeepFPMEnv, c.keep, strings.Join(c.args, " "), got, c.want)
		}
	}
}

// An administrator's policy-rc.d, moved aside for the run, decides
// everything the panel's policy does not forbid, with the same arguments —
// an action in parentheses as well —, and its 101 stands for php-fpm too, a
// start of a branch being installed among them. What the panel's forbids
// does not ask it.
func TestPolicyRCDAsksTheAdministrators(t *testing.T) {
	run, calls := policyRCDHost(t, []string{"php8.4-fpm.service"}, `case "$1 $2" in "nginx.service restart" | "php8.2-fpm.service start") exit 101 ;; esac; exit 0`)
	const keep = "php8.4-fpm php8.2-fpm"
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"nginx.service", "restart"}, 101},
		{[]string{"php8.2-fpm.service", "start"}, 101},
		{[]string{"--quiet", "php8.4-fpm", "start", "5"}, 0},
		{[]string{"php8.4-fpm.service", "restart"}, 101},
		{[]string{"mysql.service", "stop"}, 0},
		{[]string{"php8.1-fpm", "(start)", "5"}, 0},
	} {
		if got := run(keep, c.args...); got != c.want {
			t.Errorf("policy-rc.d %s: %d, want %d", strings.Join(c.args, " "), got, c.want)
		}
	}
	b, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if want := "nginx.service restart\nphp8.2-fpm.service start\n--quiet php8.4-fpm start 5\nmysql.service stop\nphp8.1-fpm (start) 5\n"; string(b) != want {
		t.Errorf("the administrator's policy was asked:\n%s\nwant:\n%s", b, want)
	}
	// One that cannot run is no policy: as without it.
	run, calls = policyRCDHost(t, nil, "exit 101")
	if err := os.Chmod(filepath.Join(filepath.Dir(calls), "policy-rc.d.saved"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := run(keep, "nginx.service", "restart"); got != 0 {
		t.Errorf("with the administrator's policy not executable: %d", got)
	}
}

// A rename onto a name that exists fails and changes nothing, also on a file
// system without RENAME_NOREPLACE; onto a free one it renames.
func TestRenameNoReplace(t *testing.T) {
	for _, noreplace := range []bool{true, false} {
		if !noreplace {
			old := renameat2
			t.Cleanup(func() { renameat2 = old })
			renameat2 = func(int, string, int, string, uint) error { return unix.EINVAL }
		}
		dir := t.TempDir()
		a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
		for p, body := range map[string]string{a: "a", b: "b"} {
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := renameNoReplace(a, b); !errors.Is(err, fs.ErrExist) {
			t.Errorf("RENAME_NOREPLACE %v, onto one that exists: %v", noreplace, err)
		}
		if contentOf(t, a) != "a" || contentOf(t, b) != "b" {
			t.Errorf("RENAME_NOREPLACE %v: %q %q", noreplace, contentOf(t, a), contentOf(t, b))
		}
		if err := renameNoReplace(a, c); err != nil || contentOf(t, a) != "" || contentOf(t, c) != "a" {
			t.Errorf("RENAME_NOREPLACE %v, onto a free name: %v", noreplace, err)
		}
	}
}
