package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"monopanel/internal/peercred"
)

// aProcess is an entry of a fake /proc.
type aProcess struct {
	name   string
	ppid   int
	cgroup string // the path in the unified hierarchy, or the whole file when it has lines
	dead   bool
}

const (
	sshSession = "/user.slice/user-1500.slice/session-3.scope"
	debianPHP  = "/system.slice/php8.4-fpm.service"
)

// fakeProcesses points the guard at a /proc of these.
func fakeProcesses(t *testing.T, procs map[int]aProcess) {
	t.Helper()
	root := t.TempDir()
	for pid, p := range procs {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		state := "S (sleeping)"
		if p.dead {
			state = "Z (zombie)"
		}
		cgroup := p.cgroup
		if !strings.Contains(cgroup, "\n") {
			cgroup = "0::" + cgroup + "\n"
		}
		for name, content := range map[string]string{
			"status": "Name:\t" + p.name + "\nUmask:\t0022\nState:\t" + state + "\nPPid:\t" + strconv.Itoa(p.ppid) + "\n",
			"cgroup": cgroup,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
}

// A fake /proc of processes that are all in one login session: each is its
// name and parent.
func fakeProc(t *testing.T, procs map[int][2]string) {
	t.Helper()
	all := map[int]aProcess{}
	for pid, np := range procs {
		ppid, _ := strconv.Atoi(np[1])
		all[pid] = aProcess{name: np[0], ppid: ppid, cgroup: sshSession}
	}
	fakeProcesses(t, all)
}

// The ancestry alone: a web server somebody started by hand is in the control
// group of the session it was started in.
func TestFromWebWorker(t *testing.T) {
	fakeProc(t, map[int][2]string{
		1:   {"systemd", "0"},
		100: {"php-fpm8.4", "1"},   // master
		200: {"php-fpm8.4", "100"}, // pool worker of the site's account
		300: {"sh", "200"},         // exec() from PHP
		301: {"mp", "300"},         // … running the CLI
		310: {"php-fpm", "1"},      // Remi's name for the same thing
		311: {"mp", "310"},
		400: {"sshd", "1"},
		401: {"bash", "400"},
		402: {"mp", "401"}, // a person on SSH
		500: {"cron", "1"},
		501: {"mp", "500"}, // the account's cron job
		600: {"httpd", "1"},
		601: {"mp", "600"},
		700: {"mp", "9999"}, // parent already gone
	})
	for pid, want := range map[int]bool{301: true, 200: true, 311: true, 601: true, 402: false, 501: false, 700: false, 8888: false} {
		if got := fromWebWorker(pid); got != want {
			t.Errorf("fromWebWorker(%d) = %v, want %v", pid, got, want)
		}
		if got := peerOf(pid) == peerWeb; got != want {
			t.Errorf("peerOf(%d) a web worker: %v, want %v", pid, got, want)
		}
	}
}

// What a caller is goes by its control group: a program PHP started is PHP's
// although the processes between them have ended.
func TestPeerOf(t *testing.T) {
	// How the processes below came about does not show: all of them are
	// children of init.
	orphan := func(cgroup string) aProcess { return aProcess{name: "mp", ppid: 1, cgroup: cgroup} }
	for what, c := range map[string]struct {
		cgroup string
		want   peerKind
	}{
		"php-fpm of the distribution, Sury and the panel": {debianPHP, peerWeb},
		"php-fpm of EL":                       {"/system.slice/php-fpm.service", peerWeb},
		"php-fpm of Remi":                     {"/system.slice/php84-php-fpm.service", peerWeb},
		"an account's own php-fpm":            {"/system.slice/system-monopanel\\x2dphp8.4\\x2dfpm.slice/monopanel-php8.4-fpm@alex.service", peerWeb},
		"Apache of Debian":                    {"/system.slice/apache2.service", peerWeb},
		"Apache of EL":                        {"/system.slice/httpd.service", peerWeb},
		"an instance of it":                   {"/system.slice/system-httpd.slice/httpd@shop.service", peerWeb},
		"an account's Apache":                 {"/system.slice/system-monopanel\\x2dapache.slice/monopanel-apache@alex.service", peerWeb},
		"nginx":                               {"/system.slice/nginx.service", peerWeb},
		"an app":                              {"/system.slice/monopanel-app-alex-bot.service", peerWeb},
		"a Valkey":                            {"/system.slice/monopanel-valkey-alex-cache.service", peerWeb},
		"the account's PHP run by the agent":  {"/system.slice/monopanel-agent.service", peerWeb},
		"a group below the service":           {debianPHP + "/pool/user@1500.service", peerWeb},
		"a container that is not told apart":  {"/docker-4f.scope" + debianPHP, peerWeb},
		"SSH":                                 {sshSession, peerOwner},
		"the user's services":                 {"/user.slice/user-1500.slice/user@1500.service/app.slice/backup.service", peerOwner},
		"one of them called as a web server":  {"/user.slice/user-1500.slice/user@1500.service/app.slice/nginx.service", peerOwner},
		"cron of Debian":                      {"/system.slice/cron.service", peerOwner},
		"cron of EL":                          {"/system.slice/crond.service", peerOwner},
		"at":                                  {"/system.slice/atd.service", peerOwner},
		"a service of the administrator":      {"/system.slice/nightly-report.service", peerOwner},
		"one with a name like a web server's": {"/system.slice/nginxlog-report.service", peerOwner},
		"cgroup v1, PHP":                      {"12:pids:" + debianPHP + "\n3:cpu,cpuacct:/\n1:name=systemd:" + debianPHP + "\n", peerWeb},
		"cgroup v1, SSH":                      {"12:pids:/user.slice/user-1500.slice/session-3.scope\n1:name=systemd:" + sshSession + "\n", peerOwner},
		"both, PHP":                           {"1:name=systemd:" + debianPHP + "\n0::/\n", peerWeb},
		"no systemd":                          {"4:memory:/\n0::/\n", peerOwner},
	} {
		fakeProcesses(t, map[int]aProcess{1: {name: "systemd", cgroup: "/init.scope"}, 300: orphan(c.cgroup)})
		if got := peerOf(300); got != c.want {
			t.Errorf("%s: %v, want %v", what, got, c.want)
		}
	}

	fakeProcesses(t, map[int]aProcess{
		1:   {name: "systemd", cgroup: "/init.scope"},
		200: {name: "php-fpm8.4", ppid: 1, cgroup: "4:memory:/\n"},
		300: {name: "mp", ppid: 200, cgroup: "4:memory:/\n"}, // no systemd: the ancestry is all there is
		400: {name: "mp", ppid: 1, cgroup: sshSession, dead: true},
	})
	for pid, want := range map[int]peerKind{300: peerWeb, 400: peerUnseen, 8888: peerUnseen, 0: peerUnseen} {
		if got := peerOf(pid); got != want {
			t.Errorf("%d: %v, want %v", pid, got, want)
		}
	}
}

// A call over the local socket from an account's site or app is refused and
// noted, however it was made; the account on SSH and in cron, and root
// whatever it is, are served.
func TestSocketCallsOfASite(t *testing.T) {
	f := newSiteFixture(t)
	alex := f.alexWithPassword()
	fakeProcesses(t, map[int]aProcess{
		1:   {name: "systemd", cgroup: "/init.scope"},
		100: {name: "php-fpm8.4", ppid: 1, cgroup: debianPHP},
		200: {name: "php-fpm8.4", ppid: 100, cgroup: debianPHP},
		201: {name: "mp", ppid: 200, cgroup: debianPHP}, // exec()
		202: {name: "mp", ppid: 1, cgroup: debianPHP},   // exec() in the background, and the shell has ended
		300: {name: "mp", ppid: 1, cgroup: "/system.slice/monopanel-app-alex-bot.service"},
		400: {name: "mp", ppid: 1, cgroup: sshSession},
		500: {name: "mp", ppid: 1, cgroup: "/system.slice/cron.service"},
	})
	me := func(uid uint32, pid int32) answer {
		return f.as(caller{peer: &peercred.Cred{UID: uid, PID: pid}}, http.MethodGet, "/auth/me", nil)
	}
	uid := uint32(*alex.UnixUID)
	for i, pid := range []int32{201, 202, 300} {
		me(uid, pid).wants(t, strconv.Itoa(int(pid)), http.StatusUnauthorized, "authentication required")
		if n, last := f.denied("auth.peer"); n != i+1 || last.Actor != "alex" || last.Details["reason"] != "web worker" || last.Details["pid"] != float64(pid) {
			t.Fatalf("%d: %d refusals noted, the last %+v", pid, n, last)
		}
	}
	me(uid, 999).wants(t, "a process that is not there", http.StatusForbidden, "cannot see which program asks")
	if n, last := f.denied("auth.peer"); n != 4 || last.Details["reason"] != "the process cannot be looked at" {
		t.Fatalf("%d refusals noted, the last %+v", n, last)
	}
	for _, pid := range []int32{400, 500} {
		me(uid, pid).wants(t, strconv.Itoa(int(pid)), http.StatusOK, "")
	}
	for _, pid := range []int32{202, 300, 999} {
		me(0, pid).wants(t, "root", http.StatusOK, "")
	}
	// A site that goes on asking does not fill the log.
	for range 50 {
		me(uid, 202).wants(t, "once more", http.StatusUnauthorized, "")
	}
	if n, _ := f.denied("auth.peer"); n > 12 {
		t.Fatalf("%d refusals noted", n)
	}
}

// Who calls is looked at as the connection comes in, and holds for it: later
// the number of an ended process can be another one's.
func TestSocketCallerIsSeenOnce(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("root is let in whatever it is")
	}
	f := newSiteFixture(t)
	if _, err := f.db.SQL().ExecContext(f.ctx, `UPDATE users SET unix_uid = ? WHERE login = 'alex'`, uid); err != nil {
		t.Fatal(err)
	}
	self := os.Getpid()
	fakeProcesses(t, map[int]aProcess{1: {name: "systemd", cgroup: "/init.scope"}, self: {name: "mp", ppid: 1, cgroup: debianPHP}})
	dir, err := os.MkdirTemp("", "mp-peer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck // a temporary directory of a short path
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f.s.Handler(), ConnContext: peerConnContext, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(&peercred.Listener{Listener: ln}) //nolint:errcheck // closed below
	t.Cleanup(func() { srv.Close() })
	connected := func(cgroup string) func() int {
		// The entry changes, not the tree: the server is reading it.
		if err := os.WriteFile(filepath.Join(procRoot, strconv.Itoa(self), "cgroup"), []byte("0::"+cgroup+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		hc := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}, Timeout: 20 * time.Second}
		return func() int {
			res, err := hc.Get("http://panel/api/v1/auth/me")
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, res.Body) //nolint:errcheck // the connection stays for the next request
			res.Body.Close()
			return res.StatusCode
		}
	}
	site := connected(debianPHP)
	if got := site(); got != http.StatusUnauthorized {
		t.Fatalf("a site: %d", got)
	}
	person := connected(sshSession)
	if got := person(); got != http.StatusOK {
		t.Fatalf("the account on SSH: %d", got)
	}
	if got := site(); got != http.StatusUnauthorized {
		t.Fatalf("the site's connection once its process id is a person's: %d", got)
	}
}

// Where /proc hides the processes of others the socket serves root only, and
// the doctor says so.
func TestDoctorNamesHiddenProcesses(t *testing.T) {
	f := newSiteFixture(t)
	fakeProcesses(t, map[int]aProcess{1: {name: "systemd", cgroup: "/init.scope"}})
	if got := f.checks("local socket"); len(got) != 0 {
		t.Fatalf("nothing is hidden: %+v", got)
	}
	fakeProcesses(t, nil)
	if got := f.checks("local socket"); len(got) != 1 || got[0].Status != "warn" || !strings.Contains(got[0].Detail, "hidepid") {
		t.Fatalf("the processes are hidden: %+v", got)
	}
}
