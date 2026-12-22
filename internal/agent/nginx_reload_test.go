package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeProc is a /proc of nginx's processes for one test.
type fakeProc struct {
	t    *testing.T
	root string
}

func withFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	p := &fakeProc{t: t, root: t.TempDir()}
	prev := procRoot
	procRoot = p.root
	t.Cleanup(func() { procRoot = prev })
	return p
}

// run makes pid a child of ppid with the title nginx gives it; written
// whole, then renamed, as the waiter may read at any moment.
func (p *fakeProc) run(pid, ppid int, title string) {
	dir := filepath.Join(p.root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		p.t.Error(err)
		return
	}
	for name, content := range map[string]string{
		"stat":    fmt.Sprintf("%d (nginx) S %d %d %d 0 -1 4194624", pid, ppid, ppid, ppid),
		"cmdline": title + "\x00",
	} {
		tmp := filepath.Join(dir, "."+name)
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			p.t.Error(err)
			return
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			p.t.Error(err)
		}
	}
}

func (p *fakeProc) exit(pid int) { _ = os.RemoveAll(filepath.Join(p.root, fmt.Sprint(pid))) }

// A reload of nginx is a signal, and systemd's job ends once it is sent:
// the workers of before still answered with the old server blocks for a few
// hundred milliseconds after the panel said "reloaded" (a suspended site
// gave PHP, a header set was not there yet — vyazma.kz). The agent returns
// once no worker of before takes connections and a new one runs.
func TestNginxReloadWaitsForTheNewWorkers(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process /usr/sbin/nginx -c /etc/nginx/nginx.conf")
	proc.run(101, 100, nginxWorkerTitle)
	proc.run(102, 100, nginxWorkerTitle)
	proc.run(103, 100, "nginx: cache manager process")
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100}
	const lag = 200 * time.Millisecond
	f.afterJob = func(_, unit string) {
		if unit != "nginx.service" {
			return
		}
		go func() {
			time.Sleep(lag / 2)
			proc.run(104, 100, nginxWorkerTitle)
			proc.run(105, 100, nginxWorkerTitle)
			proc.run(101, 100, nginxShuttingTitle)
			time.Sleep(lag / 2)
			proc.exit(102)
		}()
	}
	s, _, _, _ := startLimitHost(t)
	start := time.Now()
	if err := s.startUnit(context.Background(), f, "reload-or-restart", "nginx.service"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < lag {
		t.Fatalf("returned after %s, before the old workers stopped taking connections", took)
	}
	if w := nginxWorkers(100); len(w) != 2 || !w[104] || !w[105] {
		t.Fatalf("workers at the return: %v", w)
	}

	// /v1/service's reload waits the same way.
	proc.run(101, 100, nginxWorkerTitle)
	proc.run(102, 100, nginxWorkerTitle)
	proc.exit(104)
	proc.exit(105)
	start = time.Now()
	if _, err := s.service(context.Background(), &ServiceRequest{Unit: "nginx", Action: "reload"}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < lag {
		t.Fatalf("/v1/service reload returned after %s", took)
	}
}

// New workers whose elders still take connections (a long download, a
// websocket) end the wait after nginxSettleTimeout: the new configuration
// serves, and the reload is done; the agent says why it went on. Other
// units and an nginx that was not running are not waited for.
func TestNginxReloadWaitIsBounded(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process")
	proc.run(101, 100, nginxWorkerTitle)
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100, "php8.4-fpm.service": 200}
	f.afterJob = func(_, unit string) {
		if unit == "nginx.service" {
			proc.run(102, 100, nginxWorkerTitle)
		}
	}
	withNginxWaits(t, 150*time.Millisecond, 10*time.Second)
	s, _, _, logs := startLimitHost(t)
	start := time.Now()
	if err := s.startUnit(context.Background(), f, "reload-or-restart", "nginx.service"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < nginxSettleTimeout || took > 5*nginxSettleTimeout {
		t.Fatalf("waited %s, want about %s", took, nginxSettleTimeout)
	}
	if !strings.Contains(logs.String(), "workers that ran before still take connections") {
		t.Fatalf("the agent says why it went on: %s", logs)
	}
	f.afterJob = nil
	for _, unit := range []string{"php8.4-fpm.service"} {
		start = time.Now()
		if err := s.startUnit(context.Background(), f, "reload-or-restart", unit); err != nil || time.Since(start) > nginxSettleTimeout {
			t.Fatalf("%s: %v after %s", unit, err, time.Since(start))
		}
	}
	f.mainPID["nginx.service"] = 0
	start = time.Now()
	if err := s.startUnit(context.Background(), f, "reload-or-restart", "nginx.service"); err != nil || time.Since(start) > nginxSettleTimeout {
		t.Fatalf("an nginx that did not run: %v after %s", err, time.Since(start))
	}
}

// A master that starts no new worker at all kept its previous
// configuration — it refused the new one on HUP: a master started before
// an OpenSSL upgrade does not know the group names nginx -t, a new process,
// took. That reload is not done: it fails once nginxRefuseTimeout passes,
// whichever way it came (config/apply answers "files applied but reload
// failed", /v1/service a failed reload), and the agent says so.
func TestNginxReloadThatTheMasterRefusedFails(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process")
	proc.run(101, 100, nginxWorkerTitle)
	proc.run(102, 100, nginxWorkerTitle)
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100}
	withNginxWaits(t, 50*time.Millisecond, 200*time.Millisecond)
	s, _, allowed, logs := startLimitHost(t)
	ctx := context.Background()
	start := time.Now()
	err := s.startUnit(ctx, f, "reload-or-restart", "nginx.service")
	if err == nil || !strings.Contains(err.Error(), NginxKeptConfig) || !strings.Contains(err.Error(), "systemctl restart nginx.service") {
		t.Fatalf("a reload the master did not take: %v", err)
	}
	if took := time.Since(start); took < nginxRefuseTimeout {
		t.Errorf("gave up after %s, before %s", took, nginxRefuseTimeout)
	}
	if !strings.Contains(logs.String(), "nginx kept its previous configuration") {
		t.Errorf("the log does not say so: %s", logs)
	}
	// Once only: the start limit's retry is for a job systemd refused.
	if got := f.asked(); got != "reload-or-restart nginx.service" {
		t.Errorf("asked systemd: %s", got)
	}

	res, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(allowed, "groups.conf"), Content: "x"}}, Reload: []string{"nginx.service"}})
	var ae *Error
	if !errors.As(err, &ae) || !strings.HasPrefix(ae.Message, "files applied but reload failed") || !strings.Contains(ae.Output, NginxKeptConfig) || res != nil {
		t.Fatalf("config/apply: %+v %v", res, err)
	}
	if b, rerr := os.ReadFile(filepath.Join(allowed, "groups.conf")); rerr != nil || string(b) != "x" {
		t.Errorf("the file is not in place: %q %v", b, rerr)
	}
	if _, err := s.service(ctx, &ServiceRequest{Unit: "nginx", Action: "reload"}); err == nil || !strings.Contains(err.Error(), NginxKeptConfig) {
		t.Errorf("/v1/service reload: %v", err)
	}
	// paths/remove: the file is gone, and the answer says so.
	_, err = s.removePaths(ctx, &RemovePathsRequest{Paths: []string{filepath.Join(allowed, "groups.conf")}, Reload: []string{"nginx.service"}})
	if !errors.As(err, &ae) || ae.Message != "paths removed but reload of nginx.service failed" || !strings.Contains(ae.Output, NginxKeptConfig) {
		t.Fatalf("paths/remove: %v", err)
	}

	// A master that is another process after the job (a restart) runs only
	// workers of its own: done.
	f.afterJob = func(_, unit string) {
		f.mu.Lock()
		f.mainPID[unit] = 300
		f.mu.Unlock()
	}
	if err := s.startUnit(ctx, f, "reload-or-restart", "nginx.service"); err != nil {
		t.Errorf("a restarted master: %v", err)
	}
}

// The status of nginx says that its master refused the last reload, until
// it takes one: the agent's, or one by hand, after which the workers of
// then are gone. Another master has refused nothing.
func TestNginxStatusTellsARefusedReload(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process")
	proc.run(101, 100, nginxWorkerTitle)
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100}
	withNginxWaits(t, 50*time.Millisecond, 200*time.Millisecond)
	s, _, _, _ := startLimitHost(t)
	ctx := context.Background()
	refused := func() bool {
		t.Helper()
		st, err := s.service(ctx, &ServiceRequest{Unit: "nginx", Action: "status"})
		if err != nil {
			t.Fatal(err)
		}
		return !st.Status.ReloadRefused.IsZero()
	}
	if refused() {
		t.Fatal("nothing was reloaded yet")
	}
	refuse := func() {
		t.Helper()
		f.afterJob = nil
		if err := s.startUnit(ctx, f, "reload-or-restart", "nginx.service"); err == nil || !refused() {
			t.Fatalf("a refused reload is not told: %v", err)
		}
	}
	refuse()
	f.afterJob = func(_, _ string) {
		proc.exit(101)
		proc.run(102, 100, nginxWorkerTitle)
	}
	if err := s.startUnit(ctx, f, "reload-or-restart", "nginx.service"); err != nil || refused() {
		t.Fatalf("a reload it took: %v", err)
	}
	refuse()
	proc.exit(102)
	proc.run(103, 100, nginxWorkerTitle)
	if refused() {
		t.Error("a reload by hand that it took is not seen")
	}
	refuse()
	f.mainPID["nginx.service"] = 300
	if refused() {
		t.Error("another master refused nothing")
	}
}

// A call that ends while nginx is waited for — the API's request went away
// (a client that left a request of the API, an API that stops), its time
// ran out — does not make a reload the master may have refused look taken:
// it fails with NginxReloadUnknown, whether it ends inside the wait or
// right as systemd's job is done, and config/apply answers "files applied
// but reload failed" with it, for the API to take as no answer. It does not
// wait out the bound for that.
func TestNginxReloadCallThatEndsIsNotTaken(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process")
	proc.run(101, 100, nginxWorkerTitle)
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100}
	withNginxWaits(t, 50*time.Millisecond, 10*time.Second)
	s, _, allowed, logs := startLimitHost(t)

	// Inside the wait: no new worker yet when the call ends.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err := s.startUnit(ctx, f, "reload-or-restart", "nginx.service")
	if err == nil || !strings.Contains(err.Error(), NginxReloadUnknown) {
		t.Fatalf("a call that ended inside the wait: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("waited %s after the call ended", took)
	}
	if !strings.Contains(logs.String(), "the call ended before nginx showed whether it took the configuration") {
		t.Errorf("the log does not say so: %s", logs)
	}

	// Right as the job is done: the master cannot be read any more.
	ctx, cancel = context.WithCancel(context.Background())
	f.afterJob = func(string, string) { cancel() }
	err = s.startUnit(ctx, f, "reload-or-restart", "nginx.service")
	if err == nil || !strings.Contains(err.Error(), NginxReloadUnknown) {
		t.Fatalf("a call that ended with the job: %v", err)
	}

	// config/apply says the files are in place, and why the reload failed.
	ctx, cancel = context.WithCancel(context.Background())
	f.afterJob = func(string, string) { cancel() }
	res, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(allowed, "webmail.conf"), Content: "x"}}, Reload: []string{"nginx.service"}})
	var ae *Error
	if !errors.As(err, &ae) || !strings.HasPrefix(ae.Message, "files applied but reload failed") || !strings.Contains(ae.Output, NginxReloadUnknown) || res != nil {
		t.Fatalf("config/apply: %+v %v", res, err)
	}

	// A call that goes on to the end still takes the new workers.
	f.afterJob = func(string, string) {
		proc.run(102, 100, nginxWorkerTitle)
		proc.exit(101)
	}
	if err := s.startUnit(context.Background(), f, "reload-or-restart", "nginx.service"); err != nil {
		t.Fatalf("a reload that took: %v", err)
	}
}

// The master reads the whole configuration before it starts a worker — on
// a host of thousands of certificates, or with a proxy_pass host name
// behind a nameserver that does not answer, longer than nginxRefuseTimeout
// — and nginx -t reads the same before the reload. So the wait for a new
// worker grows with what the last nginx -t that passed took, whichever way
// it ran (config/apply, paths/remove); no other check counts, nor an
// nginx -t that failed (it stops at the first error).
func TestNginxReloadWaitGrowsWithTheCheck(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process")
	proc.run(101, 100, nginxWorkerTitle)
	proc.run(102, 100, nginxWorkerTitle)
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100}
	withNginxWaits(t, 50*time.Millisecond, 200*time.Millisecond)
	const load = 500 * time.Millisecond
	f.afterJob = func(_, _ string) {
		go func() {
			time.Sleep(load)
			proc.run(103, 100, nginxWorkerTitle)
			proc.exit(101)
			proc.exit(102)
		}()
	}
	s, _, allowed, _ := startLimitHost(t)
	ctx := context.Background()
	s.noteCheck([]string{"/usr/sbin/nginx", "-t", "-q"}, 300*time.Millisecond)
	s.noteCheck([]string{"/usr/sbin/sshd", "-t"}, 10*time.Second)
	if got := s.nginxRefuseBound(); got != 900*time.Millisecond {
		t.Fatalf("bound after nginx -t of 300ms: %s", got)
	}
	start := time.Now()
	if err := s.startUnit(ctx, f, "reload-or-restart", "nginx.service"); err != nil {
		t.Fatalf("a master that reads its configuration for %s: %v", load, err)
	}
	if took := time.Since(start); took < load {
		t.Errorf("returned after %s", took)
	}

	// The checks of config/apply and paths/remove are timed.
	dir := t.TempDir()
	check := func(name string, exit int) []string {
		p := filepath.Join(dir, name, "nginx")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(fmt.Sprintf("#!/bin/sh\nsleep 0.4\nexit %d\n", exit)), 0o755); err != nil {
			t.Fatal(err)
		}
		return []string{p, "-t", "-q"}
	}
	passes, fails := check("passes", 0), check("fails", 1)
	prev := extraValidators
	extraValidators = append(append([][]string{}, prev...), passes, fails)
	t.Cleanup(func() { extraValidators = prev })
	s.nginxCheckTook.Store(0)
	conf := filepath.Join(allowed, "x.conf")
	if _, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: conf, Content: "x"}}, Validate: [][]string{passes}}); err != nil {
		t.Fatal(err)
	}
	if got := s.nginxRefuseBound(); got < 1200*time.Millisecond {
		t.Errorf("config/apply's nginx -t of 0.4s: bound %s", got)
	}
	s.nginxCheckTook.Store(0)
	if _, err := s.removePaths(ctx, &RemovePathsRequest{Paths: []string{conf}, Validate: [][]string{passes}}); err != nil {
		t.Fatal(err)
	}
	if got := s.nginxRefuseBound(); got < 1200*time.Millisecond {
		t.Errorf("paths/remove's nginx -t of 0.4s: bound %s", got)
	}
	s.nginxCheckTook.Store(0)
	if _, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: conf, Content: "y"}}, Validate: [][]string{fails}}); err == nil {
		t.Fatal("a check that failed passed")
	}
	if got := s.nginxRefuseBound(); got != nginxRefuseTimeout {
		t.Errorf("an nginx -t that failed counts: bound %s", got)
	}
}

// A paths/remove whose check or reload fails after the paths are gone says
// so ("paths removed but …", as config/apply's "files applied but …"): the
// caller puts back what it removed — a site's custom directives — and
// knows from the answer that there is something to put back. A check that
// fails with nothing removed says what it said before.
func TestRemovePathsSaysThePathsAreGone(t *testing.T) {
	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skip("false not found")
	}
	s, _, allowed, _ := startLimitHost(t)
	ctx := context.Background()
	conf := filepath.Join(allowed, "custom.conf")
	write := func() {
		if err := os.WriteFile(conf, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(what string) {
		if _, err := os.Stat(conf); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the file stays: %v", what, err)
		}
	}
	write()
	_, err = s.removePaths(ctx, &RemovePathsRequest{Paths: []string{conf}, Validate: [][]string{{falsePath}}})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity || ae.Message != "paths removed but validation failed: "+falsePath {
		t.Fatalf("a check that fails after the removal: %v", err)
	}
	gone("the check")
	_, err = s.removePaths(ctx, &RemovePathsRequest{Paths: []string{conf}, Validate: [][]string{{falsePath}}})
	if !errors.As(err, &ae) || ae.Message != "validation failed after removal: "+falsePath {
		t.Fatalf("a check that fails with nothing removed: %v", err)
	}

	const unit = "php8.4-fpm.service"
	sd := withFakeSystemd(t)
	sd.script(unit, fakeJob{"failed", "exit-code"})
	write()
	_, err = s.removePaths(ctx, &RemovePathsRequest{Paths: []string{conf}, Reload: []string{unit}})
	if !errors.As(err, &ae) || ae.Message != "paths removed but reload of "+unit+" failed" {
		t.Fatalf("a reload that fails: %v", err)
	}
	gone("the reload")

	prev := connectSystemd
	connectSystemd = func(context.Context) (systemdConn, error) { return nil, errors.New("no bus") }
	write()
	_, err = s.removePaths(ctx, &RemovePathsRequest{Paths: []string{conf}, Reload: []string{unit}})
	connectSystemd = prev
	if !errors.As(err, &ae) || ae.Message != "paths removed but systemd is unreachable" {
		t.Fatalf("systemd out of reach: %v", err)
	}
	gone("systemd out of reach")
}

// withNginxWaits shortens the waits after a reload of nginx for one test.
func withNginxWaits(t *testing.T, settle, refuse time.Duration) {
	t.Helper()
	ps, pr := nginxSettleTimeout, nginxRefuseTimeout
	nginxSettleTimeout, nginxRefuseTimeout = settle, refuse
	t.Cleanup(func() { nginxSettleTimeout, nginxRefuseTimeout = ps, pr })
}

// The doctor reads a site's generated server block through the agent, and
// nothing else of the panel's nginx tree: apache/<login>.conf holds an
// account's backend secret. A file that is not there is missing, not empty.
func TestReadFileSiteConfAndMissing(t *testing.T) {
	logDir := t.TempDir()
	s := plainServer(t, logDir, t.TempDir())
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Join(logDir, "sites", "alex"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := s.readFile(ctx, &ReadFileRequest{Path: filepath.Join(logDir, "sites", "alex", "example.com.apache.access.log")})
	if err != nil || !res.Missing || res.Content != "" {
		t.Fatalf("a log that is not there: %+v %v", res, err)
	}
	if res, err := s.readFile(ctx, &ReadFileRequest{Path: "/etc/nginx/monopanel/sites/example.com.conf"}); err != nil {
		t.Fatalf("a site's server block is readable: %+v %v", res, err)
	}
	for _, p := range []string{
		"/etc/nginx/monopanel/apache/alex.conf",
		"/etc/nginx/monopanel/sites/../apache/alex.conf",
		"/etc/nginx/monopanel/sites/example.com.d/custom.conf",
		"/etc/nginx/nginx.conf",
	} {
		_, err := s.readFile(ctx, &ReadFileRequest{Path: p})
		var ae *Error
		if !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
			t.Errorf("%s: %v, want a refusal", p, err)
		}
	}
}
