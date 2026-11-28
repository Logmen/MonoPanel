package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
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

// A master that kept its configuration (no new workers) is waited for
// nginxSettleTimeout at most, and the reload stays done; other units and an
// nginx that was not running are not waited for.
func TestNginxReloadWaitIsBounded(t *testing.T) {
	proc := withFakeProc(t)
	proc.run(100, 1, "nginx: master process")
	proc.run(101, 100, nginxWorkerTitle)
	f := withFakeSystemd(t)
	f.mainPID = map[string]uint32{"nginx.service": 100, "php8.4-fpm.service": 200}
	prev := nginxSettleTimeout
	nginxSettleTimeout = 150 * time.Millisecond
	t.Cleanup(func() { nginxSettleTimeout = prev })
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
