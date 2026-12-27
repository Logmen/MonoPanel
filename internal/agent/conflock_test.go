package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"monopanel/internal/agent/confcheck"
	"monopanel/internal/config"
	"monopanel/internal/osprofile"
)

// slowCheck is a check of the configuration in conf that refuses a file with
// "bad" in it, as nginx -t refuses a directive it does not know wherever it
// stands. It takes until the test calls goOn.
type slowCheck struct {
	argv             []string
	started, allowed string
}

func newSlowCheck(t *testing.T, conf string) *slowCheck {
	t.Helper()
	dir := t.TempDir()
	c := &slowCheck{argv: []string{filepath.Join(dir, "check"), "-t"}, started: filepath.Join(dir, "started"), allowed: filepath.Join(dir, "go")}
	script := fmt.Sprintf("#!/bin/sh\n: > %s\nwhile [ ! -e %s ]; do sleep 0.02; done\nif grep -rq bad %s; then echo unknown directive; exit 1; fi\n", c.started, c.allowed, conf)
	if err := os.WriteFile(c.argv[0], []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := extraValidators
	extraValidators = append(append([][]string{}, prev...), c.argv)
	t.Cleanup(func() { extraValidators = prev })
	return c
}

func (c *slowCheck) waitStarted(t *testing.T) {
	t.Helper()
	waitUntil(t, "the check to start", func() bool { _, err := os.Stat(c.started); return err == nil })
}

func (c *slowCheck) goOn(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(c.allowed, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 10 s for %s", what)
		}
	}
}

// While one call has a file in place that the check is about to refuse,
// every other call that has the same configuration read waits: none fails on
// the file, reloads the daemon with it or leaves its own work to the
// rollback.
func TestConfigChangesWaitForEachOther(t *testing.T) {
	s, _, conf, _ := startLimitHost(t)
	sd := withFakeSystemd(t)
	check := newSlowCheck(t, conf)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	old := filepath.Join(conf, "old.conf")
	if err := os.WriteFile(old, []byte("good"), 0o644); err != nil {
		t.Fatal(err)
	}
	refused := make(chan error, 1)
	go func() {
		_, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(conf, "a.conf"), Content: "bad"}}, Validate: [][]string{check.argv}})
		refused <- err
	}()
	check.waitStarted(t)

	calls := map[string]func() error{
		"config/apply": func() error {
			_, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(conf, "b.conf"), Content: "good"}}, Validate: [][]string{check.argv}, Reload: []string{"nginx.service"}})
			return err
		},
		"a check alone": func() error {
			_, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Validate: [][]string{check.argv}})
			return err
		},
		"paths/remove": func() error {
			_, err := s.removePaths(ctx, &RemovePathsRequest{Paths: []string{old}, Validate: [][]string{check.argv}, Reload: []string{"nginx.service"}})
			return err
		},
		"service": func() error {
			_, err := s.service(ctx, &ServiceRequest{Unit: "nginx", Action: "restart"})
			return err
		},
	}
	type answer struct {
		call string
		err  error
	}
	answers := make(chan answer, len(calls))
	for name, call := range calls {
		go func() { answers <- answer{name, call()} }()
	}
	time.Sleep(150 * time.Millisecond)
	select {
	case a := <-answers:
		t.Errorf("%s did not wait: %v", a.call, a.err)
		answers <- a
	default:
	}
	if _, err := os.Stat(filepath.Join(conf, "b.conf")); err == nil {
		t.Error("config/apply wrote its file beside one that is being checked")
	}
	if _, err := os.Stat(old); err != nil {
		t.Errorf("paths/remove removed its file beside one that is being checked: %v", err)
	}
	if asked := sd.asked(); asked != "" {
		t.Errorf("systemd was asked for %q beside a file that is being checked", asked)
	}

	check.goOn(t)
	if err := <-refused; agentStatus(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "unknown directive") {
		t.Errorf("the refused file: %v", err)
	}
	for range calls {
		if a := <-answers; a.err != nil {
			t.Errorf("%s: %v", a.call, a.err)
		}
	}
	for name, want := range map[string]bool{"a.conf": false, "b.conf": true, "old.conf": false} {
		if _, err := os.Stat(filepath.Join(conf, name)); (err == nil) != want {
			t.Errorf("%s there: %v, want %v", name, err == nil, want)
		}
	}
}

// The reload belongs to the change: the daemon reads the files after the
// check did, and nothing may be written beside them until it has. A call
// that ends while it waits has changed nothing.
func TestConfigChangeHoldsItsLockThroughTheReload(t *testing.T) {
	s, _, conf, _ := startLimitHost(t)
	sd := withFakeSystemd(t)
	passes, fails := []string{lookPath(t, "true")}, []string{lookPath(t, "false")}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	reloading, goOn := make(chan string, 4), make(chan struct{})
	sd.afterJob = func(action, unit string) {
		reloading <- action + " " + unit
		select {
		case <-goOn:
		case <-ctx.Done():
		}
	}
	first := make(chan error, 1)
	go func() {
		_, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(conf, "a.conf"), Content: "x"}}, Validate: [][]string{passes}, Reload: []string{"nginx.service"}})
		first <- err
	}()
	if got := <-reloading; got != "reload-or-restart nginx.service" {
		t.Fatalf("systemd was asked for %q", got)
	}
	short, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	next := filepath.Join(conf, "b.conf")
	_, err := s.applyConfigSet(short, &ApplyConfigSetRequest{Files: []FileSpec{{Path: next, Content: "x"}}, Validate: [][]string{fails}})
	if agentStatus(err) != http.StatusServiceUnavailable {
		t.Errorf("a change beside a reload: %v", err)
	}
	if _, err := os.Stat(next); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the change that did not get its turn left its file: %v", err)
	}
	close(goOn)
	if err := <-first; err != nil {
		t.Error(err)
	}
	if _, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: next, Content: "x"}}, Validate: [][]string{passes}}); err != nil {
		t.Errorf("the change once the reload is done: %v", err)
	}
}

// A restart of MySQL takes minutes on a busy server: the sites' changes do
// not wait for it, the next change of MySQL's own configuration does.
func TestMySQLRestartHoldsUpNoSite(t *testing.T) {
	s, _, conf, _ := startLimitHost(t)
	sd := withFakeSystemd(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	restarting, goOn := make(chan struct{}, 1), make(chan struct{})
	sd.afterJob = func(_, unit string) {
		if unit == "mysql.service" {
			restarting <- struct{}{}
			select {
			case <-goOn:
			case <-ctx.Done():
			}
		}
	}
	restart := &ApplyConfigSetRequest{Restart: []string{"mysql.service"}, Force: true}
	first := make(chan error, 1)
	go func() {
		_, err := s.applyConfigSet(ctx, restart)
		first <- err
	}()
	<-restarting
	if _, err := s.applyConfigSet(ctx, &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(conf, "a.conf"), Content: "x"}}, Validate: [][]string{{lookPath(t, "true")}}, Reload: []string{"nginx.service"}}); err != nil {
		t.Errorf("a site beside MySQL's restart: %v", err)
	}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if _, err := s.applyConfigSet(short, restart); agentStatus(err) != http.StatusServiceUnavailable {
		t.Errorf("a second restart of MySQL beside the first: %v", err)
	}
	close(goOn)
	if err := <-first; err != nil {
		t.Error(err)
	}
}

// A mail domain goes with its DKIM keys in one call, and its messages take
// minutes: no change of the configuration waits for them, whichever of the two
// the call names first.
func TestRemovalLocksOnlyTheConfiguration(t *testing.T) {
	s, _, allowed, _ := startLimitHost(t)
	unlock, err := s.lockConf(t.Context(), []string{"/etc/nginx/nginx.conf"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	const keys = "/etc/opendkim/keys/a.test.invalid"
	mail := filepath.Join(allowed, "a.test.invalid")
	for _, paths := range [][]string{{mail, keys}, {keys, mail}} {
		if err := os.MkdirAll(filepath.Join(mail, "box", "cur"), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		if _, err := s.removePaths(ctx, &RemovePathsRequest{Paths: paths, Recursive: true}); agentStatus(err) != http.StatusServiceUnavailable {
			t.Errorf("%q: the keys did not wait for the change under way: %v", paths, err)
		}
		if _, err := os.Stat(mail); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: the messages waited for the change under way: %v", paths, err)
		}
	}
	// With a check or a reload the call is one change, and all of it waits.
	if err := os.Mkdir(mail, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.removePaths(ctx, &RemovePathsRequest{Paths: []string{mail}, Recursive: true, Reload: []string{"nginx.service"}}); agentStatus(err) != http.StatusServiceUnavailable {
		t.Errorf("a removal with a reload: %v", err)
	}
	if _, err := os.Stat(mail); err != nil {
		t.Errorf("a removal with a reload began before its turn: %v", err)
	}
}

// Whoever looks why a change takes so long finds it in the agent's log.
func TestLongWaitForTheConfigurationIsTold(t *testing.T) {
	s, _, _, logs := startLimitHost(t)
	synctest.Test(t, func(t *testing.T) {
		lock := func() func() {
			unlock, err := s.lockConf(t.Context(), []string{"/etc/nginx/nginx.conf"}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			return unlock
		}
		for _, wait := range []time.Duration{confWaitTold - time.Second, confWaitTold + time.Second} {
			time.AfterFunc(wait, lock())
			lock()()
			synctest.Wait()
			if told := strings.Contains(logs.String(), "waits for another one"); told != (wait > confWaitTold) {
				t.Errorf("after %s the log says %q", wait, logs)
			}
		}
		time.Sleep(confWaitTold) // nobody waits any more
		synctest.Wait()
		if n := strings.Count(logs.String(), "waits for another one"); n != 1 {
			t.Errorf("told %d times", n)
		}
	})
}

// Every check the panel runs and every service that reads what it checks has
// its configuration, and the ones a slow restart belongs to have their own.
func TestConfAreas(t *testing.T) {
	area := func(paths []string, checks [][]string, units []string) string {
		return strings.Join(confAreasOf(paths, checks, units), " ")
	}
	for _, rel := range []string{debian13, alma9} {
		s := policyServer(t, rel)
		for _, argv := range s.panelValidators() {
			want := commonConf
			switch filepath.Base(argv[0]) {
			case "mysqld", "mariadbd":
				want = "mysql"
			case "fail2ban-client":
				want = "fail2ban"
			}
			if got := area(nil, [][]string{argv}, nil); got != want {
				t.Errorf("%q: %q, want %q", argv, got, want)
			}
		}
		units := map[string]string{
			osprofile.DB(s.profile, "mysql").Service: "mysql", "mariadb.service": "mysql", osprofile.Sphinx(s.profile).Service: "sphinx",
			s.profile.Web().NginxService: commonConf, s.profile.Web().ApacheService: commonConf, confcheck.ApacheInstanceUnit("alex"): commonConf,
			"fail2ban": "fail2ban", "ssh": commonConf, "sshd.service": commonConf, "postfix.service": commonConf, "dovecot": commonConf,
			"opendkim.service": commonConf, "monopanel-firewall.service": commonConf,
			// These read nothing that is checked.
			"monopanel-app-alex-bot.service": "", "monopanel-api.service": "", "systemd-sysctl.service": "", "php8.4-fpm.socket": "", "": "",
		}
		for _, v := range osprofile.PHPVersions(s.profile) {
			units[osprofile.PHP(s.profile, v.Version).FPMService] = commonConf
		}
		for unit, want := range units {
			if got := area(nil, nil, []string{unit}); got != want {
				t.Errorf("%s: %q, want %q", unit, got, want)
			}
		}
	}
	for p, want := range map[string]string{
		"/etc/nginx/monopanel/sites/a.test.conf": commonConf, "/etc/php/8.4/fpm/pool.d/a.test.conf": commonConf, "/etc/monopanel/apps/x.env": commonConf,
		"/etc/mysql/conf.d/monopanel.cnf": "mysql", "/etc/my.cnf.d/monopanel.cnf": "mysql", "/etc/mysql/../nginx/nginx.conf": commonConf,
		"/etc/fail2ban/jail.d/monopanel.local": "fail2ban", "/etc/sphinx/sphinx.conf": "sphinx",
		"/var/www/alex/data/www/a.test": "", "/var/mail/monopanel/a.test": "", "/opt/monopanel/phpmyadmin": "", "/etc": "",
	} {
		if got := area([]string{p}, nil, nil); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	// A call that touches several takes each once, in one order.
	got := confAreasOf([]string{"/etc/nginx/nginx.conf", "/etc/mysql/a.cnf", "/etc/nginx/monopanel/x"}, [][]string{{"/usr/bin/fail2ban-client", "-t"}}, []string{"mysql", "nginx"})
	if !slices.Equal(got, []string{commonConf, "fail2ban", "mysql"}) {
		t.Errorf("several: %q", got)
	}
}

// A file the agent could not put back after a failed check is named in the
// answer: it stays as the call wrote it, and every later check reads it.
func TestRollbackSaysWhatItCouldNotPutBack(t *testing.T) {
	s, _, conf, logs := startLimitHost(t)
	a, b := filepath.Join(conf, "a.conf"), filepath.Join(conf, "b.conf")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The check leaves a directory where the file was, which no file
	// replaces, root's neither.
	check := filepath.Join(t.TempDir(), "check")
	if err := os.WriteFile(check, []byte(fmt.Sprintf("#!/bin/sh\necho refused\nrm %s && mkdir -p %s/x\nexit 1\n", a, a)), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := extraValidators
	extraValidators = append(append([][]string{}, prev...), []string{check})
	t.Cleanup(func() { extraValidators = prev })
	_, err := s.applyConfigSet(t.Context(), &ApplyConfigSetRequest{Files: []FileSpec{{Path: a, Content: "new"}, {Path: b, Content: "new"}}, Validate: [][]string{{check}}})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusUnprocessableEntity || ae.Message != "validation failed: "+check ||
		!strings.HasPrefix(ae.Output, "refused\nnot put back, stays as this call wrote it: "+a+": ") || strings.Contains(ae.Output, b) {
		t.Errorf("the answer: %v", err)
	}
	if got, _ := os.ReadFile(b); string(got) != "old" {
		t.Errorf("the other file was not put back: %q", got)
	}
	if !strings.Contains(logs.String(), "were not put back") {
		t.Errorf("the agent's log says nothing:\n%s", logs)
	}
}

// The agent that is told to stop lets a change under way end: a file its
// check refuses is put back before the process goes.
func TestAgentStopsAfterTheChangeUnderWay(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	grp, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip(err)
	}
	run, err := os.MkdirTemp("", "mpstop") // short: a socket's path has some 100 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	conf := t.TempDir()
	cfg := config.Default()
	cfg.RunDir, cfg.ServiceUser, cfg.ServiceGroup = run, me.Username, grp.Name
	cfg.DataDir, cfg.LogDir, cfg.Agent.StateDir = t.TempDir(), t.TempDir(), t.TempDir()
	cfg.Agent.ExtraWritePrefixes = []string{conf + "/"}
	rel, _ := osprofile.ParseOSRelease(strings.NewReader(debian13))
	p, _ := osprofile.FromRelease(rel)
	s := NewServer(cfg, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	check := newSlowCheck(t, conf)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	stopped := make(chan error, 1)
	t.Cleanup(func() { confcheck.Configure(confcheck.Layout{}) }) // the start sets it for the whole process
	go func() {
		stopped <- s.ListenAndServe(ctx)
		close(stopped) // nobody waits for it twice
	}()
	sock := cfg.AgentSocket()
	waitUntil(t, "the agent's socket", func() bool { _, err := os.Lstat(sock); return err == nil })
	refused := make(chan error, 1)
	go func() {
		_, err := NewClient(sock).ApplyConfigSet(t.Context(), &ApplyConfigSetRequest{Files: []FileSpec{{Path: filepath.Join(conf, "a.conf"), Content: "bad"}}, Validate: [][]string{check.argv}})
		refused <- err
	}()
	check.waitStarted(t)
	stop()
	select {
	case err := <-stopped:
		t.Errorf("the agent stopped in the middle of a change: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	check.goOn(t)
	if err := <-refused; agentStatus(err) != http.StatusUnprocessableEntity {
		t.Errorf("the change under way: %v", err)
	}
	if err := <-stopped; err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(conf, "a.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused file stays behind: %v", err)
	}
}

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skip(err)
	}
	return p
}
