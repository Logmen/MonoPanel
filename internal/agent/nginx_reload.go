package agent

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A reload of nginx is a signal: systemd's ExecReload sends the master HUP
// (kill, or nginx -s reload) and the job ends as soon as it is sent. The
// master then reads its configuration, starts new workers and tells the old
// ones to stop taking connections; until they do, a request may still get
// the old server blocks — a suspended site its PHP, a site its old headers —
// a few hundred milliseconds after the panel said "reloaded" or "done". So
// after a reload of nginx the agent waits until no worker that ran before it
// still takes connections: each is gone or shutting down ("nginx: worker
// process is shutting down", the title it takes as it closes its listening
// sockets), and a new one runs. New workers whose elders still finish long
// requests (downloads, websockets) after nginxSettleTimeout end the wait: the
// new configuration serves, and the reload is done.
//
// A master that starts no new worker at all kept its old configuration: it
// read the new one on HUP, refused it (the emerg goes to its error log) and
// serves on as before. nginx -t before the reload makes that rare, but not
// impossible: nginx -t is a new process, with the libraries on disk, while
// the master runs those it was started with — an OpenSSL upgraded under a
// running nginx (3.2 → 3.5 on EL 9.7) gives nginx -t group names the master
// does not know. Such a reload is not done: until the master is restarted it
// refuses every configuration that names them, and with it every later
// change of sites and certificates. Nor is it always the library: nginx -t
// does not bind the listening sockets (a port another program holds passes
// it), and on EL it runs in the agent's SELinux domain, not the master's.
// So when the bound passes with the master the same and no new worker of
// it, the reload fails with NginxKeptConfig (config/apply then answers
// "files applied but reload failed"), and the error log says which. A call
// that ends inside the wait — the API's request went away, its time ran
// out — fails with NginxReloadUnknown: the reload was sent, and whether
// the master took it is not known; it never counts as one that took.
//
// The master reads the whole configuration before it starts a worker —
// every site's certificate and key, every host name of a proxy_pass, each
// one slow behind a nameserver that does not answer — and so does nginx -t.
// The bound is nginxRefuseTimeout, or nginxLoadFactor times what the last
// nginx -t took where that is longer (nginxRefuseBound): a host whose
// configuration takes long to read is given as long to reload it.

// nginxSettleTimeout bounds the wait for the workers of before to stop
// taking connections once new ones run.
var nginxSettleTimeout = 5 * time.Second

// nginxRefuseTimeout bounds the wait for a new worker: none by then, and
// the master kept its previous configuration. nginxLoadFactor stretches it
// for a configuration nginx -t took long to read.
var nginxRefuseTimeout = 15 * time.Second

const nginxLoadFactor = 3

// NginxKeptConfig starts the error of a reload nginx's master did not take;
// the API recognises it by this text.
const NginxKeptConfig = "nginx kept its previous configuration"

// NginxReloadUnknown starts the error of a reload whose call ended — the
// caller went away, its time ran out — before nginx showed whether its
// master took the configuration: the reload was sent, what came of it is
// not known. The API takes it as no answer at all.
const NginxReloadUnknown = "nginx was sent the reload, but the call ended before nginx showed whether it took the configuration"

const (
	nginxWorkerTitle   = "nginx: worker process"
	nginxShuttingTitle = "nginx: worker process is shutting down"
)

// nginxUnit tells whether unit is nginx's: the one unit whose reload the
// agent waits for.
func nginxUnit(unit string) bool {
	return unit == "nginx" || unit == "nginx.service"
}

// nginxWorkers are the worker processes of the master pid that take
// connections, by pid: not those shutting down, nor the cache manager and
// loader.
func nginxWorkers(master int) map[int]bool {
	out := map[int]bool{}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == master {
			continue
		}
		if procParent(pid) != master {
			continue
		}
		if procTitle(pid) == nginxWorkerTitle {
			out[pid] = true
		}
	}
	return out
}

// procParent is the parent pid of pid, 0 when it cannot be read.
func procParent(pid int) int {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	// pid (comm) state ppid …: comm may hold spaces and parentheses, the
	// last ")" ends it.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid
}

// procTitle is the command line of pid as the process shows it: nginx
// rewrites its own ("nginx: worker process").
func procTitle(pid int) string {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "))
}

// noteCheck keeps how long a configuration check that passed took when it
// is nginx -t: the one check whose binary is nginx (panelValidators).
func (s *Server) noteCheck(argv []string, took time.Duration) {
	if len(argv) > 0 && filepath.Base(argv[0]) == "nginx" {
		s.nginxCheckTook.Store(int64(took))
	}
}

// runCheck runs a configuration check of config/apply or paths/remove.
func (s *Server) runCheck(ctx context.Context, argv []string) (string, error) {
	start := time.Now()
	out, err := runArgv(ctx, nil, argv...)
	if err == nil {
		s.noteCheck(argv, time.Since(start))
	}
	return out, err
}

// nginxRefuseBound is how long a reloaded master may go without a new
// worker before the reload counts as refused (see above).
func (s *Server) nginxRefuseBound() time.Duration {
	bound := nginxRefuseTimeout
	if d := nginxLoadFactor * time.Duration(s.nginxCheckTook.Load()); d > bound {
		bound = d
	}
	return bound
}

// nginxRefusal is a reload a master of nginx refused, with the workers that
// went on serving.
type nginxRefusal struct {
	at      time.Time
	master  int
	workers map[int]bool
}

// nginxReloadRefused is when nginx's master refused its last reload, the
// zero time when it took it, or when none was refused since the agent
// started. It holds while that master runs with a worker of then: a restart
// makes another master, and a reload it took — one by hand too, which the
// agent does not see — ends the old workers.
func (s *Server) nginxReloadRefused(ctx context.Context, conn systemdConn, unit string) time.Time {
	r := s.nginxRefusal.Load()
	if r == nil {
		return time.Time{}
	}
	if pid, err := conn.MainPID(ctx, unit); err != nil || int(pid) != r.master {
		return time.Time{}
	}
	for pid := range nginxWorkers(r.master) {
		if r.workers[pid] {
			return r.at
		}
	}
	return time.Time{}
}

// reloadSettled runs reload, a job that reloads unit, and for nginx waits
// until the reload took effect, or fails when the master kept its previous
// configuration (see above). For other units it is reload.
func (s *Server) reloadSettled(ctx context.Context, conn systemdConn, unit string, reload func() error) error {
	if !nginxUnit(unit) {
		return reload()
	}
	master := 0
	if pid, err := conn.MainPID(ctx, unit); err == nil {
		master = int(pid)
	}
	var before map[int]bool
	if master > 0 {
		before = nginxWorkers(master)
	}
	if err := reload(); err != nil {
		return err
	}
	if master == 0 || len(before) == 0 {
		// nginx did not run (reload-or-restart started it, and a start
		// returns once it runs), or it ran no worker the agent could see.
		return nil
	}
	// The call that ends before nginx showed what it made of the reload —
	// the caller left, its time ran out — is not a reload that took: told
	// so, a caller would keep a file the master refused, and every later
	// reload would be refused with it. The reload was sent; what came of
	// it is not known, and the answer says that.
	unknown := func() error {
		s.log.Warn("nginx was sent the reload, but the call ended before nginx showed whether it took the configuration", "unit", unit, "master", master, "err", ctx.Err())
		return fmt.Errorf("%s (%v); nginx's error log and its workers say what came of it", NginxReloadUnknown, ctx.Err())
	}
	// A master that is another process now (a restart), or none, runs only
	// workers of its own.
	sameMaster := func() bool {
		pid, err := conn.MainPID(ctx, unit)
		return err == nil && int(pid) == master
	}
	refuse := s.nginxRefuseBound()
	start := time.Now()
	for {
		if !sameMaster() {
			// A call that ended fails to read the master, and that says
			// nothing of it.
			if ctx.Err() != nil {
				return unknown()
			}
			return nil
		}
		now := nginxWorkers(master)
		old, fresh := false, false
		for pid := range now {
			if before[pid] {
				old = true
			} else {
				fresh = true
			}
		}
		if !old && fresh {
			s.nginxRefusal.Store(nil)
			return nil
		}
		waited := time.Since(start)
		if fresh && waited > nginxSettleTimeout {
			s.log.Warn("nginx was reloaded, but workers that ran before still take connections", "unit", unit, "waited", nginxSettleTimeout.String())
			s.nginxRefusal.Store(nil)
			return nil
		}
		if !fresh && waited > refuse {
			s.log.Warn("nginx kept its previous configuration: no new worker after the reload", "unit", unit, "master", master, "waited", refuse.String())
			s.nginxRefusal.Store(&nginxRefusal{at: time.Now(), master: master, workers: now})
			// Not "restart nginx": a restart reads the same configuration,
			// and what the master refused may stop it from starting at all.
			return fmt.Errorf("%s: no new worker within %s of the reload; nginx's error log says why (a master started before a library upgrade takes it after systemctl restart %s; a port another program holds or a file the master may not read stops that restart as well)", NginxKeptConfig, refuse.Round(time.Millisecond), unit)
		}
		select {
		case <-ctx.Done():
			return unknown()
		case <-time.After(25 * time.Millisecond):
		}
	}
}
