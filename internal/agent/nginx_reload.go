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
// change of sites and certificates. So when nginxRefuseTimeout passes with
// the master the same and no new worker of it, the reload fails with
// NginxKeptConfig (config/apply then answers "files applied but reload
// failed"). The longer bound leaves time to a master that reads a large
// configuration — every site's certificate — before it starts its workers.

// nginxSettleTimeout bounds the wait for the workers of before to stop
// taking connections once new ones run.
var nginxSettleTimeout = 5 * time.Second

// nginxRefuseTimeout bounds the wait for a new worker: none by then, and
// the master kept its previous configuration.
var nginxRefuseTimeout = 15 * time.Second

// NginxKeptConfig starts the error of a reload nginx's master did not take;
// the API recognises it by this text.
const NginxKeptConfig = "nginx kept its previous configuration"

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
	// A master that is another process now (a restart), or none, runs only
	// workers of its own.
	sameMaster := func() bool {
		pid, err := conn.MainPID(ctx, unit)
		return err == nil && int(pid) == master
	}
	start := time.Now()
	for {
		if !sameMaster() {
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
			return nil
		}
		waited := time.Since(start)
		if fresh && waited > nginxSettleTimeout {
			s.log.Warn("nginx was reloaded, but workers that ran before still take connections", "unit", unit, "waited", nginxSettleTimeout.String())
			return nil
		}
		if !fresh && waited > nginxRefuseTimeout {
			s.log.Warn("nginx kept its previous configuration: no new worker after the reload", "unit", unit, "master", master, "waited", nginxRefuseTimeout.String())
			return fmt.Errorf("%s: no new worker within %s of the reload; see its error log (a master started before a library upgrade needs a restart: systemctl restart %s)", NginxKeptConfig, nginxRefuseTimeout, unit)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(25 * time.Millisecond):
		}
	}
}
