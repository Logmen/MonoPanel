package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
	"monopanel/internal/systemd"
)

// poolLoad stands for the requests the pools run (countPoolRequests): n of
// them for the first busy polls — for every poll with busy < 0 —, none
// afterwards.
type poolLoad struct {
	mu       sync.Mutex
	n, busy  int
	polls    int
	wentIdle bool
}

func (l *poolLoad) count(string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.polls++
	if l.busy != 0 {
		if l.busy > 0 {
			l.busy--
		}
		return l.n
	}
	l.wentIdle = true
	return 0
}

// set starts the load anew.
func (l *poolLoad) set(n, busy int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n, l.busy, l.wentIdle = n, busy, false
}

func (l *poolLoad) state() (polls int, idle bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.polls, l.wentIdle
}

// fpmReloadSeen is one agent call that reloads a php-fpm unit, as it came:
// whether the pools had finished their requests by then, and whether the
// branch's php-fpm.conf had process_control_timeout.
type fpmReloadSeen struct {
	unit, path string
	idle, line bool
}

// controlLineRe finds a process_control_timeout php-fpm acts on, not one
// in a comment (the stock file has one).
var controlLineRe = regexp.MustCompile(`(?m)^[ \t]*process_control_timeout[ \t]*=`)

// fpmReloadWatch records the calls that reload the units it watches.
type fpmReloadWatch struct {
	mu   sync.Mutex
	seen []fpmReloadSeen
}

func (w *fpmReloadWatch) of(unit string) []fpmReloadSeen {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []fpmReloadSeen
	for _, s := range w.seen {
		if s.unit == unit {
			out = append(out, s)
		}
	}
	return out
}

// watchFPMReloads records every config/apply, service action and
// paths/remove that reloads one of the branches' php-fpm (conf: the
// branch's php-fpm.conf by unit).
func watchFPMReloads(t *testing.T, f *siteFixture, load *poolLoad, conf map[string]string) *fpmReloadWatch {
	t.Helper()
	w := &fpmReloadWatch{}
	f.agent.SetBefore(func(p string, body []byte) {
		var units []string
		switch p {
		case "/v1/config/apply":
			var req agent.ApplyConfigSetRequest
			json.Unmarshal(body, &req) //nolint:errcheck // test double
			units = append(req.Reload, req.TryReload...)
		case "/v1/paths/remove":
			var req agent.RemovePathsRequest
			json.Unmarshal(body, &req) //nolint:errcheck // test double
			units = req.Reload
		case "/v1/service":
			var req agent.ServiceRequest
			json.Unmarshal(body, &req) //nolint:errcheck // test double
			if req.Action == "reload" || req.Action == "reload-or-restart" {
				units = []string{req.Unit}
			}
		}
		for _, u := range units {
			u = systemd.UnitName(u)
			file, ok := conf[u]
			if !ok {
				continue
			}
			content, written := f.agent.File(file)
			if !written {
				content = f.agent.ReadFile[file]
			}
			_, idle := load.state()
			w.mu.Lock()
			w.seen = append(w.seen, fpmReloadSeen{unit: u, path: p, idle: idle, line: controlLineRe.MatchString(content)})
			w.mu.Unlock()
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	return w
}

// fpmMark is the branch's process_control_timeout mark.
func fpmMark(t *testing.T, f *siteFixture, version string) string {
	t.Helper()
	v, _ := f.db.GetSetting(f.ctx, settingFPMControl(version))
	return v
}

func setFPMMark(t *testing.T, f *siteFixture, version, value string) {
	t.Helper()
	if err := f.db.SetSetting(f.ctx, settingFPMControl(version), value); err != nil {
		t.Fatal(err)
	}
}

// inOrder fails unless every part comes up in text, each after the one
// before it.
func inOrder(t *testing.T, text string, parts ...string) {
	t.Helper()
	at := 0
	for _, p := range parts {
		i := strings.Index(text[at:], p)
		if i < 0 {
			t.Fatalf("%q missing, or not after %q:\n%s", p, parts, text)
		}
		at += i + len(p)
	}
}

// The first start of this version on a host of 0.8: the branch's idle pool
// and its process_control_timeout are not there yet, and the move of the
// logs applies every site. Its master started without the line, so its
// first reload, whichever, would cut the requests that run: the line goes
// in first, the branch is pending then, and the reload of the idle pool —
// its first — waits until the pools are idle; no other reload of the
// branch goes out before, and the site's apply after it waits for nothing.
// A branch whose line the panel wrote and saw reloaded before ("yes")
// never waits, and neither does one whose php-fpm.conf has a value of the
// administrator's, which stays as it is.
func TestStartupWaitsBeforeTheBranchsFirstReload(t *testing.T) {
	f := newSiteFixture(t)
	configureChecks(t, f)
	f.createSite(map[string]any{"domain": "old.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	for _, v := range []string{"8.3", "8.2"} {
		if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: v, Source: "sury", Status: store.PHPInstalled}); err != nil {
			t.Fatal(err)
		}
	}
	const admins = "process_control_timeout = 10s"
	conf := map[string]string{}
	for _, v := range []string{"8.4", "8.3", "8.2"} {
		l := osprofile.PHP(f.s.profile, v)
		conf[l.FPMService] = l.FPMConf
		f.agent.Stat[l.PoolDir+"/"] = true
		f.agent.ReadFile[phpDistroPool(l)] = strings.ReplaceAll(debianStockPool, "8.4", v)
		stock := strings.ReplaceAll(debianStockConf, "8.4", v)
		if v == "8.2" {
			stock = strings.Replace(stock, "[global]\n", "[global]\n"+admins+"\n", 1)
		}
		f.agent.ReadFile[l.FPMConf] = stock
		for _, k := range []string{settingPHPDistroIdle(v), settingFPMControl(v)} {
			if err := f.db.DeleteSetting(f.ctx, k); err != nil {
				t.Fatal(err)
			}
		}
	}
	setFPMMark(t, f, "8.3", "yes")
	if err := f.db.DeleteSetting(f.ctx, settingSiteMoves); err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	load := &poolLoad{n: 3, busy: 4}
	f.s.countPoolRequests = load.count
	watch := watchFPMReloads(t, f, load, conf)
	jobsBefore, _ := f.db.ListJobs(f.ctx, 1, "")

	f.s.startupRefresh(f.ctx)
	f.settle()

	reloads := watch.of("php8.4-fpm.service")
	if len(reloads) < 2 {
		t.Fatalf("the idle pool and the site's apply reload 8.4: %+v", reloads)
	}
	for _, r := range reloads {
		if !r.idle || !r.line {
			t.Fatalf("a reload of 8.4 went out while the pools ran requests, or before its process_control_timeout: %+v", reloads)
		}
	}
	text := logs.String()
	inOrder(t, text,
		"from the branch's next reload on\" version=8.4",
		"php-fpm: 3 requests run in the pools; the first reload of php8.4-fpm.service since process_control_timeout was written waits for them, 30s at most",
		"php-fpm: the requests finished after",
		"the distribution's pool is idle\" version=8.4")
	if v := fpmMark(t, f, "8.4"); v != "yes" {
		t.Fatalf("8.4 after its first reload: %q", v)
	}
	if strings.Count(text, "since process_control_timeout was written") != 1 {
		t.Fatalf("one first reload waits, once:\n%s", text)
	}
	// The move of the logs applied the site, and its reload waited for
	// nothing.
	var moved *store.Job
	all, _ := f.db.ListJobs(f.ctx, 50, "")
	for _, j := range all {
		if j.Type != "site.apply" || (len(jobsBefore) > 0 && j.ID <= jobsBefore[0].ID) {
			continue
		}
		if full, err := f.db.GetJob(f.ctx, j.ID); err == nil && strings.Contains(string(full.Payload), `"logs_moved":true`) {
			moved = full
		}
	}
	if moved == nil || moved.Status != store.JobDone || !strings.Contains(moved.Log, "php8.4-fpm.service") || strings.Contains(moved.Log, "process_control_timeout") {
		t.Fatalf("the site's apply after the move of its logs: %+v", moved)
	}

	// 8.3, marked before: its idle pool reloads it without a wait.
	if len(watch.of("php8.3-fpm.service")) == 0 || strings.Contains(text, "first reload of php8.3-fpm.service") {
		t.Fatalf("8.3:\n%s", text)
	}
	// 8.2, the administrator's value: kept, the branch never waits.
	if c, written := f.agent.File(conf["php8.2-fpm.service"]); written || strings.Contains(c, "MonoPanel") {
		t.Fatalf("the administrator's php-fpm.conf was written:\n%s", c)
	}
	if v := fpmMark(t, f, "8.2"); v != "yes" || strings.Contains(text, "first reload of php8.2-fpm.service") {
		t.Fatalf("8.2: mark %q\n%s", v, text)
	}
}

// The same first start on EL: the distribution's php-fpm.conf logs into
// Remi's log directory, and the agent writes no php-fpm.conf that does
// (confcheck). The line goes in with the idle step's change of the master's
// log to syslog, in one write the agent takes — not on its own, refused,
// which left the branch unmarked and its first reloads cutting at that
// start — and the idle pool's reload, the branch's first, waits for the
// requests that run.
func TestStartupOnELWritesTheLineWithTheMastersSyslog(t *testing.T) {
	withOSRelease(t, elRelease)
	f := newSiteFixture(t)
	l := osprofile.PHP(f.s.profile, "8.4")
	unit := systemd.UnitName(l.FPMService)
	f.agent.Stat[l.PoolDir+"/"] = true
	f.agent.ReadFile[phpDistroPool(l)] = remiStockPool
	f.agent.ReadFile[l.FPMConf] = remiStockConf
	if err := confcheck.Check(l.FPMConf, []byte(remiStockConf)); err == nil {
		t.Fatal("the agent's check takes Remi's own php-fpm.conf: the test shows nothing")
	}
	for _, k := range []string{settingPHPDistroIdle("8.4"), settingFPMControl("8.4")} {
		if err := f.db.DeleteSetting(f.ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	// 8.3, made idle by an earlier start, its master's log put back in a
	// file by the administrator: the line goes in on the file as it is.
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.3", Source: "remi", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	l83 := osprofile.PHP(f.s.profile, "8.3")
	f.agent.Stat[l83.PoolDir+"/"] = true
	pool83, err := f.s.idlePHPPool(l83)
	if err != nil {
		t.Fatal(err)
	}
	f.agent.ReadFile[pool83.Path] = pool83.Content
	const ownLog = "error_log = /var/log/php83-fpm.log"
	f.agent.ReadFile[l83.FPMConf] = strings.Replace(strings.ReplaceAll(remiStockConf, "php84", "php83"), "error_log = /var/opt/remi/php83/log/php-fpm/error.log", ownLog, 1)
	if err := f.db.SetSetting(f.ctx, settingPHPDistroIdle("8.3"), "yes"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.DeleteSetting(f.ctx, settingFPMControl("8.3")); err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	f.s.log = slog.New(slog.NewTextHandler(logs, nil))
	load := &poolLoad{n: 2, busy: 3}
	f.s.countPoolRequests = load.count
	watch := watchFPMReloads(t, f, load, map[string]string{unit: l.FPMConf})

	f.s.startupRefresh(f.ctx)
	f.settle()

	// Every php-fpm.conf the panel sent is one the agent writes; 8.4's line
	// and syslog went in once, together.
	writes := 0
	for _, set := range f.agent.ConfigSets() {
		for _, file := range set.Files {
			if file.Path != l.FPMConf && file.Path != l83.FPMConf {
				continue
			}
			if file.Path == l.FPMConf {
				writes++
			}
			if err := confcheck.Check(file.Path, []byte(file.Content)); err != nil {
				t.Fatalf("a php-fpm.conf the agent refuses (origin %s): %v", set.Origin, err)
			}
		}
	}
	c83, _ := f.agent.File(l83.FPMConf)
	if !controlLineRe.MatchString(c83) || !strings.Contains(c83, "\n"+ownLog+"\n") || strings.Contains(c83, "error_log = syslog") || fpmMark(t, f, "8.3") != fpmControlPending {
		t.Fatalf("8.3, the administrator's log: mark %q\n%s", fpmMark(t, f, "8.3"), c83)
	}
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "version=8.3 process_control_timeout") && strings.Contains(line, "syslog") {
			t.Fatalf("8.3: %s", line)
		}
	}
	conf, _ := f.agent.File(l.FPMConf)
	if writes != 1 || !controlLineRe.MatchString(conf) || !strings.Contains(conf, "\nerror_log = syslog\n") {
		t.Fatalf("%d writes of php-fpm.conf:\n%s", writes, conf)
	}
	reloads := watch.of(unit)
	if len(reloads) == 0 {
		t.Fatal("8.4 was not reloaded")
	}
	for _, r := range reloads {
		if !r.idle || !r.line {
			t.Fatalf("a reload of 8.4 went out while the pools ran requests, or before its process_control_timeout: %+v", reloads)
		}
	}
	inOrder(t, logs.String(),
		"from the branch's next reload on\" version=8.4",
		"error_log=syslog",
		"php-fpm: 2 requests run in the pools; the first reload of "+l.FPMService+" since process_control_timeout was written waits for them",
		"php-fpm: the requests finished after",
		"the distribution's pool is idle\" version=8.4")
	idle, _ := f.db.GetSetting(f.ctx, settingPHPDistroIdle("8.4"))
	if c := fpmMark(t, f, "8.4"); c != "yes" || idle != "yes" {
		t.Fatalf("marks: process_control_timeout %q, idle %q\n%s", c, idle, logs.String())
	}
}

// siteApplyJob queues a site.apply as the move of the logs does, and waits
// for it.
func siteApplyJob(t *testing.T, f *siteFixture, domain string, p sitePayload) *store.Job {
	t.Helper()
	p.SiteID = mustSite(t, f, domain).ID
	j, err := f.s.jobs.Enqueue(f.ctx, "site.apply", p, jobs.WithLockKey("site:"+domain), jobs.WithRequestedBy("system"))
	if err != nil {
		t.Fatal(err)
	}
	return f.waitJob(j.ID)
}

// A site's apply that reloads a pending branch — the move of the logs at the
// first start of an upgrade queues one per site — waits for the requests
// that run first, and its reload ends the mark. A branch marked "yes" never
// waits, whatever runs. Under a load that never lets up the reload cuts what
// runs after the wait, once, and says how many.
func TestSiteApplyWaitsBeforeAPendingBranchsReload(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "p.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	// A site of an older panel, whose logs move.
	moves, _ := json.Marshal(siteMoves{Logs: f.s.siteLogsRoot(), Sites: map[int64]*siteMove{site.ID: {Domain: site.Domain}}})
	if err := f.db.SetSetting(f.ctx, settingSiteMoves, string(moves)); err != nil {
		t.Fatal(err)
	}
	setFPMMark(t, f, "8.4", fpmControlPending)
	load := &poolLoad{n: 2, busy: 3}
	f.s.countPoolRequests = load.count
	watch := watchFPMReloads(t, f, load, map[string]string{"php8.4-fpm.service": "/etc/php/8.4/fpm/php-fpm.conf"})

	j := siteApplyJob(t, f, "p.example.com", sitePayload{LogsMoved: true})
	if j.Status != store.JobDone {
		t.Fatalf("apply: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	inOrder(t, j.Log,
		"php-fpm: 2 requests run in the pools; the first reload of php8.4-fpm.service since process_control_timeout was written waits for them",
		"php-fpm: the requests finished after",
		"reloaded nginx.service, php8.4-fpm.service")
	if r := watch.of("php8.4-fpm.service"); len(r) != 1 || !r[0].idle {
		t.Fatalf("reloads of 8.4: %+v", r)
	}
	if v := fpmMark(t, f, "8.4"); v != "yes" {
		t.Fatalf("after the reload: %q", v)
	}

	// Marked: no wait, the requests are not even counted.
	load.set(2, -1)
	polls, _ := load.state()
	j = siteApplyJob(t, f, "p.example.com", sitePayload{})
	if n, _ := load.state(); j.Status != store.JobDone || n != polls || strings.Contains(j.Log, "process_control_timeout") || len(watch.of("php8.4-fpm.service")) != 2 {
		t.Fatalf("a marked branch: %d polls\n%s", n-polls, j.Log)
	}

	// A load that never lets up: the reload goes after the wait and cuts.
	setFPMMark(t, f, "8.4", fpmControlPending)
	f.s.fpmFirstWait = 300 * time.Millisecond
	j = siteApplyJob(t, f, "p.example.com", sitePayload{})
	inOrder(t, j.Log,
		"php-fpm: 2 requests run in the pools; the first reload of php8.4-fpm.service since process_control_timeout was written waits for them, 300ms at most",
		"php-fpm: 2 requests still run in the pools after 0s; the reload of php8.4-fpm.service cuts those its own pools run",
		"reloaded nginx.service, php8.4-fpm.service")
	if v := fpmMark(t, f, "8.4"); j.Status != store.JobDone || v != "yes" {
		t.Fatalf("after the cut: %s %q", j.Status, v)
	}
}

// Every other way the panel reloads php-fpm goes through the same guard: a
// pending branch's reload waits for the requests that run, and its reload
// or restart ends the mark. A restart waits for nothing: it cuts whatever
// the setting says.
func TestEveryReloadOfAPendingBranchWaits(t *testing.T) {
	const unit = "php8.4-fpm.service"
	// waited runs do with the branch pending and a load that ends, and wants
	// one reload of the branch after the pools went idle, the wait logged
	// (log, when not nil, is where), and the mark "yes".
	waited := func(t *testing.T, f *siteFixture, version string, log func() string, do func()) {
		t.Helper()
		l := osprofile.PHP(f.s.profile, version)
		setFPMMark(t, f, version, fpmControlPending)
		load := &poolLoad{n: 1, busy: 2}
		f.s.countPoolRequests = load.count
		logs := &logBuffer{}
		f.s.log = slog.New(slog.NewTextHandler(logs, nil))
		watch := watchFPMReloads(t, f, load, map[string]string{l.FPMService: l.FPMConf})
		do()
		if log == nil {
			log = logs.String
		}
		if !strings.Contains(log(), "php-fpm: 1 requests run in the pools; the first reload of "+l.FPMService+" since process_control_timeout was written waits for them") {
			t.Fatalf("no wait logged:\n%s", log())
		}
		r := watch.of(l.FPMService)
		if len(r) == 0 || !r[0].idle {
			t.Fatalf("reloads of %s: %+v", version, r)
		}
		if v := fpmMark(t, f, version); v != "yes" {
			t.Fatalf("mark after the reload: %q", v)
		}
	}
	lastLog := func(f *siteFixture, typ string) func() string { return func() string { return f.lastJobLog(typ) } }

	t.Run("site removal", func(t *testing.T) {
		f := newSiteFixture(t)
		f.createSite(map[string]any{"domain": "rm.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
		waited(t, f, "8.4", lastLog(f, "site.delete"), func() { f.siteJob(http.MethodDelete, "/sites/rm.example.com", nil) })
	})
	t.Run("PHP version of a site", func(t *testing.T) {
		f := newSiteFixture(t)
		if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.3", Source: "sury", Status: store.PHPInstalled}); err != nil {
			t.Fatal(err)
		}
		f.createSite(map[string]any{"domain": "sw.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
		waited(t, f, "8.4", lastLog(f, "site.apply"), func() {
			if j := f.patchSiteJob("sw.example.com", map[string]any{"php_version": "8.3"}); j.Status != store.JobDone {
				t.Fatalf("switch: %s %s\n%s", j.Status, j.Error, j.Log)
			}
		})
	})
	t.Run("a master that may hold the socket", func(t *testing.T) {
		// The socket of the site's old pool never frees: the branches that
		// run are reloaded, as one of them may hold it (reloadPoolHolders).
		f := newSiteFixture(t)
		for _, v := range []string{"8.3", "8.2"} {
			if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: v, Source: "sury", Status: store.PHPInstalled}); err != nil {
				t.Fatal(err)
			}
		}
		f.createSite(map[string]any{"domain": "h.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
		sock := f.s.cfg.RunDir + "/php/h.example.com.sock"
		f.s.poolListens = func(p string) bool { return p == sock }
		f.s.poolReleaseWait = 100 * time.Millisecond
		waited(t, f, "8.2", lastLog(f, "site.apply"), func() {
			if j := f.patchSiteJob("h.example.com", map[string]any{"php_version": "8.3"}); j.Status != store.JobDone || !strings.Contains(j.Log, "a master that runs may hold the pool of h.example.com") {
				t.Fatalf("switch: %s %s\n%s", j.Status, j.Error, j.Log)
			}
		})
	})
	t.Run("sites.refresh", func(t *testing.T) {
		f := newSiteFixture(t)
		site := f.createSite(map[string]any{"domain": "r.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
		waited(t, f, "8.4", lastLog(f, "sites.refresh"), func() {
			j, err := f.s.jobs.Enqueue(f.ctx, "sites.refresh", sitesRefreshPayload{SiteIDs: []int64{site.ID}})
			if err != nil {
				t.Fatal(err)
			}
			if got := f.waitJob(j.ID); got.Status != store.JobDone {
				t.Fatalf("sites.refresh: %s %s\n%s", got.Status, got.Error, got.Log)
			}
		})
	})
	t.Run("server-wide PHP settings", func(t *testing.T) {
		f := newSiteFixture(t)
		waited(t, f, "8.4", nil, func() {
			f.call(http.MethodPut, "/php/settings", map[string]any{"php_ini": map[string]string{"opcache.memory_consumption": "256"}}, http.StatusOK, nil)
		})
	})
	t.Run("extension", func(t *testing.T) {
		f := newSiteFixture(t)
		f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini", "imagick.ini"}
		f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-imagick.ini"}
		waited(t, f, "8.4", nil, func() {
			f.call(http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "imagick", "enabled": false}, http.StatusOK, nil)
		})
	})
	t.Run("mp service reload, restart", func(t *testing.T) {
		f := newSiteFixture(t)
		waited(t, f, "8.4", nil, func() {
			f.call(http.MethodPost, "/services/php8.4-fpm", map[string]any{"action": "reload"}, http.StatusOK, nil)
		})
		setFPMMark(t, f, "8.4", fpmControlPending)
		load := &poolLoad{n: 1, busy: -1}
		f.s.countPoolRequests = load.count
		f.call(http.MethodPost, "/services/php8.4-fpm.service", map[string]any{"action": "restart"}, http.StatusOK, nil)
		if polls, _ := load.state(); polls != 0 || fpmMark(t, f, "8.4") != "yes" {
			t.Fatalf("a restart waits (%d polls) or keeps the mark %q", polls, fpmMark(t, f, "8.4"))
		}
		// A stop is no reload: the mark stays.
		setFPMMark(t, f, "8.4", fpmControlPending)
		f.call(http.MethodPost, "/services/php8.4-fpm.service", map[string]any{"action": "stop"}, http.StatusOK, nil)
		if polls, _ := load.state(); polls != 0 || fpmMark(t, f, "8.4") != fpmControlPending {
			t.Fatalf("a stop: %d polls, mark %q", polls, fpmMark(t, f, "8.4"))
		}
	})
	t.Run("stack upgrade", func(t *testing.T) {
		f := newSiteFixture(t)
		setFPMMark(t, f, "8.4", fpmControlPending)
		load := &poolLoad{n: 1, busy: -1}
		f.s.countPoolRequests = load.count
		f.agent.SetBinaryReplaced(unit)
		if job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"}); job.Status != store.JobDone {
			t.Fatalf("php: %s %s", job.Status, job.Error)
		}
		if polls, _ := load.state(); polls != 0 || fpmMark(t, f, "8.4") != "yes" {
			t.Fatalf("the restart after an upgrade waits (%d polls) or keeps the mark %q", polls, fpmMark(t, f, "8.4"))
		}
	})
	t.Run("phpMyAdmin", func(t *testing.T) {
		f, _ := newPMAFixture(t)
		waited(t, f, "8.4", lastLog(f, "phpmyadmin.install"), func() { f.pmaInstalled(map[string]any{}) })
		// The removal takes the pool away first, then reloads the branch
		// through the guard; a branch it removes nothing from is not
		// waited for.
		calls := len(f.agent.Calls())
		waited(t, f, "8.4", lastLog(f, "phpmyadmin.remove"), func() {
			if job := f.pmaJob(http.MethodDelete, nil); job.Status != store.JobDone {
				t.Fatalf("remove: %s %s\n%s", job.Status, job.Error, job.Log)
			}
		})
		for _, c := range f.agent.Calls()[calls:] {
			if c.Path == "/v1/paths/remove" && strings.Contains(string(c.Body), unit) {
				t.Fatalf("the pool went with the reload in one call: %s", c.Body)
			}
		}
		if !slices.Contains(f.agent.ServiceActions(), unit+" reload-or-restart") {
			t.Fatalf("the branch was not reloaded: %v", f.agent.ServiceActions())
		}
	})
}

// A removal through the guard that removes nothing reloads nothing, and
// waits for nothing: the mark stays.
func TestGuardedRemoveOfNothingWaitsForNothing(t *testing.T) {
	f := newSiteFixture(t)
	setFPMMark(t, f, "8.4", fpmControlPending)
	load := &poolLoad{n: 1, busy: -1}
	f.s.countPoolRequests = load.count
	res, err := f.s.guardedRemove(f.ctx, func(string, ...any) {}, &agent.RemovePathsRequest{Paths: []string{"/etc/php/8.4/fpm/pool.d/none.conf"}, Reload: []string{"php8.4-fpm.service"}})
	if err != nil || len(res.Removed) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if polls, _ := load.state(); polls != 0 || fpmMark(t, f, "8.4") != fpmControlPending || slices.Contains(f.agent.ServiceActions(), "php8.4-fpm.service reload-or-restart") {
		t.Fatalf("%d polls, mark %q, actions %v", polls, fpmMark(t, f, "8.4"), f.agent.ServiceActions())
	}
}

// Two first reloads of one branch at the same time — a site's apply beside
// the start-up refresh — wait once: the second gets its turn after the
// first reloaded and marked the branch, and goes without a wait. A branch
// whose line was written while a reload of it ran is not marked by that
// reload, which may have come before the line.
func TestFirstReloadsOfABranchTakeTurns(t *testing.T) {
	f := newSiteFixture(t)
	setFPMMark(t, f, "8.4", fpmControlPending)
	load := &poolLoad{n: 1, busy: 3}
	f.s.countPoolRequests = load.count
	var logs [2]logBuffer
	var wg sync.WaitGroup
	for i := range logs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logf := func(format string, args ...any) { fmt.Fprintf(&logs[i], format+"\n", args...) }
			if _, err := f.s.guardedService(f.ctx, logf, "php8.4-fpm.service", "reload"); err != nil {
				t.Error(err)
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the reloads did not end")
	}
	waits := 0
	for i := range logs {
		if strings.Contains(logs[i].String(), "since process_control_timeout was written") {
			waits++
		}
	}
	if waits != 1 || fpmMark(t, f, "8.4") != "yes" {
		t.Fatalf("%d waits, mark %q:\n%s\n%s", waits, fpmMark(t, f, "8.4"), logs[0].String(), logs[1].String())
	}

	// The line written meanwhile: pending after the reload as well.
	setFPMMark(t, f, "8.4", "")
	f.agent.SetBefore(func(p string, _ []byte) {
		if p == "/v1/service" {
			setFPMMark(t, f, "8.4", fpmControlPending)
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	if _, err := f.s.guardedService(context.Background(), func(string, ...any) {}, "php8.4-fpm.service", "reload-or-restart"); err != nil {
		t.Fatal(err)
	}
	if v := fpmMark(t, f, "8.4"); v != fpmControlPending {
		t.Fatalf("marked by a reload that began before the line: %q", v)
	}
}

// A request whose client stops waiting while the branch's first reload
// waits for the pools does not leave its change half done: the ini files
// of the server-wide settings and the switch of an extension are reloaded
// all the same, and the branch is marked.
func TestFirstReloadGoesOnWhenTheClientLeaves(t *testing.T) {
	for _, c := range []struct {
		name, method, path string
		body               map[string]any
	}{
		{"server-wide PHP settings", http.MethodPut, "/php/settings", map[string]any{"php_ini": map[string]string{"opcache.memory_consumption": "256"}}},
		{"extension", http.MethodPost, "/php/versions/8.4/extensions", map[string]any{"name": "imagick", "enabled": false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSiteFixture(t)
			f.agent.DirEntries["/etc/php/8.4/mods-available"] = []string{"opcache.ini", "imagick.ini"}
			f.agent.DirEntries["/etc/php/8.4/fpm/conf.d"] = []string{"10-opcache.ini", "20-imagick.ini"}
			setFPMMark(t, f, "8.4", fpmControlPending)
			load := &poolLoad{n: 1, busy: 5}
			f.s.countPoolRequests = load.count
			raw, _ := json.Marshal(c.body)
			ctx, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, c.method, f.ts.URL+"/api/v1"+c.path, strings.NewReader(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(f.cookie)
			if res, err := http.DefaultClient.Do(req); err == nil {
				res.Body.Close()
				t.Fatalf("answered %d before the wait ended", res.StatusCode)
			}
			deadline := time.Now().Add(10 * time.Second)
			for fpmMark(t, f, "8.4") != "yes" {
				if time.Now().After(deadline) {
					t.Fatalf("the reload did not happen after the client left: mark %q", fpmMark(t, f, "8.4"))
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
}

// A wait the caller gave up on (its context ended) says nothing of a cut:
// the reload after it fails on the same context.
func TestWaitPoolsIdleGivenUp(t *testing.T) {
	f := newSiteFixture(t)
	load := &poolLoad{n: 2, busy: -1}
	f.s.countPoolRequests = load.count
	ctx, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
	defer cancel()
	var log strings.Builder
	f.s.waitPoolsIdle(ctx, func(format string, args ...any) { fmt.Fprintf(&log, format+"\n", args...) }, []string{"php8.4-fpm.service"}, 10*time.Second)
	if !strings.Contains(log.String(), "2 requests run") || strings.Contains(log.String(), "cuts those") || strings.Contains(log.String(), "finished") {
		t.Fatalf("log:\n%s", log.String())
	}
}
