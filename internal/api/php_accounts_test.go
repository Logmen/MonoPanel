package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/agent/confcheck"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// alexFPM is the php-fpm alex has of their own on a branch.
func alexFPM(version string) *osprofile.PHPLayout {
	return osprofile.PHP(debianProfile, version).OfAccount("alex")
}

var debianProfile = func() osprofile.Profile {
	rel, err := osprofile.ParseOSRelease(strings.NewReader("ID=debian\nVERSION_ID=13\n"))
	if err != nil {
		panic(err)
	}
	p, err := osprofile.FromRelease(rel)
	if err != nil {
		panic(err)
	}
	return p
}()

func ownPool(version, domain string) string { return alexFPM(version).PoolDir + "/" + domain + ".conf" }

func sharedPool(version, domain string) string {
	return "/etc/php/" + version + "/fpm/pool.d/" + domain + ".conf"
}

// sockets is a fixture's php-fpm as far as sockets go: a pool listens once
// the unit that runs it is reloaded or started with its file in place, and
// no longer once that happens without it, or the unit stops.
type sockets struct {
	mu        sync.Mutex
	listening map[string]bool
}

func (k *sockets) listens(p string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.listening[filepath.Base(p)]
}

// followSockets has the fixture's sockets follow what the agent is asked to
// do, looked at when the panel asks for one.
func (f *siteFixture) followSockets() {
	f.t.Helper()
	k := &sockets{listening: map[string]bool{}}
	seen := 0
	files := map[string]bool{}
	loaded := map[string][]string{} // unit → sockets
	load := func(unit string, up bool) {
		dir := ""
		suffix := ".sock"
		if v, login, ok := osprofile.FPMAccountOf(unit); ok {
			dir, suffix = osprofile.PHP(debianProfile, v).OfAccount(login).PoolDir, "_"+v+".sock"
		} else if v, ok := strings.CutSuffix(strings.TrimPrefix(unit, "php"), "-fpm.service"); ok && strings.HasPrefix(unit, "php") {
			dir = "/etc/php/" + v + "/fpm/pool.d"
		} else {
			return
		}
		for _, s := range loaded[unit] {
			delete(k.listening, s)
		}
		loaded[unit] = nil
		for p := range files {
			if up && filepath.Dir(p) == dir {
				s := strings.TrimSuffix(filepath.Base(p), ".conf") + suffix
				k.listening[s] = true
				loaded[unit] = append(loaded[unit], s)
			}
		}
	}
	f.s.poolListens = func(p string) bool {
		k.mu.Lock()
		calls := f.agent.Calls()
		for ; seen < len(calls); seen++ {
			c := calls[seen]
			if req, ok := applyOf(c); ok {
				for _, file := range req.Files {
					files[file.Path] = true
				}
				for _, u := range append(slices.Clone(req.Reload), req.Restart...) {
					load(u, true)
				}
			}
			if req, ok := removeOf(c); ok {
				for _, gone := range req.Paths {
					for file := range files {
						if file == gone || strings.HasPrefix(file, gone+"/") {
							delete(files, file)
						}
					}
				}
			}
			var svc agent.ServiceRequest
			if c.Path == "/v1/service" && json.Unmarshal(c.Body, &svc) == nil {
				switch svc.Action {
				case "stop":
					load(svc.Unit, false)
				case "start", "restart", "reload", "reload-or-restart":
					load(svc.Unit, true)
				}
			}
		}
		k.mu.Unlock()
		return k.listens(p)
	}
	f.s.poolSocketWait = 300 * time.Millisecond
}

// inOrder tells that the calls came one after another, each named.
func (f *siteFixture) inOrder(from int, steps ...any) {
	f.t.Helper()
	at := from
	for i := 0; i < len(steps); i += 2 {
		name, match := steps[i].(string), steps[i+1].(func(c agenttest.Call) bool)
		next := f.callAt(at, match)
		if next < 0 {
			if early := f.callAt(from, match); early >= 0 {
				f.t.Fatalf("%s: at call %d, before the step ahead of it (%d)", name, early, at)
			}
			f.t.Fatalf("%s: never", name)
		}
		at = next
	}
}

// removes tells a paths/remove of the path.
func removes(p string) func(c agenttest.Call) bool {
	return func(c agenttest.Call) bool {
		req, ok := removeOf(c)
		return ok && slices.Contains(req.Paths, p)
	}
}

func apacheSite(domain string) map[string]any {
	return map[string]any{"domain": domain, "user": "alex", "php_version": "8.4", "ssl": "none", "mode": "apache"}
}

// A site in Apache mode has its pool in a php-fpm of its account's own, not
// in the branch's: the account's Apache opens the pool's socket as the
// account, and what it can have php-fpm do with a request ends at that
// account's own OPcache. The pool listens before the Apache is sent there,
// and the branch's php-fpm, which serves the others, is left alone.
func TestApacheModeSiteHasItsAccountsOwnPHP(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	own := alexFPM("8.4")
	f.createSite(apacheSite("a.example.com"))

	if own.FPMService != "monopanel-php8.4-fpm@alex.service" {
		t.Fatalf("unit %s", own.FPMService)
	}
	sock := f.s.cfg.RunDir + "/php/a.example.com_8.4.sock"
	pool, ok := f.agent.File(ownPool("8.4", "a.example.com"))
	if !ok || !strings.Contains(pool, "\nuser  = \"alex\"\ngroup = \"alex\"\n") || !strings.Contains(pool, "\nlisten = "+sock+"\nlisten.owner = \"alex\"\n") {
		t.Fatalf("the pool:\n%s", pool)
	}
	main, _ := f.agent.File(own.FPMConf)
	if !strings.Contains(main, "\ninclude = "+own.PoolDir+"/*.conf\n") || !strings.Contains(main, "\nprocess_control_timeout = 30s\n") || !strings.Contains(main, "\nerror_log = syslog\n") {
		t.Fatalf("php-fpm.conf:\n%s", main)
	}
	if vhost, _ := f.agent.File(alexApacheDir + "/sites/a.example.com.conf"); !strings.Contains(vhost, sock) {
		t.Fatalf("the Apache is not sent to the pool:\n%s", vhost)
	}
	if _, ok := f.agent.File(sharedPool("8.4", "a.example.com")); ok {
		t.Fatal("the site has a pool in the branch's php-fpm as well")
	}
	if active, enabled := f.agent.InstanceState(own.FPMService); !active || !enabled {
		t.Fatalf("alex's php-fpm: active %v, enabled %v", active, enabled)
	}
	f.inOrder(0,
		"the pool", writes(ownPool("8.4", "a.example.com")),
		"the Apache", writes(alexApacheDir+"/sites/a.example.com.conf"),
		"nginx", writes("/etc/nginx/monopanel/sites/a.example.com.conf"))
	for _, set := range f.agent.ConfigSets() {
		if slices.Contains(set.Reload, own.FPMService) && !slices.ContainsFunc(set.Validate, func(v []string) bool { return slices.Equal(v, own.FPMCheckArgv) }) {
			t.Errorf("reloaded without its check: %v", set.Validate)
		}
	}
	if at := f.callAt(0, reloads("php8.4-fpm.service")); at >= 0 {
		t.Errorf("the branch's php-fpm was reloaded for the site (call %d)", at)
	}

	// Applied again as it is: nothing to reload anywhere.
	from := len(f.agent.Calls())
	f.siteAction("a.example.com", "apply")
	if at := f.callAt(from, reloads("php8.4-fpm.service")); at >= 0 {
		t.Errorf("the branch's php-fpm was reloaded for an unchanged site")
	}
	for _, act := range f.agent.ServiceActions() {
		if strings.HasPrefix(act, own.FPMService) && act != own.FPMService+" enable" {
			t.Errorf("an unchanged site: %s", act)
		}
	}
	// The next start finds nothing to put right.
	if d := f.driftOf("a.example.com"); d.any() {
		t.Errorf("drift: %+v", d)
	}
	f.s.refreshSiteConfigs(f.ctx)
	if log := f.lastJobLog("sites.refresh"); log != "" {
		t.Errorf("the start applied a site that is as it should be:\n%s", log)
	}
}

func (f *siteFixture) driftOf(domain string) driftReport {
	f.t.Helper()
	site := mustSite(f.t, f, domain)
	u, err := f.db.GetUserByID(f.ctx, site.UserID)
	if err != nil {
		f.t.Fatal(err)
	}
	d, err := f.s.siteDrift(f.ctx, site, u)
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

// A change of the mode takes the site's pool from one php-fpm to the other
// without a moment in between: the new pool listens before the servers are
// sent there, the old one goes after — from the branch's php-fpm by a reload,
// with the account's own, whose last pool it was, for good.
func TestModeSwitchMovesThePoolWithoutAGap(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	own := alexFPM("8.4")
	nginx := writes("/etc/nginx/monopanel/sites/a.example.com.conf")
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})

	from := len(f.agent.Calls())
	f.updateSite("a.example.com", map[string]any{"mode": "apache"})
	f.inOrder(from,
		"the account's own pool", writes(ownPool("8.4", "a.example.com")),
		"the Apache", writes(alexApacheDir+"/sites/a.example.com.conf"),
		"nginx", nginx,
		"the branch's pool goes", removes(sharedPool("8.4", "a.example.com")),
		"the branch without it", service("php8.4-fpm.service", "reload-or-restart"))
	if _, ok := f.agent.File(sharedPool("8.4", "a.example.com")); ok {
		t.Fatal("the pool stays in the branch's php-fpm")
	}
	if !f.s.poolListens(f.s.ownPoolSocket("a.example.com", "8.4")) || f.s.poolListens(f.s.sharedPoolSocket("a.example.com")) {
		t.Fatal("the wrong pool listens")
	}
	if d := f.driftOf("a.example.com"); d.any() {
		t.Errorf("drift in Apache mode: %+v", d)
	}

	from = len(f.agent.Calls())
	f.updateSite("a.example.com", map[string]any{"mode": "fpm"})
	pool, _ := f.agent.File(sharedPool("8.4", "a.example.com"))
	if !strings.Contains(pool, "\nlisten = "+f.s.sharedPoolSocket("a.example.com")+"\nlisten.owner = \"root\"\n") {
		t.Fatalf("the pool in the branch's php-fpm:\n%s", pool)
	}
	f.inOrder(from,
		"the branch's pool", func(c agenttest.Call) bool {
			req, ok := applyOf(c)
			return ok && writes(sharedPool("8.4", "a.example.com"))(c) && slices.Equal(req.Reload, []string{"php8.4-fpm.service"})
		},
		"nginx", nginx,
		"the Apache stops", service(alexApache, "stop"),
		"nothing starts the account's own php-fpm any more", service(own.FPMService, "disable"),
		"it stops", service(own.FPMService, "stop"),
		"its configuration goes", removes(filepath.Dir(own.FPMConf)))
	n := 0
	for i := from; ; i++ {
		if i = f.callAt(i, reloads("php8.4-fpm.service")); i < 0 {
			break
		}
		n++
	}
	if n != 1 {
		t.Errorf("the branch was reloaded %d times", n)
	}
	for _, p := range f.agent.Files() {
		if strings.Contains(p, "/fpm/monopanel/") {
			t.Errorf("%s stays", p)
		}
	}
	if d := f.driftOf("a.example.com"); d.any() {
		t.Errorf("drift in fpm mode: %+v", d)
	}
}

// Another PHP branch in Apache mode is another php-fpm of the account's own:
// the Apache goes from one that listens to another.
func TestApacheModeSiteChangesItsPHPBranch(t *testing.T) {
	f := newApacheFixture(t)
	f.installedPHP("8.3", "8.4")
	f.followSockets()
	f.createSite(apacheSite("a.example.com"))
	f.createSite(apacheSite("b.example.com"))
	was, now := alexFPM("8.4"), alexFPM("8.3")

	from := len(f.agent.Calls())
	f.updateSite("a.example.com", map[string]any{"php_version": "8.3"})
	f.inOrder(from,
		"the pool on 8.3", writes(ownPool("8.3", "a.example.com")),
		"the Apache", writes(alexApacheDir+"/sites/a.example.com.conf"),
		"the pool on 8.4 goes", removes(ownPool("8.4", "a.example.com")),
		"8.4 without it", reloads(was.FPMService))
	if active, _ := f.agent.InstanceState(was.FPMService); !active {
		t.Fatal("b.example.com lost its php-fpm")
	}
	if at := f.callAt(from, reloads("php8.4-fpm.service")); at >= 0 {
		t.Error("the branch's php-fpm was reloaded")
	}
	from = len(f.agent.Calls())
	f.updateSite("b.example.com", map[string]any{"php_version": "8.3"})
	f.inOrder(from, "8.4 has no pool left", service(was.FPMService, "stop"), "and goes", removes(filepath.Dir(was.FPMConf)))
	if active, enabled := f.agent.InstanceState(was.FPMService); active || enabled {
		t.Errorf("8.4 of alex: active %v, enabled %v", active, enabled)
	}
	if active, enabled := f.agent.InstanceState(now.FPMService); !active || !enabled {
		t.Errorf("8.3 of alex: active %v, enabled %v", active, enabled)
	}
}

// A suspension, a removal and the account's own removal leave no php-fpm of
// the account behind: it runs as long as a site needs it.
func TestAccountsOwnPHPGoesWithItsLastSite(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	own := alexFPM("8.4")
	up := func(what string, want bool) {
		t.Helper()
		if active, enabled := f.agent.InstanceState(own.FPMService); active != want || enabled != want {
			t.Fatalf("%s: active %v, enabled %v", what, active, enabled)
		}
	}
	f.createSite(apacheSite("a.example.com"))
	f.createSite(apacheSite("b.example.com"))
	from := len(f.agent.Calls())
	f.siteAction("a.example.com", "suspend")
	up("one of two suspended", true)
	f.inOrder(from, "the Apache without it", reloads(alexApache), "its pool goes", removes(ownPool("8.4", "a.example.com")), "the php-fpm without it", reloads(own.FPMService))
	if d := f.driftOf("a.example.com"); d.any() {
		t.Errorf("drift of the suspended site: %+v", d)
	}
	from = len(f.agent.Calls())
	f.deleteSite("b.example.com")
	up("the other removed", false)
	f.inOrder(from, "the Apache stops", service(alexApache, "stop"), "the php-fpm stops", service(own.FPMService, "stop"))
	f.siteAction("a.example.com", "unsuspend")
	up("resumed", true)

	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetUserStatus(f.ctx, alex.ID, store.UserDeleting); err != nil {
		t.Fatal(err)
	}
	from = len(f.agent.Calls())
	job, err := f.s.jobs.Enqueue(f.ctx, "user.delete", userDeletePayload{UserID: alex.ID, Login: "alex"})
	if err != nil {
		t.Fatal(err)
	}
	if j := f.waitJob(job.ID); j.Status != store.JobDone {
		t.Fatalf("delete: %s %s", j.Status, j.Error)
	}
	f.inOrder(from, "the php-fpm stops", service(own.FPMService, "stop"), "the account goes", func(c agenttest.Call) bool { return c.Path == "/v1/user/remove" })
	up("the account removed", false)
}

// One a change left behind — its site gone, a stop that failed — goes with
// the account all the same.
func TestAccountRemovalStopsAPHPLeftBehind(t *testing.T) {
	f := newApacheFixture(t)
	own := alexFPM("8.4")
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: own.FPMConf, Content: "[global]\n"}, {Path: ownPool("8.4", "gone.example.com"), Content: "[gone.example.com]\n"}}}); err != nil {
		t.Fatal(err)
	}
	f.agent.SetInstance(own.FPMService, true, true)
	if err := f.s.retireAccountFPMs(f.ctx, t.Logf, "bob"); err != nil {
		t.Fatal(err)
	}
	if active, _ := f.agent.InstanceState(own.FPMService); !active {
		t.Fatal("bob's removal stopped alex's php-fpm")
	}
	alex, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetUserStatus(f.ctx, alex.ID, store.UserDeleting); err != nil {
		t.Fatal(err)
	}
	from := len(f.agent.Calls())
	job, err := f.s.jobs.Enqueue(f.ctx, "user.delete", userDeletePayload{UserID: alex.ID, Login: "alex"})
	if err != nil {
		t.Fatal(err)
	}
	if j := f.waitJob(job.ID); j.Status != store.JobDone {
		t.Fatalf("delete: %s %s", j.Status, j.Error)
	}
	f.inOrder(from, "the php-fpm stops", service(own.FPMService, "stop"), "the account goes", func(c agenttest.Call) bool { return c.Path == "/v1/user/remove" })
	if active, enabled := f.agent.InstanceState(own.FPMService); active || enabled {
		t.Fatalf("active %v, enabled %v", active, enabled)
	}
	if _, ok := f.agent.File(own.FPMConf); ok {
		t.Fatal("its configuration stays")
	}
}

// A php-fpm of its own that does not come up — no template of the unit, a
// pool that never listens — leaves the site where it was: its Apache and
// nginx untouched, its pool in the branch's php-fpm.
func TestSiteStaysWhereItWasWhenItsOwnPHPDoesNotStart(t *testing.T) {
	for _, c := range []struct {
		name string
		prep func(f *siteFixture, unit string)
		want string
	}{
		{"no unit template", func(f *siteFixture, unit string) { f.agent.LoadState = map[string]string{unit: "not-found"} }, "the template monopanel-php8.4-fpm@.service comes with the panel's package"},
		{"it never listens", func(f *siteFixture, unit string) {
			listens := f.s.poolListens
			f.s.poolListens = func(p string) bool { return !strings.HasSuffix(p, "_8.4.sock") && listens(p) }
		}, "does not listen on"},
		{"it does not start", func(f *siteFixture, unit string) {
			f.agent.SetRestartFails(unit, "Job for "+unit+" failed.")
		}, "the php-fpm of alex"},
		{"another php-fpm has the socket", func(f *siteFixture, unit string) {
			listens := f.s.poolListens
			f.s.poolListens = func(p string) bool { return strings.HasSuffix(p, "_8.4.sock") || listens(p) }
		}, "another php-fpm listens on"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newApacheFixture(t)
			f.followSockets()
			f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
			block, _ := f.agent.File("/etc/nginx/monopanel/sites/a.example.com.conf")
			c.prep(f, alexFPM("8.4").FPMService)
			job := f.patchSiteJob("a.example.com", map[string]any{"mode": "apache"})
			if job.Status != store.JobFailed || !strings.Contains(job.Error, c.want) {
				t.Fatalf("the switch: %s %q", job.Status, job.Error)
			}
			if got, _ := f.agent.File("/etc/nginx/monopanel/sites/a.example.com.conf"); got != block {
				t.Error("nginx was changed")
			}
			if _, ok := f.agent.File(alexApacheDir + "/sites/a.example.com.conf"); ok {
				t.Error("the Apache was sent to the pool")
			}
			if _, ok := f.agent.File(sharedPool("8.4", "a.example.com")); !ok || !f.s.poolListens(f.s.sharedPoolSocket("a.example.com")) {
				t.Error("the pool that serves the site is gone")
			}
			own := alexFPM("8.4")
			if active, enabled := f.agent.InstanceState(own.FPMService); active || enabled {
				t.Errorf("what did not come up: active %v, enabled %v", active, enabled)
			}
			if _, ok := f.agent.File(own.FPMConf); ok {
				t.Error("its configuration stays, and systemd would start it over and over")
			}
		})
	}
}

// The first start of this version moves the sites in Apache mode an earlier
// one set up, whose pools are the branch's: each account gets its php-fpm,
// and the branch's drops the pools with one reload for them all.
func TestUpgradeMovesApacheSitesToTheirAccountsPHP(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	f.createSite(apacheSite("a.example.com"))
	f.createSite(apacheSite("b.example.com"))
	f.createSite(map[string]any{"domain": "c.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	own := alexFPM("8.4")
	// Back to what the version before left.
	if _, err := f.s.agent.Service(f.ctx, own.FPMService, "stop"); err != nil {
		t.Fatal(err)
	}
	f.agent.SetInstance(own.FPMService, false, false)
	var old []agent.FileSpec
	for _, d := range []string{"a.example.com", "b.example.com"} {
		pool, _ := f.agent.File(ownPool("8.4", d))
		vhost, _ := f.agent.File(alexApacheDir + "/sites/" + d + ".conf")
		old = append(old,
			agent.FileSpec{Path: sharedPool("8.4", d), Content: strings.ReplaceAll(pool, d+"_8.4.sock", d+".sock"), Mode: 0o640},
			agent.FileSpec{Path: alexApacheDir + "/sites/" + d + ".conf", Content: strings.ReplaceAll(vhost, d+"_8.4.sock", d+".sock"), Mode: 0o644})
	}
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: old, Reload: []string{"php8.4-fpm.service", alexApache}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.agent.RemovePaths(f.ctx, &agent.RemovePathsRequest{Paths: []string{filepath.Dir(own.FPMConf)}, Recursive: true}); err != nil {
		t.Fatal(err)
	}
	if d := f.driftOf("a.example.com"); !slices.Contains(d.missing, own.FPMConf) || d.stalePool != f.s.sharedPoolSocket("a.example.com") {
		t.Fatalf("drift of a site of the version before: %+v", d)
	}
	if got := f.doctorCheck("drift"); !strings.Contains(got, "(mp site apply a.example.com b.example.com)") || strings.Count(got, own.FPMConf) != 1 {
		t.Errorf("doctor: %q", got)
	}

	from := len(f.agent.Calls())
	f.s.refreshSiteConfigs(f.ctx)
	job := f.waitJobOfType("sites.refresh")
	if job.Status != store.JobDone {
		t.Fatalf("sites.refresh: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	for _, d := range []string{"a.example.com", "b.example.com"} {
		if _, ok := f.agent.File(sharedPool("8.4", d)); ok {
			t.Errorf("%s: its pool stays in the branch's php-fpm", d)
		}
		if vhost, _ := f.agent.File(alexApacheDir + "/sites/" + d + ".conf"); !strings.Contains(vhost, "/"+d+"_8.4.sock") {
			t.Errorf("%s: the Apache is still sent to the branch's pool", d)
		}
		f.inOrder(from, "its pool", writes(ownPool("8.4", d)), "the Apache", writes(alexApacheDir+"/sites/"+d+".conf"), "the branch's pool goes", removes(sharedPool("8.4", d)), "the branch reloads", reloads("php8.4-fpm.service"))
	}
	if _, ok := f.agent.File(sharedPool("8.4", "c.example.com")); !ok {
		t.Error("the site in fpm mode lost its pool")
	}
	n := 0
	for i := from; ; i++ {
		if i = f.callAt(i, func(c agenttest.Call) bool {
			return reloads("php8.4-fpm.service")(c) || service("php8.4-fpm.service", "reload-or-restart")(c)
		}); i < 0 {
			break
		}
		n++
	}
	if n != 1 {
		t.Errorf("the branch was reloaded %d times", n)
	}
	if active, enabled := f.agent.InstanceState(own.FPMService); !active || !enabled {
		t.Errorf("alex's php-fpm: active %v, enabled %v", active, enabled)
	}
	if d := f.driftOf("a.example.com"); d.any() {
		t.Errorf("drift after the move: %+v", d)
	}
}

// An upgrade of PHP reaches the accounts' own php-fpm: the branch's reload
// goes on to them, one that still runs the replaced binary after it is
// settled as the branch's is, one that is down is started, and one that is
// where it should be is not touched again.
func TestPHPUpgradeReachesTheAccountsPHP(t *testing.T) {
	const branch = "php8.4-fpm.service"
	own := alexFPM("8.4")
	for _, c := range []struct {
		name  string
		setup func(f *siteFixture)
		want  []string // what the panel does to the account's own php-fpm
	}{
		{"it followed the branch", func(f *siteFixture) { f.agent.SetBinaryReplaced(branch, own.FPMService) }, nil},
		{"the branch is on it already", func(f *siteFixture) { f.agent.SetBinaryReplaced(own.FPMService) }, []string{"reload"}},
		{"its reload did not take", func(f *siteFixture) {
			f.agent.SetBinaryReplaced(branch, own.FPMService)
			f.agent.ReloadKeepsBinary = map[string]bool{own.FPMService: true}
		}, []string{"reload", "restart"}},
		{"it is down", func(f *siteFixture) {
			f.agent.SetBinaryReplaced(branch)
			f.agent.SetInstance(own.FPMService, false, true)
		}, []string{"restart"}},
		{"the branch alone is down", func(f *siteFixture) {
			f.agent.SetActiveState(branch, "inactive")
			f.agent.SetBinaryReplaced(own.FPMService)
		}, []string{"reload"}},
		{"the branch is down too", func(f *siteFixture) {
			f.agent.SetActiveState(branch, "inactive")
			f.agent.SetInstance(own.FPMService, false, true)
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newApacheFixture(t)
			f.installedPHP("8.4")
			f.s.fpmReexecMargin, f.s.fpmReexecSettle, f.s.fpmReexecCap = 0, 0, time.Second
			f.createSite(apacheSite("a.example.com"))
			if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: own.FPMConf, Content: "[global]\nprocess_control_timeout = 0\n"}}}); err != nil {
				t.Fatal(err)
			}
			c.setup(f)
			from := len(f.agent.Calls())
			if job := f.stackJob(t, http.MethodPost, "/stack/upgrade", map[string]any{"component": "php"}); job.Status != store.JobDone {
				t.Fatalf("upgrade: %s %s\n%s", job.Status, job.Error, job.Log)
			}
			var got []string
			for _, call := range f.agent.Calls()[from:] {
				if req, ok := applyOf(call); ok {
					if slices.Contains(req.Reload, own.FPMService) {
						got = append(got, "reload")
					}
					if slices.Contains(req.Restart, own.FPMService) {
						got = append(got, "restart")
					}
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("done to %s: %v, want %v", own.FPMService, got, c.want)
			}
			if f.agent.RunsReplacedBinary(own.FPMService) {
				t.Error("it still runs the replaced binary")
			}
		})
	}
}

// The doctor and the services know the accounts' own php-fpm; an account
// sees its own alone.
func TestAccountsOwnPHPIsAmongTheServices(t *testing.T) {
	f := newApacheFixture(t)
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.4", Source: "sury", FPMService: "php8.4-fpm.service", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	own := alexFPM("8.4")
	f.createSite(apacheSite("a.example.com"))
	if units := f.s.knownUnits(f.ctx, adminView); !slices.Contains(units, own.FPMService) || !slices.Contains(units, "php8.4-fpm.service") {
		t.Errorf("an administrator's: %v", units)
	}
	if units := f.s.knownUnits(f.ctx, &principal{Login: "alex", Role: store.RoleUser}); !slices.Contains(units, own.FPMService) {
		t.Errorf("alex's: %v", units)
	}
	if units := f.s.knownUnits(f.ctx, &principal{Login: "bob", Role: store.RoleUser}); slices.Contains(units, own.FPMService) {
		t.Errorf("bob's: %v", units)
	}
	for _, name := range []string{"service " + own.FPMService, "config " + own.FPMService} {
		if got := f.doctorCheck(name); !strings.HasPrefix(got, "ok: ") {
			t.Errorf("%s: %q", name, got)
		}
	}
	f.agent.SetBinaryReplaced(own.FPMService)
	if got := f.doctorCheck("service " + own.FPMService); !strings.HasPrefix(got, "warn: ") || !strings.Contains(got, "mp stack upgrade php reloads it") {
		t.Errorf("on a replaced binary: %q", got)
	}
	// Its pools are looked at for what lets a site's code become root.
	pool, _ := f.agent.File(ownPool("8.4", "a.example.com"))
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: ownPool("8.4", "a.example.com"), Content: strings.Replace(pool, "catch_workers_output = no", "catch_workers_output = yes", 1)}}}); err != nil {
		t.Fatal(err)
	}
	if got := f.doctorCheck("php-fpm pools"); !strings.HasPrefix(got, "warn: ") || !strings.Contains(got, ownPool("8.4", "a.example.com")) {
		t.Errorf("a pool that catches the workers' output: %q", got)
	}
	if got := f.driftOf("a.example.com"); !slices.Equal(got.differ, []string{ownPool("8.4", "a.example.com")}) {
		t.Errorf("drift: %+v", got)
	}
}

// Before the last pool of an account's own php-fpm goes, the requests it
// runs finish: a stop would cut them.
func TestOwnPHPStopsOnceItsRequestsAreOver(t *testing.T) {
	f := newApacheFixture(t)
	own := alexFPM("8.4")
	f.createSite(apacheSite("a.example.com"))
	left, stoppedAt := 3, -1
	f.s.poolReleaseWait = 10 * time.Second
	f.s.countSocketRequests = func(sock string) int {
		if sock != f.s.ownPoolSocket("a.example.com", "8.4") {
			t.Errorf("counted %s", sock)
		}
		if left--; left < 0 {
			t.Error("asked again after the requests were over")
		}
		stoppedAt = f.callAt(0, service(own.FPMService, "stop"))
		return left
	}
	f.updateSite("a.example.com", map[string]any{"mode": "fpm"})
	if left != 0 || stoppedAt >= 0 {
		t.Fatalf("%d requests left when the php-fpm stopped (call %d)", left, stoppedAt)
	}
	if active, _ := f.agent.InstanceState(own.FPMService); active {
		t.Fatal("it still runs")
	}
}

// The webmail on its port passes PHP to the pool of the site it lives in:
// the block follows the pool to the account's own php-fpm and back, before
// the pool of before goes.
func TestWebmailFollowsItsSitesPool(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	for k, v := range map[string]string{settingApache: "installed", settingApacheInstances: "yes", settingApacheBackends: "yes"} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	f.agent.StatWritten = true
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	block := f.s.webmailConfPath()
	const domain = "webmail.example.com"
	version := mustSite(t, f, domain).PHPVersion
	for _, c := range []struct{ mode, sock, gone string }{
		{"apache", f.s.ownPoolSocket(domain, version), sharedPool(version, domain)},
		{"fpm", f.s.sharedPoolSocket(domain), filepath.Dir(alexFPM(version).FPMConf)},
	} {
		cur, _ := f.agent.File(block)
		f.hostFiles(map[string][]byte{block: []byte(cur)})
		from := len(f.agent.Calls())
		f.updateSite(domain, map[string]any{"mode": c.mode})
		got, _ := f.agent.File(block)
		if n := strings.Count(got, "unix:"); n == 0 || strings.Count(got, "unix:"+c.sock+";") != n {
			t.Fatalf("%s mode: the webmail's block:\n%s", c.mode, got)
		}
		// The agent takes the name, as nginx's configuration goes past it.
		if err := confcheck.Check("/etc/nginx/monopanel/webmail.conf", []byte("location / { fastcgi_pass unix:/run/monopanel/php/"+filepath.Base(c.sock)+"; }\n")); err != nil {
			t.Errorf("%s mode: %v", c.mode, err)
		}
		f.inOrder(from, "the webmail's block", writes(block), "the pool of before goes", removes(c.gone))
	}
}

// A branch's removal takes a php-fpm of an account's own along that a change
// left behind.
func TestPHPRemovalStopsAnAccountsPHPLeftBehind(t *testing.T) {
	f := newApacheFixture(t)
	f.installedPHP("8.3")
	own := alexFPM("8.3")
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: own.FPMConf, Content: "[global]\n"}, {Path: ownPool("8.3", "gone.example.com"), Content: "[gone.example.com]\n"}}}); err != nil {
		t.Fatal(err)
	}
	f.agent.SetInstance(own.FPMService, true, true)
	from := len(f.agent.Calls())
	if job := f.stackJob(t, http.MethodDelete, "/php/versions/8.3", nil); job.Status != store.JobDone {
		t.Fatalf("remove: %s %s", job.Status, job.Error)
	}
	f.inOrder(from, "it stops", service(own.FPMService, "stop"), "the packages go", func(c agenttest.Call) bool {
		return c.Path == "/v1/pkg" && strings.Contains(string(c.Body), `"remove"`)
	})
}

// While the webmail's block still names the pool of before, that pool stays.
func TestPoolStaysWhileTheWebmailIsSentThere(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	for k, v := range map[string]string{settingApache: "installed", settingApacheInstances: "yes", settingApacheBackends: "yes"} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	f.agent.StatWritten = true
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	const domain = "webmail.example.com"
	version := mustSite(t, f, domain).PHPVersion
	block := f.s.webmailConfPath()
	cur, _ := f.agent.File(block)
	f.hostFiles(map[string][]byte{block: []byte(cur)})
	f.agent.SetBefore(func(_ string, body []byte) {
		var req agent.ApplyConfigSetRequest
		if json.Unmarshal(body, &req) == nil && slices.ContainsFunc(req.Files, func(s agent.FileSpec) bool { return s.Path == block }) {
			f.agent.SetFail("/v1/config/apply", "nginx: configuration file test failed")
		}
	})
	job := f.patchSiteJob(domain, map[string]any{"mode": "apache"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "the webmail on its port still passes PHP to the site's former pool") {
		t.Fatalf("the switch: %s %q", job.Status, job.Error)
	}
	if _, ok := f.agent.File(sharedPool(version, domain)); !ok {
		t.Fatal("the pool the webmail is sent to is gone")
	}
}

// The site's own custom directives follow its pool before the one of before
// goes; a file somebody else put beside them the panel names, and directives
// the agent does not take any more keep nobody from the switch.
func TestCustomDirectivesFollowTheSitesPool(t *testing.T) {
	f := newApacheFixture(t)
	const dir = "/etc/nginx/monopanel/sites/a.example.com.d/"
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	other := "location /o { fastcgi_pass unix:" + f.s.sharedPoolSocket("a.example.com") + "; }\n"
	custom := func(sock string) string {
		return "location /a { fastcgi_pass unix:" + sock + "; }\nlocation /b { fastcgi_pass unix:" + f.s.sharedPoolSocket("b.example.com") + "; }\n"
	}
	for _, c := range []struct{ mode, was, sock, gone string }{
		{"apache", f.s.sharedPoolSocket("a.example.com"), f.s.ownPoolSocket("a.example.com", "8.4"), sharedPool("8.4", "a.example.com")},
		{"fpm", f.s.ownPoolSocket("a.example.com", "8.4"), f.s.sharedPoolSocket("a.example.com"), filepath.Dir(alexFPM("8.4").FPMConf)},
	} {
		f.hostFiles(map[string][]byte{dir + customConfName: []byte(custom(c.was)), dir + "hand.conf": []byte(other), dir + migratedNginxName: []byte(other)})
		from := len(f.agent.Calls())
		job := f.patchSiteJob("a.example.com", map[string]any{"mode": c.mode})
		if job.Status != store.JobDone {
			t.Fatalf("%s: %s", job.Status, job.Error)
		}
		if got, _ := f.agent.File(dir + customConfName); got != custom(c.sock) {
			t.Errorf("%s mode: %s", c.mode, got)
		}
		f.inOrder(from, "nginx", writes("/etc/nginx/monopanel/sites/a.example.com.conf"), "the directives", writes(dir+customConfName), "the pool of before goes", removes(c.gone))
		if _, ok := f.agent.File(dir + "hand.conf"); ok {
			t.Errorf("%s mode: the panel wrote over somebody's file", c.mode)
		}
		if want := "warning: " + dir + "hand.conf passes PHP to a pool the site no longer has"; strings.Contains(job.Log, want) != (c.mode == "apache") {
			t.Errorf("%s mode: the log:\n%s", c.mode, job.Log)
		}
	}
	f.agent.SetBefore(func(p string, body []byte) {
		var req agent.ApplyConfigSetRequest
		if p == "/v1/config/apply" && json.Unmarshal(body, &req) == nil && slices.ContainsFunc(req.Files, func(s agent.FileSpec) bool { return s.Path == dir+customConfName }) {
			f.agent.SetFail(p, "refused")
		} else {
			f.agent.SetFail(p, "")
		}
	})
	f.hostFiles(map[string][]byte{dir + customConfName: []byte(custom(f.s.sharedPoolSocket("a.example.com")))})
	job := f.patchSiteJob("a.example.com", map[string]any{"mode": "apache"})
	if job.Status != store.JobDone || !strings.Contains(job.Log, "warning: "+dir+customConfName+" passes PHP to a pool the site no longer has") {
		t.Errorf("directives that are refused: %s %q\n%s", job.Status, job.Error, job.Log)
	}
}

// A pool of the domain that another account's php-fpm still runs — a removal
// that failed half-way under it — goes before the site's own takes the name.
func TestPoolLeftWithAnotherAccountGoesFirst(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	bob := osprofile.PHP(debianProfile, "8.4").OfAccount("bob")
	left := bob.PoolDir + "/a.example.com.conf"
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: bob.FPMConf, Content: "[global]\n"}, {Path: left, Content: "[a.example.com]\n"}, {Path: bob.PoolDir + "/bob.example.com.conf", Content: "[bob.example.com]\n"}}, Reload: []string{bob.FPMService}}); err != nil {
		t.Fatal(err)
	}
	from := len(f.agent.Calls())
	f.createSite(apacheSite("a.example.com"))
	f.inOrder(from, "the pool left goes", removes(left), "bob's php-fpm without it", reloads(bob.FPMService), "the site's own", writes(ownPool("8.4", "a.example.com")))
	if active, _ := f.agent.InstanceState(bob.FPMService); !active {
		t.Error("bob's php-fpm stopped, with a site of bob's in it")
	}
}

// A site leaves its account's own php-fpm only for a pool that listens.
func TestSiteStaysInItsOwnPHPUntilTheBranchListens(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	f.createSite(apacheSite("a.example.com"))
	listens, broken := f.s.poolListens, true
	f.s.poolListens = func(p string) bool { return listens(p) && (!broken || p != f.s.sharedPoolSocket("a.example.com")) }
	block, _ := f.agent.File("/etc/nginx/monopanel/sites/a.example.com.conf")
	for range 2 { // the pool's file is there the second time
		job := f.patchSiteJob("a.example.com", map[string]any{"mode": "fpm"})
		if job.Status != store.JobFailed || !strings.Contains(job.Error, "so the site stays in the php-fpm of alex") {
			t.Fatalf("the switch: %s %q", job.Status, job.Error)
		}
		if got, _ := f.agent.File("/etc/nginx/monopanel/sites/a.example.com.conf"); got != block {
			t.Fatal("nginx was changed")
		}
		if active, enabled := f.agent.InstanceState(alexFPM("8.4").FPMService); !active || !enabled {
			t.Fatalf("what serves the site: active %v, enabled %v", active, enabled)
		}
	}
	broken = false
	f.updateSite("a.example.com", map[string]any{"mode": "fpm"})
	if active, _ := f.agent.InstanceState(alexFPM("8.4").FPMService); active {
		t.Fatal("the php-fpm of no site runs on")
	}
}

// A php-fpm that does not let a pool go fails the removal of its site: the
// site is there to be removed again.
func TestSiteRemovalFailsWithItsPoolLeftRunning(t *testing.T) {
	f := newApacheFixture(t)
	f.createSite(apacheSite("a.example.com"))
	f.createSite(apacheSite("b.example.com"))
	f.agent.SetRestartFails(alexFPM("8.4").FPMService, "Job failed.")
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodDelete, "/sites/a.example.com", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobFailed || !strings.Contains(job.Error, "the php-fpm of alex without a.example.com") {
		t.Fatalf("the removal: %s %q", job.Status, job.Error)
	}
	if _, err := f.db.GetSiteByDomain(f.ctx, "a.example.com"); err != nil {
		t.Fatalf("the site: %v", err)
	}
}

// In a sites.refresh nginx is reloaded at the end: until then it sends a site
// that left Apache mode to its account's Apache, and for good when it does
// not take the new block. What serves it there stays until then.
func TestRefreshLeavesWhatNginxStillUses(t *testing.T) {
	own := alexFPM("8.4")
	const block = "/etc/nginx/monopanel/sites/a.example.com.conf"
	for _, refuse := range []bool{false, true} {
		f := newApacheFixture(t)
		f.followSockets()
		f.createSite(apacheSite("a.example.com"))
		site := mustSite(t, f, "a.example.com")
		site.Mode = store.ModeFPM
		if err := f.db.UpdateSite(f.ctx, site); err != nil {
			t.Fatal(err)
		}
		if refuse {
			f.agent.SetBefore(func(p string, body []byte) {
				var req agent.ApplyConfigSetRequest
				if p != "/v1/config/apply" || json.Unmarshal(body, &req) != nil || !slices.Contains(req.Reload, "nginx.service") {
					return
				}
				// The reload of the batch, and the new block when it follows alone.
				out := ""
				if len(req.Files) == 0 || slices.ContainsFunc(req.Files, func(s agent.FileSpec) bool {
					return s.Path == block && strings.Contains(s.Content, f.s.sharedPoolSocket("a.example.com"))
				}) {
					out = nginxKept
				}
				f.agent.SetRestartFails("nginx.service", out)
			})
		}
		from := len(f.agent.Calls())
		job, err := f.s.jobs.Enqueue(f.ctx, "sites.refresh", sitesRefreshPayload{SiteIDs: []int64{site.ID}})
		if err != nil {
			t.Fatal(err)
		}
		j := f.waitJob(job.ID)
		active, _ := f.agent.InstanceState(own.FPMService)
		apache, _ := f.agent.InstanceState(alexApache)
		if refuse {
			if j.Status != store.JobFailed || !active || !apache {
				t.Fatalf("nginx kept the block: %s %q, the php-fpm %v, the Apache %v", j.Status, j.Error, active, apache)
			}
			continue
		}
		if j.Status != store.JobDone || active || apache {
			t.Fatalf("%s %q, the php-fpm %v, the Apache %v\n%s", j.Status, j.Error, active, apache, j.Log)
		}
		f.inOrder(from, "the block", writes(block), "nginx", reloads("nginx.service"), "the Apache stops", service(alexApache, "stop"), "the php-fpm stops", service(own.FPMService, "stop"))
	}
}

// webmailOnItsPort is a webmail on a port of its own whose site 0.9.16 left
// in Apache mode: the pool is in the branch's php-fpm, the site's record says
// Apache, and the apply that moves the pool has not been yet.
func webmailOnItsPort(t *testing.T) (f *siteFixture, site *store.Site, block string) {
	t.Helper()
	f, _, home := newWebmailFixture(t)
	for k, v := range map[string]string{settingApache: "installed", settingApacheInstances: "yes", settingApacheBackends: "yes"} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	f.agent.StatWritten = true
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	site, block = mustSite(t, f, "webmail.example.com"), f.s.webmailConfPath()
	cur, _ := f.agent.File(block)
	f.hostFiles(map[string][]byte{block: []byte(cur)})
	site.Mode = store.ModeApache
	if err := f.db.UpdateSite(f.ctx, site); err != nil {
		t.Fatal(err)
	}
	return f, site, block
}

// A mail change that comes before the site's own apply renders the webmail's
// block with the pool that listens; the apply moves both.
func TestMailRenderKeepsTheWebmailOnThePoolThatListens(t *testing.T) {
	f, site, block := webmailOnItsPort(t)
	shared, own := f.s.sharedPoolSocket(site.Domain), f.s.ownPoolSocket(site.Domain, site.PHPVersion)
	up := shared
	f.s.poolListens = func(p string) bool { return p == up }
	if err := f.db.DeleteSetting(f.ctx, settingMailTables); err != nil {
		t.Fatal(err)
	}
	f.s.closeMailTables(f.ctx)
	if got, _ := f.agent.File(block); !strings.Contains(got, "unix:"+shared+";") || strings.Contains(got, "unix:"+own+";") {
		t.Fatalf("the render before the site's apply sends the webmail to a pool that is not there:\n%s", got)
	}
	up = own
	if err := f.db.DeleteSetting(f.ctx, settingMailTables); err != nil {
		t.Fatal(err)
	}
	f.s.closeMailTables(f.ctx)
	if got, _ := f.agent.File(block); !strings.Contains(got, "unix:"+own+";") || strings.Contains(got, "unix:"+shared+";") {
		t.Fatalf("the render with the own pool up:\n%s", got)
	}
}

// A webmail block the panel cannot read fails its site only while another
// pool of the site is there to go.
func TestUnreadableWebmailBlockHoldsOnlyAPoolThatGoes(t *testing.T) {
	f, site, block := webmailOnItsPort(t)
	f.hostFiles(map[string][]byte{path.Join(block, "x"): nil})
	owner, err := f.db.GetUserByID(f.ctx, site.UserID)
	if err != nil {
		t.Fatal(err)
	}
	l := f.s.layoutFor(site, owner)
	var log []string
	logf := func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) }
	f.s.poolListens = func(p string) bool { return p == l.socket }
	if err := f.s.webmailPoolMoved(f.ctx, logf, l); err != nil || len(log) != 1 || !strings.Contains(log[0], "warning: the webmail on its port") {
		t.Fatalf("no other pool: %v, log %q", err, log)
	}
	f.s.poolListens = func(p string) bool { return p == f.s.sharedPoolSocket(site.Domain) }
	if err := f.s.webmailPoolMoved(f.ctx, logf, l); err == nil {
		t.Fatal("the pool the block may name would go")
	}
}

// The first start of a version whose pools are others reloads the php-fpm of
// an account's own once, as it does the branches: all sites of the account
// wait through a reload. Where its branch reloads, it does so with it (its
// unit), and not once more.
func TestRefreshReloadsAnAccountsOwnPHPOnce(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	own := alexFPM("8.4")
	domains := []string{"a.example.com", "b.example.com", "c.example.com"}
	for _, d := range domains {
		f.createSite(apacheSite(d))
	}
	older := func(files ...string) {
		t.Helper()
		for _, file := range files {
			pool, ok := f.agent.File(file)
			if !ok {
				t.Fatalf("no pool %s", file)
			}
			f.writeAsAgent(file, strings.Replace(pool, "pm.max_requests = 500\n", "pm.max_requests = 400\n", 1))
		}
	}
	refresh := func(what, status string, ownReloads, branchReloads int) *store.Job {
		t.Helper()
		from := len(f.agent.Calls())
		job := f.firstStart()
		if job == nil || job.Status != status {
			t.Fatalf("%s: %+v", what, job)
		}
		count := func(unit string) (n int) {
			for i := from; ; i++ {
				if i = f.callAt(i, reloads(unit)); i < 0 {
					return n
				}
				n++
			}
		}
		if a, b := count(own.FPMService), count("php8.4-fpm.service"); a != ownReloads || b != branchReloads {
			t.Errorf("%s: the account's own php-fpm reloaded %d times, the branch %d; want %d, %d\n%s", what, a, b, ownReloads, branchReloads, job.Log)
		}
		return job
	}
	pools := []string{ownPool("8.4", "a.example.com"), ownPool("8.4", "b.example.com"), ownPool("8.4", "c.example.com")}
	older(pools...)
	refresh("three sites of its own", store.JobDone, 1, 0)
	for _, file := range pools {
		if pool, _ := f.agent.File(file); !strings.Contains(pool, "pm.max_requests = 500\n") {
			t.Errorf("%s is not this version's:\n%s", file, pool)
		}
	}

	f.createSite(map[string]any{"domain": "d.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	older(append(pools, sharedPool("8.4", "d.example.com"))...)
	refresh("and one in the branch's", store.JobDone, 0, 1)
}

// A php-fpm of an account's own that does not take the pools of a
// sites.refresh fails the sites of its account and nobody else's; a site
// whose pool is another by then has had a job of its own.
func TestRefreshWithAnAccountsPHPThatDoesNotReload(t *testing.T) {
	for _, changed := range []bool{false, true} {
		f := newApacheFixture(t)
		f.followSockets()
		f.secondAccount("bob")
		site := apacheSite("a.example.com")
		site["user"] = "bob"
		f.createSite(site)
		f.createSite(apacheSite("b.example.com"))
		bob := osprofile.PHP(debianProfile, "8.4").OfAccount("bob")
		pools := []string{bob.PoolDir + "/a.example.com.conf", ownPool("8.4", "b.example.com")}
		for _, file := range pools {
			pool, ok := f.agent.File(file)
			if !ok {
				t.Fatalf("no pool %s", file)
			}
			f.writeAsAgent(file, strings.Replace(pool, "pm.max_requests = 500\n", "pm.max_requests = 400\n", 1))
		}
		f.agent.SetRestartFails(bob.FPMService, "Job for "+bob.FPMService+" failed.")
		if changed {
			f.agent.SetBefore(func(p string, body []byte) {
				if req, ok := applyOf(agenttest.Call{Path: p, Body: body}); ok && slices.Contains(req.Reload, bob.FPMService) {
					f.agent.SetBefore(nil)
					f.writeAsAgent(pools[0], "; the site was given another pool\n")
				}
			})
		}
		from := len(f.agent.Calls())
		job := f.firstStart()
		if job == nil {
			t.Fatal("no job")
		}
		if f.callAt(from, reloads(alexFPM("8.4").FPMService)) < 0 {
			t.Errorf("alex's php-fpm did not reload\n%s", job.Log)
		}
		if pool, _ := f.agent.File(pools[1]); !strings.Contains(pool, "pm.max_requests = 500\n") {
			t.Errorf("the pool of b.example.com is not this version's:\n%s", pool)
		}
		want := map[string]string{"a.example.com": store.SiteError, "b.example.com": store.SiteActive}
		if changed {
			want["a.example.com"] = store.SiteActive
		} else if job.Status != store.JobFailed || !strings.Contains(job.Error, "failed: a.example.com (") {
			t.Errorf("the job: %s %q", job.Status, job.Error)
		}
		for domain, status := range want {
			if got := mustSite(t, f, domain); got.Status != status || (status == store.SiteError) != strings.Contains(got.LastError, "the php-fpm of bob: ") {
				t.Errorf("changed meanwhile %v: %s is %s %q, want %s", changed, domain, got.Status, got.LastError, status)
			}
		}
	}
}

// A site switched to Apache mode while a sites.refresh takes away what served
// it before keeps the php-fpm and the Apache its own job starts.
func TestRefreshLeavesASiteUnderItsLock(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	site, own := mustSite(t, f, "a.example.com"), alexFPM("8.4")
	var mu sync.Mutex
	reloaded, fired := false, false
	switched := make(chan *store.Job, 1)
	f.agent.SetBefore(func(p string, body []byte) {
		mu.Lock()
		var ap agent.ApplyConfigSetRequest
		if p == "/v1/config/apply" && json.Unmarshal(body, &ap) == nil && ap.Origin == "sites.refresh" {
			reloaded = true
		}
		var svc agent.ServiceRequest
		hit := p == "/v1/service" && json.Unmarshal(body, &svc) == nil && svc.Unit == alexApache && reloaded && !fired
		fired = fired || hit
		mu.Unlock()
		if !hit {
			return
		}
		// The refresh is taking the site's Apache away: the switch comes now,
		// and has half a second to get as far as it can.
		go func() { switched <- f.patchSiteJob("a.example.com", map[string]any{"mode": "apache"}) }()
		for i := 0; i < 25; i++ {
			if active, _ := f.agent.InstanceState(own.FPMService); active {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	job, err := f.s.jobs.Enqueue(f.ctx, "sites.refresh", sitesRefreshPayload{SiteIDs: []int64{site.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if j := f.waitJob(job.ID); j.Status != store.JobDone {
		t.Fatalf("refresh: %s %s", j.Status, j.Error)
	}
	select {
	case j := <-switched:
		if j.Status != store.JobDone {
			t.Fatalf("switch: %s %s", j.Status, j.Error)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the switch did not come or did not end")
	}
	fpm, _ := f.agent.InstanceState(own.FPMService)
	apache, _ := f.agent.InstanceState(alexApache)
	if _, pool := f.agent.File(ownPool("8.4", "a.example.com")); !fpm || !apache || !pool {
		t.Fatalf("own php-fpm %v, its pool %v, Apache %v: the refresh took away what the switch started", fpm, pool, apache)
	}
}

// hostName is a host name of n characters: labels of 40 at most.
func hostName(n int, end string) string {
	var labels []string
	for left := n - len(end); left > 0; {
		k := min(left-1, 40)
		if left-1-k == 1 { // nothing would be left for the last label
			k--
		}
		labels, left = append(labels, strings.Repeat("a", k)), left-1-k
	}
	return strings.Join(labels, ".") + "." + end
}

// A pool's socket is named after its site, and the path of a unix socket is
// short: php-fpm cuts a longer one, and what is left can be the socket of
// another account's site. A site of such a name is refused where it is made,
// where it changes to a mode or a branch that makes the path longer, and in a
// move; without PHP, and as an alias, the name may be as long as DNS has it.
func TestASiteWhoseSocketPathIsTooLongIsRefused(t *testing.T) {
	f := newApacheFixture(t)
	f.followSockets()
	fpm := maxSocketPath - len(f.s.sharedPoolSocket(""))
	apache := maxSocketPath - len(f.s.ownPoolSocket("", "8.4"))
	if fpm-apache != len("_8.4") {
		t.Fatalf("room for %d characters in fpm mode and for %d in apache mode", fpm, apache)
	}
	site := func(domain, mode string) map[string]any {
		return map[string]any{"domain": domain, "user": "alex", "php_version": "8.4", "ssl": "none", "mode": mode}
	}
	refused := func(method, path string, body map[string]any, room int) {
		t.Helper()
		status, out := f.do(method, path, body)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(out), fmt.Sprintf("leaves %d characters for the name", room)) {
			t.Fatalf("%s %s: %d %s", method, path, status, out)
		}
	}
	refused(http.MethodPost, "/sites", site(hostName(fpm+1, "fpm.test"), "fpm"), fpm)
	refused(http.MethodPost, "/sites", site(hostName(apache+1, "apache.test"), "apache"), apache)
	if _, out := f.do(http.MethodPost, "/sites", map[string]any{"domain": hostName(fpm+1, "none.test"), "user": "alex", "ssl": "none"}); !strings.Contains(string(out), "with PHP in fpm mode") {
		t.Fatalf("no mode named: %s", out)
	}

	longest := hostName(fpm, "fpm.test")
	if len(longest) != fpm {
		t.Fatalf("%s has %d characters, want %d", longest, len(longest), fpm)
	}
	f.createSite(site(longest, "fpm"))
	refused(http.MethodPatch, "/sites/"+longest, map[string]any{"mode": "apache"}, apache)
	f.createSite(site(hostName(apache, "apache.test"), "apache"))

	proxy := hostName(fpm+20, "proxy.test")
	f.createSite(map[string]any{"domain": proxy, "user": "alex", "ssl": "none", "mode": "proxy", "backend": "http://127.0.0.1:3000"})
	refused(http.MethodPatch, "/sites/"+proxy, map[string]any{"mode": "fpm", "php_version": "8.4"}, fpm)
	f.createSite(map[string]any{"domain": "short.test", "user": "alex", "php_version": "8.4", "ssl": "none", "aliases": []string{hostName(fpm+20, "alias.test")}})

	if _, err := f.s.vetSite(&store.Site{Domain: hostName(fpm+1, "move.test"), Mode: store.ModeFPM, PHPVersion: "8.4"}); err == nil || !strings.Contains(err.Error(), "is too long a name for a site with PHP") {
		t.Fatalf("in a move: %v", err)
	}
}
