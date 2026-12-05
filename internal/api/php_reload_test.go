package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monopanel/internal/apitypes"
	"monopanel/internal/store"
)

// patchSiteJob changes a site and waits for the apply it queues, whatever
// it ends with.
func (f *siteFixture) patchSiteJob(domain string, body map[string]any) *store.Job {
	f.t.Helper()
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/"+domain, body, http.StatusAccepted, &out)
	return f.waitJob(out.JobID)
}

// A switch of the PHP version while the old branch runs a request: its
// master, reloaded without the site's pool, listens on the socket until the
// request is over (process_control_timeout), and the new branch, reloaded
// meanwhile, found the socket taken and stopped — every site of it down,
// while the job said the site was live. The apply waits until the old
// master lets go before it loads the pool into the new branch; a socket
// that never frees has the other branches that run reloaded, and the
// branch is looked at after its reload: one that stopped fails the apply.
func TestPHPSwitchWaitsForTheOldMaster(t *testing.T) {
	f := newSiteFixture(t)
	for _, v := range []string{"8.3", "8.2"} {
		if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: v, Source: "sury", Status: store.PHPInstalled}); err != nil {
			t.Fatal(err)
		}
	}
	f.agent.SetActiveState("php8.2-fpm.service", "inactive")
	f.createSite(map[string]any{"domain": "sw.example.com", "user": "alex", "php_version": "8.3", "ssl": "none"})
	sock := filepath.Join(f.s.cfg.RunDir, "php", "sw.example.com.sock")
	var mu sync.Mutex
	held, reloaded, polls, freedAt := true, false, 0, -1
	f.s.poolListens = func(p string) bool {
		if p != sock {
			return false
		}
		n := len(f.agent.Calls())
		mu.Lock()
		defer mu.Unlock()
		if reloaded && held {
			if polls++; polls > 3 {
				held, freedAt = false, n
			}
		}
		return held
	}
	f.agent.SetBefore(func(p string, body []byte) {
		if p == "/v1/service" && strings.Contains(string(body), "php8.3-fpm.service") && strings.Contains(string(body), "reload-or-restart") {
			mu.Lock()
			reloaded = true
			mu.Unlock()
		}
	})
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	f.s.poolReleaseWait = 10 * time.Second
	base := len(f.agent.Calls())
	if j := f.patchSiteJob("sw.example.com", map[string]any{"php_version": "8.4"}); j.Status != store.JobDone || !strings.Contains(j.Log, "php8.3-fpm.service released the pool socket after") {
		t.Fatalf("switch: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	applyAt := -1
	for i, c := range f.agent.Calls() {
		if i >= base && c.Path == "/v1/config/apply" && strings.Contains(string(c.Body), "/etc/php/8.4/fpm/pool.d/sw.example.com.conf") {
			applyAt = i
			break
		}
	}
	if freedAt < 0 || applyAt < freedAt {
		t.Fatalf("the new branch got the pool at call %d, the old master let go of the socket at %d", applyAt, freedAt)
	}
	if !slices.Contains(f.agent.ServiceActions(), "php8.3-fpm.service reload-or-restart") {
		t.Fatal("the old branch must be reloaded without the pool")
	}

	// Back to 8.3, and the socket never frees: 8.2 runs now and is reloaded
	// too (8.4 was already), then the apply goes on, and 8.3 has stopped.
	mu.Lock()
	held, reloaded, polls = true, false, -1<<30
	mu.Unlock()
	f.s.poolReleaseWait = 300 * time.Millisecond
	f.agent.SetActiveState("php8.2-fpm.service", "active")
	f.agent.SetActiveState("php8.3-fpm.service", "failed")
	actions := len(f.agent.ServiceActions())
	j := f.patchSiteJob("sw.example.com", map[string]any{"php_version": "8.3"})
	if j.Status != store.JobFailed || !strings.Contains(j.Error, "php8.3-fpm.service is failed after its reload") {
		t.Fatalf("a branch that stopped must fail the apply: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	if got := f.agent.ServiceActions()[actions:]; !slices.Contains(got, "php8.4-fpm.service reload-or-restart") || !slices.Contains(got, "php8.2-fpm.service reload-or-restart") {
		t.Fatalf("the branches that may hold the socket: %v", got)
	}
	if got := mustSite(t, f, "sw.example.com"); got.Status != store.SiteError {
		t.Fatalf("site: %s", got.Status)
	}
}

// A site made again right after its removal, on another branch or the same:
// the master that ran it lets go of the socket once its reload is through,
// and the new site's pool waits for that rather than take the branch down.
// A socket nobody listens on, or the site's own branch's, is not waited for.
func TestNewSiteWaitsForTheSocketOfItsRemovedPool(t *testing.T) {
	f := newSiteFixture(t)
	sock := filepath.Join(f.s.cfg.RunDir, "php", "again.example.com.sock")
	var mu sync.Mutex
	polls := 0
	f.s.poolListens = func(p string) bool {
		mu.Lock()
		defer mu.Unlock()
		if p != sock {
			return false
		}
		polls++
		return polls <= 3
	}
	f.s.poolReleaseWait = 10 * time.Second
	actions := len(f.agent.ServiceActions())
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites", map[string]any{"domain": "again.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"}, http.StatusAccepted, &out)
	j := f.waitJob(out.JobID)
	if j.Status != store.JobDone || !strings.Contains(j.Log, "waiting for the php-fpm master that holds it to let go of "+sock) || !strings.Contains(j.Log, "released the pool socket after") {
		t.Fatalf("create: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	for _, a := range f.agent.ServiceActions()[actions:] {
		if strings.HasPrefix(a, "php") && strings.HasSuffix(a, "reload-or-restart") {
			t.Fatalf("a socket that frees by itself reloads no other branch: %v", f.agent.ServiceActions()[actions:])
		}
	}
	// Its own branch's socket, with the pool file there: no wait.
	mu.Lock()
	polls = -1 << 30
	mu.Unlock()
	f.siteJob(http.MethodPost, "/sites/again.example.com/apply", nil)
	if log := f.lastJobLog("site.apply"); log == "" || strings.Contains(log, "waiting for") {
		t.Fatalf("a socket of the site's own branch is waited for:\n%s", log)
	}
}

// A reload of php-fpm holds up every site of the branch until the requests
// that run are over (process_control_timeout): the apply of a site whose
// pool stays as it is, and listens, reloads nginx alone; a pool that
// changes, or one whose socket does not listen, reloads the branch.
func TestUnchangedPoolDoesNotReloadTheBranch(t *testing.T) {
	f := newSiteFixture(t)
	listening := map[string]bool{}
	f.s.poolListens = func(p string) bool { return listening[p] }
	f.createSite(map[string]any{"domain": "u.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	listening[filepath.Join(f.s.cfg.RunDir, "php", "u.example.com.sock")] = true
	fpm := "php8.4-fpm.service"
	f.siteJob(http.MethodPost, "/sites/u.example.com/apply", nil)
	set := f.lastSiteSet("u.example.com")
	if !slices.Equal(set.Reload, []string{"nginx.service"}) || !set.Force || len(set.Validate) != 2 {
		t.Fatalf("an unchanged pool: reload %v, force %v, checks %v", set.Reload, set.Force, set.Validate)
	}
	if log := f.lastJobLog("site.apply"); !strings.Contains(log, "the pool of u.example.com is unchanged and listens; not reloaded") {
		t.Fatalf("log:\n%s", log)
	}
	f.siteJob(http.MethodPatch, "/sites/u.example.com", map[string]any{"php_ini": map[string]string{"memory_limit": "300M"}})
	if set := f.lastSiteSet("u.example.com"); !slices.Equal(set.Reload, []string{"nginx.service", fpm}) {
		t.Fatalf("a changed pool: reload %v", set.Reload)
	}
	listening[filepath.Join(f.s.cfg.RunDir, "php", "u.example.com.sock")] = false
	f.siteJob(http.MethodPost, "/sites/u.example.com/apply", nil)
	if set := f.lastSiteSet("u.example.com"); !slices.Equal(set.Reload, []string{"nginx.service", fpm}) {
		t.Fatalf("a pool that does not listen: reload %v", set.Reload)
	}
}

// The removal of a site reloads the branch its pool goes from, after
// nginx, and no other: each reload holds up the whole branch.
func TestSiteRemovalReloadsItsOwnBranch(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.3", Source: "sury", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	f.createSite(map[string]any{"domain": "rm.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	actions, calls := len(f.agent.ServiceActions()), len(f.agent.Calls())
	f.siteJob(http.MethodDelete, "/sites/rm.example.com", nil)
	got := f.agent.ServiceActions()[actions:]
	if !slices.Contains(got, "php8.4-fpm.service reload-or-restart") || slices.Contains(got, "php8.3-fpm.service reload-or-restart") {
		t.Fatalf("reloads of the removal: %v", got)
	}
	for _, c := range f.agent.Calls()[calls:] {
		if c.Path == "/v1/paths/remove" && strings.Contains(string(c.Body), "rm.example.com.conf") && strings.Contains(string(c.Body), "php8.3-fpm") {
			t.Fatalf("the removal reloads 8.3: %s", c.Body)
		}
	}
}

// A shutdown in the middle of a CMS install (systemctl restart, an update)
// is not a failure: the runner queues the job again after the restart, and
// its run applies the CMS's preset the site still has. Putting the former
// preset back here would have the CMS installed and recorded with it.
func TestCMSInstallCutByAShutdownKeepsThePreset(t *testing.T) {
	h := newPanelHost(t)
	h.withWordPress(t)
	reached := make(chan struct{})
	prev := cmsFetch
	cmsFetch = func(ctx context.Context, url string) (io.ReadCloser, error) {
		close(reached)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	t.Cleanup(func() { cmsFetch = prev })
	f, stop := h.start(t)
	site := f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	var res apitypes.CMSInstallResult
	f.call(http.MethodPost, "/sites/a.example.com/cms", map[string]any{"cms": "wordpress"}, http.StatusAccepted, &res)
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		t.Fatal("the install did not get to the download")
	}
	stop()
	j, err := h.db.GetJob(f.ctx, res.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobRunning || !strings.Contains(j.Log, "interrupted by shutdown") || strings.Contains(j.Log, "keeps its preset") {
		t.Fatalf("install: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	if got, _ := h.db.GetSite(f.ctx, site.ID); got.Preset != "wordpress" {
		t.Fatalf("preset after the shutdown: %q", got.Preset)
	}
	jobs, _ := h.db.ListJobs(f.ctx, 10, "")
	for _, j := range jobs {
		if j.Type == "site.apply" && j.ID > res.JobID {
			t.Fatalf("a site.apply of the former preset was queued: #%d", j.ID)
		}
	}
}

// process_control_timeout the panel wrote at a start is "pending" until the
// branch's first reload, which cuts the requests that run (the master
// started without it): a sites.refresh waits for them first, also when it
// runs again after a restart of the API, and its reload ends the mark.
func TestFPMControlPendingOutlivesARestart(t *testing.T) {
	f := newSiteFixture(t)
	conf := "/etc/php/8.4/fpm/php-fpm.conf"
	f.agent.ReadFile = map[string]string{conf: "[global]\npid = /run/php/php8.4-fpm.pid\n"}
	f.s.refreshFPMControl(f.ctx)
	if v, _ := f.db.GetSetting(f.ctx, settingFPMControl("8.4")); v != fpmControlPending {
		t.Fatalf("after the line is written: %q", v)
	}
	// The next process: the line is there, the mark stays.
	f.agent.ReadFile[conf], _ = f.agent.File(conf)
	f.s.refreshFPMControl(f.ctx)
	if got := f.s.fpmReloadsPending(f.ctx, []string{"nginx.service", "php8.4-fpm.service"}); !slices.Equal(got, []fpmBranch{{"8.4", "php8.4-fpm.service", conf}}) {
		t.Fatalf("pending after a restart: %v", got)
	}
	f.createSite(map[string]any{"domain": "p.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	if v, _ := f.db.GetSetting(f.ctx, settingFPMControl("8.4")); v != "yes" {
		t.Fatalf("a reload of the branch ends the mark: %q", v)
	}
	if err := f.db.SetSetting(f.ctx, settingFPMControl("8.4"), fpmControlPending); err != nil {
		t.Fatal(err)
	}
	j, err := f.s.jobs.Enqueue(f.ctx, "sites.refresh", sitesRefreshPayload{SiteIDs: []int64{mustSite(t, f, "p.example.com").ID}})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.waitJob(j.ID); got.Status != store.JobDone {
		t.Fatalf("sites.refresh: %s %s\n%s", got.Status, got.Error, got.Log)
	}
	if v, _ := f.db.GetSetting(f.ctx, settingFPMControl("8.4")); v != "yes" {
		t.Fatalf("after the refresh's reload: %q", v)
	}
}

// A suspended site of a suspended account is not applied at the first start
// of a version (an account a failed removal left suspended has its home
// half gone), but the pool it left running under 0.9.13 is stopped all the
// same: its branches are reloaded, nothing of the site is written.
func TestStartupRefreshStopsThePoolOfASuspendedAccount(t *testing.T) {
	f := newSiteFixture(t)
	listening := map[string]bool{}
	f.s.poolListens = func(p string) bool { return listening[p] }
	f.createSite(map[string]any{"domain": "sa.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.siteJob(http.MethodPost, "/sites/sa.example.com/suspend", nil)
	alex := mustUser(t, f, "alex")
	if err := f.db.SetUserStatus(f.ctx, alex.ID, store.UserSuspended); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(f.s.cfg.RunDir, "php", "sa.example.com.sock")
	listening[sock] = true
	from := len(f.agent.ConfigSets())
	f.s.refreshSiteConfigs(f.ctx)
	jobs, _ := f.db.ListJobs(f.ctx, 1, "")
	var p sitesRefreshPayload
	if err := json.Unmarshal(jobs[0].Payload, &p); err != nil || jobs[0].Type != "sites.refresh" || len(p.SiteIDs) != 0 || len(p.StalePools) != 1 {
		t.Fatalf("%s %+v %v", jobs[0].Type, p, err)
	}
	if j := f.waitJob(jobs[0].ID); j.Status != store.JobDone || !strings.Contains(j.Log, "its account alex is suspended, so the site is not applied") {
		t.Fatalf("sites.refresh: %s %s\n%s", j.Status, j.Error, j.Log)
	}
	var reloads [][]string
	for _, set := range f.agent.ConfigSets()[from:] {
		if strings.HasPrefix(set.Origin, "site:") {
			t.Fatalf("the site is applied: %+v", set)
		}
		if len(set.Reload) > 0 {
			reloads = append(reloads, set.Reload)
		}
	}
	if len(reloads) != 1 || !slices.Equal(reloads[0], []string{"php8.4-fpm.service"}) {
		t.Fatalf("reloads: %v", reloads)
	}
	if got := mustSite(t, f, "sa.example.com"); got.Status != store.SiteSuspended {
		t.Fatalf("site: %s", got.Status)
	}
}
