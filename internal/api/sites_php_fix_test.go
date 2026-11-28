package api

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/buildinfo"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// lastSiteSet is the last config/apply of a site's apply.
func (f *siteFixture) lastSiteSet(domain string) agent.ApplyConfigSetRequest {
	f.t.Helper()
	sets := f.agent.ConfigSets()
	for i := len(sets) - 1; i >= 0; i-- {
		if sets[i].Origin == "site:"+domain {
			return sets[i]
		}
	}
	f.t.Fatalf("no config/apply of %s", domain)
	return agent.ApplyConfigSetRequest{}
}

// A suspended site, or one that serves a backend now, leaves its PHP
// branch's master: its pool file goes, and php-fpm is reloaded after nginx
// in the same checked set (the master kept the pool, its workers running
// PHP as the account, until something else reloaded the branch — 0.9.13 on
// toolkit and vyazma.kz). A suspended site whose pool is gone already
// reloads nothing; one whose socket still listens (suspended under 0.9.13)
// does.
func TestSuspendAndProxyStopThePool(t *testing.T) {
	f := newSiteFixture(t)
	fpm := "php8.4-fpm.service"
	for _, c := range []struct {
		name, domain string
		change       func(domain string)
	}{
		{"suspend", "a.example.com", func(d string) { f.siteJob(http.MethodPost, "/sites/"+d+"/suspend", nil) }},
		{"proxy", "b.example.com", func(d string) {
			f.siteJob(http.MethodPatch, "/sites/"+d, map[string]any{"mode": "proxy", "backend": "http://127.0.0.1:38123"})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.createSite(map[string]any{"domain": c.domain, "user": "alex", "php_version": "8.4", "ssl": "none"})
			pool := "/etc/php/8.4/fpm/pool.d/" + c.domain + ".conf"
			if _, ok := f.agent.File(pool); !ok {
				t.Fatal("no pool written")
			}
			c.change(c.domain)
			if _, ok := f.agent.File(pool); ok {
				t.Fatal("the pool file stayed")
			}
			set := f.lastSiteSet(c.domain)
			if !slices.Equal(set.Reload, []string{"nginx.service", fpm}) {
				t.Fatalf("reloads %v: nginx first, then the branch's php-fpm", set.Reload)
			}
			if len(set.Validate) != 2 || !strings.Contains(strings.Join(set.Validate[1], " "), "php-fpm8.4") {
				t.Fatalf("the branch's php-fpm -t must check the set: %v", set.Validate)
			}
		})
	}
	// Applied again: the pool is gone already, and nothing listens.
	before := len(f.agent.ConfigSets())
	f.siteJob(http.MethodPost, "/sites/a.example.com/apply", nil)
	if sets := f.agent.ConfigSets(); len(sets) == before || slices.Contains(f.lastSiteSet("a.example.com").Reload, fpm) {
		t.Fatalf("a suspended site without a pool reloads php-fpm: %v", f.lastSiteSet("a.example.com").Reload)
	}
	// Suspended under 0.9.13: the file is gone, the socket still listens.
	sock := filepath.Join(f.s.cfg.RunDir, "php", "a.example.com.sock")
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.siteJob(http.MethodPost, "/sites/a.example.com/apply", nil)
	if !slices.Contains(f.lastSiteSet("a.example.com").Reload, fpm) {
		t.Fatalf("a pool still listening must be stopped: %v", f.lastSiteSet("a.example.com").Reload)
	}
}

// The request timeouts follow max_execution_time from all four layers: the
// preset's (1C-Bitrix 600 → 630 s, where 0.9.13 wrote 150 s), the
// server-wide one, the site's; 0 is no limit in PHP, an hour here. nginx
// waits as long in every PHP location.
func TestRequestTimeoutFollowsTheLayers(t *testing.T) {
	f := newSiteFixture(t)
	conf := func(domain string) (pool, nginx string) {
		t.Helper()
		pool, _ = f.agent.File("/etc/php/8.4/fpm/pool.d/" + domain + ".conf")
		nginx, _ = f.agent.File("/etc/nginx/monopanel/sites/" + domain + ".conf")
		return pool, nginx
	}
	expect := func(domain string, secs string) {
		t.Helper()
		pool, nginx := conf(domain)
		if !strings.Contains(pool, "request_terminate_timeout = "+secs+"s\n") {
			t.Errorf("%s: pool without request_terminate_timeout %ss:\n%s", domain, secs, pool)
		}
		if strings.Count(nginx, "fastcgi_read_timeout "+secs+"s;") < 1 || strings.Contains(nginx, "fastcgi_read_timeout 300s") || strings.Contains(nginx, "snippets/fastcgi.conf") {
			t.Errorf("%s: nginx must wait %ss in its PHP locations:\n%s", domain, secs, nginx)
		}
	}
	f.createSite(map[string]any{"domain": "bx.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "bitrix"})
	expect("bx.example.com", "630")
	_, nginx := conf("bx.example.com")
	if strings.Count(nginx, "fastcgi_read_timeout 630s;") != 2 {
		t.Errorf("both PHP locations of the Bitrix preset (@bitrix and \\.php$) wait 630 s:\n%s", nginx)
	}
	f.createSite(map[string]any{"domain": "plain.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	expect("plain.example.com", "150")

	// The server-wide layer re-applies every PHP site, and counts.
	var res apitypes.GlobalPHPResult
	f.call(http.MethodPut, "/php/settings", map[string]any{"php_ini": map[string]string{"max_execution_time": "200"}}, http.StatusOK, &res)
	for _, id := range res.Jobs {
		f.waitJob(id)
	}
	expect("plain.example.com", "230")
	expect("bx.example.com", "630") // the preset is above the global layer

	f.siteJob(http.MethodPatch, "/sites/plain.example.com", map[string]any{"php_ini": map[string]string{"max_execution_time": "0"}})
	expect("plain.example.com", "3600")

	for _, c := range []struct {
		values []render.KV
		want   int
	}{{nil, 150}, {[]render.KV{{Key: "max_execution_time", Value: "600"}}, 630}, {[]render.KV{{Key: "max_execution_time", Value: "0"}}, 3600}, {[]render.KV{{Key: "max_execution_time", Value: "abc"}}, 150}} {
		if got, _ := requestTimeout(c.values); got != c.want {
			t.Errorf("requestTimeout(%v) = %d, want %d", c.values, got, c.want)
		}
	}
}

// A php_ini value PHP cannot read for its key is refused (memory_limit=abc
// was stored, written, ignored by PHP — which fell back to php.ini's 128M —
// and shown by mp site php as the site's). One stored before the check is
// left out of the pool, the layer below applies, and the apply says so.
func TestIniValuesByKind(t *testing.T) {
	for _, c := range []struct {
		k, v string
		ok   bool
	}{
		{"memory_limit", "256M", true}, {"memory_limit", "-1", true}, {"memory_limit", "1g", true}, {"memory_limit", "abc", false}, {"memory_limit", "12 M", false},
		{"upload_max_filesize", "64M", true}, {"realpath_cache_size", "4096k", true}, {"post_max_size", "big", false},
		{"max_execution_time", "300", true}, {"max_execution_time", "5m", false}, {"max_input_vars", "-1", true},
		{"display_errors", "Off", true}, {"display_errors", "stderr", true}, {"display_errors", "maybe", false},
		{"short_open_tag", "On", true}, {"short_open_tag", "1", true}, {"short_open_tag", "sure", false},
		{"output_buffering", "4096", true}, {"output_buffering", "Off", true}, {"output_buffering", "lots", false},
		{"date.timezone", "Europe/Moscow", true}, {"date.timezone", "UTC", true}, {"date.timezone", "Moscow time", false},
		{"session.cookie_samesite", "Lax", true}, {"session.cookie_samesite", "Sometimes", false},
		{"error_reporting", "E_ALL", true}, {"error_reporting", "32767", true}, {"error_reporting", "all of them", false},
		{"opcache.jit", "tracing", true}, {"opcache.jit", "1255", true}, {"opcache.jit", "fast", false},
		{"memory_limit", "", true}, // an empty value removes the key
	} {
		err := validateIni(map[string]string{c.k: c.v})
		if (err == nil) != c.ok {
			t.Errorf("%s=%q: err %v, want ok=%v", c.k, c.v, err, c.ok)
		}
	}

	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "ini.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	var refusal struct {
		Detail string `json:"detail"`
	}
	f.call(http.MethodPatch, "/sites/ini.example.com", map[string]any{"php_ini": map[string]string{"memory_limit": "abc"}}, http.StatusUnprocessableEntity, &refusal)
	if !strings.Contains(refusal.Detail, "memory_limit=abc is not a value PHP takes") {
		t.Fatalf("refusal: %q", refusal.Detail)
	}
	f.call(http.MethodPut, "/php/settings", map[string]any{"php_ini": map[string]string{"max_execution_time": "soon"}}, http.StatusUnprocessableEntity, nil)

	// Stored by 0.9.13, before the check.
	cur, _ := f.db.GetSite(f.ctx, site.ID)
	cur.PHPIni = map[string]string{"memory_limit": "abc", "upload_max_filesize": "32M"}
	if err := f.db.UpdateSite(f.ctx, cur); err != nil {
		t.Fatal(err)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/ini.example.com/apply", nil, http.StatusAccepted, &out)
	job := f.waitJob(out.JobID)
	if job.Status != store.JobDone || !strings.Contains(job.Log, "warning: memory_limit=abc is not a value PHP takes") || !strings.Contains(job.Log, "mp site set ini.example.com --ini memory_limit= clears it") {
		t.Fatalf("the apply must name the value it leaves out: %s\n%s", job.Status, job.Log)
	}
	pool, _ := f.agent.File("/etc/php/8.4/fpm/pool.d/ini.example.com.conf")
	if strings.Contains(pool, "= abc") || !strings.Contains(pool, "php_value[memory_limit] = 256M") || !strings.Contains(pool, "php_value[upload_max_filesize] = 32M") {
		t.Fatalf("the pool must leave the unreadable value out and keep the rest:\n%s", pool)
	}
	var php apitypes.SitePHP
	f.call(http.MethodGet, "/sites/ini.example.com/php", nil, http.StatusOK, &php)
	for _, v := range php.Values {
		if v.Key == "memory_limit" && (v.Value != "256M" || v.Source != "default") {
			t.Fatalf("mp site php shows what the pool has: %+v", v)
		}
	}
}

// A proxy site has no PHP pool: PHP settings for one are refused rather than
// stored to do nothing, mp site php says it has none instead of naming a
// pool file that is not there, and the settings it had stay for a switch
// back.
func TestProxySiteHasNoPHP(t *testing.T) {
	f := newSiteFixture(t)
	detail := func(method, path string, body any) string {
		t.Helper()
		var refusal struct {
			Detail string `json:"detail"`
		}
		f.call(method, path, body, http.StatusUnprocessableEntity, &refusal)
		return refusal.Detail
	}
	if d := detail(http.MethodPost, "/sites", map[string]any{"domain": "px0.example.com", "user": "alex", "ssl": "none", "mode": "proxy", "backend": "http://127.0.0.1:38123", "php_version": "8.4", "php_ini": map[string]string{"memory_limit": "64M"}}); !strings.Contains(d, "a proxy site has no PHP pool: php_version, php_ini") {
		t.Fatalf("create: %q", d)
	}
	f.createSite(map[string]any{"domain": "px.example.com", "user": "alex", "ssl": "none", "mode": "proxy", "backend": "http://127.0.0.1:38123"})
	if d := detail(http.MethodPatch, "/sites/px.example.com", map[string]any{"php_version": "8.4", "php_ini": map[string]string{"memory_limit": "64M"}, "fpm_pm": "static"}); !strings.Contains(d, "php_version, php_ini, fpm_pm applies in fpm or apache mode only") {
		t.Fatalf("update: %q", d)
	}
	if d := detail(http.MethodGet, "/sites/px.example.com/php", nil); !strings.Contains(d, "px.example.com is a proxy site (nginx → http://127.0.0.1:38123): it has no PHP pool") {
		t.Fatalf("site php: %q", d)
	}
	// Turning a PHP site into a proxy keeps its PHP settings; changing them
	// in the same request is refused.
	site := f.createSite(map[string]any{"domain": "app.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "php_ini": map[string]string{"memory_limit": "512M"}})
	detail(http.MethodPatch, "/sites/app.example.com", map[string]any{"mode": "proxy", "backend": "http://127.0.0.1:38124", "php_ini": map[string]string{"memory_limit": "64M"}})
	f.siteJob(http.MethodPatch, "/sites/app.example.com", map[string]any{"mode": "proxy", "backend": "http://127.0.0.1:38124"})
	if got, _ := f.db.GetSite(f.ctx, site.ID); got.PHPVersion != "8.4" || got.PHPIni["memory_limit"] != "512M" {
		t.Fatalf("the PHP settings must stay for a switch back: %q %v", got.PHPVersion, got.PHPIni)
	}
	// Its PHP logs are none either; an empty access log is an empty one.
	f.call(http.MethodGet, "/sites/app.example.com/logs/php", nil, http.StatusNotFound, nil)
}

// A wildcard is no site name, whatever the site's SSL: the refusal says so
// and how to get there, not the certificate commands' --dns, which site add
// and site set do not have.
func TestWildcardSiteNameRefusal(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "c.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	for _, req := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPatch, "/sites/c.example.com", map[string]any{"aliases": []string{"*.c.example.com"}}},
		{http.MethodPost, "/sites", map[string]any{"domain": "d.example.com", "user": "alex", "ssl": "none", "aliases": []string{"*.d.example.com"}}},
	} {
		var refusal struct {
			Detail string `json:"detail"`
		}
		f.call(req.method, req.path, req.body, http.StatusUnprocessableEntity, &refusal)
		if !strings.Contains(refusal.Detail, "a site cannot have a wildcard name") || strings.Contains(refusal.Detail, "pass --dns") || !strings.Contains(refusal.Detail, "--alias") {
			t.Errorf("%s %s: %q", req.method, req.path, refusal.Detail)
		}
	}
}

// A log the site has not written is reported missing, not as 0 bytes; one
// it cannot have — Apache's of a site in fpm mode, which on EL is every
// site — is refused with the reason.
func TestSiteLogsMissing(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "logs.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	var refusal struct {
		Detail string `json:"detail"`
	}
	f.call(http.MethodGet, "/sites/logs.example.com/logs/apache-access", nil, http.StatusNotFound, &refusal)
	if !strings.Contains(refusal.Detail, "does not run in Apache mode (mode fpm)") {
		t.Fatalf("apache log of an fpm site: %q", refusal.Detail)
	}
	var tail apitypes.LogTail
	f.call(http.MethodGet, "/sites/logs.example.com/logs/php", nil, http.StatusOK, &tail)
	if !tail.Missing || tail.Size != 0 || !strings.HasSuffix(tail.Path, "/logs.example.com.php.error.log") {
		t.Fatalf("a log nothing wrote: %+v", tail)
	}
	f.agent.ReadFile[tail.Path] = "PHP Warning: x\n"
	tail = apitypes.LogTail{}
	f.call(http.MethodGet, "/sites/logs.example.com/logs/php", nil, http.StatusOK, &tail)
	if tail.Missing || len(tail.Lines) != 1 {
		t.Fatalf("a log that is there: %+v", tail)
	}
}

// The doctor compares the sites' files with what the panel renders now, not
// only whether they are there: three Bitrix pools of new.qaj.kz kept the
// session line of 0.9.7 and the check said ok. The first start of a version
// applies the sites whose files differ, once.
func TestDriftComparesWithTheTemplates(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "drift.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "bitrix"})
	f.createSite(map[string]any{"domain": "same.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	if got := f.doctorCheck("drift"); got != "ok: 4 generated files match the panel's templates" {
		t.Fatalf("drift after the applies: %q", got)
	}
	pool := "/etc/php/8.4/fpm/pool.d/drift.example.com.conf"
	old, _ := f.agent.File(pool)
	stale := strings.Replace(old, "php_value[session.save_path]", "php_admin_value[session.save_path]", 1)
	if stale == old {
		t.Fatal("no session line in the pool")
	}
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: pool, Content: stale, Mode: 0o644}}}); err != nil {
		t.Fatal(err)
	}
	got := f.doctorCheck("drift")
	if !strings.HasPrefix(got, "warn: ") || !strings.Contains(got, pool) || !strings.Contains(got, "(mp site apply drift.example.com)") || strings.Contains(got, "same.example.com") {
		t.Fatalf("drift of a pool an older version wrote: %q", got)
	}

	before, _ := f.db.ListJobs(f.ctx, 1000, "")
	f.s.refreshSiteConfigs(f.ctx)
	now, _ := f.db.ListJobs(f.ctx, 1000, "")
	if len(now) != len(before)+1 || now[0].Type != "site.apply" || now[0].LockKey != "site:drift.example.com" || now[0].RequestedBy != "system" {
		t.Fatalf("the start must apply the site that differs, and it alone: %d → %d jobs", len(before), len(now))
	}
	f.waitJob(now[0].ID)
	if cur, _ := f.agent.File(pool); cur != old {
		t.Fatal("the apply must render the pool anew")
	}
	if v, _ := f.db.GetSetting(f.ctx, settingSitesRendered); v != buildinfo.Version {
		t.Fatalf("the version compared is not remembered: %q", v)
	}
	// Once per version.
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: pool, Content: stale, Mode: 0o644}}}); err != nil {
		t.Fatal(err)
	}
	f.s.refreshSiteConfigs(f.ctx)
	if again, _ := f.db.ListJobs(f.ctx, 1000, ""); len(again) != len(now) {
		t.Fatal("the same version compares once")
	}
}

// The logs of sites purged before 0.9.8, which left them in the log tree,
// go at a start, once: the audit log tells a purge from a plain removal,
// whose logs stay, and names the account.
func TestSweepPurgedSiteLogs(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "live.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	audit := func(action, target string, details map[string]any) {
		if err := f.db.Audit(f.ctx, store.AuditEntry{Actor: "root", Action: action, Target: target, Details: details}); err != nil {
			t.Fatal(err)
		}
	}
	audit("site.create", "t3a.example.com", map[string]any{"user": "alex", "php": "7.4", "mode": "fpm"})
	audit("site.delete", "t3a.example.com", map[string]any{"purge": true})
	audit("site.create", "kept.example.com", map[string]any{"user": "alex"})
	audit("site.delete", "kept.example.com", map[string]any{"purge": false})
	// Purged, then made again and removed without a purge: the logs are
	// the later site's.
	audit("site.create", "again.example.com", map[string]any{"user": "alex"})
	audit("site.delete", "again.example.com", map[string]any{"purge": true})
	audit("site.create", "again.example.com", map[string]any{"user": "alex"})
	audit("site.delete", "again.example.com", map[string]any{"purge": false})
	// Purged once, live again now.
	audit("site.delete", "live.example.com", map[string]any{"purge": true})
	audit("site.create", "gone.example.com", map[string]any{"user": "nobody"})
	audit("site.delete", "gone.example.com", map[string]any{"purge": true})

	f.s.sweepPurgedSiteLogs(f.ctx)
	if got := f.agent.SiteLogsRemoved(); !slices.Equal(got, []string{"alex/t3a.example.com"}) {
		t.Fatalf("logs removed: %v", got)
	}
	f.s.sweepPurgedSiteLogs(f.ctx)
	if got := f.agent.SiteLogsRemoved(); len(got) != 1 {
		t.Fatalf("the sweep runs once: %v", got)
	}
}

// A refused CMS install changes nothing: a WordPress site asked for Joomla
// without force keeps the WordPress preset (xmlrpc.php closed, no PHP in
// the uploads), and no apply runs. When files come in after the request
// looked, the job puts the preset back and queues the site's apply.
func TestRefusedCMSInstallKeepsThePreset(t *testing.T) {
	f := cmsFixture(t, nil)
	site := f.createSite(map[string]any{"domain": "wp.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "wordpress"})
	lists := 0
	full := func(req agent.RunAsUserRequest) *agent.RunAsUserResponse { return nil }
	prev := f.agent.RunAsHook
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if req.Args[0] == "list" {
			lists++
			if r := full(req); r != nil {
				return r
			}
		}
		return prev(req)
	}
	files := func(agent.RunAsUserRequest) *agent.RunAsUserResponse {
		return &agent.RunAsUserResponse{StdoutBase64: "W3sibmFtZSI6InhtbHJwYy5waHAiLCJ0eXBlIjoiZmlsZSJ9XQ=="} // [{"name":"xmlrpc.php","type":"file"}]
	}
	full = files
	sets := len(f.agent.ConfigSets())
	f.refuseCMS(t, site.Domain, map[string]any{"cms": "joomla"})
	if len(f.agent.ConfigSets()) != sets {
		t.Fatal("a refused install applied the site")
	}

	// The request finds the docroot empty; the job, under the site's lock,
	// finds a file.
	full = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if lists == 1 {
			return nil
		}
		return files(req)
	}
	lists = 0
	events, stop := f.s.jobs.Broker().Subscribe(0, 1000)
	defer stop()
	res, job := f.installCMS(t, site.Domain, map[string]any{"cms": "joomla"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "not empty") || !strings.Contains(job.Log, "the site keeps its preset: WordPress") {
		t.Fatalf("install: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	// The preset's apply is a step of the install: its progress stays in
	// 2-10 %, never back from 100 %, and it does not call the site live.
	last := 0
	for done := false; !done; {
		select {
		case e := <-events:
			if e.JobID != res.JobID || e.Type != "progress" {
				continue
			}
			if e.Progress < last || e.Progress > 10 || strings.Contains(e.Message, "is live") {
				t.Fatalf("progress of the install: %d %q after %d", e.Progress, e.Message, last)
			}
			last = e.Progress
		default:
			done = true
		}
	}
	if last != 10 {
		t.Fatalf("the install's progress ends at %d", last)
	}
	if got, _ := f.db.GetSite(f.ctx, site.ID); got.Preset != "wordpress" {
		t.Fatalf("preset after the refusal: %q", got.Preset)
	}
	jobs, _ := f.db.ListJobs(f.ctx, 10, "")
	if jobs[0].Type != "site.apply" || jobs[0].ID <= res.JobID {
		t.Fatalf("the old preset must be applied again: %+v", jobs[0])
	}
	if j := f.waitJob(jobs[0].ID); j.Status != store.JobDone {
		t.Fatalf("re-apply: %s %s", j.Status, j.Error)
	}
	if conf, _ := f.agent.File("/etc/nginx/monopanel/sites/wp.example.com.conf"); !strings.Contains(conf, "location = /xmlrpc.php") {
		t.Fatal("the WordPress preset's rules must be back")
	}
}
