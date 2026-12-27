package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/apitypes"
	"monopanel/internal/store"
	"monopanel/templates"
)

func siteBlockPath(domain string) string {
	return "/etc/nginx/monopanel/sites/" + domain + ".conf"
}

// olderBlock is a server block as the version before this one wrote it.
func olderBlock(block, home string) string {
	block = strings.ReplaceAll(block, "from="+home+";", "from=$document_root;")
	return strings.ReplaceAll(block, "(?s)^/", "^/")
}

// writeAsAgent puts a file on the fake host, past the panel.
func (f *siteFixture) writeAsAgent(file, content string) {
	f.t.Helper()
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: file, Content: content, Mode: 0o644}}, Origin: "test"}); err != nil {
		f.t.Fatal(err)
	}
}

// firstStart is the start-up refresh of the sites at the first start of a
// version, with its job, nil when it queued none.
func (f *siteFixture) firstStart() *store.Job {
	f.t.Helper()
	if err := f.db.SetSetting(f.ctx, settingSitesRendered, "0.9.16"); err != nil {
		f.t.Fatal(err)
	}
	before, _ := f.db.ListJobs(f.ctx, 1000, "")
	f.s.refreshSiteConfigs(f.ctx)
	now, _ := f.db.ListJobs(f.ctx, 1000, "")
	if len(now) == len(before) {
		return nil
	}
	return f.waitJob(now[0].ID)
}

func TestGuardedBlock(t *testing.T) {
	f := newApacheFixture(t)
	for _, preset := range []string{"", "wordpress", "joomla", "bitrix", "opencart"} {
		site := f.createSite(map[string]any{"domain": "p" + preset + ".example.com", "user": "alex", "php_version": "8.4", "preset": preset, "ssl": "none"})
		block, _ := f.agent.File(siteBlockPath(site.Domain))
		old := olderBlock(block, "/var/www/alex")
		if old == block || preset != "" && strings.Contains(old, "(?s)") {
			t.Fatalf("%q: not an older block:\n%s", preset, old)
		}
		if got := guardedBlock(old, "/var/www/alex/", "", nil); got != block {
			t.Errorf("%q: the older block, its guards brought up to date, is not this version's:\n%s", preset, got)
		}
		if got := guardedBlock(block, "/var/www/alex", "", nil); got != block {
			t.Errorf("%q: this version's block changed", preset)
		}
	}
	f.createSite(map[string]any{"domain": "app.example.com", "user": "alex", "mode": "proxy", "backend": "http://unix:/run/app.sock:", "ssl": "none"})
	f.createSite(map[string]any{"domain": "httpd.example.com", "user": "alex", "mode": "apache", "php_version": "8.4", "ssl": "none"})
	for _, d := range []string{"app.example.com", "httpd.example.com"} {
		if block, _ := f.agent.File(siteBlockPath(d)); !strings.Contains(block, "proxy_pass http://") || guardedBlock(block, "/var/www/alex", "", nil) != block {
			t.Errorf("%s: a backend nginx is given goes:\n%s", d, guardedBlock(block, "/var/www/alex", "", nil))
		}
	}
}

// What a block passes requests to stays where an override of the template
// names it, and goes where it comes of a backend nginx is not given.
func TestRefusedTarget(t *testing.T) {
	const good, bad = "http://127.0.0.1:3000", "http://8.8.8.8:80"
	for _, c := range []struct{ target, stored string }{
		{good, good}, {good + "/app/", good}, {good + "$request_uri", good}, {"https://127.0.0.1:8443", good}, {"http://app_upstream", good},
		{"http://unix:/run/app.sock:", good}, {"http://unix:/run/app.sock:/app/", good}, {"http://app_upstream", ""}, {bad, good},
		{`"` + good + `/${uri}"`, good}, {"'" + good + "'", good}, {good + "/${uri}", good},
	} {
		if refusedTarget(c.target, c.stored) {
			t.Errorf("%s, stored %q: goes", c.target, c.stored)
		}
	}
	for _, c := range []struct{ target, stored string }{
		{"", bad}, {"/app/", bad}, {bad, bad}, {bad + "/app/", bad},
		{good + "; add_header X 1", good}, {"http://unix:/run/a;}}server{types{#:", good}, {"http://unix:/run/app.sock;#:", good},
		{"http://unix:/var/www/$arg_u/data/app.sock:", good}, {"http://unix:/run/../etc/app.sock:", good}, {"http://unix:/run/app.sock:/{x}", good},
		{"http://unix:/var/www/${arg_u}/data/app.sock:", good}, {`"` + bad + `"`, bad}, {`"http://unix:/run/$x:"`, good}, {`"/${uri}"`, bad}, {`"http://unix:/a";}}server{x "y"`, good},
	} {
		if !refusedTarget(c.target, c.stored) {
			t.Errorf("%s, stored %q: stays", c.target, c.stored)
		}
	}
}

// olderTemplate is a built-in template with the guards of the version before
// this one.
func olderTemplate(t *testing.T, name string) string {
	t.Helper()
	b, err := templates.FS.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return olderBlock(string(b), "{{ .Home }}")
}

// An override of the site template or of a preset, copied from an older
// built-in, has its lines: the sites get this version's guards all the
// same, with what else the administrator wrote, and match what the panel
// renders afterwards.
func TestOverridesOfOlderTemplatesAreGuarded(t *testing.T) {
	f := newSiteFixture(t)
	f.override("nginx/site.conf.tmpl", strings.NewReplacer(
		"{{- if .Backend }}\n", "", // no answer of its own to a backend left out
		"{{- else }}\n\n    # The site's backend is not one nginx may be given: nothing is passed on\n    # until it is set again (mp site set {{ .Domain }} --backend ...).\n    location / { return 503; }\n{{- end }}\n", "",
		"proxy_pass {{ .Backend }};", "proxy_pass \"{{ .Backend }}/${uri}\";",
	).Replace(olderTemplate(t, "nginx/site.conf.tmpl")))
	f.override("nginx/presets/wordpress.conf.tmpl", olderTemplate(t, "nginx/presets/wordpress.conf.tmpl"))
	f.createSite(map[string]any{"domain": "wp.example.com", "user": "alex", "php_version": "8.4", "preset": "wordpress", "ssl": "none"})
	f.createSite(map[string]any{"domain": "app.example.com", "user": "alex", "mode": "proxy", "backend": "http://127.0.0.1:3000", "ssl": "none"})
	want := map[string]string{}
	for d, line := range map[string]string{"wp.example.com": "location ~* (?s)^/wp-content/", "app.example.com": `proxy_pass "http://127.0.0.1:3000/${uri}";`} {
		want[d], _ = f.agent.File(siteBlockPath(d))
		if strings.Contains(want[d], rootOnlySymlinks) || !strings.Contains(want[d], "disable_symlinks if_not_owner from=/var/www/alex;") || !strings.Contains(want[d], line) {
			t.Errorf("%s:\n%s", d, want[d])
		}
		f.writeAsAgent(siteBlockPath(d), olderBlock(want[d], "/var/www/alex"))
	}

	// The blocks an older version wrote from the same override: the first
	// start brings them up to date, and the next finds nothing to do.
	if job := f.firstStart(); job == nil || job.Status != store.JobDone {
		t.Fatalf("the refresh: %+v", job)
	}
	for d, block := range want {
		if got, _ := f.agent.File(siteBlockPath(d)); got != block {
			t.Errorf("%s after the first start:\n%s", d, got)
		}
	}
	if job := f.firstStart(); job != nil {
		t.Errorf("applied once more:\n%s", job.Log)
	}

	// A stored backend in neither form: 503 from the override too.
	site := mustSite(t, f, "app.example.com")
	was := site.Clone()
	site.Backend = "http://unix:/run/x;marker:"
	if err := f.db.UpdateSiteChangesIfOwnerStays(f.ctx, was, site); err != nil {
		t.Fatal(err)
	}
	if job := f.firstStart(); job == nil || job.Status != store.JobFailed || !strings.Contains(job.Log, "its stored backend") {
		t.Fatalf("the refresh: %+v", job)
	}
	if got, _ := f.agent.File(siteBlockPath("app.example.com")); strings.Contains(got, "marker") || strings.Contains(got, "proxy_pass") || !strings.Contains(got, "return 503;") {
		t.Errorf("a refused backend from an override:\n%s", got)
	}
}

// The pool of a site keeps PHP's messages from nginx's error log whatever
// template it is written from: one of an older version, or one that says
// otherwise. The pool of an older version is brought up to date once.
func TestOverridesOfOlderPoolsAreQuiet(t *testing.T) {
	const line = "\nphp_admin_flag[fastcgi.logging]"
	f := newSiteFixture(t)
	older := regexp.MustCompile(`(?m)^php_admin_flag\[fastcgi\.logging\].*\n`).ReplaceAllString(builtin(t, f.s.render, "php-fpm/pool.conf.tmpl"), "")
	pool := phpLayout(f.s, "8.4").PoolDir + "/shop.example.com.conf"
	for _, c := range []struct{ name, body string }{{"older", older}, {"loud", older + "php_admin_flag[fastcgi.logging] = on\n"}} {
		f.override("php-fpm/pool.conf.tmpl", "; mine\n"+c.body)
		if c.name == "older" {
			f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
		} else {
			f.siteAction("shop.example.com", "apply")
		}
		conf, _ := f.agent.File(pool)
		head, rest, ok := strings.Cut(conf, "[shop.example.com]\n")
		if !ok || !strings.Contains(head, "; mine\n") || !strings.HasPrefix(rest, ";; ") || strings.Index(rest, line+" = off\n") != strings.Index(rest, line) || !strings.Contains(rest, line) {
			t.Errorf("%s:\n%s", c.name, conf)
		}
	}
	quiet, _ := f.agent.File(pool)
	head, rest, _ := strings.Cut(quiet, "[shop.example.com]\n")
	_, body, _ := strings.Cut(rest, "php_admin_flag[fastcgi.logging] = off\n")
	f.writeAsAgent(pool, head+"[shop.example.com]\n"+body)
	if job := f.firstStart(); job == nil || job.Status != store.JobDone {
		t.Fatalf("the refresh: %+v", job)
	}
	if got, _ := f.agent.File(pool); got != quiet {
		t.Errorf("after the first start:\n%s", got)
	}
	if job := f.firstStart(); job != nil {
		t.Errorf("applied once more:\n%s", job.Log)
	}
}

// At the first start of a version a stored backend in neither form leaves
// its site's server block, whose record and the job's log say why, and the
// other sites get this version's blocks with one reload.
func TestFirstStartLeavesOutStoredBackends(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "good.example.com", "user": "alex", "mode": "proxy", "backend": "http://unix:/run/app.sock:", "ssl": "none"})
	f.createSite(map[string]any{"domain": "php.example.com", "user": "alex", "php_version": "8.4", "preset": "wordpress", "ssl": "none"})
	const bad = "http://unix:/run/x;marker:"
	template, _ := f.agent.File(siteBlockPath("good.example.com"))
	for _, d := range []string{"bad.example.com", "failed.example.com"} {
		status := store.SiteActive
		if d == "failed.example.com" {
			status = store.SiteError // its last reload was refused, say
		}
		if err := f.db.CreateSite(f.ctx, &store.Site{UserID: mustUser(t, f, "alex").ID, Domain: d, IP: "203.0.113.10", Mode: store.ModeProxy, Backend: bad, SSL: "none", Status: status}); err != nil {
			t.Fatal(err)
		}
		f.writeAsAgent(siteBlockPath(d), olderBlock(strings.NewReplacer("good.example.com", d, "http://unix:/run/app.sock:", bad).Replace(template), "/var/www/alex"))
	}
	for _, d := range []string{"good.example.com", "php.example.com"} {
		block, _ := f.agent.File(siteBlockPath(d))
		f.writeAsAgent(siteBlockPath(d), olderBlock(block, "/var/www/alex"))
	}
	from := len(f.agent.ConfigSets())
	job := f.firstStart()
	if job == nil || job.Type != "sites.refresh" || job.Status != store.JobFailed || !strings.Contains(job.Error, "failed: bad.example.com (") {
		t.Fatalf("the refresh: %+v", job)
	}
	if !strings.Contains(job.Log, "bad.example.com: the site passes no requests on and answers 503: its stored backend") {
		t.Errorf("the log does not say why:\n%s", job.Log)
	}
	reloads := 0
	for _, set := range f.agent.ConfigSets()[from:] {
		if slices.Contains(set.Reload, "nginx.service") {
			reloads++
		}
	}
	if reloads != 1 {
		t.Errorf("nginx reloaded %d times, want once", reloads)
	}
	for _, d := range []string{"bad.example.com", "failed.example.com"} {
		block, _ := f.agent.File(siteBlockPath(d))
		if strings.Contains(block, "marker") || strings.Contains(block, "proxy_pass") || !strings.Contains(block, "return 503;") || !strings.Contains(block, "from=/var/www/alex;") {
			t.Errorf("%s:\n%s", d, block)
		}
	}
	if got := mustSite(t, f, "bad.example.com"); got.Status != store.SiteError || !strings.Contains(got.LastError, "mp site set bad.example.com --backend") {
		t.Errorf("bad.example.com: %s %q", got.Status, got.LastError)
	}
	for _, d := range []string{"good.example.com", "php.example.com"} {
		if got := mustSite(t, f, d); got.Status != store.SiteActive {
			t.Errorf("%s: %s %q", d, got.Status, got.LastError)
		}
	}
	if block, _ := f.agent.File(siteBlockPath("good.example.com")); block != template {
		t.Errorf("good.example.com is not this version's:\n%s", block)
	}

	// A backend set again brings the site back.
	f.updateSite("bad.example.com", map[string]any{"backend": "http://127.0.0.1:3000"})
	if got := mustSite(t, f, "bad.example.com"); got.Status != store.SiteActive || got.LastError != "" {
		t.Errorf("after a new backend: %s %q", got.Status, got.LastError)
	}
}

// A site that the first start does not apply, or whose apply fails — the
// agent goes through no symlink below the web root —, is served from the
// server block it has: the lines that guard the other accounts are brought
// up to date in it.
func TestFirstStartGuardsTheSitesItDoesNotApply(t *testing.T) {
	f := newSiteFixture(t)
	uid := 1501
	maria := &store.User{Login: "maria", Role: store.RoleUser, Status: store.UserActive, UnixUID: &uid, UnixGID: &uid, Home: "/var/www/maria"}
	if err := f.db.CreateUser(f.ctx, maria); err != nil {
		t.Fatal(err)
	}
	owners := map[string]string{"link.example.com": "alex", "failed.example.com": "alex", "closed.example.com": "maria", "same.example.com": "alex"}
	want := map[string]string{}
	for _, d := range []string{"link.example.com", "failed.example.com", "closed.example.com", "same.example.com"} {
		f.createSite(map[string]any{"domain": d, "user": owners[d], "php_version": "8.4", "preset": "joomla", "ssl": "none"})
		want[d], _ = f.agent.File(siteBlockPath(d))
		if d != "same.example.com" {
			f.writeAsAgent(siteBlockPath(d), olderBlock(want[d], "/var/www/"+owners[d])+"# as it was\n")
		}
	}
	f.agent.SetSymlink("/var/www/alex/data/www/link.example.com", "/srv/data/link")
	if err := f.db.SetSiteStatus(f.ctx, mustSite(t, f, "failed.example.com").ID, store.SiteError, "left to its owner"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetUserStatus(f.ctx, maria.ID, store.UserSuspended); err != nil {
		t.Fatal(err)
	}
	job := f.firstStart()
	if job == nil || job.Status != store.JobFailed || !strings.Contains(job.Error, "failed: link.example.com (") {
		t.Fatalf("the refresh: %+v", job)
	}
	for _, d := range []string{"link.example.com", "failed.example.com", "closed.example.com"} {
		if got, _ := f.agent.File(siteBlockPath(d)); got != want[d]+"# as it was\n" {
			t.Errorf("%s: want the block it had with this version's guards, got\n%s", d, got)
		}
		if !strings.Contains(job.Log, d+": not applied; the lines of its server block that guard the other accounts are this version's now") {
			t.Errorf("%s: the log does not say so:\n%s", d, job.Log)
		}
	}
	if !strings.Contains(job.Log, "reloaded once") {
		t.Errorf("nginx did not reload:\n%s", job.Log)
	}
	if got := mustSite(t, f, "failed.example.com"); got.Status != store.SiteError || got.LastError != "left to its owner" {
		t.Errorf("failed.example.com: %s %q", got.Status, got.LastError)
	}
	if job := f.firstStart(); job != nil && strings.Contains(job.Log, "failed.example.com") {
		t.Errorf("guarded again:\n%s", job.Log)
	}
}

// A server block nginx -t passes and the running nginx refuses on the
// reload would have it refuse every later reload, of every site: the block
// before goes back, and none stays of a site that had none.
func TestSiteApplyReloadRefused(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.createSite(map[string]any{"domain": "b.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	before, _ := f.agent.File(siteBlockPath("a.example.com"))
	send := func(method, path string, body map[string]any) *store.Job {
		t.Helper()
		var out struct {
			JobID int64 `json:"job_id"`
		}
		f.call(method, path, body, http.StatusAccepted, &out)
		return f.waitJob(out.JobID)
	}
	// The master refuses every reload while a block with the marker is on
	// disk, whoever asks for it.
	const marker = "client_max_body_size 7m;"
	f.refuseNginx(func(p string, body []byte) bool {
		if p == "/v1/config/apply" && strings.Contains(string(body), marker) {
			return true
		}
		for _, d := range []string{"a.example.com", "new.example.com"} {
			held, _ := f.agent.File(siteBlockPath(d))
			if strings.Contains(held, marker) && !strings.Contains(string(body), siteBlockPath(d)) {
				return true
			}
		}
		return false
	})

	job := send(http.MethodPatch, "/sites/a.example.com", map[string]any{"client_max_body": "7m"})
	if job.Status != store.JobFailed || !strings.HasPrefix(job.Error, "nginx did not take the site's server block on reload, although nginx -t passed (previous version restored") || !strings.Contains(job.Error, agent.NginxKeptConfig) {
		t.Fatalf("the change: %s %q", job.Status, job.Error)
	}
	if got, _ := f.agent.File(siteBlockPath("a.example.com")); got != before {
		t.Errorf("the block before is not back:\n%s", got)
	}
	if got := mustSite(t, f, "a.example.com"); got.Status != store.SiteError || !strings.Contains(got.LastError, agent.NginxKeptConfig) {
		t.Errorf("a.example.com: %s %q", got.Status, got.LastError)
	}
	job = send(http.MethodPost, "/sites", map[string]any{"domain": "new.example.com", "user": "alex", "php_version": "8.4", "client_max_body": "7m", "ssl": "none"})
	if job.Status != store.JobFailed {
		t.Fatalf("the new site: %s", job.Status)
	}
	if got, ok := f.agent.File(siteBlockPath("new.example.com")); ok {
		t.Errorf("the refused block of a new site stays:\n%s", got)
	}
	// The other sites' changes go through.
	f.updateSite("b.example.com", map[string]any{"client_max_body": "32m"})

	// What the master refuses is elsewhere: the answer says that, and the
	// block before is back all the same.
	f.refuseNginx(every)
	job = send(http.MethodPatch, "/sites/b.example.com", map[string]any{"client_max_body": "48m"})
	if job.Status != store.JobFailed || !strings.Contains(job.Error, "what the master refuses is elsewhere in its configuration") {
		t.Errorf("a refusal of something else: %s %q", job.Status, job.Error)
	}
	if got, _ := f.agent.File(siteBlockPath("b.example.com")); !strings.Contains(got, "client_max_body_size 32m;") {
		t.Errorf("the block before is not back:\n%s", got)
	}
}

// The guards of a block that goes back are this version's.
func TestReloadRefusedPutsBackAGuardedBlock(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	block, _ := f.agent.File(siteBlockPath("a.example.com"))
	f.writeAsAgent(siteBlockPath("a.example.com"), olderBlock(block, "/var/www/alex"))
	f.refuseNginx(applying("client_max_body_size 7m;"))
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/a.example.com", map[string]any{"client_max_body": "7m"}, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobFailed {
		t.Fatalf("the change: %s", job.Status)
	}
	if got, _ := f.agent.File(siteBlockPath("a.example.com")); got != block {
		t.Errorf("the block that went back:\n%s", got)
	}
}

// The one reload of the start-up refresh refused: the blocks before go
// back, the new ones follow one by one, and the site whose block nginx
// refuses alone stays behind.
func TestRefreshReloadRefused(t *testing.T) {
	f := newSiteFixture(t)
	sites := []string{"a.example.com", "b.example.com", "c.example.com"}
	blocks := map[string]string{}
	for _, d := range sites {
		f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"})
		blocks[d], _ = f.agent.File(siteBlockPath(d))
		f.writeAsAgent(siteBlockPath(d), blocks[d]+"# older\n")
	}
	// The master refuses this version's block of b, in the call that brings
	// it or on disk.
	b := siteBlockPath("b.example.com")
	f.refuseNginx(func(p string, body []byte) bool {
		var req agent.ApplyConfigSetRequest
		if p != "/v1/config/apply" || json.Unmarshal(body, &req) != nil {
			return false
		}
		held, _ := f.agent.File(b)
		for _, file := range req.Files {
			if file.Path == b {
				held = file.Content
			}
		}
		return !strings.HasSuffix(held, "# older\n")
	})
	job := f.firstStart()
	if job == nil || job.Status != store.JobFailed || !strings.Contains(job.Error, "applied again: 2 sites; failed: b.example.com (") || !strings.Contains(job.Log, "the previous server blocks are back; the new ones follow one by one") {
		t.Fatalf("the refresh: %+v", job)
	}
	if !slices.ContainsFunc(f.agent.ConfigSets(), func(set agent.ApplyConfigSetRequest) bool {
		return set.Origin == "sites.refresh" && slices.Equal(set.Reload, []string{"php8.4-fpm.service"})
	}) {
		t.Error("php-fpm has not read the sites' pools")
	}
	for _, d := range sites {
		want, status := blocks[d], store.SiteActive
		if d == "b.example.com" {
			want, status = want+"# older\n", store.SiteError
		}
		if got, _ := f.agent.File(siteBlockPath(d)); got != want {
			t.Errorf("%s: want\n%s\ngot\n%s", d, want, got)
		}
		if got := mustSite(t, f, d); got.Status != status {
			t.Errorf("%s: %s %q", d, got.Status, got.LastError)
		}
	}

	// Refused with the blocks before as well: the new ones stay, and the
	// error says that they are not what nginx refuses.
	for _, d := range sites {
		if err := f.db.SetSiteStatus(f.ctx, mustSite(t, f, d).ID, store.SiteActive, ""); err != nil {
			t.Fatal(err)
		}
		f.writeAsAgent(siteBlockPath(d), blocks[d]+"# older\n")
	}
	f.refuseNginx(every)
	job = f.firstStart()
	if job == nil || job.Status != store.JobFailed || !strings.Contains(job.Error, "what it refuses is elsewhere in its configuration") {
		t.Fatalf("the refresh: %+v", job)
	}
	for d, block := range blocks {
		if got, _ := f.agent.File(siteBlockPath(d)); got != block {
			t.Errorf("%s is not this version's:\n%s", d, got)
		}
	}
}

// The previous blocks go back only over those the refresh wrote: a site
// applied by its owner, or removed, since then keeps what that left.
func TestRefreshReloadRefusedLeavesLaterChanges(t *testing.T) {
	f := newSiteFixture(t)
	blocks := map[string]string{}
	for _, d := range []string{"a.example.com", "changed.example.com", "gone.example.com"} {
		f.createSite(map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"})
		blocks[d], _ = f.agent.File(siteBlockPath(d))
		f.writeAsAgent(siteBlockPath(d), blocks[d]+"# older\n")
	}
	// Between the refresh's applies and its reload, which nginx refuses.
	once := false
	f.refuseNginx(func(p string, body []byte) bool {
		var req agent.ApplyConfigSetRequest
		if once || p != "/v1/config/apply" || json.Unmarshal(body, &req) != nil || req.Origin != "sites.refresh" {
			return false
		}
		once = true
		f.writeAsAgent(siteBlockPath("changed.example.com"), "# the owner's\n")
		if _, err := f.s.agent.RemovePaths(f.ctx, &agent.RemovePathsRequest{Paths: []string{siteBlockPath("gone.example.com")}}); err != nil {
			t.Error(err)
		}
		return true
	})
	job := f.firstStart()
	if job == nil || !strings.Contains(job.Log, "the previous server blocks are back; the new ones follow one by one") {
		t.Fatalf("the refresh: %+v", job)
	}
	if got, _ := f.agent.File(siteBlockPath("a.example.com")); got != blocks["a.example.com"] {
		t.Errorf("a.example.com is not this version's:\n%s", got)
	}
	if got, _ := f.agent.File(siteBlockPath("changed.example.com")); got != "# the owner's\n" {
		t.Errorf("the owner's change is gone:\n%s", got)
	}
	if got, ok := f.agent.File(siteBlockPath("gone.example.com")); ok {
		t.Errorf("the block of a removed site is back:\n%s", got)
	}
}

// The webmail's server block on its port, which no site.apply renders, gets
// this version's line at the first start.
func TestFirstStartGuardsTheWebmail(t *testing.T) {
	f := newSiteFixture(t)
	// The settings first: the webmail's site is written as this version has
	// it, and the start has the block alone to bring up to date.
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.example.com", Webmail: "webmail.example.com", WebmailPort: 2096}); err != nil {
		t.Fatal(err)
	}
	f.createSite(map[string]any{"domain": "webmail.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	conf := f.s.webmailConfPath()
	old := "server {\n    root  /var/www/alex/data/www/webmail.example.com;\n    disable_symlinks if_not_owner from=$document_root;\n}\n"
	f.hostFiles(map[string][]byte{conf: []byte(old)})
	f.firstStart()
	want := strings.Replace(old, "$document_root", "/var/www/alex", 1)
	if got, _ := f.agent.File(conf); got != want {
		t.Fatalf("the webmail's block:\n%s", got)
	}
	sets := f.agent.ConfigSets()
	if last := sets[len(sets)-1]; !slices.Contains(last.Reload, "nginx.service") || len(last.Validate) == 0 {
		t.Errorf("written without nginx -t and a reload: %+v", last)
	}
	// Where nginx did not take it, a later start of the same version tries
	// again.
	from := len(f.agent.ConfigSets())
	f.s.refreshSiteConfigs(f.ctx)
	if n := len(f.agent.ConfigSets()); n != from+1 {
		t.Errorf("the next start wrote %d sets, want the webmail's block", n-from)
	}
	// Up to date: nothing is written.
	f.hostFiles(map[string][]byte{conf: []byte(want)})
	from = len(f.agent.ConfigSets())
	f.firstStart()
	if n := len(f.agent.ConfigSets()); n != from {
		t.Errorf("written again: %+v", f.agent.ConfigSets()[from:])
	}
}

// The webmail's block from an override copied from an older version has this
// version's line.
func TestWebmailOverrideIsGuarded(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	f.override("mail/webmail.conf.tmpl", "# the administrator's\n"+olderTemplate(t, "mail/webmail.conf.tmpl"))
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	got, _ := f.agent.File(f.s.webmailConfPath())
	if !strings.HasPrefix(got, "# the administrator's\n") || strings.Contains(got, rootOnlySymlinks) || !strings.Contains(got, "disable_symlinks if_not_owner from=/var/www/alex;") {
		t.Errorf("the webmail's block:\n%s", got)
	}
}

// A symlink on the way to a site's root whose owner does not own what it
// leads to is one nginx does not follow: the doctor and the first start of
// a version name it with what to do; the others they leave alone.
func TestDoctorNamesTheLinksNginxDoesNotFollow(t *testing.T) {
	f := newSiteFixture(t)
	const www = "/var/www/alex/data/www/"
	for _, d := range []string{"moved.example.com", "own.example.com", "plain.example.com", "other.example.com", "deep.example.com", "far.example.com"} {
		body := map[string]any{"domain": d, "user": "alex", "php_version": "8.4", "ssl": "none"}
		if d == "deep.example.com" {
			body["docroot"] = "public"
		}
		f.createSite(body)
	}
	if got := f.checks("site links"); len(got) != 0 {
		t.Fatalf("no link: %+v", got)
	}
	uid := 1501
	if err := f.db.CreateUser(f.ctx, &store.User{Login: "maria", Role: store.RoleUser, Status: store.UserActive, UnixUID: &uid, UnixGID: &uid, Home: "/var/www/maria"}); err != nil {
		t.Fatal(err)
	}
	// The agent tells the links in the home and whose they are; where they
	// lead is the account's own look.
	f.agent.StatLinks = map[string]string{
		www + "moved.example.com": "/disk2/alex/moved", // root's, to a directory of alex's
		www + "own.example.com":   "../other",          // alex's own
		www + "other.example.com": "/var/www/maria/data/www/shop",
		www + "deep.example.com":  "/disk2/step", // through another link, and one below it
		www + "far.example.com":   "/root/site",
	}
	f.agent.StatUID = map[string]int{www + "own.example.com": 1500, www + "other.example.com": 1500, www + "far.example.com": 1500}
	seen := map[string][]apitypes.WayLink{
		www + "moved.example.com": {{Path: www + "moved.example.com", Target: "/disk2/alex/moved", TargetOwner: 1500}},
		// The agent's word on a link in the home goes before this one's.
		www + "own.example.com":   {{Path: www + "own.example.com", Target: "/var/www/alex/data/other", Owner: 0, TargetOwner: 1500}},
		www + "other.example.com": {{Path: www + "other.example.com", Target: "/var/www/maria/data/www/shop", Owner: 1500, TargetOwner: 1501}},
		www + "deep.example.com/public": {
			{Path: www + "deep.example.com", Target: "/disk2/deep", Owner: 0, TargetOwner: 0},
			{Path: "/disk2/deep/public", Target: "/disk2/alex/public", Owner: 0, TargetOwner: 1500},
		},
		www + "far.example.com": {{Path: www + "far.example.com", Target: "/root/site", Owner: 1500, TargetOwner: -1}},
	}
	f.agent.RunAsHook = func(req agent.RunAsUserRequest) *agent.RunAsUserResponse {
		if len(req.Args) != 2 || req.Args[0] != "links" {
			return nil
		}
		links, ok := seen[req.Args[1]]
		if !ok || req.Login != "alex" {
			t.Errorf("a look at %q as %s", req.Args[1], req.Login)
		}
		b, _ := json.Marshal(links)
		return &agent.RunAsUserResponse{StdoutBase64: base64.StdEncoding.EncodeToString(b)}
	}
	got := f.doctorCheck("site links")
	for _, want := range []string{
		"warn: nginx answers 404 behind a symlink",
		"moved.example.com: " + www + "moved.example.com, a symlink of root, leads to /disk2/alex/moved of alex — chown -h alex:alex " + www + "moved.example.com has nginx follow it (gnuchown -h on Ubuntu 26.04",
		"mount --bind",
		"other.example.com: " + www + "other.example.com, a symlink of alex, leads to /var/www/maria/data/www/shop of maria — not a directory of the account alex",
		"deep.example.com: /disk2/deep/public, a symlink of root, leads to /disk2/alex/public of alex — nginx follows it once it belongs to alex itself",
		"not looked at: far.example.com (" + www + "far.example.com leads to /root/site, which alex cannot reach)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, not := range []string{"own.example.com:", "plain.example.com", "/disk2/step", "alex:alex /disk2"} {
		if strings.Contains(got, not) {
			t.Errorf("names %q:\n%s", not, got)
		}
	}
	logs := f.logged()
	f.firstStart()
	if n := strings.Count(logs.String(), "a site's root lies behind a symlink nginx does not follow"); n != 3 || !strings.Contains(logs.String(), "chown -h alex:alex") {
		t.Errorf("the start names %d links:\n%s", n, logs)
	}
}

// A running nginx that refused its last reload serves its previous
// configuration: the doctor fails its line, and says not to restart it.
func TestDoctorNamesARefusedReload(t *testing.T) {
	f := newSiteFixture(t)
	if got := f.doctorCheck("service nginx.service"); !strings.HasPrefix(got, "ok: ") {
		t.Fatalf("nginx: %q", got)
	}
	f.agent.ReloadRefused = map[string]time.Time{"nginx.service": time.Now()}
	if got := f.doctorCheck("service nginx.service"); !strings.HasPrefix(got, "fail: running, but it did not take its last reload (") || !strings.Contains(got, "do not restart it before that is fixed") {
		t.Errorf("nginx: %q", got)
	}
}
