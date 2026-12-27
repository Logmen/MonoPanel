package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"monopanel/internal/agent"
	"monopanel/internal/agent/agenttest"
	"monopanel/internal/auth"
	"monopanel/internal/config"
	"monopanel/internal/jobs"
	"monopanel/internal/osprofile"
	"monopanel/internal/store"
)

// siteFixture is a running panel wired to a fake agent, with an admin, an
// active site owner and an installed PHP branch: enough to exercise the whole
// site pipeline (validation, job, rendered configuration) without root.
type siteFixture struct {
	t      *testing.T
	s      *Server
	db     *store.DB
	agent  *agenttest.Agent
	ts     *httptest.Server
	cookie *http.Cookie
	ctx    context.Context
}

func newSiteFixture(t *testing.T) *siteFixture { return newFixture(t, nil) }

// fixtureOSRelease is the /etc/os-release the fixture's panel believes it
// runs on; a test that needs another family sets it and restores it. The
// codename goes into the vendors' apt sources, as on a real Debian 13.
var fixtureOSRelease = "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n"

// shortRunDir is a run directory whose path does not have the test's name in
// it, as t.TempDir's does: the sockets of the sites' pools are in it, and a
// site whose socket path is too long is refused.
func shortRunDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "mp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// newFixture is newSiteFixture with a say in the configuration, for tests that
// need a pinned release key or another data directory.
func newFixture(t *testing.T, tweak func(*config.Config)) *siteFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	fake := agenttest.Start(t)
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.RunDir = shortRunDir(t)
	// Template overrides of the test's own, not the host's
	// /etc/monopanel/templates: a test writes them into cfg.TemplatesDir.
	cfg.TemplatesDir = t.TempDir()
	// A real key file makes the encrypted settings (tokens) work in tests.
	cfg.SecretKeyFile = filepath.Join(cfg.DataDir, "secret.key")
	if err := os.WriteFile(cfg.SecretKeyFile, []byte(strings.Repeat("k", 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	if tweak != nil {
		tweak(&cfg)
	}
	fake.Config = cfg
	db, err := store.Open(ctx, filepath.Join(cfg.DataDir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	rel, _ := osprofile.ParseOSRelease(strings.NewReader(fixtureOSRelease))
	profile, _ := osprofile.FromRelease(rel)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := jobs.NewRunner(db, 2, quiet)
	s := New(cfg, db, fake.Client(), runner, profile, quiet)
	s.SetReadinessWaits(0, 0)                      // no php-fpm socket and no nginx behind the fake agent
	s.SetHostIPv6s(func() []string { return nil }) // the developer's machine may have one; tests set their own
	s.SetIPv6(func() bool { return true })         // nor may it have IPv6 at all
	// Whatever the developer's machine allows, accounts bind no port below 1024.
	s.SetUnprivilegedPortStart(func() int { return 1024 })
	// Nor do its name servers reach nginx's resolver: no resolv.conf here.
	s.resolvConf = filepath.Join(cfg.RunDir, "resolv.conf")
	// Nor is public DNS asked, whose lost answers held a site's job for longer
	// than waitJob waits: no name is there until a test says otherwise.
	s.SetLookup(func(context.Context, string) ([]string, error) { return nil, errNXDOMAIN })
	s.SetRecordLookup(func(context.Context, string, uint16) ([]string, error) { return nil, nil })
	s.localLookup = func(_ context.Context, name string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	// Nor its vendor sources and keyrings (repokeys.go): an empty host root,
	// which a test fills with hostFiles.
	s.hostRoot = t.TempDir()
	// Nor its FIPS mode and crypto policy the key exchange policy (none
	// here), and the doctor's handshakes dial none of its ports.
	s.fipsFile, s.cryptoPolicyState, s.cryptoPolicySSH = filepath.Join(cfg.RunDir, "fips_enabled"), filepath.Join(cfg.RunDir, "crypto-policy-state"), filepath.Join(cfg.RunDir, "opensshserver.config")
	s.tlsProbe = func(context.Context, tlsProbeTarget) (string, error) {
		return "", &probeDialError{errors.New("no TLS server behind the fake agent")}
	}
	s.mailTLSProbe = func(context.Context) error { return nil }
	s.signInsSettle = func(time.Time) time.Duration { return 0 }
	runner.Start(ctx)
	// A job a test only had accepted (202) may still run as the test ends: a
	// certificate's issue makes acme/webroot in DataDir. The workers stop
	// before the database closes and the temporary directories go (cleanups
	// run last first), or TempDir's RemoveAll met a directory just made and
	// failed the test now and then.
	t.Cleanup(runner.Wait)
	t.Cleanup(cancel)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	h, _ := auth.HashPassword("secret-password")
	if err := db.CreateUser(ctx, &store.User{Login: "admin", Role: store.RoleAdmin, PasswordHash: h}); err != nil {
		t.Fatal(err)
	}
	uid, gid := 1500, 1500
	owner := &store.User{Login: "alex", Role: store.RoleUser, Status: store.UserActive, UnixUID: &uid, UnixGID: &gid, Home: "/var/www/alex", Shell: true}
	if err := db.CreateUser(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertPHPVersion(ctx, &store.PHPVersion{Version: "8.4", Source: "sury", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}

	f := &siteFixture{t: t, s: s, db: db, agent: fake, ts: ts, ctx: ctx}
	f.login()
	return f
}

// login authenticates as the administrator and keeps the session cookie, so
// requests travel through the real authentication and CSRF middleware.
func (f *siteFixture) login() { f.loginAs("admin", "secret-password") }

// loginAs switches the fixture to another account.
func (f *siteFixture) loginAs(login, password string) {
	f.t.Helper()
	body := `{"login":"` + login + `","password":"` + password + `"}`
	res, err := http.Post(f.ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(body))
	if err != nil || res.StatusCode != http.StatusOK {
		f.t.Fatalf("login as %s: %v %v", login, res, err)
	}
	defer res.Body.Close()
	f.cookie = nil
	for _, c := range res.Cookies() {
		if c.Name == sessionCookieName {
			f.cookie = c
		}
	}
	if f.cookie == nil {
		f.t.Fatal("no session cookie")
	}
}

// createSite posts a site and waits for its apply job to finish.
func (f *siteFixture) createSite(body map[string]any) *store.Site {
	f.t.Helper()
	var out struct {
		Site  *store.Site `json:"site"`
		JobID int64       `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites", body, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	site, err := f.db.GetSiteByDomain(f.ctx, out.Site.Domain)
	if err != nil {
		f.t.Fatalf("site %s not stored: %v", out.Site.Domain, err)
	}
	return site
}

func (f *siteFixture) waitJob(id int64) *store.Job {
	f.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		job, err := f.db.GetJob(f.ctx, id)
		if err != nil {
			f.t.Fatalf("job %d: %v", id, err)
		}
		if job.Status == store.JobDone || job.Status == store.JobFailed {
			return job
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("job %d stuck in %s", id, job.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSiteApplyRendersConfiguration(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "www": true})

	if site.Status != store.SiteActive {
		t.Fatalf("status = %s, last_error = %s", site.Status, site.LastError)
	}
	conf, ok := f.agent.File("/etc/nginx/monopanel/sites/example.com.conf")
	if !ok {
		t.Fatalf("no nginx config written; files: %v", f.agent.Files())
	}
	for _, want := range []string{
		"server_name example.com www.example.com;",
		"root  /var/www/alex/data/www/example.com;",
		"fastcgi_pass unix:" + filepath.Join(f.s.cfg.RunDir, "php", "example.com.sock") + ";",
		"include monopanel/sites/example.com.d/*.conf;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("nginx config missing %q\n%s", want, conf)
		}
	}
	pool, ok := f.agent.File("/etc/php/8.4/fpm/pool.d/example.com.conf")
	if !ok {
		t.Fatal("no php-fpm pool written")
	}
	for _, want := range []string{"[example.com]", `user  = "alex"`, "pm = ondemand"} {
		if !strings.Contains(pool, want) {
			t.Errorf("pool missing %q", want)
		}
	}
	if f.agent.UnitAction("nginx.service") == "" {
		t.Error("nginx was not reloaded")
	}
}

func TestSitePresetsRenderExpectedRules(t *testing.T) {
	cases := []struct {
		preset string
		want   []string
		absent string
	}{
		{"wordpress", []string{"location = /xmlrpc.php  { deny all; return 403; }", "wp-content/(?:uploads|files|cache|upgrade)", "try_files $uri $uri/ /index.php?$args;"}, ""},
		{"joomla", []string{"location /api/ { try_files $uri $uri/ /api/index.php?$args; }", "configuration\\.php"}, ""},
		{"bitrix", []string{"location / { try_files $uri $uri/ @bitrix; }", "SCRIPT_FILENAME $document_root/bitrix/urlrewrite.php", "local_cache", "X-Bitrix-Composite"}, "/index.php?$args"},
		{"opencart", []string{"_route_=$1", "location ~* ^/(?:system|storage|vendor)/"}, ""},
	}
	for _, c := range cases {
		t.Run(c.preset, func(t *testing.T) {
			f := newSiteFixture(t)
			site := f.createSite(map[string]any{"domain": c.preset + ".example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": c.preset})
			if site.Preset != c.preset {
				t.Fatalf("preset = %q", site.Preset)
			}
			conf, ok := f.agent.File("/etc/nginx/monopanel/sites/" + c.preset + ".example.com.conf")
			if !ok {
				t.Fatal("no nginx config written")
			}
			for _, want := range c.want {
				if !strings.Contains(conf, want) {
					t.Errorf("%s preset missing %q\n%s", c.preset, want, conf)
				}
			}
			if c.absent != "" && strings.Contains(conf, c.absent) {
				t.Errorf("%s preset should not contain %q", c.preset, c.absent)
			}
			// Preset PHP values must reach the pool but stay overridable.
			pool, _ := f.agent.File("/etc/php/8.4/fpm/pool.d/" + c.preset + ".example.com.conf")
			if c.preset == "bitrix" && !strings.Contains(pool, "php_value[short_open_tag] = On") {
				t.Errorf("bitrix pool missing short_open_tag:\n%s", pool)
			}
			// Bitrix runs without open_basedir and with a large opcache; every
			// other preset keeps the confinement.
			if c.preset == "bitrix" && (strings.Contains(pool, "open_basedir") || !strings.Contains(pool, "php_value[opcache.max_accelerated_files] = 100000")) {
				t.Errorf("bitrix pool: open_basedir must be off and opcache sized:\n%s", pool)
			}
			// The secure-only session cookie appears with HTTPS only (see
			// TestBitrixSecureCookieFollowsTLS); this site is on HTTP.
			if c.preset == "bitrix" && strings.Contains(pool, "session.cookie_secure") {
				t.Errorf("bitrix pool on HTTP must not force a secure cookie:\n%s", pool)
			}
			if c.preset != "bitrix" && !strings.Contains(pool, "php_admin_value[open_basedir]") {
				t.Errorf("%s pool lost open_basedir:\n%s", c.preset, pool)
			}
			// Cron scripts of Bitrix open with <?: the CLI copy of the global
			// ini opens short tags, the pools of other sites close them.
			cli, _ := f.agent.File("/etc/php/8.4/cli/conf.d/99-monopanel.ini")
			if wantCLI := c.preset == "bitrix"; strings.Contains(cli, "short_open_tag = On") != wantCLI {
				t.Errorf("%s: CLI short_open_tag On = %v:\n%s", c.preset, !wantCLI, cli)
			}
			if _, ok := f.agent.File("/etc/php/8.4/fpm/conf.d/99-monopanel.ini"); ok {
				t.Error("site apply must not touch the FPM copy of the global ini")
			}
			if c.preset != "bitrix" && !strings.Contains(pool, "php_value[short_open_tag] = Off") {
				t.Errorf("%s pool must close short tags itself:\n%s", c.preset, pool)
			}
		})
	}
}

// A Bitrix site gets its pool sized from RAM when the preset arrives; a
// size set by hand stays.
func TestBitrixPoolSizedFromRAM(t *testing.T) {
	f := newSiteFixture(t)
	f.agent.MemTotalBytes = 4 << 30
	f.createSite(map[string]any{"domain": "bx.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "bitrix"})
	if pool, _ := f.agent.File("/etc/php/8.4/fpm/pool.d/bx.example.com.conf"); !strings.Contains(pool, "pm.max_children = 16") {
		t.Errorf("пул bitrix на 4 ГБ:\n%s", pool)
	}
	f.createSite(map[string]any{"domain": "wp.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/wp.example.com", map[string]any{"preset": "bitrix"}, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	if site, _ := f.db.GetSiteByDomain(f.ctx, "wp.example.com"); site.FPMMaxChildren != 16 {
		t.Errorf("смена пресета на bitrix: max_children %d", site.FPMMaxChildren)
	}
	f.createSite(map[string]any{"domain": "own.example.com", "user": "alex", "php_version": "8.4", "ssl": "none", "preset": "bitrix", "fpm_max_children": 5})
	if site, _ := f.db.GetSiteByDomain(f.ctx, "own.example.com"); site.FPMMaxChildren != 5 {
		t.Errorf("заданный вручную размер: %d", site.FPMMaxChildren)
	}
}

func TestBitrixMaxChildren(t *testing.T) {
	for ram, want := range map[int]int{1024: 8, 2048: 8, 4096: 16, 8192: 32, 65536: 48} {
		if got := bitrixMaxChildren(ram); got != want {
			t.Errorf("%d MB: %d, want %d", ram, got, want)
		}
	}
}

func TestSitePresetOverriddenByPHPIni(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{
		"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none",
		"preset": "bitrix", "php_ini": map[string]string{"memory_limit": "1024M"},
	})
	pool, _ := f.agent.File("/etc/php/8.4/fpm/pool.d/shop.example.com.conf")
	if !strings.Contains(pool, "php_value[memory_limit] = 1024M") {
		t.Errorf("site php_ini must win over the preset:\n%s", pool)
	}
	if strings.Contains(pool, "php_value[memory_limit] = 512M") {
		t.Error("preset value still present after override")
	}
}

func TestSiteAllowFromAndValidation(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{
		"domain": "closed.example.com", "user": "alex", "php_version": "8.4", "ssl": "none",
		"allow_from": []string{"203.0.113.0/24", "198.51.100.7"},
	})
	if len(site.AllowFrom) != 2 {
		t.Fatalf("allow_from = %v", site.AllowFrom)
	}
	conf, _ := f.agent.File("/etc/nginx/monopanel/sites/closed.example.com.conf")
	for _, want := range []string{"allow 203.0.113.0/24;", "allow 198.51.100.7;", "deny  all;"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	// ACME must stay reachable even for a restricted site.
	if !strings.Contains(conf, "include monopanel/snippets/acme.conf;") {
		t.Error("acme snippet dropped for a restricted site")
	}

	// Garbage is rejected before anything is written.
	f.call(http.MethodPost, "/sites", map[string]any{
		"domain": "bad.example.com", "user": "alex", "php_version": "8.4", "allow_from": []string{"not-an-ip"},
	}, http.StatusUnprocessableEntity, nil)
}

func TestSiteRejectsBadInput(t *testing.T) {
	f := newSiteFixture(t)
	cases := []struct {
		name string
		body map[string]any
	}{
		{"unknown php", map[string]any{"domain": "a.example.com", "user": "alex", "php_version": "7.2"}},
		{"unknown owner", map[string]any{"domain": "b.example.com", "user": "nobody", "php_version": "8.4"}},
		{"proxy without backend", map[string]any{"domain": "c.example.com", "user": "alex", "mode": "proxy"}},
		{"proxy to public ip", map[string]any{"domain": "d.example.com", "user": "alex", "mode": "proxy", "backend": "http://8.8.8.8:80"}},
		{"php_ini not allow-listed", map[string]any{"domain": "e.example.com", "user": "alex", "php_version": "8.4", "php_ini": map[string]string{"disable_functions": ""}}},
		{"docroot escape", map[string]any{"domain": "f.example.com", "user": "alex", "php_version": "8.4", "docroot": "../../etc"}},
		{"unknown preset", map[string]any{"domain": "g.example.com", "user": "alex", "php_version": "8.4", "preset": "drupal"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.call(http.MethodPost, "/sites", c.body, http.StatusUnprocessableEntity, nil)
			if _, err := f.db.GetSiteByDomain(f.ctx, c.body["domain"].(string)); err == nil {
				t.Error("invalid site was stored")
			}
		})
	}
}

func TestSiteSuspendAndDelete(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "temp.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})

	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/"+site.Domain+"/suspend", nil, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	conf, _ := f.agent.File("/etc/nginx/monopanel/sites/temp.example.com.conf")
	if !strings.Contains(conf, "return 503") {
		t.Errorf("suspended site should serve 503:\n%s", conf)
	}
	if s, _ := f.db.GetSiteByDomain(f.ctx, site.Domain); s.Status != store.SiteSuspended {
		t.Errorf("status = %s", s.Status)
	}

	f.call(http.MethodDelete, "/sites/"+site.Domain+"?purge=true", nil, http.StatusAccepted, &out)
	f.waitJob(out.JobID)
	if _, err := f.db.GetSiteByDomain(f.ctx, site.Domain); err == nil {
		t.Error("site row survived delete")
	}
	removed := strings.Join(f.agent.Removed(), " ")
	for _, want := range []string{"/etc/nginx/monopanel/sites/temp.example.com.conf", "/var/www/alex/data/www/temp.example.com"} {
		if !strings.Contains(removed, want) {
			t.Errorf("delete did not remove %s (removed: %s)", want, removed)
		}
	}
}

func TestSiteCustomNginxValidatedAndRolledBack(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "custom.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})

	var got map[string]any
	f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": "add_header X-Test 1 always;"}, http.StatusOK, &got)
	custom, ok := f.agent.File("/etc/nginx/monopanel/sites/custom.example.com.d/custom.conf")
	if !ok || !strings.Contains(custom, "X-Test") {
		t.Fatalf("custom directives not written: %q", custom)
	}

	// A validator failure must surface as 422, not a 500.
	f.agent.Fail["/v1/config/apply"] = "nginx: [emerg] unknown directive"
	var msg struct {
		Detail string `json:"detail"`
	}
	f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": "nonsense;"}, http.StatusUnprocessableEntity, &msg)
	if !strings.Contains(msg.Detail, "nginx rejected the configuration") {
		t.Fatalf("nginx -t's refusal: %q", msg.Detail)
	}
	// The agent's own content check refuses before nginx sees anything, and
	// the answer says so rather than blaming nginx.
	f.agent.Fail["/v1/config/apply"] = `nginx directive "fastcgi_pass" is not allowed`
	if f.agent.FailStatus == nil {
		f.agent.FailStatus = map[string]int{}
	}
	f.agent.FailStatus["/v1/config/apply"] = http.StatusForbidden
	f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": "fastcgi_pass unix:/run/php/x.sock;"}, http.StatusUnprocessableEntity, &msg)
	if !strings.Contains(msg.Detail, "the panel does not take these directives") || strings.Contains(msg.Detail, "nginx rejected") {
		t.Fatalf("the content check's refusal: %q", msg.Detail)
	}
	delete(f.agent.Fail, "/v1/config/apply")
	delete(f.agent.FailStatus, "/v1/config/apply")
}

// nginx -t passes directives whose reload nginx's master does not take — a
// listen on a port another program holds (nginx -t binds none) — and the
// agent says so after the file is written ("files applied but …"). The
// previous version goes back with a reload of its own, and the answer says
// "restored" only when it is: told so, an administrator leaves directives
// alone that nginx refuses, every later reload of nginx is refused, and its
// next start fails. The same for a removal of the directives.
func TestSiteCustomNginxReloadRefused(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "custom.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	customPath := "/etc/nginx/monopanel/sites/custom.example.com.d/custom.conf"
	kept := agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"
	// refuse has the master refuse every reload while the file holds bad,
	// and take the others; always, every reload.
	refuse := func(bad string, always bool) {
		f.agent.SetBefore(func(p string, body []byte) {
			if p != "/v1/config/apply" && p != "/v1/paths/remove" {
				return
			}
			f.agent.SetRestartFails("nginx.service", "")
			if always || (p == "/v1/config/apply" && bad != "" && strings.Contains(string(body), bad)) || (p == "/v1/paths/remove" && bad == "") {
				f.agent.SetRestartFails("nginx.service", kept)
			}
		})
	}
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	put := func(custom string) string {
		t.Helper()
		var msg struct {
			Detail string `json:"detail"`
		}
		f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": custom}, http.StatusUnprocessableEntity, &msg)
		return msg.Detail
	}
	file := func() string {
		got, _ := f.agent.File(customPath)
		return got
	}

	// No directives before: the file goes again, and nginx takes that.
	refuse("listen 3000;", false)
	if got := put("listen 3000;"); !strings.HasPrefix(got, "nginx did not take the configuration on reload, although nginx -t passed (previous version restored") || !strings.Contains(got, agent.NginxKeptConfig) {
		t.Errorf("answer: %q", got)
	}
	if got := file(); got != "" || !slices.Contains(f.agent.Removed(), customPath) {
		t.Errorf("the directives stay: %q", got)
	}

	// The master refuses the removal's reload as well: the file is gone,
	// and the answer says that nginx did not take that either.
	refuse("", true)
	if got := put("listen 3000;"); !strings.Contains(got, "; the previous version is back in place, but nginx did not take that reload either") || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	if got := file(); got != "" {
		t.Errorf("the directives stay: %q", got)
	}

	// The previous version cannot be put back: the answer says the new
	// directives are in place.
	refuse("listen 3000;", false)
	f.agent.Fail["/v1/paths/remove"] = "remove: input/output error"
	if got := put("listen 3000;"); !strings.Contains(got, ", and putting the previous version back failed: the new directives are still in place") || strings.Contains(got, "restored") {
		t.Errorf("answer: %q", got)
	}
	if got := file(); got != "listen 3000;\n" {
		t.Errorf("the file: %q", got)
	}
	delete(f.agent.Fail, "/v1/paths/remove")

	// Directives before: they go back.
	f.hostFiles(map[string][]byte{customPath: []byte("add_header X-Old 1 always;\n")})
	refuse("listen 3000;", false)
	if got := put("listen 3000;"); !strings.Contains(got, "(previous version restored") {
		t.Errorf("answer: %q", got)
	}
	if got := file(); got != "add_header X-Old 1 always;\n" {
		t.Errorf("the file: %q", got)
	}

	// Their removal whose reload the master refuses: they go back.
	refuse("", false)
	if got := put(""); !strings.HasPrefix(got, "nginx did not take the configuration without the directives (previous version restored") {
		t.Errorf("answer: %q", got)
	}
	if got := file(); got != "add_header X-Old 1 always;\n" {
		t.Errorf("the file after the removal: %q", got)
	}
	// … and when they cannot go back, the answer says they are gone.
	refuse("", false)
	f.agent.Fail["/v1/config/apply"] = "write: no space left on device"
	if got := put(""); !strings.Contains(got, ", and putting the previous version back failed: the directives stay removed") {
		t.Errorf("answer: %q", got)
	}
	delete(f.agent.Fail, "/v1/config/apply")
	// A removal refused before anything went is the agent's answer alone.
	f.agent.SetBefore(nil)
	f.agent.Fail["/v1/paths/remove"] = "remove: operation not permitted"
	if got := put(""); got != "remove: operation not permitted: remove: operation not permitted" {
		t.Errorf("answer: %q", got)
	}
	delete(f.agent.Fail, "/v1/paths/remove")
}

// Directives the panel cannot read — written by hand as root with umask
// 077 — are what it would put back when nginx does not take a change: it
// changes nothing then and says why (502), rather than "restore" them as
// an empty file, which would remove them.
func TestSiteCustomNginxUnreadable(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "custom.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	customPath := "/etc/nginx/monopanel/sites/custom.example.com.d/custom.conf"
	// A directory where the file is: it cannot be read.
	f.hostFiles(map[string][]byte{customPath + "/x": []byte("x")})
	sets, removed := len(f.agent.ConfigSets()), len(f.agent.Removed())
	for _, custom := range []string{"listen 3000;", ""} {
		var msg struct {
			Detail string `json:"detail"`
		}
		f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": custom}, http.StatusBadGateway, &msg)
		if !strings.HasPrefix(msg.Detail, "the directives were not changed: the panel cannot read "+customPath+", which it would put back if nginx did not take the change: ") {
			t.Errorf("%q: answer %q", custom, msg.Detail)
		}
	}
	if len(f.agent.ConfigSets()) != sets || len(f.agent.Removed()) != removed {
		t.Errorf("written or removed: %+v %v", f.agent.ConfigSets()[sets:], f.agent.Removed()[removed:])
	}
}

// A client that leaves while nginx is waited for — a page reloaded, a tab
// closed, Ctrl-C in the 15 s and more a refused reload takes — leaves no
// directives in place that the master refuses: the write and the putting
// back of the previous version run to their end on a context of their own,
// for a write and for a removal alike.
func TestSiteCustomNginxClientGone(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "custom.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	customPath := "/etc/nginx/monopanel/sites/custom.example.com.d/custom.conf"
	kept := agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"
	t.Cleanup(func() { f.agent.SetBefore(nil) })
	// gone sends the PUT and leaves inside the agent's call that refused
	// matches (a config/apply with it in the body; "" a paths/remove): the
	// master refuses that reload and takes every other.
	gone := func(custom, refused string) {
		t.Helper()
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		f.agent.SetBefore(func(p string, body []byte) {
			f.agent.SetRestartFails("nginx.service", "")
			if (p == "/v1/config/apply" && refused != "" && strings.Contains(string(body), refused)) || (p == "/v1/paths/remove" && refused == "") {
				f.agent.SetRestartFails("nginx.service", kept)
				cancel()
				time.Sleep(200 * time.Millisecond)
			}
		})
		raw, err := json.Marshal(map[string]any{"custom": custom})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, f.ts.URL+"/api/v1/sites/"+site.Domain+"/nginx", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(f.cookie)
		if res, err := http.DefaultClient.Do(req); err == nil {
			res.Body.Close()
		}
	}
	// settled waits for the handler, which goes on without the client, to
	// put the previous version back (a removal of the file, or a write of
	// it), and says what the file holds then.
	settled := func(back func() bool) string {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !back(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the previous version was not put back")
			}
		}
		got, _ := f.agent.File(customPath)
		return got
	}

	gone("listen 3000;", "listen 3000;")
	if got := settled(func() bool { return slices.Contains(f.agent.Removed(), customPath) }); got != "" {
		t.Errorf("the directives stay: %q", got)
	}

	// Directives before, and their removal is refused: they go back. The
	// panel reads them from the host; the agent holds them too.
	old := "add_header X-Old 1 always;\n"
	f.hostFiles(map[string][]byte{customPath: []byte(old)})
	if _, err := f.s.agent.ApplyConfigSet(f.ctx, &agent.ApplyConfigSetRequest{Files: []agent.FileSpec{{Path: customPath, Content: old, Mode: 0o644}}}); err != nil {
		t.Fatal(err)
	}
	gone("", "")
	restored := func() bool {
		for _, set := range f.agent.ConfigSets() {
			if len(set.Files) == 1 && set.Files[0].Path == customPath && set.Origin == "site:custom.example.com:custom:restore" {
				return true
			}
		}
		return false
	}
	if got := settled(restored); got != old {
		t.Errorf("the directives after the removal: %q", got)
	}
}

// A write of a site's directives the agent gave no answer to — it ran out
// of time, or the agent went away in the middle — may have changed the file
// or not: the answer says that, and never "previous version restored". The
// same for a putting back that got no answer.
func TestSiteCustomNginxNoAnswer(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "custom.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	customPath := "/etc/nginx/monopanel/sites/custom.example.com.d/custom.conf"
	kept := agent.NginxKeptConfig + ": no new worker within 15s of the reload; nginx's error log says why"
	shortenNginxRequest(t, 300*time.Millisecond)
	release := make(chan struct{})
	// hold keeps the agent's call that matches until the test ends (5 s at
	// most): far beyond the bound of the write.
	hold := func(match func(p string, body []byte) bool) {
		f.agent.SetBefore(func(p string, body []byte) {
			f.agent.SetRestartFails("nginx.service", "")
			if p == "/v1/config/apply" && strings.Contains(string(body), "listen 3000;") {
				f.agent.SetRestartFails("nginx.service", kept)
			}
			if match(p, body) {
				select {
				case <-release:
				case <-time.After(5 * time.Second):
				}
			}
		})
	}
	t.Cleanup(func() { close(release); f.agent.SetBefore(nil) })
	var msg struct {
		Detail string `json:"detail"`
	}

	hold(func(p string, body []byte) bool {
		return p == "/v1/config/apply" && strings.Contains(string(body), "listen 3000;")
	})
	f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": "listen 3000;"}, http.StatusBadGateway, &msg)
	if !strings.HasPrefix(msg.Detail, "the agent gave no answer to the write of the directives (agent call /v1/config/apply timed out") || strings.Contains(msg.Detail, "restored") {
		t.Errorf("answer: %q", msg.Detail)
	}
	if slices.Contains(f.agent.Removed(), customPath) {
		t.Errorf("put back blindly: %v", f.agent.Removed())
	}

	// The write is refused on reload, and the putting back gets no answer.
	hold(func(p string, _ []byte) bool { return p == "/v1/paths/remove" })
	f.call(http.MethodPut, "/sites/"+site.Domain+"/nginx", map[string]any{"custom": "listen 3000;"}, http.StatusUnprocessableEntity, &msg)
	if !strings.Contains(msg.Detail, ", and the agent gave no answer to putting the previous version back: which version the file holds now is not known") ||
		strings.Contains(msg.Detail, "restored") || strings.Contains(msg.Detail, "still in place") {
		t.Errorf("answer: %q", msg.Detail)
	}
}

// Смена ветки PHP: пул старой версии удаляется, и её мастер перезапускается
// раньше, чем занимает сокет новый — иначе новый не стартует.
func TestSitePHPSwitchReleasesOldPoolFirst(t *testing.T) {
	f := newSiteFixture(t)
	if err := f.db.UpsertPHPVersion(f.ctx, &store.PHPVersion{Version: "8.3", Source: "sury", Status: store.PHPInstalled}); err != nil {
		t.Fatal(err)
	}
	site := f.createSite(map[string]any{"domain": "switch.example.com", "user": "alex", "php_version": "8.3", "ssl": "none"})
	if site.PHPVersion != "8.3" {
		t.Fatalf("создан на %s", site.PHPVersion)
	}
	// Reset() стёр бы и файлы, которые фейковый агент «записал» при создании,
	// и тогда пул 8.3 не считался бы существующим — смотрим по срезу вызовов.
	base := len(f.agent.Calls())

	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPatch, "/sites/switch.example.com", map[string]any{"php_version": "8.4"}, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("переключение: %s %s", job.Status, job.Error)
	}

	// Порядок: сначала удаление пула 8.3 и перезапуск его мастера, потом
	// запись нового пула и перезапуск 8.4.
	removeAt, oldReloadAt, applyAt := -1, -1, -1
	for i, c := range f.agent.Calls()[base:] {
		body := string(c.Body)
		switch {
		case c.Path == "/v1/paths/remove" && strings.Contains(body, "/etc/php/8.3/fpm/pool.d/switch.example.com.conf"):
			removeAt = i
		case c.Path == "/v1/service" && strings.Contains(body, "php8.3-fpm.service"):
			oldReloadAt = i
		case c.Path == "/v1/config/apply" && strings.Contains(body, "/etc/php/8.4/fpm/pool.d/switch.example.com.conf"):
			applyAt = i
		}
	}
	if removeAt < 0 || oldReloadAt < 0 || applyAt < 0 {
		t.Fatalf("шаги не найдены: remove=%d reload=%d apply=%d", removeAt, oldReloadAt, applyAt)
	}
	if !(removeAt < oldReloadAt && oldReloadAt < applyAt) {
		t.Fatalf("новый пул применён до освобождения сокета: remove=%d reload=%d apply=%d", removeAt, oldReloadAt, applyAt)
	}
}

func TestSitePHPEndpointReportsSources(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{
		"domain": "php.example.com", "user": "alex", "php_version": "8.4", "ssl": "none",
		"preset": "wordpress", "php_ini": map[string]string{"max_execution_time": "45"},
	})
	var out struct {
		Version string `json:"version"`
		Values  []struct {
			Key, Value, Source string
		} `json:"values"`
		Allowed []string `json:"allowed"`
	}
	f.call(http.MethodGet, "/sites/"+site.Domain+"/php", nil, http.StatusOK, &out)
	sources := map[string]struct{ value, source string }{}
	for _, v := range out.Values {
		sources[v.Key] = struct{ value, source string }{v.Value, v.Source}
	}
	if got := sources["max_execution_time"]; got.source != "site" || got.value != "45" {
		t.Errorf("max_execution_time = %+v, want site/45", got)
	}
	if got := sources["upload_max_filesize"]; got.source != "preset" || got.value != "128M" {
		t.Errorf("upload_max_filesize = %+v, want preset/128M", got)
	}
	if got := sources["display_errors"]; got.source != "default" {
		t.Errorf("display_errors source = %s, want default", got.source)
	}
	if len(out.Allowed) == 0 {
		t.Error("allowed keys not reported")
	}
}

func TestUserDeleteRemovesEverythingOwned(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "owned.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodDelete, "/users/alex?purge=true", nil, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("user.delete failed: %s", job.Error)
	}
	if _, err := f.db.GetUserByLogin(f.ctx, "alex"); err == nil {
		t.Error("user row survived")
	}
	if _, err := f.db.GetSiteByDomain(f.ctx, "owned.example.com"); err == nil {
		t.Error("site of a deleted user survived")
	}
	if !f.agent.Called("/v1/user/remove") {
		t.Error("unix account was not removed")
	}
	if !strings.Contains(strings.Join(f.agent.Removed(), " "), "/etc/nginx/monopanel/sites/owned.example.com.conf") {
		t.Error("site configuration of a deleted user was left behind")
	}
}

// The mail of an account's domains lives under mailBase, not in its home: the
// removal takes it without purge as well, and its last line counts the mail
// domains beside the sites and databases, as the web UI's dialog and mp user
// rm now say.
func TestUserDeleteWithoutPurgeTakesTheMailAndSaysSo(t *testing.T) {
	f := newSiteFixture(t)
	owner, err := f.db.GetUserByLogin(f.ctx, "alex")
	if err != nil {
		t.Fatal(err)
	}
	domain := &store.MailDomain{UserID: owner.ID, Name: "owned.example.net", Active: true}
	if err := f.db.CreateMailDomain(f.ctx, domain); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateMailbox(f.ctx, &store.Mailbox{DomainID: domain.ID, LocalPart: "box", Address: "box@owned.example.net", Active: true}); err != nil {
		t.Fatal(err)
	}

	var ref struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodDelete, "/users/alex", nil, http.StatusAccepted, &ref)
	job := f.waitJob(ref.JobID)
	if job.Status != store.JobDone {
		t.Fatalf("user.delete failed: %s", job.Error)
	}
	if want := "user alex deleted (0 sites, 0 databases, 1 mail domains, 0 apps)"; job.Message != want {
		t.Errorf("last line %q, want %q", job.Message, want)
	}
	removed := strings.Join(f.agent.Removed(), " ")
	for _, p := range []string{mailBase + "/owned.example.net", dkimDir + "/keys/owned.example.net"} {
		if !strings.Contains(removed, p) {
			t.Errorf("%s stays after the account went without purge (removed: %s)", p, removed)
		}
	}
	if _, err := f.db.GetMailDomain(f.ctx, "owned.example.net"); err == nil {
		t.Error("the mail domain row survived its account")
	}
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/user/remove" && strings.Contains(string(c.Body), `"remove_home":true`) {
			t.Errorf("a removal without purge took the home: %s", c.Body)
		}
	}
}

func TestUserDeleteRefusesSelfAndLastAdmin(t *testing.T) {
	f := newSiteFixture(t)
	f.call(http.MethodDelete, "/users/admin", nil, http.StatusUnprocessableEntity, nil)
	if _, err := f.db.GetUserByLogin(f.ctx, "admin"); err != nil {
		t.Fatal("admin must survive a refused delete")
	}
}

func TestPresetsEndpoint(t *testing.T) {
	f := newSiteFixture(t)
	var out []struct{ ID, Name, Description string }
	f.call(http.MethodGet, "/sites/presets", nil, http.StatusOK, &out)
	ids := map[string]bool{}
	for _, p := range out {
		ids[p.ID] = true
		if p.Name == "" || p.Description == "" {
			t.Errorf("preset %q has no name or description", p.ID)
		}
	}
	for _, want := range []string{"", "wordpress", "joomla", "bitrix", "opencart"} {
		if !ids[want] {
			t.Errorf("preset %q missing", want)
		}
	}
}

// call performs an authenticated request against the API and checks the status.
func (f *siteFixture) call(method, path string, body any, wantStatus int, out any) {
	f.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(f.ctx, method, f.ts.URL+"/api/v1"+path, rdr)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != wantStatus {
		f.t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.StatusCode, wantStatus, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			f.t.Fatalf("%s %s: decode %v: %s", method, path, err, raw)
		}
	}
}

// The Bitrix preset sets session.cookie_secure only once the site serves
// HTTPS: a secure-only cookie on an HTTP site would never come back.
func TestBitrixSecureCookieFollowsTLS(t *testing.T) {
	f := newSiteFixture(t)
	later := time.Now().Add(60 * 24 * time.Hour)
	if err := f.db.UpsertCertificate(f.ctx, &store.Certificate{Name: "shop.example.com", Names: []string{"shop.example.com"}, Kind: store.CertKindACME, Status: store.CertValid,
		CertPath: "/var/lib/monopanel/certs/shop.example.com/fullchain.pem", KeyPath: "/var/lib/monopanel/certs/shop.example.com/privkey.pem", NotAfter: &later}); err != nil {
		t.Fatal(err)
	}
	site := f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "auto", "preset": "bitrix"})
	if site.CertificateID == nil {
		t.Fatalf("site did not pick the certificate up: %+v", site)
	}
	pool, _ := f.agent.File("/etc/php/8.4/fpm/pool.d/shop.example.com.conf")
	if !strings.Contains(pool, "php_value[session.cookie_secure] = On") {
		t.Fatalf("bitrix pool with HTTPS must set session.cookie_secure:\n%s", pool)
	}
}

// site fix puts a hand-reshaped tree back: directories and ACLs as on
// creation, the client as owner of the whole site root, and on SELinux hosts
// the labels the policy expects.
func TestSiteFixRestoresOwnerACLsAndLabels(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "fix.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	before := len(f.agent.Calls())
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodPost, "/sites/"+site.Domain+"/fix", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("fix: %s %s", job.Status, job.Error)
	}
	root := "/var/www/alex/data/www/fix.example.com"
	chown, acl, relabel := false, false, false
	for _, c := range f.agent.Calls()[before:] {
		body := string(c.Body)
		switch {
		case c.Path == "/v1/chown" && strings.Contains(body, root) && strings.Contains(body, `"recursive":true`) && strings.Contains(body, `"owner":"alex"`):
			chown = true
		case c.Path == "/v1/acl/site" && strings.Contains(body, root) && strings.Contains(body, `"group":"monopanel-web"`):
			acl = true
		case c.Path == "/v1/tool" && strings.Contains(body, "restorecon"):
			relabel = true
		}
	}
	if !chown || !acl {
		t.Fatalf("fix must chown the site root and reapply the web ACL: chown=%v acl=%v", chown, acl)
	}
	if relabel {
		t.Fatal("no SELinux on Debian: nothing to relabel")
	}
}

// On an EL host relabel calls restorecon through the agent, recursively.
func TestRelabelOnEL(t *testing.T) {
	withOSRelease(t, "ID=almalinux\nVERSION_ID=9.6\nID_LIKE=\"rhel centos fedora\"\n")
	f := newSiteFixture(t)
	f.s.relabel(f.ctx, nil, "/var/www/alice/data", true)
	found := false
	for _, c := range f.agent.Calls() {
		if c.Path == "/v1/tool" && strings.Contains(string(c.Body), `"restorecon"`) && strings.Contains(string(c.Body), `"-R"`) && strings.Contains(string(c.Body), "/var/www/alice/data") {
			found = true
		}
	}
	if !found {
		t.Fatalf("restorecon -R expected: %v", f.agent.Tools())
	}
}

// A site's removal with --purge takes its logs along, as an account's purge
// does; without, the job says where they stay.
func TestSiteDeleteTakesItsLogsWithPurge(t *testing.T) {
	f := newSiteFixture(t)
	f.createSite(map[string]any{"domain": "kept.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.createSite(map[string]any{"domain": "gone.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	f.deleteSite("kept.example.com")
	if log := f.lastJobLog("site.delete"); !strings.Contains(log, "site logs, if any, kept in /var/log/monopanel/sites/alex (kept.example.com.*.log)") {
		t.Errorf("without purge:\n%s", log)
	}
	var out struct {
		JobID int64 `json:"job_id"`
	}
	f.call(http.MethodDelete, "/sites/gone.example.com?purge=true", nil, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobDone {
		t.Fatalf("purge: %s %s", job.Status, job.Error)
	}
	if got := f.agent.SiteLogsRemoved(); len(got) != 1 || got[0] != "alex/gone.example.com" {
		t.Errorf("removed %v", got)
	}
	if log := f.lastJobLog("site.delete"); !strings.Contains(log, "site logs removed from /var/log/monopanel/sites/alex: gone.example.com.access.log, gone.example.com.error.log") {
		t.Errorf("with purge:\n%s", log)
	}
}
