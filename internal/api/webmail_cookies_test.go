package api

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"monopanel/internal/apitypes"
	"monopanel/internal/render"
	"monopanel/internal/store"
)

// cookiesOf checks that every pass of a server block to PHP hands on the
// webmail's cookies alone — Roundcube's and more, in that order — and that
// nothing else is left of a filter.
func cookiesOf(t *testing.T, name, block, variable string, more ...string) {
	t.Helper()
	f := render.CookieFilter{Var: variable, Names: append([]string{"roundcube_sessid", "roundcube_sessauth"}, more...)}
	passes := strings.Count(block, "fastcgi_pass ") + strings.Count(block, "include monopanel/apache/")
	uses := strings.Count(block, "fastcgi_param HTTP_COOKIE $"+variable+" if_not_empty;") + strings.Count(block, "proxy_set_header Cookie $"+variable+";")
	if passes == 0 || uses != passes || strings.Count(block, "HTTP_COOKIE")+strings.Count(block, "set_header Cookie") != uses {
		t.Errorf("%s: %d times to PHP, %d with the webmail's cookies:\n%s", name, passes, uses, block)
	}
	if !strings.Contains(block, f.Maps()) || strings.Count(block, "map $http_cookie ") != len(f.Names)+1 {
		t.Errorf("%s: not the maps of %v:\n%s", name, f.Names, block)
	}
}

// filtersCookies tells whether a server block keeps cookies back at all.
func filtersCookies(block string) bool {
	return strings.Contains(block, "http_cookie") || strings.Contains(block, "HTTP_COOKIE") || strings.Contains(block, "proxy_set_header Cookie")
}

// Whatever else a browser sends to the webmail's host names — the panel's
// session, phpMyAdmin's, another site's — its PHP, which runs in a hosting
// account's pool, gets Roundcube's cookies alone: on its port and at the
// address of its site. Another site keeps every cookie of its own.
func TestWebmailGetsItsOwnCookiesAlone(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	f.createSite(map[string]any{"domain": "shop.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	port, _ := f.agent.File(f.s.webmailConfPath())
	cookiesOf(t, "the port", port, "monopanel_webmail_cookie")
	site, _ := f.agent.File(siteBlockPath("webmail.example.com"))
	cookiesOf(t, "the site", site, "monopanel_webmail_site_cookie")
	if shop, _ := f.agent.File(siteBlockPath("shop.example.com")); shop == "" || filtersCookies(shop) {
		t.Errorf("another site's cookies are filtered:\n%s", shop)
	}
	// Written as this version renders it: nothing for the doctor to name.
	w, err := f.db.GetSiteByDomain(f.ctx, "webmail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := f.db.GetUserByID(f.ctx, w.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := f.s.siteDrift(f.ctx, w, owner); err != nil || d.any() {
		t.Errorf("the webmail's site differs from its templates: %+v %v", d, err)
	}

	// A webmail that moves on leaves an ordinary site behind.
	if job := f.webmailJob(map[string]any{"domain": "post.example.com", "user": "alex"}); job.Status != store.JobDone {
		t.Fatalf("the move: %s %s\n%s", job.Status, job.Error, job.Log)
	}
	f.settle()
	if left, _ := f.agent.File(siteBlockPath("webmail.example.com")); left == "" || filtersCookies(left) {
		t.Errorf("the former site's block:\n%s", left)
	}
	site, _ = f.agent.File(siteBlockPath("post.example.com"))
	cookiesOf(t, "the new site", site, "monopanel_webmail_site_cookie")
}

// In Apache mode the account's Apache gets them, in the header nginx sends it.
func TestWebmailInApacheModeGetsItsOwnCookiesAlone(t *testing.T) {
	f := newApacheFixture(t)
	site := f.createSite(map[string]any{"domain": "webmail.example.com", "user": "alex", "php_version": "8.4", "mode": "apache", "ssl": "none"})
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.example.com", Webmail: site.Domain}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.applyWebmailSite(f.ctx, site.Domain, "admin"); err != nil {
		t.Fatal(err)
	}
	f.settle()
	block, _ := f.agent.File(siteBlockPath(site.Domain))
	cookiesOf(t, "in Apache mode", block, "monopanel_webmail_site_cookie")
	if !strings.Contains(block, "        include monopanel/apache/alex.conf;\n        proxy_set_header Cookie $monopanel_webmail_site_cookie;\n        proxy_pass http://127.") {
		t.Errorf("the header is not next to the pass:\n%s", block)
	}
}

// A cookie of a plugin an administrator added passes once the settings name
// it, on the port at once and at the site's address with the site's apply;
// the panel's and phpMyAdmin's never do.
func TestWebmailCookieSetting(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	applies := func() int {
		f.settle()
		list, err := f.db.ListJobsFiltered(f.ctx, store.JobFilter{Type: "site.apply", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	before := applies()
	var st apitypes.MailStatus
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_cookies": []string{" _pt ", "roundcube_sessid", "_pt", "rcube-x"}}, http.StatusOK, &st)
	if want := []string{"_pt", "rcube-x"}; !slices.Equal(st.WebmailCookies, want) {
		t.Fatalf("the settings name %q, want %q", st.WebmailCookies, want)
	}
	if n := applies(); n != before+1 {
		t.Errorf("%d applies of the site, want one", n-before)
	}
	both := func(more ...string) {
		t.Helper()
		port, _ := f.agent.File(f.s.webmailConfPath())
		cookiesOf(t, "the port", port, "monopanel_webmail_cookie", more...)
		site, _ := f.agent.File(siteBlockPath("webmail.example.com"))
		cookiesOf(t, "the site", site, "monopanel_webmail_site_cookie", more...)
	}
	both("_pt", "rcube-x")

	// The form of the web UI sends the list with every change: the same one
	// applies no site, and a change without it keeps it.
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_cookies": []string{"_pt", "rcube-x"}, "max_size_mb": 30}, http.StatusOK, nil)
	f.call(http.MethodPut, "/mail/settings", map[string]any{"max_size_mb": 25}, http.StatusOK, nil)
	if n := applies(); n != before+1 {
		t.Errorf("a change of something else applied the site: %d", n-before)
	}
	both("_pt", "rcube-x")

	for _, name := range []string{"mp_session", "__Host-mp_session", "MonoPanelSignon", "phpMyAdmin_https", "pmaAuth-1", "pmaUser-1_https", "PMA_lang", "a;b", `a"`, "a b", "$x"} {
		var fail struct {
			Detail string `json:"detail"`
		}
		f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_cookies": []string{name}, "max_size_mb": 77}, http.StatusUnprocessableEntity, &fail)
		if !strings.Contains(fail.Detail, "cookie") {
			t.Errorf("%q: %s", name, fail.Detail)
		}
	}
	many := make([]string, maxWebmailCookies+1)
	for i := range many {
		many[i] = fmt.Sprintf("plugin%d", i)
	}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_cookies": many, "max_size_mb": 77}, http.StatusUnprocessableEntity, nil)
	if c := f.s.loadMailConfig(f.ctx); c.MaxSizeMB != 25 || !slices.Equal(c.WebmailCookies, []string{"_pt", "rcube-x"}) {
		t.Errorf("a refused change left %+v", c)
	}

	st = apitypes.MailStatus{}
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_cookies": []string{}}, http.StatusOK, &st)
	applies()
	if len(st.WebmailCookies) != 0 {
		t.Errorf("an empty list leaves %q", st.WebmailCookies)
	}
	both()
}

// webmailBlock0917 is what 0.9.17 wrote for the webmail's port: every cookie
// but the panel's went to PHP.
const webmailBlock0917 = `# Generated by MonoPanel — webmail on its own port. Do not edit: changes will be overwritten.
map $http_cookie $monopanel_webmail_cookie {
    default $http_cookie;
    "~(?:^|;\s*)mp_session=.*;\s*mp_session=" "";
    "~^(?<monopanel_wm_ck_a>.*?)(?:^|;\s*)mp_session=[^;]*(?<monopanel_wm_ck_b>.*)$" "$monopanel_wm_ck_a$monopanel_wm_ck_b";
}

server {
    listen 127.0.0.1:2096 ssl;
    disable_symlinks if_not_owner from=/var/www/alex;
    location ~ \.php$ {
        try_files $uri =404;
        fastcgi_pass unix:/run/monopanel/php/webmail.example.com.sock;
        include monopanel/snippets/fastcgi.conf;
        fastcgi_param HTTP_COOKIE $monopanel_webmail_cookie if_not_empty;
    }
}
`

// The first start of this version brings the filter into the blocks an
// earlier one wrote: the port's, which no site's apply renders, and the
// site's — one whose last apply failed, and which is not applied, too.
func TestFirstStartFiltersTheWebmailsCookies(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "webmail.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	older, _ := f.agent.File(siteBlockPath(site.Domain))
	if older == "" || filtersCookies(older) {
		t.Fatalf("not an earlier version's block:\n%s", older)
	}
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.example.com", Webmail: site.Domain, WebmailPort: 2096}); err != nil {
		t.Fatal(err)
	}
	// The mail configuration was applied: no render of it follows the jobs
	// (followMailHostname), and writes the port's block as well.
	for k, v := range map[string]string{settingMailHostnameLocal: "yes", settingMailLocalGuard: mailLocalGuard} {
		if err := f.db.SetSetting(f.ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	conf := f.s.webmailConfPath()
	f.hostFiles(map[string][]byte{conf: []byte(webmailBlock0917)})
	if job := f.firstStart(); job == nil || job.Status != store.JobDone {
		t.Fatalf("the refresh: %+v", job)
	}
	port, _ := f.agent.File(conf)
	cookiesOf(t, "the port", port, "monopanel_webmail_cookie")
	if !strings.Contains(port, "    listen 127.0.0.1:2096 ssl;\n    disable_symlinks if_not_owner from=/var/www/alex;\n    location ~ \\.php$ {\n        try_files $uri =404;\n") {
		t.Errorf("other lines of the port's block changed:\n%s", port)
	}
	block, _ := f.agent.File(siteBlockPath(site.Domain))
	cookiesOf(t, "the site", block, "monopanel_webmail_site_cookie")

	f.hostFiles(map[string][]byte{conf: []byte(port)})
	sets := len(f.agent.ConfigSets())
	if job := f.firstStart(); job != nil || len(f.agent.ConfigSets()) != sets {
		t.Errorf("up to date, and written again: %+v %+v", job, f.agent.ConfigSets()[sets:])
	}

	f.writeAsAgent(siteBlockPath(site.Domain), older)
	if err := f.db.SetSiteStatus(f.ctx, site.ID, store.SiteError, "nginx: broken"); err != nil {
		t.Fatal(err)
	}
	if job := f.firstStart(); job == nil || job.Status != store.JobDone {
		t.Fatalf("the refresh of the failed site: %+v", job)
	}
	if got, _ := f.agent.File(siteBlockPath(site.Domain)); got != block {
		t.Errorf("a site that is not applied:\n%s\nwant:\n%s", got, block)
	}
}

// The block that goes back when the running nginx does not take a new one is
// an earlier version's: the webmail's gets the filter all the same.
func TestReloadRefusedPutsBackTheWebmailsFilter(t *testing.T) {
	f := newSiteFixture(t)
	site := f.createSite(map[string]any{"domain": "webmail.example.com", "user": "alex", "php_version": "8.4", "ssl": "none"})
	if older, _ := f.agent.File(siteBlockPath(site.Domain)); older == "" || filtersCookies(older) {
		t.Fatalf("not an earlier version's block:\n%s", older)
	}
	if err := f.s.saveMailConfig(f.ctx, mailConfig{Installed: true, Hostname: "mail.example.com", Webmail: site.Domain}); err != nil {
		t.Fatal(err)
	}
	const refused = "client_max_body_size 7m;"
	f.refuseNginx(applying(refused))
	var out apitypes.JobRef
	f.call(http.MethodPatch, "/sites/"+site.Domain, map[string]any{"client_max_body": "7m"}, http.StatusAccepted, &out)
	if job := f.waitJob(out.JobID); job.Status != store.JobFailed {
		t.Fatalf("the change: %s", job.Status)
	}
	block, _ := f.agent.File(siteBlockPath(site.Domain))
	if strings.Contains(block, refused) {
		t.Errorf("the refused block stays:\n%s", block)
	}
	cookiesOf(t, "the block that went back", block, "monopanel_webmail_site_cookie")
}

// A template an administrator copied from 0.9.17 has that version's filter:
// what is written has this one's.
func TestWebmailOverrideNamesItsCookies(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	f.override("mail/webmail.conf.tmpl", "# the administrator's\n"+webmailBlock0917)
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	got, _ := f.agent.File(f.s.webmailConfPath())
	cookiesOf(t, "an override", got, "monopanel_webmail_cookie")
	if !strings.HasPrefix(got, "# the administrator's\n# Generated by MonoPanel — webmail on its own port.") {
		t.Errorf("the override's own lines:\n%s", got)
	}
}

// A webmail whose configuration names Roundcube's cookies otherwise goes on
// getting them after the update: the names join the settings once, before
// the server blocks are written. The panel's cookie does not, whatever the
// file says, and one that cannot be read is read again at the next start.
func TestOlderWebmailKeepsItsCookieNames(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	conf := installedWebmail(t, f, home, map[string]any{"port": 2096})
	const rel = "data/www/webmail.example.com/config/config.inc.php"
	start := func(conf string) []string {
		t.Helper()
		home.with(func(o *ownerSide) {
			if delete(o.files, rel); conf != "" {
				o.files[rel] = conf
			}
		})
		f.s.webmailKeepsItsCookies(f.ctx)
		return f.s.loadMailConfig(f.ctx).WebmailCookies
	}
	named := conf + "$config['session_name'] = 'corp_sess';\n$config[\"session_auth_name\"] = \"corp_auth\";\n// $config['session_name'] = 'not_this';\n$config['session_auth_name'] = 'mp_session';\n$config['session_name'] = 'a;b';\n"
	// The webmail job of this version has read the file it wrote.
	if got := start(named); len(got) != 0 {
		t.Fatalf("read again after a job of this version: %q", got)
	}
	if err := f.db.DeleteSetting(f.ctx, settingWebmailCookies); err != nil {
		t.Fatal(err)
	}
	log := f.logged()
	if got := start(""); len(got) != 0 || !strings.Contains(log.String(), "--webmail-cookies") {
		t.Fatalf("a file that cannot be read: %q\n%s", got, log)
	}
	if got, want := start(named), []string{"corp_sess", "corp_auth"}; !slices.Equal(got, want) {
		t.Fatalf("the settings name %q, want %q", got, want)
	}
	f.hostFiles(map[string][]byte{f.s.webmailConfPath(): []byte(webmailBlock0917)})
	f.firstStart()
	port, _ := f.agent.File(f.s.webmailConfPath())
	cookiesOf(t, "the port", port, "monopanel_webmail_cookie", "corp_sess", "corp_auth")
	site, _ := f.agent.File(siteBlockPath("webmail.example.com"))
	cookiesOf(t, "the site", site, "monopanel_webmail_site_cookie", "corp_sess", "corp_auth")
	// Once: a name the administrator takes out stays out.
	f.call(http.MethodPut, "/mail/settings", map[string]any{"webmail_cookies": []string{}}, http.StatusOK, nil)
	f.settle()
	if got := start(named); len(got) != 0 {
		t.Errorf("the next start puts them back: %q", got)
	}
}

// An overridden config.inc.php template that names the cookies otherwise has
// them let through by the job that writes the file.
func TestWebmailJobLetsTheTemplatesCookiesThrough(t *testing.T) {
	f, _, home := newWebmailFixture(t)
	src, _, err := render.New("").Source("mail/roundcube.inc.php.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	f.override(filepath.Join("mail", "roundcube.inc.php.tmpl"), string(src)+"$config['session_name'] = 'corp_sess';\n")
	installedWebmail(t, f, home, map[string]any{"port": 2096})
	port, _ := f.agent.File(f.s.webmailConfPath())
	cookiesOf(t, "the port", port, "monopanel_webmail_cookie", "corp_sess")
	site, _ := f.agent.File(siteBlockPath("webmail.example.com"))
	cookiesOf(t, "the site", site, "monopanel_webmail_site_cookie", "corp_sess")
}
